"""Startup composition of the target API's production runtime (AB12-S).

One function decides, from the process environment and Control's installed
version, which parts of the API can honestly serve, and composes exactly those.
Every part that cannot is replaced by a closed refusal that names the missing
input, so a deployment without the response-key ceremony, the verification
identities, the lease role or Control a19 answers `503 *_not_configured` and does
nothing else. Nothing is request-selected and nothing here selects an environment
that a request can influence.

Inputs, by NAME only (values are never read into a message, a log or a result):

* `VENDOR_TARGET_API_RESPONSE_KEY_FILE`, `VENDOR_TARGET_API_RESPONSE_KEY_ID`:
  without them nothing can be signed, so the whole API answers an UNSIGNED
  `503 response_key_not_configured` before it authenticates or spends a nonce.
* `AUTHORIZATION_VERIFICATION_IDENTITY`, `DISPATCH_VERIFICATION_IDENTITY`: Control's
  startup verification security. Without them `resolve` and `consume` answer
  `503 consumption_not_configured`.
* `VENDOR_TARGET_LEASE_DATABASE_URL`: the dedicated lease role. Without it the
  lease routes answer `503 lease_not_configured` and consumption is closed too,
  because consumption without a covering lease is impossible.
* Control a19 (`target_api_v3`): materials are `dotmac.deploy_target_materials/2`
  only. Without it `GET materials` answers `503 materials_not_configured`.
* a release-descriptor source for the params rows (the catalogue source).

The M4 v2 profile is the only one that publishes the router
(`deploy_target_api` surface); under every other profile this module is never
called and the router is not mounted.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import import_module
from typing import Any, Final

from sqlalchemy import text
from sqlalchemy.orm import Session

from vendor_cp.deployment.control_security import (
    install_control_verification,
    load_control_identities,
)
from vendor_cp.deployment.deploy_lease_consume import LeaseCoveringBackend
from vendor_cp.deployment.deploy_lease_engine import (
    LeaseDsnRefused,
    lease_runtime,
    lease_store_scope,
)
from vendor_cp.deployment.deploy_lease_handlers import LeaseHandlers
from vendor_cp.deployment.target_api.auth import (
    KernelNonceLedger,
    SlidingWindowRateLimiter,
    TargetRequestAuthenticator,
    database_store_now,
)
from vendor_cp.deployment.target_api.consumption import (
    MATERIALS_V1,
    ConsumptionService,
    MaterialsHandler,
    ObservationHandler,
    TargetApiHandlers,
    UnwiredBackend,
)
from vendor_cp.deployment.target_api.credentials import (
    ControlCredentialDirectory,
    ControlObservationSink,
)
from vendor_cp.deployment.target_api.production import (
    ProductionConsumptionBackend,
    ProductionLeasePort,
    ProductionMaterialsSource,
    control_ops,
    materials_contract_v2,
)
from vendor_cp.deployment.target_api.response_signing import (
    ResponseKeyUnavailable,
    load_response_signer,
)
from vendor_cp.deployment.target_api.router import (
    TargetApiNotConfigured,
    TargetApiRuntime,
)
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)

__all__ = [
    "POOL_BOUND",
    "TARGET_API_SURFACE",
    "TargetApiComposition",
    "compose_target_api",
    "install_target_api_runtime",
    "published_vector_identity",
]

#: The surface name, shared by the manifest, the profiles and the assembly.
TARGET_API_SURFACE: Final = "deploy_target_api"  # == deployment_profile's constant

Sessions = Callable[[], AbstractContextManager[Session]]


@dataclass(frozen=True, slots=True)
class TargetApiComposition:
    """What was composed, by part name, and the runtime that serves it."""

    runtime: TargetApiRuntime | TargetApiNotConfigured
    #: `part -> configured?` for response_key, consumption, lease, materials.
    parts: Mapping[str, bool]


class _PlatformClock:
    """Control's `.now()` port over CP database time, never the local clock."""

    def __init__(self, sessions: Sessions) -> None:
        self._sessions = sessions

    def __call__(self) -> datetime:
        with self._sessions() as session:
            value = session.execute(text("SELECT clock_timestamp()")).scalar()
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise RuntimeError("database time was not a timezone-aware instant")
        return value.astimezone(UTC)


def published_vector_identity(identities: Any) -> bool:
    """True when a pinned identity is one of Control's PUBLISHED vector keys.

    The a19 vector file signs its authorization and dispatch envelopes with seeds
    that sit in a public builder, so their public keys authenticate nobody; CP
    refuses them as a pinned verification identity in any spelling (unpadded,
    padded, standard base64). Control a19 owns the denylist; below a19 there is no
    list to ask and the answer is False (the vectors do not exist yet either).
    """
    try:
        v3 = import_module("dotmac_deployment_control.target_api_v3")
    except ImportError:
        return False
    return any(
        v3.is_denied_identity_key(identity.public_key_b64url)
        for identity in (identities.authorization, identities.dispatch)
    )


class DatabaseNotConfigured(RuntimeError):
    """No platform database URL: the closed state `database_not_configured`."""


#: The BOUND of this surface's own connection pool (Michael accepted a second pool,
#: bounded). At most `PLATFORM_POOL_SIZE + PLATFORM_POOL_OVERFLOW` connections ever
#: exist for the target API's request and clock sessions, in addition to the
#: kernel's own pool and the lease role's (`deploy_lease_engine`, bounded the same
#: way by the Kernel runtime defaults). WP8 reads the count back against this.
PLATFORM_POOL_SIZE: Final = 2
PLATFORM_POOL_OVERFLOW: Final = 2
POOL_BOUND: Final = PLATFORM_POOL_SIZE + PLATFORM_POOL_OVERFLOW


def _platform_sessions(env: Mapping[str, str]) -> Sessions:
    """Platform sessions from the process's own URL, not `dotmac_kernel.db`.

    `dotmac_kernel.db` importers are an inventory that is being RETIRED
    (`test_kernel_database_importers`), so this surface does not join it: it builds
    a Kernel `DatabaseRuntime` over the platform URL, exactly as the lease engine
    does. Only the PLATFORM engine is used: the runtime's app-side engine is given
    the same URL, is never touched (lazy, zero connections) and its pool is pinned
    to one. Nothing connects until a request does. When `dotmac_kernel.db` retires,
    this reuses the app's single runtime instead.
    """
    platform_url = env.get("PLATFORM_DATABASE_URL", "").strip()
    if not platform_url:
        raise DatabaseNotConfigured("PLATFORM_DATABASE_URL is not supplied")
    from dotmac_kernel.session_runtime import DatabaseRuntime

    runtime = DatabaseRuntime.from_urls(
        database_url=platform_url,
        platform_database_url=platform_url,
        pool_size=1,
        max_overflow=0,
        platform_pool_size=PLATFORM_POOL_SIZE,
        platform_max_overflow=PLATFORM_POOL_OVERFLOW,
    )
    return runtime.platform_session  # type: ignore[no-any-return]


def compose_target_api(
    environ: Mapping[str, str] | None = None,
    *,
    sessions: Sessions | None = None,
    release_source: Any = None,
    install_security: bool = True,
) -> TargetApiComposition:
    env = os.environ if environ is None else environ
    parts = {
        "response_key": False,
        "consumption": False,
        "lease": False,
        "materials": False,
    }
    try:
        signer = load_response_signer(env)
    except ResponseKeyUnavailable:
        return TargetApiComposition(
            TargetApiNotConfigured("response_key_not_configured"), parts
        )
    parts["response_key"] = True
    try:
        session_scope = sessions or _platform_sessions(env)
    except DatabaseNotConfigured:
        return TargetApiComposition(
            TargetApiNotConfigured("database_not_configured"),
            {**parts, "response_key": True},
        )

    # Control's verification security, once, from the pinned identities.
    identities_ok = False
    try:
        identities = load_control_identities(env)
        if published_vector_identity(identities):
            raise FoundationBindingsUnavailable(
                "a pinned verification identity is a published vector key",
                code=TargetRefusal.VERIFICATION_IDENTITY_REFUSED,
            )
        if install_security:
            install_control_verification(
                env, clock=_PlatformClock(session_scope), identities=identities
            )
        identities_ok = True
    except FoundationBindingsUnavailable:
        identities_ok = False

    lease_ok = False
    stores: Callable[[Any], AbstractContextManager[Any]] | None = None
    try:
        stores = lease_store_scope(lease_runtime(env))
        lease_ok = True
    except LeaseDsnRefused:
        lease_ok = False
    parts["lease"] = lease_ok

    consumption_ok = identities_ok and lease_ok and stores is not None
    parts["consumption"] = consumption_ok
    if consumption_ok and stores is not None:
        backend: Any = LeaseCoveringBackend(
            ProductionConsumptionBackend(control_ops()), stores=stores
        )
    else:
        backend = UnwiredBackend("consumption_not_configured")

    contract = materials_contract_v2()
    if release_source is None:
        from vendor_cp.deployment.release_descriptor_source import (
            CatalogueReleaseDescriptorSource,
        )

        release_source = CatalogueReleaseDescriptorSource()
    materials_ok = contract is not None
    parts["materials"] = materials_ok
    materials = MaterialsHandler(
        ProductionMaterialsSource(release_source=release_source)
        if materials_ok
        else None,
        contract=contract or MATERIALS_V1,
        not_configured="materials_not_configured",
    )

    inner = TargetApiHandlers(
        consumption=ConsumptionService(backend),
        materials=materials,
        observations=ObservationHandler(
            ControlObservationSink(), not_configured="observations_not_configured"
        ),
        lease_not_configured="lease_not_configured",
    )
    handlers: Any = (
        LeaseHandlers(inner=inner, stores=stores, port=ProductionLeasePort())
        if lease_ok and stores is not None
        else inner
    )
    runtime = TargetApiRuntime(
        authenticator=TargetRequestAuthenticator(
            directory=ControlCredentialDirectory(),
            nonces=KernelNonceLedger(),
            clock=database_store_now,
            limiter=SlidingWindowRateLimiter(),
        ),
        signer=signer,
        handlers=handlers,
        sessions=session_scope,
    )
    return TargetApiComposition(runtime, parts)


def install_target_api_runtime(
    environ: Mapping[str, str] | None = None,
) -> TargetApiComposition:
    """Compose and install the runtime the mounted router serves from.

    Never raises for a missing input: the closed state IS the answer. A
    configuration that is present but wrong (a response key file with the wrong
    mode, say) is the same closed state, never a half-working one.
    """
    from vendor_cp.deployment.target_api.runtime import (
        install_not_configured,
        set_runtime,
    )

    composition = compose_target_api(environ)
    if isinstance(composition.runtime, TargetApiNotConfigured):
        install_not_configured(composition.runtime.code)
    else:
        set_runtime(composition.runtime)
    return composition
