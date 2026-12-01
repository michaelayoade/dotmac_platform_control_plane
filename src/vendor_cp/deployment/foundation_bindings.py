"""Foundation `execution_bindings` composition for the installed CLI.

This distribution declares ONE entry point in Foundation's
`dotmac_deployment_foundation.execution_bindings` group. Discovery loads
:func:`bindings` — a zero-argument factory — only on execute paths;
`validate` and dry runs read entry-point metadata and never import here.

Placement (P-CP1 AB12-T): the bindings run ON the target, with Foundation's own
host effects, and reach the CP over exactly one channel, the signed target API
(`target_api`). The target holds no database credential and no DSN: a host that
names one refuses (`refuse_database_environment`), and nothing in this module's
import graph reaches a database. The provider pair, the freshness clock and the
effects are composed LAZILY (`target_providers.TargetRuntime`): `bindings()`
reads only static environment names and the two static identity files, so it
works on a host with no pending dispatch and no network, and a missing
dispatch-scoped input refuses at its use, naming the input.

Trust shape (Gate 2 ruling packet, 2026-11-07), unchanged: every provider is
fixed at assembly installation from startup materials. Nothing is selected by a
request, an environment variable naming a provider, or caller-supplied material.
The Control half that used to run in-process on the target (resolve, finalize)
now runs on the server behind `consume`, where the held-approval barrier (#261)
is in the execution path; the target keeps only the checks that need the host's
own evidence and the pinned public identities.

`dotmac_deployment_foundation` is deliberately not a dependency of this
assembly (pyproject). Every Foundation import is lazy, inside the function that
needs it, so importing this module without Foundation installed fails only when
composition is actually attempted, and then with the sanitized refusal.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from vendor_cp.deployment.control_security import (
    AUTHORIZATION_IDENTITY_ENV,
    DISPATCH_IDENTITY_ENV,
    load_control_identities,
)
from vendor_cp.deployment.release_evidence_policy import (
    RELEASE_EVIDENCE_IDENTITY_ENV,
    RELEASE_EVIDENCE_REPOSITORY_ENV,
    release_evidence_trust,
)
from vendor_cp.deployment.target_effects import (
    build_target_exposure_effects,
)
from vendor_cp.deployment.target_providers import (
    FoundationHostBindings,
    TargetAuthorityProvider,
    TargetHostSourceProvider,
    TargetRuntime,
    build_effects_from_materials,
    refuse_database_environment_on_target,
)
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)

if TYPE_CHECKING:  # pragma: no cover - checker-only; runtime stays lazy
    from dotmac_deployment_foundation.execution_bindings import ExecutionBindings

__all__ = [
    "ENTRY_POINT_NAME",
    "EXECUTION_CONTEXT_MATERIALS_ENV",
    "HOST_ADMISSION_MATERIALS_ENV",
    "Ed25519AttestationVerifier",
    "FoundationBindingsUnavailable",
    "bindings",
    "build_execution_bindings",
    "execution_context_source",
    "foundation_host_bindings",
    "trust_policy_from_resolved_context",
]

#: The entry-point name, which `ExecutionBindings.provider` must equal.
#: Foundation reserves `compose-host` for its in-package provider.
ENTRY_POINT_NAME: Final = "dotmac-control-plane"

#: Startup materials. `HOST_ADMISSION_MATERIALS` names the closed document the
#: agent's attester writes per dispatch; `EXECUTION_CONTEXT_MATERIALS` names the
#: static host-facts file (`target_providers.HostFacts`). Values are paths to
#: deployment facts and are never echoed.
HOST_ADMISSION_MATERIALS_ENV: Final = "HOST_ADMISSION_MATERIALS"
EXECUTION_CONTEXT_MATERIALS_ENV: Final = "EXECUTION_CONTEXT_MATERIALS"


class Ed25519AttestationVerifier:
    """Real `AttestationVerifier`: Ed25519 over the envelope signed bytes.

    Signature encoding is the producers' own convention (Starter
    `candidate_attestation_signer`): standard base64 of the raw
    64-byte Ed25519 signature; `public_key` is the raw 32-byte key
    decoded by Foundation from the matched trust root. Anything else —
    wrong algorithm, malformed base64, wrong-length key or signature —
    verifies False; Foundation turns a False into its own refusal.
    """

    def verify(
        self,
        *,
        public_key: bytes,
        algorithm: str,
        message: bytes,
        signature: str,
    ) -> bool:
        if algorithm != "ed25519":
            return False
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )

            key = Ed25519PublicKey.from_public_bytes(public_key)
            key.verify(base64.b64decode(signature, validate=True), message)
        except (InvalidSignature, ValueError, TypeError):
            return False
        return True


def trust_policy_from_resolved_context(resolved: Any) -> Any:
    """Derive Foundation's `AttestationTrustPolicy` from a resolved context.

    The resolved roots carry key material in Foundation's padded-standard-base64
    form, so no encoding conversion is needed, only the field mapping
    (`root_version` -> `trust_root_version`, instants rendered canonical-Z).
    """
    from dotmac_deployment_foundation import (
        AttestationTrustPolicy,
        AttestationTrustRootV2,
    )

    def _root(root: Any) -> Any:
        return AttestationTrustRootV2(
            public_key_fingerprint=root.public_key_fingerprint,
            public_key_base64=root.public_key_base64,
            purpose=root.purpose,
            custody_domain=root.custody_domain,
            issuer=root.issuer,
            key_id=root.key_id,
            algorithm=root.algorithm,
            trust_root_version=root.root_version,
            not_before=root.not_before.isoformat().replace("+00:00", "Z"),
            not_after=root.not_after.isoformat().replace("+00:00", "Z"),
            revoked=root.revoked,
        )

    return AttestationTrustPolicy(
        candidate_roots=(_root(resolved.candidate_root),),
        installed_roots=(_root(resolved.installed_root),),
        candidate_audience=resolved.candidate_audience,
        installed_audience=resolved.installed_audience,
    )


def foundation_host_bindings() -> FoundationHostBindings:
    """Foundation's real F2 function/types from the installed facility."""
    try:
        from dotmac_deployment_foundation import (
            AttestationPairVerificationResultV1,
            ControlConsumptionRequestV3,
            ExecutionContextV3,
            HostSourceAdmissionTrace,
            admit_host_source,
        )
    except ImportError as exc:
        raise FoundationBindingsUnavailable(
            "dotmac-deployment-foundation is not installed in this "
            "environment; execution bindings cannot be composed",
            code=TargetRefusal.FOUNDATION_MISSING,
        ) from exc
    return FoundationHostBindings(
        admit_host_source=admit_host_source,
        trust_policy_from_context=trust_policy_from_resolved_context,
        verifier=Ed25519AttestationVerifier(),
        trace_type=HostSourceAdmissionTrace,
        pair_result_type=AttestationPairVerificationResultV1,
        consumption_request_type=ControlConsumptionRequestV3,
        execution_context_type=ExecutionContextV3,
    )


def build_execution_bindings(
    *,
    runtime: TargetRuntime,
    build_effects: Callable[..., Any] | None = None,
    build_exposure_effects: Callable[..., Any] | None = None,
    evidence_policy: Any = None,
    evidence_verifier: Any = None,
) -> ExecutionBindings:
    """Compose the lazy provider pair into Foundation bindings.

    Every input is startup-fixed; nothing here reads a request, a network or a
    document. The providers touch the runtime only when Foundation calls them.
    """
    try:
        from dotmac_deployment_foundation.execution_bindings import (
            ExecutionBindings,
        )
    except ImportError as exc:
        raise FoundationBindingsUnavailable(
            "dotmac-deployment-foundation is not installed in this "
            "environment; execution bindings cannot be composed",
            code=TargetRefusal.FOUNDATION_MISSING,
        ) from exc
    return ExecutionBindings(
        provider=ENTRY_POINT_NAME,
        deployment_admission_provider=TargetHostSourceProvider(runtime),
        authorization_v3_provider=TargetAuthorityProvider(runtime),
        build_effects=build_effects,
        build_exposure_effects=build_exposure_effects,
        evidence_policy=evidence_policy,
        evidence_verifier=evidence_verifier,
    )


def execution_context_source(
    path: str, context_type: type[Any]
) -> Callable[[], object]:
    """Legacy reader of a FULL execution-context document (rehearsal producer).

    The production bindings no longer use it: `EXECUTION_CONTEXT_MATERIALS` is
    now the static host-facts file and Control's facts come from the signed
    resolve. It stays only because the Gate 2 rehearsal conformance still reads
    the producer's document through it; it goes with `materials_producer`.
    """
    what = f"execution_context observer ({EXECUTION_CONTEXT_MATERIALS_ENV})"

    def _observe() -> object:
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as exc:
            raise FoundationBindingsUnavailable(
                f"{what} materials cannot be read"
            ) from exc
        if not isinstance(document, dict):
            raise FoundationBindingsUnavailable(f"{what} materials are not an object")
        if not dataclasses.is_dataclass(context_type):
            raise FoundationBindingsUnavailable(
                f"{what} has no typed execution context to construct"
            )
        fields = {field.name for field in dataclasses.fields(context_type)}
        if set(document) != fields:
            raise FoundationBindingsUnavailable(
                f"{what} materials do not match the closed contract"
            )
        try:
            return context_type(**document)
        except Exception as exc:
            raise FoundationBindingsUnavailable(
                f"{what} materials do not construct the execution context"
            ) from exc

    return _observe


def bindings(
    environ: Mapping[str, str] | None = None, *, owner_uid: int = 0
) -> ExecutionBindings:
    """The declared entry-point factory. Zero-argument by contract.

    Reads STATIC inputs only (values never echoed):

    * `HOST_ADMISSION_MATERIALS` / `EXECUTION_CONTEXT_MATERIALS`: the names of
      the observer documents (read on first use, not here);
    * `AUTHORIZATION_VERIFICATION_IDENTITY` / `DISPATCH_VERIFICATION_IDENTITY`:
      the pinned public identities Control's verification is installed with;
    * `RELEASE_EVIDENCE_VERIFICATION_IDENTITY` / `RELEASE_EVIDENCE_REPOSITORY`:
      the release-evidence trust policy;
    * optional `DISPATCH_CLOCK_SKEW_LIMIT_SECONDS`.

    A host naming any database setting refuses first. Every missing name is
    listed in one refusal. Nothing else is composed: the agent config, the
    client, the clock, the observers and the dispatch materials are all read on
    first use (`target_providers`), which is what lets the host prestate
    document and every dry path work with no pending dispatch and no network.
    """
    env = os.environ if environ is None else environ
    # The inverted tripwire runs before anything else is read.
    refuse_database_environment_on_target(env)
    missing: list[str] = []
    for name, role in (
        (HOST_ADMISSION_MATERIALS_ENV, "host_admission observer"),
        (EXECUTION_CONTEXT_MATERIALS_ENV, "host facts observer"),
    ):
        if not env.get(name, "").strip():
            missing.append(f"{role} ({name} unset)")
    for name in (
        AUTHORIZATION_IDENTITY_ENV,
        DISPATCH_IDENTITY_ENV,
        RELEASE_EVIDENCE_IDENTITY_ENV,
        RELEASE_EVIDENCE_REPOSITORY_ENV,
    ):
        if not env.get(name, "").strip():
            missing.append(f"verification input ({name} unset)")
    if missing:
        raise FoundationBindingsUnavailable(
            "Foundation execution bindings cannot be composed at startup; "
            "missing: " + "; ".join(missing),
            code=TargetRefusal.UNSPECIFIED,
        )
    # Static files only: no connection, no network, no dispatch.
    evidence_policy, evidence_verifier = release_evidence_trust(
        env, owner_uid=owner_uid
    )
    identities = load_control_identities(env, owner_uid=owner_uid)
    runtime = TargetRuntime(
        env,
        foundation=foundation_host_bindings,
        owner_uid=owner_uid,
        identities=identities,
    )
    return build_execution_bindings(
        runtime=runtime,
        build_effects=build_effects_from_materials(runtime),
        build_exposure_effects=build_target_exposure_effects,
        evidence_policy=evidence_policy,
        evidence_verifier=evidence_verifier,
    )
