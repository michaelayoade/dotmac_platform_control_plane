"""Target-side Foundation providers over the one target API (P-CP1 AB12-T).

These replace the database-backed provider pair the bindings composed through
Gate 2. The target now holds NO database credential, no DSN, no engine and no
route to the CP host: every fact that used to be read from the CP database comes
from a signed answer of the target API (`target_api.client`), and every
authority decision that needed a transaction (resolve, re-verify, lease cover,
the held finalizer) happens on the server, behind `consume`.

What stays on the target, because nothing but the target can supply it:

* the host's own evidence, read from root-owned startup documents
  (`HOST_ADMISSION_MATERIALS`, the static host-facts file
  `EXECUTION_CONTEXT_MATERIALS`);
* the Control authorization and dispatch verification under PINNED public
  identities (the attester): CP is not asked to vouch for its own signatures;
* the effects, built from the dispatch materials the bindings FETCH THEMSELVES
  and verify (closes AB-7).

Nothing here is composed at import or at `bindings()`. A `TargetRuntime` reads
static environment names at construction and does everything else (agent
config, client, clock, observers, materials) on first use, so `bindings()` works
on a host that has no pending dispatch and no network (the host prestate
document, drill step B5) and a missing dispatch-scoped input refuses at the use,
naming the input.

Wire contract with the server half (AB12-S) [closed; a field the server adds or
omits refuses here, it is never guessed]:

* `POST resolve` body `{"dispatch_id": <attempt id>, "presentation": <mapping>}`.
  200 body `{"dispatch_id", "resolution_id", "context": {...}}` (plus fields the
  plan adds, which the bindings do not read). `context` is exactly the fields of
  :class:`ResolvedContext`.
* `POST consume` body: `dispatch_id`, `resolution_id`, `lease_id`,
  `authorization_material_json`, `dispatch_material_json` (the exact canonical
  JSON texts Foundation holds), `expected_execution_plan_digest`,
  `control_consumption_ref`, `expected_context` (the twelve Control facts) and
  `presented` (`presentation`, `candidate`, `installed`: the host's own
  documents, for the server's re-verification). The target sends no claim about
  its own verification result; the server recomputes it.
* 200 means committed; 409 `already_consumed` is a REFUSAL here (this run did not
  consume; a crash replay goes through `lookup_committed`).

Foundation and the effects are imported lazily, so importing this module needs no
Foundation. Control's contract module (`dotmac_deployment_control.target_api`) is
imported WITH the client, and importing Control loads SQLAlchemy, the Kernel and
FastAPI as LIBRARIES. What the target never has is a database driver, a DSN, an
engine or a connection (`tests/architecture/test_bindings_no_database.py` pins the
loaded module set). The CP wheel is installed on the target `--no-deps`, from an
explicit hash list that carries no `psycopg`, `alembic` or `uvicorn`.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import stat
import time
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib import import_module
from pathlib import Path
from typing import Any, Final
from uuid import UUID

from dotmac_deployment_control import target_api as c

from vendor_cp.deployment.clock_skew import (
    DEFAULT_SKEW_LIMIT,
    SKEW_LIMIT_ENV,
    measure_clock_skew,
    parse_skew_limit,
)
from vendor_cp.deployment.deploy_unit_effects import (
    DeployEffectsInputs,
    build_deploy_unit_effects,
)
from vendor_cp.deployment.target_api.client import (
    AlreadyConsumedError,
    ConsumptionClientError,
    ControlConsumptionClient,
    ControlRefusedError,
    PinnedHttpsTransport,
    load_pop_seed,
    refuse_database_environment,
)
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)
from vendor_cp.deployment.verification_identities import (
    PinnedVerificationIdentity,
    decode_b64url,
)

__all__ = [
    "AGENT_CONFIG_ENV",
    "ADMISSION_KEYS",
    "CONTROL_FACT_NAMES",
    "FoundationHostBindings",
    "HostFacts",
    "ResolvedContext",
    "ResolvedRoot",
    "SignedClock",
    "TargetApiConfig",
    "TargetAuthorityProvider",
    "TargetHostSourceProvider",
    "TargetRuntime",
    "host_facts_source",
    "load_admission_document",
    "load_agent_config",
    "refuse_database_environment_on_target",
    "verified_dispatch_materials",
]

AGENT_CONFIG_ENV: Final = "DOTMAC_DEPLOY_AGENT_CONFIG"
DISPATCH_ID_ENV: Final = "DOTMAC_DEPLOY_DISPATCH_ID"
TARGET_REF_ENV: Final = "DOTMAC_DEPLOY_TARGET_REF"
PLAN_DIGEST_ENV: Final = "DOTMAC_DEPLOY_PLAN_DIGEST"
PARAMS_ENV_ENV: Final = "DOTMAC_DEPLOY_PARAMS_ENV"
LEGACY_ENV_ENV: Final = "DOTMAC_DEPLOY_LEGACY_ENV"
LEASE_ID_ENV: Final = "DOTMAC_DEPLOY_LEASE_ID"
HOST_ADMISSION_MATERIALS_ENV: Final = "HOST_ADMISSION_MATERIALS"
EXECUTION_CONTEXT_MATERIALS_ENV: Final = "EXECUTION_CONTEXT_MATERIALS"
DISPATCH_IDENTITY_ENV: Final = "DISPATCH_VERIFICATION_IDENTITY"

ADMISSION_KEYS: Final = frozenset(
    {"attempt_id", "presentation", "candidate", "installed"}
)
HOST_FACT_NAMES: Final = (
    "host_id",
    "host_incarnation",
    "host_enrolment_ref",
    "controller_ssh_fingerprint",
)
#: Control's twelve execution facts, from the signed resolve (never from a file).
CONTROL_FACT_NAMES: Final = (
    "product_code",
    "environment",
    "target_id",
    "target_ref",
    "operation",
    "release_ref",
    "rollout_ref",
    "plan_id",
    "approval_decision_ref",
    "control_plan_digest",
    "execution_sequence",
    "attempt_no",
)
_ROOT_FIELDS: Final = (
    "public_key_fingerprint",
    "public_key_base64",
    "purpose",
    "custody_domain",
    "issuer",
    "key_id",
    "algorithm",
    "root_version",
    "not_before",
    "not_after",
    "revoked",
)
_CONTEXT_FIELDS: Final = frozenset(
    {
        "host_id",
        "context_digest",
        "expected_foundation_package",
        "candidate_root",
        "installed_root",
        "candidate_audience",
        "installed_audience",
        *CONTROL_FACT_NAMES,
    }
)
RUN_JOB_OPERATION: Final = "run_job"
#: Foundation's operator job reads exactly these keys from the resolved context.
RUN_JOB_RESOLVED_KEYS: Final = (
    "operation",
    "dispatch_id",
    "dispatched_job",
    "image",
    "job_binding_names",
    "secrets_namespace",
    "descriptor_digest",
)
_MAX_DOCUMENT_BYTES: Final = 256 * 1024
_SIGNED_CLOCK_MAX_AGE: Final = timedelta(seconds=5)
_CONSUMPTION_REF: Final = re.compile(
    r"control-dispatch:([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})"
)


def _refuse(
    message: str, code: TargetRefusal = TargetRefusal.UNSPECIFIED
) -> FoundationBindingsUnavailable:
    """Names only. No value, path, key or digest is ever placed in a message."""
    return FoundationBindingsUnavailable(message, code=code)


# ── static documents ────────────────────────────────────────────────────────


def _read_owned_file(path: str, *, what: str, owner_uid: int | None) -> bytes:
    """A regular, non-symlink, size-bounded file; judged on the descriptor."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise _refuse(f"{what} cannot be read") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise _refuse(f"{what} is not a regular file")
        if owner_uid is not None and (
            info.st_uid != owner_uid or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise _refuse(f"{what} is not owned by the required owner or is writable")
        if info.st_size > _MAX_DOCUMENT_BYTES:
            raise _refuse(f"{what} exceeds the size bound")
        data = os.read(descriptor, _MAX_DOCUMENT_BYTES + 1)
    finally:
        os.close(descriptor)
    return data


def _json_object(
    path: str, *, what: str, owner_uid: int | None = None
) -> dict[str, Any]:
    data = _read_owned_file(path, what=what, owner_uid=owner_uid)
    try:
        document = json.loads(data.decode("utf-8"))
    except Exception:
        raise _refuse(f"{what} materials cannot be read") from None
    if not isinstance(document, dict):
        raise _refuse(f"{what} materials are not an object")
    return document


@dataclass(frozen=True, slots=True)
class TargetApiConfig:
    """The four enrolment facts the bindings read from the root-owned agent config."""

    cp_url: str
    target_ref: str
    credential_id: str
    response_keys_b64u: tuple[str, ...]
    spki_pins: tuple[str, ...]
    ca_file: str | None


def load_agent_config(path: str, *, owner_uid: int = 0) -> TargetApiConfig:
    """Read ONLY `cp_url`, `target_ref`, `credential_id`, the response keys, the CA.

    The agent's config carries much more (argv, OpenBao naming, roles); none of
    it is read or echoed here. The file must be root-owned and not writable by
    group or others, the same protection the agent demands of it.
    """
    what = f"agent config ({AGENT_CONFIG_ENV})"
    data = _read_owned_file(path, what=what, owner_uid=owner_uid)
    try:
        document = tomllib.loads(data.decode("utf-8"))
    except Exception:
        raise _refuse(
            f"{what} is not a TOML document", TargetRefusal.TARGET_API_CONFIG_INVALID
        ) from None

    def text(name: str) -> str:
        value = document.get(name)
        if not isinstance(value, str) or not value.strip():
            raise _refuse(
                f"{what} carries no usable {name}",
                TargetRefusal.TARGET_API_CONFIG_INVALID,
            )
        return value

    keys = document.get("cp_response_public_keys_b64url")
    if (
        not isinstance(keys, list)
        or not 1 <= len(keys) <= 2
        or any(not isinstance(key, str) for key in keys)
    ):
        raise _refuse(
            f"{what} carries no usable cp_response_public_keys_b64url",
            TargetRefusal.TARGET_API_CONFIG_INVALID,
        )
    pins = document.get("cp_spki_sha256")
    if (
        not isinstance(pins, list)
        or not pins
        or any(
            not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None
            for pin in pins
        )
    ):
        raise _refuse(
            f"{what} carries no usable cp_spki_sha256 (the pin is mandatory)",
            TargetRefusal.TARGET_API_CONFIG_INVALID,
        )
    ca = document.get("cp_ca_file")
    if ca is not None and (not isinstance(ca, str) or not ca.strip()):
        raise _refuse(
            f"{what} carries an unusable cp_ca_file",
            TargetRefusal.TARGET_API_CONFIG_INVALID,
        )
    return TargetApiConfig(
        cp_url=text("cp_url"),
        target_ref=text("target_ref"),
        credential_id=text("credential_id"),
        response_keys_b64u=tuple(keys),
        spki_pins=tuple(pins),
        ca_file=ca,
    )


@dataclass(frozen=True, slots=True)
class HostFacts:
    """The static host-facts file: what only the enrolled host can say about itself."""

    host_id: str
    host_incarnation: str
    host_enrolment_ref: str
    controller_ssh_fingerprint: str


def host_facts_source(path: str, *, owner_uid: int = 0) -> Callable[[], HostFacts]:
    """Re-read on every observation; the document is exactly `HostFacts`' fields.

    The file is enrolment evidence the agent must not be able to rewrite: it must
    be a regular file owned by `owner_uid` (root) and not writable by group or
    others, the same protection the agent demands of its own config. (The fixture
    that pins its schema is AB13-K's and does not exist yet; the match of the
    agent's and CP's fixture shas stays gated on it.)
    """
    what = f"host facts ({EXECUTION_CONTEXT_MATERIALS_ENV})"

    def _observe() -> HostFacts:
        document = _json_object(path, what=what, owner_uid=owner_uid)
        if set(document) != set(HOST_FACT_NAMES):
            raise _refuse(f"{what} materials do not match the closed contract")
        values = [document[name] for name in HOST_FACT_NAMES]
        if any(not isinstance(v, str) or not v.strip() for v in values):
            raise _refuse(f"{what} materials carry an empty or non-text fact")
        return HostFacts(*values)

    return _observe


@dataclass(frozen=True, slots=True)
class AdmissionDocument:
    """`HOST_ADMISSION_MATERIALS`, parsed only as far as the target needs.

    `presentation`, `candidate` and `installed` are kept as the host's own raw
    mappings: the server parses and re-verifies them; the target never parses a
    presentation (Control's type) and never forwards a parsed look-alike.
    """

    attempt_id: UUID
    presentation: Mapping[str, Any]
    candidate_raw: Mapping[str, Any]
    installed_raw: Mapping[str, Any]
    candidate: object
    installed: object


def load_admission_document(path: str) -> AdmissionDocument:
    what = f"host_admission observer ({HOST_ADMISSION_MATERIALS_ENV})"
    document = _json_object(path, what=what)
    if set(document) != ADMISSION_KEYS:
        raise _refuse(f"{what} materials do not match the closed contract")
    try:
        attempt_id = UUID(str(document["attempt_id"]))
    except Exception:
        raise _refuse(f"{what} materials carry no attempt id") from None
    presentation = document["presentation"]
    if not isinstance(presentation, dict):
        raise _refuse(f"{what} materials carry an unparsable presentation")
    try:
        from dotmac_deployment_foundation import AttestationEnvelopeV2
    except ImportError:
        raise _refuse(
            "dotmac-deployment-foundation is not installed in this environment; "
            "execution bindings cannot be composed",
            TargetRefusal.FOUNDATION_MISSING,
        ) from None
    try:
        candidate = AttestationEnvelopeV2.from_mapping(document["candidate"])
        installed = AttestationEnvelopeV2.from_mapping(document["installed"])
    except Exception:
        raise _refuse(
            f"{what} materials carry an unparsable attestation envelope"
        ) from None
    return AdmissionDocument(
        attempt_id=attempt_id,
        presentation=presentation,
        candidate_raw=document["candidate"],
        installed_raw=document["installed"],
        candidate=candidate,
        installed=installed,
    )


# ── the resolved context, as the server's signed answer shows it ───────────


def _instant(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError("instant")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("instant")
    return parsed.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class ResolvedRoot:
    public_key_fingerprint: str
    public_key_base64: str
    purpose: str
    custody_domain: str
    issuer: str
    key_id: str
    algorithm: str
    root_version: str
    not_before: datetime
    not_after: datetime
    revoked: bool

    @classmethod
    def from_mapping(cls, value: object) -> ResolvedRoot:
        if not isinstance(value, Mapping) or set(value) != set(_ROOT_FIELDS):
            raise ValueError("root")
        for name in _ROOT_FIELDS[:8]:
            if not isinstance(value[name], str) or not value[name]:
                raise ValueError("root")
        if type(value["revoked"]) is not bool:
            raise ValueError("root")
        return cls(
            **{name: value[name] for name in _ROOT_FIELDS[:8]},
            not_before=_instant(value["not_before"]),
            not_after=_instant(value["not_after"]),
            revoked=value["revoked"],
        )


@dataclass(frozen=True, slots=True)
class ResolvedContext:
    """What `resolve` answered, closed. Attribute names are Foundation-facing."""

    dispatch_id: str
    resolution_id: str
    host_id: str
    context_digest: str
    expected_foundation_package: str
    candidate_root: ResolvedRoot
    installed_root: ResolvedRoot
    candidate_audience: str
    installed_audience: str
    product_code: str
    environment: str
    target_id: str
    target_ref: str
    operation: str
    release_ref: str
    rollout_ref: str
    plan_id: str
    approval_decision_ref: str
    control_plan_digest: str
    execution_sequence: int
    attempt_no: int

    @classmethod
    def parse(cls, answer: Mapping[str, Any]) -> ResolvedContext:
        try:
            context = answer["context"]
            if not isinstance(context, Mapping) or set(context) != _CONTEXT_FIELDS:
                raise ValueError("context")
            dispatch_id, resolution_id = answer["dispatch_id"], answer["resolution_id"]
            texts = {
                name: context[name]
                for name in _CONTEXT_FIELDS
                if name not in {"candidate_root", "installed_root"}
                and name not in {"execution_sequence", "attempt_no"}
            }
            if any(not isinstance(v, str) or not v for v in texts.values()) or any(
                not isinstance(v, str) or not v for v in (dispatch_id, resolution_id)
            ):
                raise ValueError("text")
            for name in ("execution_sequence", "attempt_no"):
                if type(context[name]) is not int or context[name] < 1:
                    raise ValueError(name)
            return cls(
                dispatch_id=dispatch_id,
                resolution_id=resolution_id,
                candidate_root=ResolvedRoot.from_mapping(context["candidate_root"]),
                installed_root=ResolvedRoot.from_mapping(context["installed_root"]),
                execution_sequence=context["execution_sequence"],
                attempt_no=context["attempt_no"],
                **texts,
            )
        except (KeyError, ValueError, TypeError):
            raise _refuse(
                "the target API's resolve answer does not match the closed context "
                "contract",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            ) from None

    def control_facts(self) -> dict[str, object]:
        return {name: getattr(self, name) for name in CONTROL_FACT_NAMES}


# ── time ────────────────────────────────────────────────────────────────────


class SignedClock:
    """CP time, from the signed `store_now` of verified responses. Never local.

    Between answers it advances by the monotonic clock, so a host that sets its
    wall clock back changes nothing; once the last signed reading is older than
    five seconds, the next `now()` takes a fresh one. The host's own wall clock
    is consulted exactly once per refresh, to bound the skew (`limit`), because
    the timestamps the host writes are still its own.
    """

    def __init__(
        self,
        client: Any,
        *,
        probe_dispatch_id: Callable[[], str],
        limit: timedelta = DEFAULT_SKEW_LIMIT,
        local_now: Callable[[], datetime] = lambda: datetime.now(UTC),
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        self._client = client
        self._probe = probe_dispatch_id
        self._limit = limit
        self._local_now = local_now
        self._monotonic = monotonic or time.monotonic
        self._anchor: tuple[datetime, float] | None = None

    def _refresh(self) -> datetime:
        try:
            signed: datetime = self._client.probe_signed_time(self._probe())
        except ConsumptionClientError as error:
            raise _refuse(
                f"CP signed time is unavailable ({error.code}); freshness is never "
                "judged on the local clock",
                TargetRefusal.CLOCK_UNAVAILABLE,
            ) from None
        skew, round_trip = measure_clock_skew(lambda: signed, local_now=self._local_now)
        if (
            self._limit <= timedelta(0)
            or round_trip < timedelta(0)
            or abs(skew) + round_trip / 2 > self._limit
        ):
            raise _refuse(
                "this host's clock disagrees with CP signed time by more than the "
                "permitted limit",
                TargetRefusal.CLOCK_SKEW_EXCEEDED,
            )
        self._anchor = (signed, self._monotonic())
        return signed

    def now(self) -> datetime:
        if self._anchor is not None:
            age = timedelta(seconds=self._monotonic() - self._anchor[1])
            if timedelta(0) <= age <= _SIGNED_CLOCK_MAX_AGE:
                return self._anchor[0] + age
        return self._refresh()

    __call__ = now


# ── Foundation's real F2 function and types, bound once ─────────────────────


@dataclass(frozen=True, slots=True)
class FoundationHostBindings:
    """Foundation's real F2 function/types from the installed facility."""

    admit_host_source: Callable[..., tuple[object, object]]
    trust_policy_from_context: Callable[[object], object]
    verifier: object
    trace_type: type[object]
    pair_result_type: type[object]
    consumption_request_type: type[object]
    execution_context_type: type[object]


class _Continuation:
    """In-process identity binding, not a serialized bearer credential."""

    __slots__ = ("owner", "context", "execution_facts", "pair", "admission", "trace")

    def __init__(
        self,
        owner: object,
        context: ResolvedContext,
        execution_facts: object,
        pair: object,
        admission: AdmissionDocument,
    ) -> None:
        self.owner = owner
        self.context = context
        self.execution_facts = execution_facts
        self.pair = pair
        self.admission = admission
        self.trace: object | None = None

    def __reduce__(self) -> str | tuple[Any, ...]:
        raise TypeError("host-admission finalization is transient")


def _field(value: object, name: str) -> Any:
    try:
        return getattr(value, name)
    except AttributeError:
        raise _refuse(f"upstream host-admission contract lacks {name}") from None


# ── the runtime: everything composed on first use ───────────────────────────


class TargetRuntime:
    """Static environment in; everything else on first use, once."""

    def __init__(
        self,
        env: Mapping[str, str],
        *,
        foundation: Callable[[], FoundationHostBindings],
        owner_uid: int = 0,
        client_factory: Callable[[TargetApiConfig, Mapping[str, str]], Any]
        | None = None,
        local_now: Callable[[], datetime] = lambda: datetime.now(UTC),
        identities: Any = None,
        materials_check: Callable[[Mapping[str, Any]], None] | None = None,
    ) -> None:
        refuse_database_environment_on_target(env)
        self.env = dict(env)
        self._foundation_factory = foundation
        self._owner_uid = owner_uid
        self._client_factory = client_factory or _default_client
        self._local_now = local_now
        self.identities = identities
        self._materials_check = materials_check
        self.owner = object()
        self._config: TargetApiConfig | None = None
        self._client: Any = None
        self._clock: SignedClock | None = None
        self._foundation: FoundationHostBindings | None = None
        self._security_installed = False

    # -- static names, refusing at the use ------------------------------------

    def need(self, name: str) -> str:
        value = self.env.get(name, "").strip()
        if not value:
            raise _refuse(
                f"dispatch input ({name} unset)", TargetRefusal.DEPLOY_ENV_MISSING
            )
        return value

    # -- lazy parts -------------------------------------------------------------

    @property
    def foundation(self) -> FoundationHostBindings:
        if self._foundation is None:
            self._foundation = self._foundation_factory()
        return self._foundation

    @property
    def config(self) -> TargetApiConfig:
        if self._config is None:
            config = load_agent_config(
                self.need(AGENT_CONFIG_ENV), owner_uid=self._owner_uid
            )
            if config.target_ref != self.need(TARGET_REF_ENV):
                raise _refuse(
                    "the agent config's target differs from the dispatch's target",
                    TargetRefusal.TARGET_API_CONFIG_INVALID,
                )
            self._config = config
        return self._config

    @property
    def client(self) -> Any:
        if self._client is None:
            self._client = self._client_factory(self.config, self.env)
        return self._client

    @property
    def clock(self) -> SignedClock:
        if self._clock is None:
            limit = parse_skew_limit(self.env.get(SKEW_LIMIT_ENV))
            self._clock = SignedClock(
                self.client,
                probe_dispatch_id=lambda: self.dispatch_id(),
                limit=limit,
                local_now=self._local_now,
            )
        return self._clock

    def dispatch_id(self) -> str:
        """The dispatch the agent started this run for (a time probe's subject)."""
        return self.need(DISPATCH_ID_ENV)

    def admission(self) -> AdmissionDocument:
        return load_admission_document(self.need(HOST_ADMISSION_MATERIALS_ENV))

    def host_facts(self) -> HostFacts:
        return host_facts_source(
            self.need(EXECUTION_CONTEXT_MATERIALS_ENV), owner_uid=self._owner_uid
        )()

    # -- network calls, each judged by the client -------------------------------

    def resolve(self, admission: AdmissionDocument) -> ResolvedContext:
        return self.resolve_with_answer(admission)[0]

    def resolve_with_answer(
        self, admission: AdmissionDocument
    ) -> tuple[ResolvedContext, Mapping[str, Any]]:
        """The closed context AND the signed answer it came from (run_job fields)."""
        try:
            answer = self.client.resolve(
                {
                    "dispatch_id": str(admission.attempt_id),
                    "presentation": dict(admission.presentation),
                }
            )
        except ControlRefusedError as refusal:
            raise _refuse(
                f"the target API refused resolve ({refusal.code})",
                TargetRefusal.TARGET_API_REFUSED,
            ) from None
        except ConsumptionClientError as error:
            raise _refuse(
                f"the target API could not answer resolve ({error.code})",
                TargetRefusal.TARGET_API_UNREACHABLE,
            ) from None
        resolved = ResolvedContext.parse(answer)
        if resolved.dispatch_id != str(admission.attempt_id):
            raise _refuse(
                "the target API resolved a different dispatch",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        if resolved.target_ref != self.config.target_ref:
            raise _refuse(
                "the target API resolved a different target",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        return resolved, answer

    def observe_facts(self, resolved: ResolvedContext) -> object:
        """`ExecutionContextV3`: Control's facts from resolve, host facts from file.

        Two independent sources must agree about the host: the file says who this
        host is, and the resolved installed root says who CP enrolled.
        """
        host = self.host_facts()
        if (
            host.host_id != resolved.host_id
            or host.host_incarnation != resolved.installed_root.public_key_fingerprint
            or host.host_enrolment_ref != resolved.installed_root.root_version
        ):
            raise _refuse(
                "the host facts file disagrees with the resolved host binding",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        values = {
            **resolved.control_facts(),
            **{name: getattr(host, name) for name in HOST_FACT_NAMES},
        }
        try:
            return self.foundation.execution_context_type(**values)
        except Exception:
            raise _refuse(
                "resolved and host facts do not construct the execution context",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            ) from None

    # -- Control's verification security, on the signed clock -------------------

    def ensure_control_security(self) -> None:
        if self._security_installed:
            return
        from vendor_cp.deployment.control_security import install_control_verification

        install_control_verification(
            self.env,
            clock=self.clock.now,
            owner_uid=self._owner_uid,
            identities=self.identities,
        )
        self._security_installed = True


def refuse_database_environment_on_target(env: Mapping[str, str]) -> None:
    """The inverted tripwire: a target that names a database refuses, names only."""
    try:
        refuse_database_environment(env)
    except Exception as error:
        raise _refuse(str(error), TargetRefusal.DATABASE_ENV_PRESENT) from None


def _default_client(config: TargetApiConfig, env: Mapping[str, str]) -> Any:
    try:
        transport = PinnedHttpsTransport(
            config.cp_url, spki_pins=config.spki_pins, ca_file=config.ca_file
        )
    except (ValueError, OSError):
        raise _refuse(
            "the agent config's cp_url or cp_ca_file is unusable",
            TargetRefusal.TARGET_API_CONFIG_INVALID,
        ) from None
    try:
        seed = load_pop_seed(env)
        return ControlConsumptionClient(
            transport=transport,
            target_ref=config.target_ref,
            credential_id=config.credential_id,
            pop_seed=seed,
            response_public_key_b64u=config.response_keys_b64u[0],
            additional_response_public_keys_b64u=config.response_keys_b64u[1:],
        )
    except ConsumptionClientError as error:
        raise _refuse(
            f"the target API client cannot be composed ({error.code})",
            TargetRefusal.TARGET_API_CONFIG_INVALID,
        ) from None


# ── the providers Foundation sees ───────────────────────────────────────────


class _LazyAttester:
    """Foundation's `AuthorizationReceiptV2Attester`, composed at first attest."""

    __slots__ = ("_runtime",)

    def __init__(self, runtime: TargetRuntime) -> None:
        self._runtime = runtime

    def attest_pair(
        self,
        *,
        authorization_material: Mapping[str, object],
        dispatch_material: Mapping[str, object],
    ) -> dict[str, object]:
        self._runtime.ensure_control_security()
        try:
            import dotmac_deployment_control as control
        except ImportError:
            raise _refuse(
                "dotmac-deployment-control is not installed in this environment; "
                "the pair attester cannot be composed",
                TargetRefusal.CONTROL_SECURITY_REFUSED,
            ) from None
        receipt = control.attest_foundation_execution_pair(
            authorization_material=authorization_material,
            dispatch_material=dispatch_material,
        )
        if not dataclasses.is_dataclass(receipt) or isinstance(receipt, type):
            raise _refuse("Control returned no typed receipt")
        return {"schema": "AuthorizationReceipt.v2", **dataclasses.asdict(receipt)}


class TargetHostSourceProvider:
    """Foundation's `HostSourceAdmissionProvider`, over resolve."""

    __slots__ = ("_runtime",)

    def __init__(self, runtime: TargetRuntime) -> None:
        self._runtime = runtime

    def admit_host_source(self) -> tuple[object, object]:
        runtime = self._runtime
        foundation = runtime.foundation
        admission = runtime.admission()
        resolved = runtime.resolve(admission)
        host_source, trace = foundation.admit_host_source(
            candidate=admission.candidate,
            installed=admission.installed,
            verifier=foundation.verifier,
            trust_policy=foundation.trust_policy_from_context(resolved),
            expected_host_identity=resolved.host_id,
            expected_observation_id=resolved.dispatch_id,
            expected_package=resolved.expected_foundation_package,
            verification_context_digest=resolved.context_digest,
            now=runtime.clock.now(),
        )
        if type(trace) is not foundation.trace_type:
            raise _refuse("actual Foundation F2 trace required")
        pair = _field(trace, "pair_verification_result")
        if (
            type(pair) is not foundation.pair_result_type
            or _field(trace, "host_observation_id") != resolved.dispatch_id
            or _field(pair, "expected_observation_id") != resolved.dispatch_id
            or _field(pair, "verification_context_digest") != resolved.context_digest
        ):
            raise _refuse(
                "F2 result is not bound to the resolved context",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        facts = runtime.observe_facts(resolved)
        continuation = _Continuation(runtime.owner, resolved, facts, pair, admission)
        bound = dataclasses.replace(trace, opaque_finalization=continuation)  # type: ignore[type-var]
        continuation.trace = bound
        return host_source, bound


class TargetAuthorityProvider:
    """Foundation's `ExecutionAuthorityV3Provider`, over resolve and consume."""

    __slots__ = ("_runtime", "_attester")

    def __init__(self, runtime: TargetRuntime) -> None:
        self._runtime = runtime
        self._attester = _LazyAttester(runtime)

    @property
    def attester(self) -> _LazyAttester:
        return self._attester

    def observe(self) -> object:
        runtime = self._runtime
        resolved = runtime.resolve(runtime.admission())
        return runtime.observe_facts(resolved)

    def now(self) -> datetime:
        return self._runtime.clock.now()

    def consume_dispatch(self, *, request: object) -> None:
        runtime = self._runtime
        foundation = runtime.foundation
        if type(request) is not foundation.consumption_request_type:
            raise _refuse("exact Foundation V3 request required")
        trace = _field(request, "host_source_trace")
        continuation = _field(trace, "opaque_finalization")
        if (
            type(trace) is not foundation.trace_type
            or not isinstance(continuation, _Continuation)
            or continuation.owner is not runtime.owner
            or continuation.trace is not trace
            or _field(trace, "pair_verification_result") is not continuation.pair
            or type(continuation.pair) is not foundation.pair_result_type
        ):
            raise _refuse("unrecognized F2 continuation")
        resolved = continuation.context
        dispatch_id = resolved.dispatch_id
        if (
            _field(trace, "host_observation_id") != dispatch_id
            or _field(continuation.pair, "expected_observation_id") != dispatch_id
            or _field(request, "control_consumption_ref")
            != f"control-dispatch:{dispatch_id}"
        ):
            raise _refuse("F2 dispatch coordinate changed")
        facts = self.observe()
        if facts != continuation.execution_facts:
            raise _refuse(
                "execution observation changed since F2 resolution",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        if (
            _field(facts, "host_incarnation")
            != _field(trace, "installed_signer_fingerprint")
            or _field(facts, "host_enrolment_ref")
            != _field(trace, "installed_trust_root_version")
            or _field(facts, "host_id") != resolved.host_id
            or _field(facts, "target_ref") != resolved.target_ref
        ):
            raise _refuse(
                "current target or host changed", TargetRefusal.CONTROL_CONTEXT_REJECTED
            )
        admission = continuation.admission
        body: dict[str, object] = {
            "dispatch_id": dispatch_id,
            "resolution_id": resolved.resolution_id,
            "lease_id": runtime.need(LEASE_ID_ENV),
            "authorization_material_json": _text_of(
                _field(request, "authorization_material_json")
            ),
            "dispatch_material_json": _text_of(
                _field(request, "dispatch_material_json")
            ),
            "expected_execution_plan_digest": _field(
                request, "expected_execution_plan_digest"
            ),
            "control_consumption_ref": _field(request, "control_consumption_ref"),
            "expected_context": resolved.control_facts(),
            "presented": {
                "presentation": dict(admission.presentation),
                "candidate": dict(admission.candidate_raw),
                "installed": dict(admission.installed_raw),
            },
        }
        try:
            runtime.client.consume(body)
        except AlreadyConsumedError:
            raise _refuse(
                "the dispatch was already consumed; this run does not consume it again",
                TargetRefusal.DISPATCH_ALREADY_CONSUMED,
            ) from None
        except ControlRefusedError as refusal:
            raise _refuse(
                f"the target API refused consume ({refusal.code})",
                TargetRefusal.TARGET_API_REFUSED,
            ) from None
        except ConsumptionClientError as error:
            raise _refuse(
                f"the target API could not answer consume ({error.code})",
                TargetRefusal.TARGET_API_UNREACHABLE,
            ) from None
        # No fallible work follows the committed answer.

    # -- run_job (Foundation's operator-job entry point; H2) ---------------------

    def resolve_run_job(
        self,
        *,
        authorization_material: Mapping[str, Any],
        dispatch_material: Mapping[str, Any],
        target: str,
    ) -> Mapping[str, Any]:
        """Verify the pair, resolve over the API, return the job's resolved context.

        Closed contract (the same routes as a deploy; no new route):

        * the pair is verified HERE by Control's attester under the pinned
          authorization and dispatch identities (no CP vouching for itself);
        * `POST resolve {dispatch_id, presentation}` is exactly the deploy
          request. A `run_job` plan's answer carries, besides the closed
          `context`, EXACTLY these top-level keys: `operation` (== `run_job`),
          `dispatch_id`, `dispatched_job`, `image`, `job_binding_names`,
          `secrets_namespace` and `descriptor_digest`. A missing key, another
          operation, or a receipt that disagrees with the signed context on the
          dispatch, the target or any of the twelve facts refuses;
        * the returned mapping is those seven keys and nothing else.
        """
        runtime = self._runtime
        admission = runtime.admission()
        resolved, answer = runtime.resolve_with_answer(admission)
        receipt = self._attested_receipt(authorization_material, dispatch_material)
        _require_receipt_matches(receipt, resolved, target=target)
        if resolved.operation != RUN_JOB_OPERATION or set(RUN_JOB_RESOLVED_KEYS) - set(
            answer
        ):
            raise _refuse(
                "the resolved plan is not a complete run_job context",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        if answer["operation"] != RUN_JOB_OPERATION:
            raise _refuse(
                "the resolved plan is not a run_job",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        return {name: answer[name] for name in RUN_JOB_RESOLVED_KEYS}

    def consume_run_job(self, *, request: object) -> Mapping[str, Any]:
        """Commit the dispatch over `POST consume`; return `lease_expires_at`.

        The body is the deploy consume body (nine closed keys, `presented` exactly
        `presentation`/`candidate`/`installed`): the host-admission documents and
        the twelve facts travel with it, the pair is re-verified on the server,
        and the F2 attestation pair is verified locally first, exactly as a deploy
        does. `expected_execution_plan_digest` is the digest of the VERIFIED
        receipt (Control's own spelling). The 200 answer carries a top-level
        integer `lease_expires_at` (epoch seconds); anything else refuses. A 409
        `already_consumed` raises an error with `status == 409`, which Foundation
        reports as `job_already_consumed`.
        """
        runtime = self._runtime
        dispatch_id = _field(request, "dispatch_id")
        target = _field(request, "target")
        _, trace = TargetHostSourceProvider(runtime).admit_host_source()
        continuation = _field(trace, "opaque_finalization")
        if not isinstance(continuation, _Continuation):
            raise _refuse("unrecognized F2 continuation")
        resolved = continuation.context
        if dispatch_id != resolved.dispatch_id:
            raise _refuse(
                "the job's dispatch is not the admitted dispatch",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )
        authorization_json = _text_of(_field(request, "authorization_material_json"))
        dispatch_json = _text_of(_field(request, "dispatch_material_json"))
        try:
            receipt = self._attested_receipt(
                json.loads(authorization_json), json.loads(dispatch_json)
            )
        except ValueError:
            raise _refuse(
                "job authorization or dispatch material is not JSON"
            ) from None
        _require_receipt_matches(receipt, resolved, target=target)
        plan_digest = receipt.get("execution_plan_digest")
        if not isinstance(plan_digest, str) or not plan_digest:
            raise _refuse("the verified receipt carries no execution plan digest")
        admission = continuation.admission
        body: dict[str, object] = {
            "dispatch_id": dispatch_id,
            "resolution_id": resolved.resolution_id,
            "lease_id": runtime.need(LEASE_ID_ENV),
            "authorization_material_json": authorization_json,
            "dispatch_material_json": dispatch_json,
            "expected_execution_plan_digest": plan_digest,
            "control_consumption_ref": f"control-dispatch:{dispatch_id}",
            "expected_context": resolved.control_facts(),
            "presented": {
                "presentation": dict(admission.presentation),
                "candidate": dict(admission.candidate_raw),
                "installed": dict(admission.installed_raw),
            },
        }
        try:
            answer = runtime.client.consume(body)
        except AlreadyConsumedError:
            raise _AlreadyConsumed(
                "the dispatch was already consumed; this run does not consume it again",
                code=TargetRefusal.DISPATCH_ALREADY_CONSUMED,
            ) from None
        except ControlRefusedError as refusal:
            raise _refuse(
                f"the target API refused consume ({refusal.code})",
                TargetRefusal.TARGET_API_REFUSED,
            ) from None
        except ConsumptionClientError as error:
            raise _refuse(
                f"the target API could not answer consume ({error.code})",
                TargetRefusal.TARGET_API_UNREACHABLE,
            ) from None
        expiry = answer.get("lease_expires_at")
        if type(expiry) is not int or expiry < 1:
            raise _refuse(
                "the consume answer carries no integer lease_expires_at",
                TargetRefusal.TARGET_API_REFUSED,
            )
        return {"lease_expires_at": expiry}

    def _attested_receipt(
        self, authorization: Mapping[str, Any], dispatch: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        try:
            return self._attester.attest_pair(
                authorization_material=authorization, dispatch_material=dispatch
            )
        except FoundationBindingsUnavailable:
            raise
        except Exception:
            # Control's refusal text can carry material; the type alone is enough.
            raise _refuse(
                "Control refused the authorization and dispatch pair",
                TargetRefusal.CONTROL_SECURITY_REFUSED,
            ) from None

    def lookup_committed(self, *, control_consumption_ref: str) -> object:
        """CP's committed marker after a crash. Never consumes."""
        match = _CONSUMPTION_REF.fullmatch(control_consumption_ref)
        if match is None:
            raise _refuse("the consumption reference is not a control-dispatch ref")
        try:
            return self._runtime.client.lookup_committed(match.group(1))
        except ConsumptionClientError as error:
            raise _refuse(
                f"the target API could not answer committed ({error.code})",
                TargetRefusal.TARGET_API_UNREACHABLE,
            ) from None


class _AlreadyConsumed(FoundationBindingsUnavailable):
    """`status == 409`: Foundation's operator job reports `job_already_consumed`."""

    status = 409


def _require_receipt_matches(
    receipt: Mapping[str, Any], resolved: ResolvedContext, *, target: str
) -> None:
    """The verified pair and the signed resolve must say the same thing."""
    if (
        receipt.get("dispatch_id") != resolved.dispatch_id
        or receipt.get("target_ref") != target
        or target != resolved.target_ref
    ):
        raise _refuse(
            "the verified pair is not for the resolved dispatch and target",
            TargetRefusal.CONTROL_CONTEXT_REJECTED,
        )
    for name, expected in resolved.control_facts().items():
        if str(receipt.get(name)) != str(expected):
            raise _refuse(
                f"the verified pair disagrees with the resolved context on {name}",
                TargetRefusal.CONTROL_CONTEXT_REJECTED,
            )


def _text_of(value: object) -> str:
    if not isinstance(value, bytes | bytearray):
        raise _refuse("Foundation passed non-bytes authorization or dispatch material")
    try:
        return bytes(value).decode("utf-8")
    except UnicodeDecodeError:
        raise _refuse("authorization or dispatch material is not UTF-8") from None


# ── materials the bindings fetch and verify themselves (closes AB-7) ───────


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _materials_check_v2() -> Callable[[Mapping[str, Any]], None]:
    """Control a19's `dotmac.deploy_target_materials/2` check. CP serves `/2` only.

    The v1 check is deliberately not a fallback: a target must never accept a
    document shape the server no longer serves. Without a19 installed the
    materials are refused, naming the missing check.
    """
    try:
        target_api_v3 = import_module("dotmac_deployment_control.target_api_v3")
    except ImportError:
        raise _refuse(
            "Control's materials/2 check (a19) is not installed in this "
            "environment; dispatch materials cannot be verified",
            TargetRefusal.MATERIALS_REFUSED,
        ) from None
    check: Callable[[Mapping[str, Any]], None]
    check = target_api_v3.check_materials_shape_v2
    return check


def verified_dispatch_materials(runtime: TargetRuntime) -> Mapping[str, Any]:
    """`GET materials`, verified: the signed answer, the envelope and the plan.

    Believed only when: the CP response key signed the answer (the client); the
    document has the `materials/2` shape (Control a19's check) and every
    unsigned field agrees with the signed statement; the statement is signed by
    exactly the pinned dispatch identity; and the dispatch, target and plan digest
    equal the ones the agent handed this process. A mismatch refuses naming the
    input, never a value.
    """
    refused = TargetRefusal.MATERIALS_REFUSED
    try:
        document: Mapping[str, Any] = runtime.client.materials()
    except ConsumptionClientError as error:
        raise _refuse(
            f"the target API could not answer materials ({error.code})",
            TargetRefusal.TARGET_API_UNREACHABLE,
        ) from None
    check = runtime._materials_check or _materials_check_v2()
    try:
        check(document)
    except c.TargetApiError:
        raise _refuse(
            "the dispatch materials do not match the contract", refused
        ) from None
    if document["pending"] is not True:
        raise _refuse(
            "no dispatch is pending for this target", TargetRefusal.DISPATCH_NOT_PENDING
        )
    envelope = document["dispatch_envelope"]
    statement = envelope["statement"]
    identity = _dispatch_identity(runtime)
    signature = decode_b64url(envelope.get("signature"), length=64)
    if (
        set(envelope) != {"statement", "signature"}
        or signature is None
        or statement.get("key_id") != identity.key_id
        or statement.get("algorithm") != identity.algorithm
        or statement.get("public_key_fingerprint") != identity.public_key_fingerprint
        or not identity.verify_signature(_canonical(statement), envelope["signature"])
    ):
        raise _refuse(
            "the dispatch envelope is not signed by the pinned dispatch identity",
            refused,
        )
    if (
        document["dispatch_id"] != runtime.need(DISPATCH_ID_ENV)
        or document["target_ref"] != runtime.need(TARGET_REF_ENV)
        or statement.get("plan_digest") != runtime.need(PLAN_DIGEST_ENV)
    ):
        raise _refuse(
            "the pending dispatch is not the one this run was started for", refused
        )
    return document


def _dispatch_identity(runtime: TargetRuntime) -> PinnedVerificationIdentity:
    if runtime.identities is not None:
        identity: PinnedVerificationIdentity = runtime.identities.dispatch
        return identity
    from vendor_cp.deployment.control_security import load_control_identities

    return load_control_identities(runtime.env, owner_uid=runtime._owner_uid).dispatch


def build_effects_from_materials(
    runtime: TargetRuntime,
) -> Callable[[Any, Path | str], Any]:
    """Foundation's `build_effects`: fetch, verify, then the plan-bound effects."""

    def build_effects(spec: Any, deploy_dir: Path | str) -> Any:
        materials = verified_dispatch_materials(runtime)
        legacy = runtime.env.get(LEGACY_ENV_ENV, "").strip() or None
        inputs = DeployEffectsInputs.from_materials(
            materials, params_env=runtime.need(PARAMS_ENV_ENV), legacy_env=legacy
        )
        return build_deploy_unit_effects(spec, deploy_dir, inputs)

    return build_effects
