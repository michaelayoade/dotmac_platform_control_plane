"""The production ports of the target API (AB12-S), over Deployment Control.

`consumption.py` and `deploy_lease_handlers.py` are written over ports and ship
refusing closed. This module is the one place those ports are filled in for the
server, and every adapter in it is a thin, honest reading of Control's public
surface: it decides nothing Control decides, takes nothing from the target that
Control holds, and holds no key.

## What the target sends, and what it does not

This is the closed wire of the target-side bindings (AB12-T,
`vendor_cp.deployment.target_providers`); a field either side adds or omits is a
refusal there, so it is reproduced here exactly.

`resolve`  `{"dispatch_id", "presentation"}`: the host-admission presentation the
target's host credential signed (Control authenticates it). The answer is
`{"dispatch_id", "resolution_id", "context": {...}}` (plus the plan fields
`consumption._plan_fields` adds), where `context` is FLAT and closed: `host_id`,
`context_digest`, `expected_foundation_package`, `candidate_root`,
`installed_root`, `candidate_audience`, `installed_audience` and Control's twelve
execution facts. Resolve is read-only and REPEATABLE: the same presentation over
unchanged state answers the same `resolution_id` (`context_digest` covers the
presentation), because the bindings resolve again at every observation.

`consume`  `{"dispatch_id", "resolution_id", "lease_id",
"authorization_material_json", "dispatch_material_json",
"expected_execution_plan_digest", "control_consumption_ref", "expected_context",
"presented": {"presentation", "candidate", "installed"}}`.

The target's copies are CLAIMS, never inputs. The signed pair, the plan digest,
the consumption reference and the execution facts are all read from Control's own
stored rows (`attempt.dispatch_envelope`, `rollout.authorization_envelope`, the
plan) and from the context Control derived (a19 `execution_facts`); the target's
text must EQUAL them byte for byte or the request is refused
(`*_mismatch`, before any lease or finalizer). Only the presented documents (the
presentation and the two attestation envelopes) are the target's, and Control
verifies those against its own roots. Nothing from a body is trusted over a
stored value.

## The same admission for EVERY operation (DR3/DR5 Slice C)

`deploy`, `rollback` and `run_job` take the one path below. There is no operation
branch before the checks: `consume` resolves, re-verifies the attestation pair
against Control's roots, proves a covering lease and finalizes through the
approval-guarded Control finalizer, whatever the plan's operation is. `run_job`
differs only in what `resolve` returns (the job fields, `consumption._plan_fields`)
and in one more key of the committed marker: the lease deadline as epoch seconds,
which Foundation's operator-job entry point requires (`lease_expires_at`).

## Fail closed

A missing input is a `503 *_not_configured`, decided at composition
(`target_api_composition`), never a default: a backend without Control's
verification security, a lease runtime without its role, a materials source
without Control a19 or a descriptor source. Control's own refusals are mapped to
closed codes (the enum value, never its detail text); anything else propagates, so
the request rolls back (the nonce too) and the caller sees a retryable 5xx.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import import_module
from typing import Any, Final, cast
from uuid import UUID

from dotmac_deployment_control import (
    AttemptOutcome,
    AuthorizationEnvelopeV2,
    DeploymentControlError,
    DeploymentPlan,
    DeploymentTarget,
    DispatchEnvelopeV1,
    Rollout,
    RolloutAttempt,
    RolloutAttemptSettlement,
    RolloutStatus,
)
from dotmac_deployment_control import target_api as c
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from vendor_cp.deployment.target_api.auth import database_store_now
from vendor_cp.deployment.target_api.consumption import (
    CONSUME_LEDGER_SCOPE,
    ConsumptionRefused,
    MaterialsContract,
    Resolution,
)

__all__ = [
    "ControlOps",
    "AttestationEd25519Verifier",
    "ProductionConsumptionBackend",
    "ProductionLeasePort",
    "ProductionMaterialsSource",
    "CONSUME_KEYS",
    "RECONCILE_MARKER_SCHEMA",
    "RESOLVE_KEYS",
    "control_ops",
    "materials_contract_v2",
    "reconcile_marker_digest",
]

#: What a rollout and an attempt look like while a dispatch is waiting to be run.
_DISPATCHED: Final = RolloutStatus.DISPATCHED.value
_PENDING: Final = AttemptOutcome.PENDING.value
_RUN_JOB: Final = "run_job"
#: The digest the 5c lease function stores and spends once. CP derives it ONLY
#: from Control's own reconcile decision (`reconcile_marker`), never from a body.
RECONCILE_MARKER_SCHEMA: Final = "dotmac.cp.reconcile_marker/1"


# ── Control's functions, bound once ─────────────────────────────────────────


class AttestationEd25519Verifier:
    """Ed25519 over the envelope's signed bytes (Foundation's own convention).

    The signature is standard base64 of the raw 64 bytes and `public_key` is the
    raw 32-byte key Control resolved from its own trust root. Anything else, an
    unknown algorithm included, is `False`, which Control turns into its refusal.
    """

    def verify(
        self, *, public_key: bytes, algorithm: str, message: bytes, signature: str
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


@dataclass(frozen=True, slots=True)
class ControlOps:
    """Control's public functions and types, fixed at startup.

    A seam so a test can drive the REAL orchestration with a recording double for
    one function; production binds `control_ops()` and nothing is selected by a
    request.
    """

    resolve_context: Callable[..., Any]
    parse_presentation: Callable[[object], Any]
    attest_pair: Callable[..., Any]
    verify_pair: Callable[..., Any]
    #: ONLY the approval-held finalizer (#261): never Control's raw one.
    held_finalize: Callable[..., Any]
    lookup_committed: Callable[..., Any]
    reconcile_marker: Callable[..., Any]
    presented_pair_type: Callable[..., Any]
    foreign_root_type: Callable[..., Any]
    foreign_evidence_type: Callable[..., Any]
    consumption_request_type: Callable[..., Any]
    verifier: Any
    clock: Callable[[Session], datetime]
    #: Control exceptions that are a closed refusal, with how to name them.
    refusals: tuple[type[BaseException], ...]


def control_ops() -> ControlOps:
    control = import_module("dotmac_deployment_control")
    from vendor_cp.deployment.foundation_execution_approval import (
        finalize_foundation_dispatch,
    )

    return ControlOps(
        resolve_context=control.resolve_host_admission_context,
        parse_presentation=control.HostAdmissionPresentationV1.parse,
        attest_pair=control.attest_foundation_execution_pair,
        verify_pair=control.verify_attestation_pair,
        held_finalize=finalize_foundation_dispatch,
        lookup_committed=control.lookup_foundation_execution_consumption,
        reconcile_marker=control.reconcile_marker,
        presented_pair_type=control.PresentedAttestationPairV1,
        foreign_root_type=control.HostAdmissionForeignRootV1,
        foreign_evidence_type=control.HostAdmissionForeignVerificationEvidenceV1,
        consumption_request_type=control.FoundationDispatchConsumptionV1,
        verifier=AttestationEd25519Verifier(),
        clock=database_store_now,
        refusals=(
            control.HostAdmissionRefusedError,
            control.HostAdmissionPresentationRefusedError,
            control.AttestationPairRefusedError,
            control.FoundationConsumptionRefusedError,
        ),
    )


def materials_contract_v2() -> MaterialsContract | None:
    """The `/2` materials contract, or None while Control is pinned below a19.

    `target_api_v3` ships with Control a19; the post-step-9 image pins it (plan
    B3). Until then this is None and the materials endpoint is `503
    materials_not_configured`: the agent calls `/2` only and refuses a document
    without the authorization envelope, so serving `/1` would be a silent
    downgrade, not a fallback.
    """
    try:
        v3 = import_module("dotmac_deployment_control.target_api_v3")
    except ImportError:
        return None
    return MaterialsContract(v3.MATERIALS_SCHEMA_V2, v3.check_materials_shape_v2)


# ── the stored coordinate of one dispatch ───────────────────────────────────


@dataclass(frozen=True, slots=True)
class _Stored:
    attempt: Any
    rollout: Any
    plan: Any
    target: Any


def _uuid(value: object) -> UUID | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = UUID(value)
    except ValueError:
        return None
    return parsed if str(parsed) == value else None


def _stored(db: Session, attempt_id: UUID) -> _Stored | None:
    row = db.execute(
        select(RolloutAttempt, Rollout, DeploymentPlan, DeploymentTarget)
        .join(Rollout, Rollout.id == RolloutAttempt.rollout_id)
        .join(DeploymentPlan, DeploymentPlan.id == Rollout.plan_id)
        .join(DeploymentTarget, DeploymentTarget.id == Rollout.target_id)
        .where(RolloutAttempt.id == attempt_id)
    ).one_or_none()
    return None if row is None else _Stored(*row)


def _operation(plan: Any) -> str:
    return str(plan.authorized_operation or plan.operation or "")


def _consumed(db: Session, dispatch_id: str) -> bool:
    found = db.execute(
        text(
            "SELECT 1 FROM platform_idempotency_records "
            "WHERE scope = :scope AND key = :key"
        ),
        {"scope": CONSUME_LEDGER_SCOPE, "key": f"control-dispatch:{dispatch_id}"},
    ).first()
    return found is not None


def _pending_rows(db: Session, target_ref: str) -> list[_Stored]:
    """Dispatched, unsettled, unconsumed attempts of ONE target, newest first."""
    rows = db.execute(
        select(RolloutAttempt, Rollout, DeploymentPlan, DeploymentTarget)
        .join(Rollout, Rollout.id == RolloutAttempt.rollout_id)
        .join(DeploymentPlan, DeploymentPlan.id == Rollout.plan_id)
        .join(DeploymentTarget, DeploymentTarget.id == Rollout.target_id)
        .outerjoin(
            RolloutAttemptSettlement,
            RolloutAttemptSettlement.attempt_id == RolloutAttempt.id,
        )
        .where(
            DeploymentTarget.target_ref == target_ref,
            RolloutAttempt.outcome == _PENDING,
            Rollout.status == _DISPATCHED,
            RolloutAttemptSettlement.id.is_(None),
        )
        .order_by(RolloutAttempt.dispatched_at.desc())
    ).all()
    # Judged here, not in SQL: a JSON column can hold a JSON `null`, which is not
    # an SQL NULL, and an attempt without its signed envelope is never dispatched.
    return [
        _Stored(*row)
        for row in rows
        if row[0].dispatch_envelope and not _consumed(db, str(row[0].id))
    ]


# ── materials ───────────────────────────────────────────────────────────────


class ProductionMaterialsSource:
    """`GET materials`: the one pending dispatch of the principal's own target.

    Everything served is read from Control's stored rows: the exact signed dispatch
    envelope, the frozen plan snapshot, the rollout's authorization envelope as
    stored at `request_rollout` and the typed params (the values frozen in the
    plan's own snapshot, with the material and type of the released descriptor
    that Control re-verifies). Nothing is the principal's, and nothing reads the
    target's CURRENT desired state: editing it mid-rollout changes nothing here.

    The params are proven before they are served: the canonical render of the
    served rows must hash to the `params_env_digest` the plan froze, and the
    descriptor must be the one the plan froze (`deploy_unit_digest`). A producer
    fault is a `materials_invalid` 500, never a document the agent would reject.
    """

    def __init__(self, *, release_source: Any) -> None:
        self._release_source = release_source

    def pending(
        self, db: Session, *, target_ref: str, store_now: datetime
    ) -> Mapping[str, object] | None:
        rows = _pending_rows(db, target_ref)
        if not rows:
            return None
        stored = rows[0]
        snapshot = dict(stored.plan.snapshot or {})
        if stored.rollout.authorization_envelope is None:
            raise _MaterialsFault("the rollout carries no authorization envelope")
        document: dict[str, object] = {
            "dispatch_id": str(stored.attempt.id),
            "dispatch_envelope": dict(stored.attempt.dispatch_envelope),
            "plan_snapshot": snapshot,
            "authorization_envelope": dict(stored.rollout.authorization_envelope),
        }
        document["app_image"] = c.expected_app_image(snapshot)
        document["params"] = self._params(snapshot, str(document["app_image"]))
        return document

    def _params(self, snapshot: Mapping[str, Any], app_image: str) -> list[object]:
        from dotmac_deployment_control.deploy_unit import (
            canonical_render,
            params_env_digest,
        )
        from dotmac_deployment_control.release_descriptor import (
            verify_release_descriptor,
        )

        binding = snapshot.get("deploy_binding")
        spec = snapshot.get("spec")
        stored = spec.get("deploy_unit") if isinstance(spec, Mapping) else None
        if not isinstance(binding, Mapping) or not isinstance(stored, Mapping):
            raise _MaterialsFault("the plan carries no descriptor binding")
        values = stored.get("params")
        if not isinstance(values, Mapping):
            raise _MaterialsFault("the plan carries no params")
        try:
            verified = verify_release_descriptor(
                self._release_source,
                release_ref=str(snapshot.get("release_ref")),
                product_code=str(snapshot.get("product_code")),
                descriptor_path=str(stored.get("descriptor_path")),
                legacy_allowed=binding.get("legacy") is not None,
            )
            unit = verified.unit
            render = canonical_render(
                unit,
                dict(values),
                app_image=app_image,
                environment=str(snapshot.get("environment")),
            )
        except (DeploymentControlError, ValueError):
            raise _MaterialsFault(
                "the released descriptor cannot be verified"
            ) from None
        if verified.digest != binding.get("deploy_unit_digest"):
            raise _MaterialsFault("the released descriptor is not the planned one")
        if params_env_digest(render) != binding.get("params_env_digest"):
            raise _MaterialsFault("the params do not render to the planned digest")
        rows: list[object] = []
        for name in sorted(unit.params):
            spec_row = unit.params[name]
            if spec_row.material is None or spec_row.jobs:
                continue
            if name not in values:
                continue
            rows.append(
                {
                    "name": name,
                    "material": spec_row.material,
                    "type": spec_row.type,
                    "value": str(values[name]),
                }
            )
        return rows


class _MaterialsFault(c.TargetApiError):
    """A producer fault: the handler answers `materials_invalid` (a retryable 500)."""


# ── consumption ─────────────────────────────────────────────────────────────


def _mapping(value: object) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


_PRESENTED_KEYS: Final = frozenset({"presentation", "candidate", "installed"})
#: The CLOSED request bodies (one wire, specified once: `RESOLVE_KEYS` and
#: `CONSUME_KEYS` are what `tests/unit/test_target_wire_roundtrip.py` pins against
#: the bindings' own builder). `run_job` uses the SAME two routes and bodies as
#: `deploy`: the operation is the plan's, never a request field.
RESOLVE_KEYS: Final = frozenset({"dispatch_id", "presentation"})
CONSUME_KEYS: Final = frozenset(
    {
        "dispatch_id",
        "resolution_id",
        "lease_id",
        "authorization_material_json",
        "dispatch_material_json",
        "expected_execution_plan_digest",
        "control_consumption_ref",
        "expected_context",
        "presented",
    }
)


def _wire_keys(request: Mapping[str, object]) -> frozenset[str]:
    """Which wire this body is, and refuse any key set that is neither.

    A body carrying `resolution_id` is a consume; anything else is a resolve. An
    unknown, missing or extra key is `bad_request`, so the server never accepts a
    shape the bindings do not send.
    """
    keys = frozenset(request)
    wire = CONSUME_KEYS if "resolution_id" in keys else RESOLVE_KEYS
    if keys != wire:
        raise ConsumptionRefused("bad_request", 400)
    return wire


def _presented(request: Mapping[str, object]) -> Mapping[str, Any]:
    """The host's own documents: exactly `presentation`, `candidate`, `installed`.

    A member may be absent-as-null (Control refuses `attestation-absent`), but the
    key set is closed.
    """
    sent = request.get("presented")
    if not isinstance(sent, Mapping) or set(sent) != _PRESENTED_KEYS:
        raise ConsumptionRefused("bad_request", 400)
    return sent


def _same_execution_plan_digest(sent: object, stored: object) -> bool:
    """Both sightings parsed as Control's `ExecutionPlanDigestV1`, then compared.

    The canonical spelling is `sha256:<64 lowercase hex>`: Control stores exactly
    the text Foundation issued (a bare-hex value is REFUSED at propose, never
    repaired; `bare_content_hash` belongs to the Approvals content hash, a
    different digest). So the claim and the stored value are the same spelling,
    and a value that does not parse (bare hex, uppercase, short) matches nothing.
    The comparison is typed, as Control's own is, so there is one definition.
    """
    from dotmac_deployment_control import ExecutionPlanDigestV1

    try:
        return bool(
            ExecutionPlanDigestV1.parse(sent) == ExecutionPlanDigestV1.parse(stored)
        )
    except DeploymentControlError:
        return False


def _check_claims(handle: Any, request: Mapping[str, object]) -> None:
    """The target's copies of what only Control holds must equal Control's own."""
    stored = (
        ("authorization_material_json", handle.authorization.canonical_bytes),
        ("dispatch_material_json", handle.dispatch.canonical_bytes),
    )
    for name, expected in stored:
        sent = request.get(name)
        if not isinstance(sent, str):
            raise ConsumptionRefused("bad_request", 400)
        if sent.encode("utf-8") != expected:
            raise ConsumptionRefused("material_mismatch")
    if not _same_execution_plan_digest(
        request.get("expected_execution_plan_digest"),
        handle.stored.plan.execution_plan_digest,
    ):
        raise ConsumptionRefused("execution_plan_digest_mismatch")
    if request.get("control_consumption_ref") != (
        f"control-dispatch:{handle.context.dispatch_id}"
    ):
        raise ConsumptionRefused("consumption_ref_mismatch")
    if request.get("expected_context") != _facts_document(handle.context):
        raise ConsumptionRefused("expected_context_mismatch")


def _closed(exc: BaseException) -> ConsumptionRefused:
    """A Control refusal as a closed code: the enum value, never the detail."""
    code = getattr(exc, "code", None)
    name = getattr(code, "value", code)
    if not isinstance(name, str) or not name:
        name = "consumption_refused"
    status = 403 if name == "host_admission_authentication_failed" else 409
    if name.startswith("host_admission_presentation_"):
        status = 400
    return ConsumptionRefused(name, status)


@dataclass(slots=True)
class _Handle:
    context: Any
    stored: _Stored
    authorization: Any
    dispatch: Any
    receipt: Any


class ProductionConsumptionBackend:
    """`resolve`, `reverify_attestation` and `commit_consumption` over Control.

    `covers_lease` is the 5c port (`deploy_lease_consume.LeaseCoveringBackend`
    wraps this backend and fills it), so consumption without a live lease held by
    this run is impossible here by construction, not by a flag.
    """

    def __init__(self, ops: ControlOps | None = None) -> None:
        self._ops = ops or control_ops()

    # -- resolve ---------------------------------------------------------------

    def resolve(
        self, db: Session, *, request: Mapping[str, object], store_now: datetime
    ) -> Resolution:
        ops = self._ops
        dispatch_id = request.get("dispatch_id")
        attempt_id = _uuid(dispatch_id)
        wire = _wire_keys(request)
        presentation_doc = (
            request.get("presentation")
            if wire == RESOLVE_KEYS
            else _presented(request).get("presentation")
        )
        if attempt_id is None or not isinstance(presentation_doc, Mapping):
            raise ConsumptionRefused("bad_request", 400)
        try:
            presentation = ops.parse_presentation(presentation_doc)
            context = ops.resolve_context(
                db, attempt_id=attempt_id, presentation=presentation
            )
        except ops.refusals as exc:
            raise _closed(exc) from None
        facts = getattr(context, "execution_facts", None)
        if facts is None:
            # Control below a19: no resolve facts. Never derived, never guessed.
            raise ConsumptionRefused("execution_facts_not_configured", 503)
        stored = _stored(db, attempt_id)
        if (
            stored is None
            or stored.rollout.authorization_envelope is None
            or stored.attempt.dispatch_envelope is None
        ):
            raise ConsumptionRefused("dispatch_not_found", 404)
        authorization = AuthorizationEnvelopeV2.parse(
            stored.rollout.authorization_envelope
        )
        dispatch = DispatchEnvelopeV1.parse(stored.attempt.dispatch_envelope)
        try:
            receipt = ops.attest_pair(
                authorization_material=dict(stored.rollout.authorization_envelope),
                dispatch_material=dict(stored.attempt.dispatch_envelope),
            )
        except ops.refusals as exc:
            raise _closed(exc) from None
        handle = _Handle(context, stored, authorization, dispatch, receipt)
        return Resolution(
            dispatch_id=str(context.dispatch_id),
            target_ref=str(context.target_ref),
            resolution_id=str(context.context_digest),
            context=_context_document(context),
            operation=_operation(stored.plan),
            plan_snapshot=dict(stored.plan.snapshot or {}),
            authorization_descriptor_digest=str(receipt.descriptor_digest),
            handle=handle,
        )

    # -- re-verify -------------------------------------------------------------

    def _evidence(self, db: Session, resolution: Resolution, request: Any) -> Any:
        ops = self._ops
        handle = cast(_Handle, resolution.handle)
        sent = _presented(request)
        presented = ops.presented_pair_type(
            candidate=_mapping(sent.get("candidate")),
            installed=_mapping(sent.get("installed")),
        )
        try:
            return ops.verify_pair(
                handle.context,
                presented,
                verifier=ops.verifier,
                now=ops.clock(db),
            )
        except ops.refusals as exc:
            raise _closed(exc) from None

    def reverify_attestation(
        self, db: Session, *, resolution: Resolution, request: Mapping[str, object]
    ) -> None:
        if not isinstance(resolution.handle, _Handle):
            raise ConsumptionRefused("consumption_not_configured", 503)
        _check_claims(resolution.handle, request)
        self._evidence(db, resolution, request)

    def covers_lease(
        self,
        db: Session,
        *,
        target_ref: str,
        dispatch_id: str,
        lease_id: str,
        store_now: datetime,
    ) -> bool:
        # The 5c wrapper owns this; an unwrapped backend can never consume.
        raise ConsumptionRefused("lease_not_configured", 503)

    # -- commit ----------------------------------------------------------------

    def commit_consumption(
        self,
        db: Session,
        *,
        resolution: Resolution,
        request: Mapping[str, object],
        store_now: datetime,
    ) -> Mapping[str, object]:
        ops = self._ops
        handle = resolution.handle
        if not isinstance(handle, _Handle):
            raise ConsumptionRefused("consumption_not_configured", 503)
        # Verified AGAIN, here, with the same inputs the finalizer is about to
        # consume: the evidence handed to Control is the evidence of this exact
        # call, never a value remembered from the previous step.
        evidence = self._evidence(db, resolution, request)

        def root(value: Any) -> Any:
            return ops.foreign_root_type(
                public_key_fingerprint=value.public_key_fingerprint,
                root_version=value.root_version,
                key_id=value.key_id,
                algorithm=value.algorithm,
                purpose=value.purpose,
                custody_domain=value.custody_domain,
                issuer=value.issuer,
            )

        foreign = ops.foreign_evidence_type(
            candidate_attestation_envelope_digest=(
                evidence.candidate_attestation_envelope_digest
            ),
            installed_attestation_envelope_digest=(
                evidence.installed_attestation_envelope_digest
            ),
            verification_context_digest=evidence.verification_context_digest,
            verified_host_identity=evidence.verified_host_identity,
            verified_observation_id=evidence.verified_observation_id,
            verified_package=evidence.verified_package,
            verified_candidate_audience=evidence.verified_candidate_audience,
            verified_installed_audience=evidence.verified_installed_audience,
            verified_candidate_root=root(evidence.verified_candidate_root),
            verified_installed_root=root(evidence.verified_installed_root),
        )
        reference = f"control-dispatch:{handle.context.dispatch_id}"
        execution = ops.consumption_request_type(
            authorization_material_json=handle.authorization.canonical_bytes,
            dispatch_material_json=handle.dispatch.canonical_bytes,
            expected_context=handle.context.execution_facts,
            expected_execution_plan_digest=handle.stored.plan.execution_plan_digest,
            control_consumption_ref=reference,
        )
        # Control re-reads every fact UNDER ITS OWN LOCKS. This session already read
        # those rows (resolve), and a locking SELECT does not by itself overwrite
        # what a Session has loaded, so nothing resolved is left to be mistaken for
        # fresh state: persist what is pending, then drop every loaded instance.
        db.flush()
        db.expire_all()
        try:
            ops.held_finalize(
                db,
                context=handle.context,
                foreign_evidence=foreign,
                execution=execution,
            )
        except ops.refusals as exc:
            raise _closed(exc) from None
        # An uncommitted marker is visible to the Session that wrote it.
        committed = ops.lookup_committed(db, control_consumption_ref=reference)
        if committed is None:
            raise RuntimeError("the consumption marker is not readable")
        return {
            "consumption_ref": committed.control_consumption_ref,
            "attempt_id": str(committed.attempt_id),
            "dispatch_id": committed.dispatch_id,
            "authorization_envelope_digest": committed.authorization_envelope_digest,
            "dispatch_envelope_digest": committed.dispatch_envelope_digest,
            "execution_plan_digest": committed.execution_plan_digest,
            "candidate_attestation_envelope_digest": (
                committed.candidate_attestation_envelope_digest
            ),
            "installed_attestation_envelope_digest": (
                committed.installed_attestation_envelope_digest
            ),
        }


def _instant(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


_FACT_NAMES: Final = (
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


def _facts_document(context: Any) -> dict[str, object]:
    return {name: getattr(context.execution_facts, name) for name in _FACT_NAMES}


def _root_document(root: Any) -> dict[str, object]:
    """Exactly the eleven fields the bindings' `ResolvedRoot` reads."""
    return {
        "public_key_fingerprint": root.public_key_fingerprint,
        "public_key_base64": root.public_key_base64,
        "purpose": root.purpose,
        "custody_domain": root.custody_domain,
        "issuer": root.issuer,
        "key_id": root.key_id,
        "algorithm": root.algorithm,
        "root_version": root.root_version,
        "not_before": _instant(root.not_before),
        "not_after": _instant(root.not_after),
        "revoked": bool(root.revoked),
    }


def _context_document(context: Any) -> dict[str, object]:
    """What a `resolve` shows the target: the CLOSED, FLAT context.

    Public values only (no presentation echo; the target holds it). The twelve
    execution facts (Control a19) are the facts Foundation joins to its own host
    facts file, so two independent sources must agree; they are non-authorizing
    here and re-derived under locks at consume.
    """
    return {
        "host_id": context.host_id,
        "context_digest": context.context_digest,
        "expected_foundation_package": context.expected_foundation_package,
        "candidate_root": _root_document(context.candidate_root),
        "installed_root": _root_document(context.installed_root),
        "candidate_audience": context.candidate_audience,
        "installed_audience": context.installed_audience,
        **_facts_document(context),
    }


# ── the lease port ──────────────────────────────────────────────────────────


def reconcile_marker_digest(view: Any) -> str:
    """The digest the lease function spends once, over Control's own decision.

    A pure function of the `ReconcileMarkerView` Control returned: target, expired
    dispatch, Control's outcome and the id of the accepted observation attempt.
    Another observation, another dispatch or another target is another digest.
    """
    document = {
        "schema": RECONCILE_MARKER_SCHEMA,
        "target_ref": view.target_ref,
        "dispatch_id": view.dispatch_id,
        "outcome": view.outcome,
        "attempt_id": str(view.attempt_id),
    }
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _window(binding: Mapping[str, Any], name: str) -> int:
    """A plan's lease seconds, or 0.

    A snapshot without a usable window is NOT given a default: 0 is outside every
    bound, so `lease_bounds` refuses the plan (`plan_not_leasable`), explicitly,
    instead of a None path.
    """
    value = binding.get(name)
    return value if type(value) is int else 0


class ProductionLeasePort:
    """5c's `LeasePort` over Control's stored plan and `reconcile_marker`.

    `plan_for` answers only for a dispatch that is PENDING for the caller's own
    target (dispatched, unsettled, unconsumed); a consumed, settled, unknown or
    other target's dispatch is `None`. The plan is read from the frozen snapshot,
    so the lease window is the one Michael approved. The marker is Control's
    decision over the verified reconcile observation of the EXPIRED dispatch;
    CP names that dispatch and whether it was consumed and derives nothing else.
    """

    def __init__(self, ops: ControlOps | None = None) -> None:
        self._reconcile = (ops or control_ops()).reconcile_marker

    def plan_for(
        self, db: Any, *, target_ref: str, dispatch_id: str, at: datetime
    ) -> Any:
        from vendor_cp.deployment.deploy_lease_handlers import LeasePlan

        for row in _pending_rows(db, target_ref):
            if str(row.attempt.id) != dispatch_id:
                continue
            binding = (row.plan.snapshot or {}).get("deploy_binding")
            if not isinstance(binding, Mapping):
                return None

            return LeasePlan(
                operation=_operation(row.plan),
                dispatched_job=binding.get("dispatched_job"),
                lease_ttl_seconds=_window(binding, "lease_ttl_seconds"),
                lease_max_seconds=_window(binding, "lease_max_seconds"),
            )
        return None

    def dispatch_consumed(self, db: Any, *, target_ref: str, dispatch_id: str) -> bool:
        attempt_id = _uuid(dispatch_id)
        if attempt_id is None:
            return False
        stored = _stored(db, attempt_id)
        if stored is None or stored.target.target_ref != target_ref:
            return False
        return _consumed(db, dispatch_id)

    def reconcile_marker(
        self,
        db: Any,
        *,
        target_ref: str,
        dispatch_id: str,
        expired_dispatch_consumed: bool,
    ) -> str | None:
        view = self._reconcile(
            db,
            target_ref=target_ref,
            dispatch_id=dispatch_id,
            expired_dispatch_consumed=expired_dispatch_consumed,
        )
        return None if view is None else reconcile_marker_digest(view)
