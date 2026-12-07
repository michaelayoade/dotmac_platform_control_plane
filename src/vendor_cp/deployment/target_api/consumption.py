"""The consumption endpoints (DESIGN-rev3 section 2.6.1), as a service over ports.

`resolve`, `consume`, `committed`, plus `materials` and `observations`. The
router authenticates; this decides. Each endpoint authorises on the
`TargetPrincipal` and on nothing the body claims: a dispatch is served to the
target it belongs to and to no other.

## Atomic consume

One request, one fresh server session (the resolve ran in a different request,
so a different session), one transaction that also holds the spent nonce:

1. a committed marker already exists for the dispatch -> `409 already_consumed`
   with that marker (the client takes its `lookup_committed` path);
2. RE-RESOLVE, and refuse if the result differs from the `resolution_id` the
   caller holds (`resolution_changed`);
3. RE-VERIFY the attestation pair (`ConsumptionBackend.reverify_attestation`);
4. the lease: `covers(lease_id, dispatch run)` on store time, or
   `no_covering_lease`. Consumption is impossible without a live lease held by
   this run;
5. the approval-guarded composer (the held finalizer, barrier #261) runs inside
   `execute_once_platform`, which inserts `control-dispatch:<dispatch_id>` in the
   SAME transaction;
6. the committed marker is returned. Two concurrent consumes converge on one
   effect: the loser's effect rolls back with its savepoint and it is answered as
   a replay.

## What is a port, and why

`ConsumptionBackend` is Control's side: resolve, the attestation re-verification,
the lease check and the finalizer. The production adapters are NOT in this
commit. Re-verifying the pair server-side needs Foundation's verifier, and
Foundation is deliberately not a dependency of this assembly (pyproject); the
lease check is lane 5c (`deploy_covers`); and the finalizer rides the approval
barrier. Until a composition supplies them the default backend refuses closed
(`consumption_not_composed`, 503): nothing can be consumed by an unwired API.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final, Protocol

from dotmac_deployment_control import DescriptorDigestV1
from dotmac_deployment_control import target_api as c
from dotmac_kernel.idempotency import execute_once_platform
from sqlalchemy import text
from sqlalchemy.orm import Session

from vendor_cp.deployment.target_api.auth import AuthenticatedCall
from vendor_cp.deployment.target_api.handlers import HandlerResult

__all__ = [
    "CONSUME_LEDGER_SCOPE",
    "ConsumptionBackend",
    "ConsumptionRefused",
    "ConsumptionService",
    "MATERIALS_V1",
    "MaterialsContract",
    "MaterialsHandler",
    "MaterialsSource",
    "ObservationHandler",
    "ObservationSink",
    "Resolution",
    "TargetApiHandlers",
    "UnwiredBackend",
]

#: The CP-side exactly-once ledger for consumption. The key is the design's
#: literal `control-dispatch:<dispatch_id>`; Control's own finalizer keeps its
#: own ledger entry, in its own scope.
CONSUME_LEDGER_SCOPE: Final = "deployment.target_consume.v1"
_CONSUME_OPERATION: Final = "vendor.deploy_target_api.consume"


class ConsumptionRefused(Exception):
    """A closed refusal. `code` never carries a value."""

    def __init__(self, code: str, status: int = 409) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


@dataclass(frozen=True, slots=True)
class Resolution:
    """Control's resolved context for one dispatch, as the target is shown it."""

    dispatch_id: str
    target_ref: str
    #: Identifies the resolved context; a re-resolve must reproduce it.
    resolution_id: str
    context: Mapping[str, object]
    #: The plan's operation (`deploy`, `rollback`, `run_job`) and its frozen
    #: snapshot, as Control holds them. Absent for a backend that does not say.
    operation: str | None = None
    plan_snapshot: Mapping[str, Any] | None = None
    #: `descriptor_digest` from the Control `authorization_v3` statement the
    #: backend VERIFIED for this dispatch (run_job only). Never the agent's and
    #: never the snapshot's: it is what the snapshot is cross-checked against.
    authorization_descriptor_digest: str | None = None
    #: A backend's own opaque state for the later steps of the SAME request (the
    #: resolved Control context). Never serialized, never shown to the target.
    handle: object | None = field(default=None, repr=False, compare=False)


class ConsumptionBackend(Protocol):
    def resolve(
        self, db: Session, *, request: Mapping[str, object], store_now: datetime
    ) -> Resolution: ...

    def reverify_attestation(
        self, db: Session, *, resolution: Resolution, request: Mapping[str, object]
    ) -> None: ...

    def covers_lease(
        self,
        db: Session,
        *,
        target_ref: str,
        dispatch_id: str,
        lease_id: str,
        store_now: datetime,
    ) -> bool: ...

    def commit_consumption(
        self,
        db: Session,
        *,
        resolution: Resolution,
        request: Mapping[str, object],
        store_now: datetime,
    ) -> Mapping[str, object]: ...


class UnwiredBackend:
    """Refuses closed: an API with no composed backend consumes nothing.

    `code` names WHY (`consumption_not_composed` by default; the production
    composition says `consumption_not_configured`, or names the missing input).
    """

    def __init__(self, code: str = "consumption_not_composed") -> None:
        self._code = code

    def _refuse(self) -> ConsumptionRefused:
        return ConsumptionRefused(self._code, 503)

    def resolve(
        self, db: Session, *, request: Mapping[str, object], store_now: datetime
    ) -> Resolution:
        raise self._refuse()

    def reverify_attestation(
        self, db: Session, *, resolution: Resolution, request: Mapping[str, object]
    ) -> None:
        raise self._refuse()

    def covers_lease(
        self,
        db: Session,
        *,
        target_ref: str,
        dispatch_id: str,
        lease_id: str,
        store_now: datetime,
    ) -> bool:
        raise self._refuse()

    def commit_consumption(
        self,
        db: Session,
        *,
        resolution: Resolution,
        request: Mapping[str, object],
        store_now: datetime,
    ) -> Mapping[str, object]:
        raise self._refuse()


def _refusal(refusal: ConsumptionRefused) -> HandlerResult:
    return HandlerResult(refusal.status, {"error": refusal.code})


def _request(payload: object) -> Mapping[str, object]:
    if not isinstance(payload, dict):
        raise ConsumptionRefused("bad_request", 400)
    return payload


def _text(request: Mapping[str, object], name: str) -> str:
    value = request.get(name)
    if not isinstance(value, str) or not value or len(value) > 256:
        raise ConsumptionRefused("bad_request", 400)
    return value


def _dispatch_id(call: AuthenticatedCall, request: Mapping[str, object]) -> str:
    value = _text(request, "dispatch_id")
    try:
        # The contract's own dispatch-id grammar, through its path builder.
        c.target_path(call.principal.target_ref, "committed", dispatch_id=value)
    except c.TargetApiError:
        raise ConsumptionRefused("bad_request", 400) from None
    return value


def _own(call: AuthenticatedCall, target_ref: str) -> None:
    """Another target's dispatch is refused, whatever the body says."""
    if target_ref != call.principal.target_ref:
        raise ConsumptionRefused("dispatch_not_for_target", 403)


def _ledger_key(dispatch_id: str) -> str:
    return f"control-dispatch:{dispatch_id}"


#: The Kernel's platform ledger, read by scope and key. A raw statement, not the
#: ORM class, because the executable surface imports only kernel names a declared
#: floor covers (`scripts/kernel_floor.py`), and this reads one row of a table the
#: kernel documents (`execute_once_platform`'s "platform catalog table").
_LEDGER_READ: Final = text(
    "SELECT result FROM platform_idempotency_records "
    "WHERE scope = :scope AND key = :key"
)


def _committed(db: Session, dispatch_id: str) -> Mapping[str, Any] | None:
    stored = db.execute(
        _LEDGER_READ,
        {"scope": CONSUME_LEDGER_SCOPE, "key": _ledger_key(dispatch_id)},
    ).scalar_one_or_none()
    if stored is None:
        return None
    result = json.loads(stored) if isinstance(stored, str) else stored
    return dict(result) if isinstance(result, dict) else None


def _descriptor_digest(resolution: Resolution) -> str:
    """The verified authorization's descriptor digest, bound to the snapshot's.

    Both sides must parse as Control's `DescriptorDigestV1` (strict canonical
    `sha256:<64 lowercase hex>`) and be equal. An absent or malformed side, or a
    difference, is `descriptor_digest_mismatch`. The snapshot value is never
    served alone: a missing authorization digest refuses.
    """
    snapshot = resolution.plan_snapshot or {}
    try:
        authorized = DescriptorDigestV1.parse(
            resolution.authorization_descriptor_digest
        )
        frozen = DescriptorDigestV1.parse(snapshot.get("descriptor_digest"))
    except Exception:  # noqa: BLE001 - any parse refusal is one closed refusal
        raise ConsumptionRefused("descriptor_digest_mismatch") from None
    if authorized != frozen:
        raise ConsumptionRefused("descriptor_digest_mismatch")
    return authorized.canonical


def _plan_fields(resolution: Resolution) -> dict[str, object]:
    """What the target needs from the plan, under Control's own key names.

    For `run_job`, VERBATIM from `plan_snapshot.deploy_binding`: `dispatched_job`,
    `job_binding_names`, `secrets_namespace`, and `image` = the primary service's
    `images` entry reduced to `planned_repository`, `planned_digest`, `source`
    (the key set Foundation's operator-job entry point pins). `render_unit`,
    `path_materials`, `job_uid` and `job_user` are NOT in the signed plan: the
    uid is an enrolment fact (RULING-agent-contract R2), never a CP-supplied field.
    A `run_job` plan must carry a job and any other operation must not
    (`dispatched_job_mismatch`); a run_job plan without a primary image is refused.
    A run_job resolve also carries `descriptor_digest`, from the verified
    authorization and cross-checked against the snapshot (`_descriptor_digest`).
    """
    if resolution.operation is None or resolution.plan_snapshot is None:
        return {}
    binding = resolution.plan_snapshot.get("deploy_binding")
    job = binding.get("dispatched_job") if isinstance(binding, Mapping) else None
    fields: dict[str, object] = {"operation": resolution.operation}
    if resolution.operation != "run_job":
        if job is not None:
            raise ConsumptionRefused("dispatched_job_mismatch")
        return fields
    if not isinstance(job, Mapping):
        raise ConsumptionRefused("dispatched_job_mismatch")
    try:
        image = c.primary_image(resolution.plan_snapshot)
    except c.TargetApiError:
        raise ConsumptionRefused("plan_image_missing") from None
    names = binding.get("job_binding_names") if isinstance(binding, Mapping) else None
    namespace = (
        binding.get("secrets_namespace") if isinstance(binding, Mapping) else None
    )
    if not isinstance(names, list) or not isinstance(namespace, str):
        raise ConsumptionRefused("dispatched_job_mismatch")
    fields["dispatched_job"] = dict(job)
    fields["image"] = {
        key: image[key] for key in ("planned_repository", "planned_digest", "source")
    }
    fields["job_binding_names"] = list(names)
    fields["secrets_namespace"] = namespace
    fields["descriptor_digest"] = _descriptor_digest(resolution)
    return fields


class ConsumptionService:
    def __init__(self, backend: ConsumptionBackend) -> None:
        self._backend = backend

    def resolve(
        self, call: AuthenticatedCall, db: Session, payload: object
    ) -> HandlerResult:
        try:
            request = _request(payload)
            if "resolution_id" in request:
                # the discriminator the backend uses to tell a consume body from
                # a resolve body: `/resolve` is the resolve route, so a consume
                # shape sent here is refused rather than answered
                raise ConsumptionRefused("bad_request", 400)
            resolution = self._backend.resolve(
                db, request=request, store_now=call.store_now
            )
            _own(call, resolution.target_ref)
            plan = _plan_fields(resolution)
        except ConsumptionRefused as refusal:
            return _refusal(refusal)
        return HandlerResult(
            200,
            {
                "dispatch_id": resolution.dispatch_id,
                "resolution_id": resolution.resolution_id,
                "context": dict(resolution.context),
                **plan,
            },
        )

    def consume(
        self, call: AuthenticatedCall, db: Session, payload: object
    ) -> HandlerResult:
        try:
            return self._consume(call, db, payload)
        except ConsumptionRefused as refusal:
            return _refusal(refusal)

    def _consume(
        self, call: AuthenticatedCall, db: Session, payload: object
    ) -> HandlerResult:
        request = _request(payload)
        dispatch_id = _dispatch_id(call, request)
        resolution_id = _text(request, "resolution_id")
        lease_id = _text(request, "lease_id")

        existing = _committed(db, dispatch_id)
        if existing is not None:
            return self._replay(call, existing)

        resolution = self._backend.resolve(
            db, request=request, store_now=call.store_now
        )
        _own(call, resolution.target_ref)
        if resolution.dispatch_id != dispatch_id:
            raise ConsumptionRefused("dispatch_mismatch")
        if resolution.resolution_id != resolution_id:
            raise ConsumptionRefused("resolution_changed")
        self._backend.reverify_attestation(db, resolution=resolution, request=request)
        if not self._backend.covers_lease(
            db,
            target_ref=resolution.target_ref,
            dispatch_id=dispatch_id,
            lease_id=lease_id,
            store_now=call.store_now,
        ):
            raise ConsumptionRefused("no_covering_lease")

        def effect(session: Session) -> Mapping[str, object]:
            marker = dict(
                self._backend.commit_consumption(
                    session,
                    resolution=resolution,
                    request=request,
                    store_now=call.store_now,
                )
            )
            return {"target_ref": resolution.target_ref, "marker": marker}

        outcome = execute_once_platform(
            db,
            scope=CONSUME_LEDGER_SCOPE,
            key=_ledger_key(dispatch_id),
            operation=effect,
            operation_name=_CONSUME_OPERATION,
        )
        if outcome.replayed:
            return self._replay(call, outcome.result)
        marker = outcome.result["marker"]
        extra: dict[str, object] = {}
        if isinstance(marker, Mapping) and "lease_expires_at" in marker:
            # the run_job entry point reads the lease deadline at the top level
            extra["lease_expires_at"] = marker["lease_expires_at"]
        return HandlerResult(200, {"committed": marker, **extra})

    def _replay(
        self, call: AuthenticatedCall, stored: Mapping[str, Any]
    ) -> HandlerResult:
        _own(call, str(stored.get("target_ref")))
        return HandlerResult(
            409, {"error": "already_consumed", "committed": stored.get("marker")}
        )

    def committed(self, call: AuthenticatedCall, db: Session) -> HandlerResult:
        dispatch_id = call.coordinates.dispatch_id
        if dispatch_id is None:
            return HandlerResult(400, {"error": "bad_request"})
        stored = _committed(db, dispatch_id)
        if stored is None:
            return HandlerResult(404, {"error": "not_committed"})
        try:
            _own(call, str(stored.get("target_ref")))
        except ConsumptionRefused as refusal:
            return _refusal(refusal)
        return HandlerResult(200, {"committed": stored.get("marker")})


class MaterialsSource(Protocol):
    def pending(
        self, db: Session, *, target_ref: str, store_now: datetime
    ) -> Mapping[str, object] | None:
        """The pending-dispatch fields for this target, or None when idle.

        Exactly `contract.MATERIALS_PENDING`: `dispatch_id`, `params`,
        `app_image`, `dispatch_envelope` (Control's signed envelope) and
        `plan_snapshot`. Never a field the plan binds (those are READ from the
        snapshot by the agent).
        """


@dataclass(frozen=True, slots=True)
class MaterialsContract:
    """Which materials document the API serves: its schema and its own check.

    `/1` is Control a18's. `/2` (Control a19) adds the authorization envelope and
    its join to the signed dispatch statement; the production composition serves
    `/2` only, because an agent that calls `/2` has no `/1` fallback.
    """

    schema: str
    check: Callable[[Mapping[str, Any]], None]


MATERIALS_V1: Final = MaterialsContract(c.MATERIALS_SCHEMA, c.check_materials_shape)


class MaterialsHandler:
    def __init__(
        self,
        source: MaterialsSource | None,
        *,
        contract: MaterialsContract = MATERIALS_V1,
        not_configured: str = "materials_not_composed",
    ) -> None:
        self._source = source
        self._contract = contract
        self._not_configured = not_configured

    def get(self, call: AuthenticatedCall, db: Session) -> HandlerResult:
        if self._source is None:
            return HandlerResult(503, {"error": self._not_configured})
        try:
            pending = self._source.pending(
                db, target_ref=call.principal.target_ref, store_now=call.store_now
            )
        except c.TargetApiError:
            # A producer fault is OURS: a retryable 500, never a partial document.
            return HandlerResult(500, {"error": "materials_invalid"})
        document: dict[str, object] = {
            "schema": self._contract.schema,
            "pending": pending is not None,
            "store_now": call.store_now_stamp,
            "target_ref": call.principal.target_ref,
        }
        if pending is not None:
            document.update(pending)
        try:
            # What the agent will check is checked before it is sent: a
            # producer fault is OURS, and is a 500 the agent retries.
            self._contract.check(document)
        except c.TargetApiError:
            return HandlerResult(500, {"error": "materials_invalid"})
        return HandlerResult(200, document)


class ObservationSink(Protocol):
    def record(
        self, db: Session, *, call: AuthenticatedCall, body: bytes
    ) -> HandlerResult: ...


class ObservationHandler:
    def __init__(
        self,
        sink: ObservationSink | None,
        *,
        not_configured: str = "observations_not_composed",
    ) -> None:
        self._sink = sink
        self._not_configured = not_configured

    def post(self, call: AuthenticatedCall, db: Session) -> HandlerResult:
        if self._sink is None:
            return HandlerResult(503, {"error": self._not_configured})
        return self._sink.record(db, call=call, body=call.body)


class TargetApiHandlers:
    """Route -> service. The lease routes are lane 5c's and refuse until it lands."""

    def __init__(
        self,
        *,
        consumption: ConsumptionService,
        materials: MaterialsHandler,
        observations: ObservationHandler,
        lease_not_configured: str = "lease_not_composed",
    ) -> None:
        self._consumption = consumption
        self._materials = materials
        self._observations = observations
        self._lease_not_configured = lease_not_configured

    def handle(
        self, call: AuthenticatedCall, db: Session, payload: object
    ) -> HandlerResult:
        route = call.coordinates.route
        if route == "materials":
            return self._materials.get(call, db)
        if route == "observations":
            return self._observations.post(call, db)
        if route == "resolve":
            return self._consumption.resolve(call, db, payload)
        if route == "consume":
            return self._consumption.consume(call, db, payload)
        if route == "committed/<dispatch_id>":
            return self._consumption.committed(call, db)
        if route.startswith("lease/"):
            return HandlerResult(503, {"error": self._lease_not_configured})
        return HandlerResult(404, {"error": "unknown_route"})
