"""AB12-S: the production ports of the target API, over REAL Control tables.

Control's own ORM tables are created in the Kernel's in-memory engine, so every
query in `production.py` runs against the real models (a column or relationship
that does not exist fails here, not in production). What is replaced is only what
needs a signing ceremony or a Postgres role: Control's resolve/attest/finalize
functions are a recording double (`FakeOps`), because their own behaviour is
Control's to test; what these tests prove is CP's orchestration of them:

* the target supplies a presentation and an attestation pair and NOTHING that
  Control holds: the signed pair, the plan digest and the execution facts are
  read from stored rows, never from the request body;
* the order is resolve -> re-verify -> covering lease -> finalize, for EVERY
  operation (DR3/DR5 Slice C): `deploy`, `rollback` and `run_job` take one path;
* a refusal anywhere before the finalizer means the finalizer never runs;
* the marker returned is Control's committed marker, and `run_job` adds the lease
  deadline as epoch seconds (Foundation's operator-job entry point requires it).

Documentation-range names only; no estate address, key or digest.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dotmac_deployment_control import (
    DeploymentPlan,
    DeploymentTarget,
    Rollout,
    RolloutAttempt,
    RolloutAttemptSettlement,
)
from dotmac_deployment_control.models import Base
from dotmac_kernel.testing import create_test_engine, isolated_session
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from target_api_support import STORE_NOW, TARGET, stamp

from vendor_cp.deployment.deploy_lease import DeployLeaseRefused
from vendor_cp.deployment.deploy_lease_consume import LeaseCoveringBackend
from vendor_cp.deployment.target_api import production
from vendor_cp.deployment.target_api.auth import (
    AuthenticatedCall,
    TargetPrincipal,
)
from vendor_cp.deployment.target_api.consumption import (
    CONSUME_LEDGER_SCOPE,
    ConsumptionRefused,
    ConsumptionService,
)
from vendor_cp.deployment.target_api.production import (
    ControlOps,
    ProductionConsumptionBackend,
    ProductionLeasePort,
    ProductionMaterialsSource,
    reconcile_marker_digest,
)

NOW = stamp(STORE_NOW)
OTHER_TARGET = "dotmac-erp-v2/production/host-b"
DISPATCH = "44444444-4444-4444-8444-444444444444"
LEASE = "55555555-5555-4555-8555-555555555555"
DIGEST = "sha256:" + "1" * 64
PLAN_DIGEST = "sha256:" + "2" * 64
EXEC_DIGEST = "sha256:" + "3" * 64
FACTS = {
    "product_code": "dotmac-erp-v2",
    "environment": "production",
    "target_id": "33333333-3333-4333-8333-333333333333",
    "target_ref": TARGET,
    "operation": "deploy",
    "release_ref": "dotmac-erp-v2@1.0.0",
    "rollout_ref": "rollout-1",
    "plan_id": "22222222-2222-4222-8222-222222222222",
    "approval_decision_ref": "decision-1",
    "control_plan_digest": PLAN_DIGEST,
    "execution_sequence": 7,
    "attempt_no": 1,
}


# ── the database ─────────────────────────────────────────────────────────────


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_test_engine()
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    with isolated_session(engine) as session:
        yield session


def _snapshot(operation: str = "deploy") -> dict[str, Any]:
    job = (
        {"name": "import", "timeout_seconds": 600, "role": "job", "argv": ["run"]}
        if operation == "run_job"
        else None
    )
    return {
        "target_ref": TARGET,
        "product_code": "dotmac-erp-v2",
        "environment": "production",
        "release_ref": "dotmac-erp-v2@1.0.0",
        "descriptor_digest": DIGEST,
        "deploy_binding": {
            "lease_ttl_seconds": 900,
            "lease_max_seconds": 3600 if operation != "run_job" else 900,
            "dispatched_job": job,
            "primary_service": "dotmac-erp-v2",
            "images": [
                {
                    "service": "dotmac-erp-v2",
                    "planned_repository": "127.0.0.1:5000/team/app",
                    "planned_digest": DIGEST,
                    "release_repository": "registry.example.test/team/app",
                    "release_digest": DIGEST,
                    "source": "transfer",
                }
            ],
            "job_binding_names": [],
            "secrets_namespace": "erp",
        },
    }


def _seed(
    db: Session,
    *,
    target_ref: str = TARGET,
    attempt_id: UUID | None = None,
    operation: str = "deploy",
    rollout_status: str = "dispatched",
    outcome: str = "pending",
    dispatched_at: datetime | None = None,
    envelope: bool = True,
    settled: bool = False,
    authorization: bool = True,
) -> UUID:
    target = db.query(DeploymentTarget).filter_by(target_ref=target_ref).one_or_none()
    if target is None:
        target = DeploymentTarget(
            target_ref=target_ref,
            subject_ref="subject-" + uuid4().hex[:8],
            product_code="dotmac-erp-v2",
            environment="production",
        )
        db.add(target)
        db.flush()
    plan = DeploymentPlan(
        target_id=target.id,
        sequence=1 + db.query(DeploymentPlan).filter_by(target_id=target.id).count(),
        purpose="foundation_execution",
        operation=operation,
        authorized_operation=operation,
        execution_plan_digest=EXEC_DIGEST,
        plan_digest="sha256:" + uuid4().hex * 2,
        snapshot=_snapshot(operation),
    )
    db.add(plan)
    db.flush()
    rollout = Rollout(
        rollout_ref="rollout-" + uuid4().hex[:8],
        target_id=target.id,
        plan_id=plan.id,
        status=rollout_status,
    )
    if authorization:
        rollout.authorization_envelope = {"statement": {"stub": "authorization"}}
    db.add(rollout)
    db.flush()
    attempt = RolloutAttempt(
        id=attempt_id or uuid4(),
        rollout_id=rollout.id,
        attempt_no=1,
        outcome=outcome,
        dispatched_at=dispatched_at or NOW,
        dispatch_envelope={"statement": {"stub": "dispatch"}} if envelope else None,
    )
    db.add(attempt)
    db.flush()
    if settled:
        db.add(
            RolloutAttemptSettlement(
                attempt_id=attempt.id, outcome="succeeded", settled_at=NOW
            )
        )
        db.flush()
    return attempt.id


def _mark_consumed(db: Session, dispatch_id: str) -> None:
    from dotmac_kernel.idempotency import execute_once_platform

    execute_once_platform(
        db,
        scope=CONSUME_LEDGER_SCOPE,
        key=f"control-dispatch:{dispatch_id}",
        operation=lambda _s: {"target_ref": TARGET, "marker": {}},
        operation_name="test",
    )


# ── materials ────────────────────────────────────────────────────────────────


class _Params:
    """Stands in for `_params` only: its own proof is `test_params_*` below."""


@pytest.fixture
def source(monkeypatch: pytest.MonkeyPatch) -> ProductionMaterialsSource:
    monkeypatch.setattr(
        ProductionMaterialsSource,
        "_params",
        lambda self, snapshot, app_image: [
            {"name": "workers", "material": "WORKERS", "type": "int", "value": "2"}
        ],
    )
    monkeypatch.setattr(
        production.c, "expected_app_image", lambda snapshot: "registry.test/app@x"
    )
    return ProductionMaterialsSource(release_source=object())


def test_materials_idle_when_nothing_is_dispatched(
    db: Session, source: ProductionMaterialsSource
) -> None:
    assert source.pending(db, target_ref=TARGET, store_now=NOW) is None
    _seed(db, rollout_status="requested")  # decided, not dispatched
    assert source.pending(db, target_ref=TARGET, store_now=NOW) is None


def test_materials_serve_the_stored_pair_snapshot_and_authorization(
    db: Session, source: ProductionMaterialsSource
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    document = source.pending(db, target_ref=TARGET, store_now=NOW)
    assert document is not None
    assert document["dispatch_id"] == str(attempt)
    assert document["dispatch_envelope"] == {"statement": {"stub": "dispatch"}}
    assert document["authorization_envelope"] == {
        "statement": {"stub": "authorization"}
    }
    assert document["plan_snapshot"] == _snapshot()
    assert document["app_image"] == "registry.test/app@x"
    assert isinstance(document["params"], list)


@pytest.mark.parametrize(
    "case",
    ["other_target", "settled", "consumed", "failed_outcome", "no_envelope"],
)
def test_materials_never_serve_a_dispatch_that_is_not_pending_for_this_target(
    db: Session, source: ProductionMaterialsSource, case: str
) -> None:
    if case == "other_target":
        _seed(db, target_ref=OTHER_TARGET)
    elif case == "settled":
        _seed(db, settled=True)
    elif case == "consumed":
        _mark_consumed(db, str(_seed(db)))
    elif case == "failed_outcome":
        _seed(db, outcome="failed")
    else:
        _seed(db, envelope=False)
    assert source.pending(db, target_ref=TARGET, store_now=NOW) is None


def test_materials_serve_the_newest_pending_dispatch(
    db: Session, source: ProductionMaterialsSource
) -> None:
    _seed(db, dispatched_at=NOW - timedelta(minutes=5))
    newest = _seed(db, dispatched_at=NOW)
    document = source.pending(db, target_ref=TARGET, store_now=NOW)
    assert document is not None and document["dispatch_id"] == str(newest)


def test_a_rollout_without_its_authorization_is_a_producer_fault_not_a_document(
    db: Session, source: ProductionMaterialsSource
) -> None:
    _seed(db, authorization=False)
    with pytest.raises(production.c.TargetApiError):
        source.pending(db, target_ref=TARGET, store_now=NOW)


def test_params_are_proven_against_the_plans_frozen_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`_params` with a REAL parsed descriptor: rows, and the digest proof."""
    from dotmac_deployment_control.deploy_unit import (
        canonical_render,
        params_env_digest,
        parse_deploy_unit,
    )

    unit = parse_deploy_unit(
        'schema = "dotmac.deploy_unit/1"\nproduct = "dotmac-erp-v2"\n'
        'spec = "deploy/product.toml"\nsecrets_namespace = "erp"\n\n'
        '[params.workers]\ntype = "int"\nmaterial = "WORKERS"\ndefault = "2"\n',
        descriptor_path="deploy/deploy-unit.toml",
        legacy_allowed=False,
    )
    app_image = "127.0.0.1:5000/team/app@sha256:" + "1" * 64
    render = canonical_render(
        unit, {"workers": "3"}, app_image=app_image, environment="production"
    )
    snapshot = {
        "release_ref": "dotmac-erp-v2@1.0.0",
        "product_code": "dotmac-erp-v2",
        "environment": "production",
        "spec": {
            "deploy_unit": {
                "descriptor_path": "deploy/deploy-unit.toml",
                "params": {"workers": "3"},
            }
        },
        "deploy_binding": {
            "deploy_unit_digest": DIGEST,
            "params_env_digest": params_env_digest(render),
            "legacy": None,
        },
    }
    from dotmac_deployment_control import release_descriptor

    def verified(digest: str) -> Callable[..., Any]:
        return lambda *a, **k: SimpleNamespace(unit=unit, digest=digest)

    monkeypatch.setattr(
        release_descriptor, "verify_release_descriptor", verified(DIGEST)
    )
    rows = ProductionMaterialsSource(release_source=object())._params(
        snapshot, app_image
    )
    assert rows == [
        {"name": "workers", "material": "WORKERS", "type": "int", "value": "3"}
    ]
    # a descriptor that is not the planned one is a producer fault
    monkeypatch.setattr(
        release_descriptor,
        "verify_release_descriptor",
        verified("sha256:" + "9" * 64),
    )
    with pytest.raises(production.c.TargetApiError):
        ProductionMaterialsSource(release_source=object())._params(snapshot, app_image)
    # and so is a params render that is not the digest the plan froze
    monkeypatch.setattr(
        release_descriptor, "verify_release_descriptor", verified(DIGEST)
    )
    snapshot["spec"]["deploy_unit"]["params"] = {"workers": "4"}
    with pytest.raises(production.c.TargetApiError):
        ProductionMaterialsSource(release_source=object())._params(snapshot, app_image)


# ── the consumption backend, over a recording Control ───────────────────────


class FakeRefusal(Exception):  # noqa: N818
    def __init__(self, code: str) -> None:
        super().__init__(f"{code}: secret detail that must never be echoed")
        self.code = code


def _root(name: str) -> SimpleNamespace:
    return SimpleNamespace(
        public_key_fingerprint=f"sha256:{name}",
        root_version=f"{name}-1",
        key_id=f"{name}-key",
        algorithm="ed25519",
        purpose=f"{name}-purpose",
        custody_domain=f"{name}-custody",
        issuer=f"{name}-issuer",
        subject=f"{name}-subject",
        not_before=NOW,
        not_after=NOW + timedelta(days=30),
        public_key_base64="AA==",
        standing="active",
        revoked=False,
    )


class FakeAuthorization:
    canonical_bytes = b"stored-authorization-bytes"

    @classmethod
    def parse(cls, value: Mapping[str, Any]) -> FakeAuthorization:
        return cls()


class FakeDispatch:
    canonical_bytes = b"stored-dispatch-bytes"

    @classmethod
    def parse(cls, value: Mapping[str, Any]) -> FakeDispatch:
        return cls()


@pytest.fixture(autouse=True)
def stub_envelope_parsers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(production, "AuthorizationEnvelopeV2", FakeAuthorization)
    monkeypatch.setattr(production, "DispatchEnvelopeV1", FakeDispatch)


@dataclass
class FakeOps:
    """A recording Control. `log` is the order Control's functions were called in."""

    attempt_id: UUID
    log: list[str]
    facts: Any = field(default_factory=lambda: SimpleNamespace(**FACTS))
    with_facts: bool = True
    verify_refusal: str | None = None
    resolve_refusal: str | None = None
    finalize_refusal: str | None = None
    parse_refusal: str | None = None
    finalized: list[dict[str, Any]] | None = None

    def build(self) -> ControlOps:
        self.finalized = []

        def parse_presentation(doc: object) -> object:
            self.log.append("parse_presentation")
            if self.parse_refusal:
                raise FakeRefusal(self.parse_refusal)
            return SimpleNamespace(doc=doc)

        def resolve_context(db: Any, *, attempt_id: UUID, presentation: Any) -> Any:
            self.log.append("resolve")
            if self.resolve_refusal:
                raise FakeRefusal(self.resolve_refusal)
            ctx = SimpleNamespace(
                attempt_id=attempt_id,
                dispatch_id=str(attempt_id),
                dispatch_envelope_digest=DIGEST,
                target_id=UUID(FACTS["target_id"]),
                target_ref=TARGET,
                host_id="host-a",
                candidate_audience="ca",
                installed_audience="host-a",
                expected_foundation_package="pkg",
                candidate_root=_root("cand"),
                installed_root=_root("inst"),
                context_digest="sha256:" + "c" * 64,
                presentation=presentation,
            )
            if self.with_facts:
                ctx.execution_facts = self.facts
            return ctx

        def attest_pair(*, authorization_material: Any, dispatch_material: Any) -> Any:
            self.log.append("attest_pair")
            return SimpleNamespace(descriptor_digest=DIGEST)

        def verify_pair(ctx: Any, presented: Any, *, verifier: Any, now: Any) -> Any:
            self.log.append("verify_pair")
            self.presented = presented
            if self.verify_refusal:
                raise FakeRefusal(self.verify_refusal)
            return SimpleNamespace(
                candidate_attestation_envelope_digest="sha256:" + "a" * 64,
                installed_attestation_envelope_digest="sha256:" + "b" * 64,
                verification_context_digest=ctx.context_digest,
                verified_host_identity=ctx.host_id,
                verified_observation_id=ctx.dispatch_id,
                verified_package=ctx.expected_foundation_package,
                verified_candidate_audience=ctx.candidate_audience,
                verified_installed_audience=ctx.installed_audience,
                verified_candidate_root=ctx.candidate_root,
                verified_installed_root=ctx.installed_root,
            )

        def finalize(db: Any, **kwargs: Any) -> Any:
            self.log.append("finalize")
            if self.finalize_refusal:
                raise FakeRefusal(self.finalize_refusal)
            assert self.finalized is not None
            self.finalized.append(kwargs)
            return SimpleNamespace()

        def lookup_committed(db: Any, *, control_consumption_ref: str) -> Any:
            self.log.append("lookup_committed")
            return SimpleNamespace(
                control_consumption_ref=control_consumption_ref,
                attempt_id=self.attempt_id,
                dispatch_id=str(self.attempt_id),
                authorization_envelope_digest=DIGEST,
                dispatch_envelope_digest=DIGEST,
                execution_plan_digest=EXEC_DIGEST,
                candidate_attestation_envelope_digest="sha256:" + "a" * 64,
                installed_attestation_envelope_digest="sha256:" + "b" * 64,
            )

        def namespace(**kwargs: Any) -> Any:
            return SimpleNamespace(**kwargs)

        return ControlOps(
            resolve_context=resolve_context,
            parse_presentation=parse_presentation,
            attest_pair=attest_pair,
            verify_pair=verify_pair,
            held_finalize=finalize,
            lookup_committed=lookup_committed,
            reconcile_marker=lambda *a, **k: None,
            presented_pair_type=namespace,
            foreign_root_type=namespace,
            foreign_evidence_type=namespace,
            consumption_request_type=namespace,
            verifier=object(),
            clock=lambda db: NOW,
            refusals=(FakeRefusal,),
        )


class FakeLeaseStore:
    def __init__(
        self, log: list[str], *, refusal: str | None = None, held: bool = True
    ) -> None:
        self._log = log
        self._refusal = refusal
        self._held = held

    def covers(self, *, lease_id: str, dispatch_run: str) -> datetime:
        self._log.append(f"covers:{lease_id}:{dispatch_run}")
        if self._refusal:
            raise DeployLeaseRefused(self._refusal)
        return NOW

    def standing(self, host_id: str) -> Any:
        self._log.append(f"standing:{host_id}")
        return SimpleNamespace(
            standing="held" if self._held else "released",
            lease_id=UUID(LEASE),
            expires_at=NOW + timedelta(seconds=600),
            dispatch_run=f"{TARGET}#{DISPATCH}",
        )


def _stores(store: FakeLeaseStore) -> Callable[[Any], Any]:
    @contextmanager
    def scope(_db: Any) -> Iterator[FakeLeaseStore]:
        yield store

    return scope


def _call(target_ref: str = TARGET) -> AuthenticatedCall:
    coordinates = SimpleNamespace(route="consume", dispatch_id=None)
    return AuthenticatedCall(
        principal=TargetPrincipal(
            kind="target",
            principal_ref="target-credential:cred-0001",
            target_ref=target_ref,
            credential_id="cred-0001",
        ),
        coordinates=coordinates,  # type: ignore[arg-type]
        store_now=NOW,
        store_now_stamp=STORE_NOW,
    )


def _service(
    ops: FakeOps, store: FakeLeaseStore
) -> tuple[ConsumptionService, ProductionConsumptionBackend]:
    inner = ProductionConsumptionBackend(ops.build())
    return ConsumptionService(LeaseCoveringBackend(inner, stores=_stores(store))), inner


ROOT_FIELDS = {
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
}
PRESENTATION = {"statement": {"stub": "presentation"}, "signature": "sig"}
RESOLVE_BODY = {"dispatch_id": DISPATCH, "presentation": PRESENTATION}
CONSUME_BODY = {
    "dispatch_id": DISPATCH,
    "resolution_id": "sha256:" + "c" * 64,
    "lease_id": LEASE,
    # the bindings' claims (D's wire): they must equal Control's stored values
    "authorization_material_json": "stored-authorization-bytes",
    "dispatch_material_json": "stored-dispatch-bytes",
    "expected_execution_plan_digest": EXEC_DIGEST,
    "control_consumption_ref": f"control-dispatch:{DISPATCH}",
    "expected_context": FACTS,
    "presented": {
        "presentation": PRESENTATION,
        "candidate": {"schema": "candidate-envelope"},
        "installed": {"schema": "installed-envelope"},
    },
}


def test_resolve_serves_control_facts_and_binds_the_operation(db: Session) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation="run_job")
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    result = service.resolve(_call(), db, RESOLVE_BODY)
    assert result.status == 200, result.body
    body = result.body
    assert body["dispatch_id"] == DISPATCH
    assert body["resolution_id"] == "sha256:" + "c" * 64
    assert body["operation"] == "run_job"
    assert body["descriptor_digest"] == DIGEST  # the VERIFIED authorization's
    context = body["context"]
    assert isinstance(context, dict)
    # CLOSED and FLAT: exactly what the bindings' `ResolvedContext` accepts
    assert set(context) == {
        "host_id",
        "context_digest",
        "expected_foundation_package",
        "candidate_root",
        "installed_root",
        "candidate_audience",
        "installed_audience",
        *FACTS,
    }
    assert {k: context[k] for k in FACTS} == FACTS
    assert set(context["candidate_root"]) == ROOT_FIELDS
    assert context["candidate_root"]["not_before"].endswith("Z")
    assert log == ["parse_presentation", "resolve", "attest_pair"]


def test_resolve_without_control_facts_is_closed_never_derived(db: Session) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    ops = FakeOps(attempt, log, with_facts=False)
    service, _ = _service(ops, FakeLeaseStore(log))
    result = service.resolve(_call(), db, RESOLVE_BODY)
    assert (result.status, result.body) == (
        503,
        {"error": "execution_facts_not_configured"},
    )


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"dispatch_id": DISPATCH},
        {"dispatch_id": "not-a-uuid", "presentation": PRESENTATION},
        {
            "dispatch_id": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
            "presentation": PRESENTATION,
        },
        {"dispatch_id": DISPATCH, "presentation": "a string"},
    ],
)
def test_resolve_refuses_a_malformed_request_before_asking_control(
    db: Session, body: dict[str, object]
) -> None:
    log: list[str] = []
    service, _ = _service(FakeOps(uuid4(), log), FakeLeaseStore(log))
    result = service.resolve(_call(), db, body)
    assert (result.status, result.body) == (400, {"error": "bad_request"})
    assert log == []


def test_a_control_refusal_is_a_closed_code_and_never_its_detail(db: Session) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    ops = FakeOps(attempt, log, resolve_refusal="host_admission_dispatch_mismatch")
    service, _ = _service(ops, FakeLeaseStore(log))
    result = service.resolve(_call(), db, RESOLVE_BODY)
    assert (result.status, result.body) == (
        409,
        {"error": "host_admission_dispatch_mismatch"},
    )
    assert "secret" not in str(result.body)
    auth = FakeOps(attempt, [], resolve_refusal="host_admission_authentication_failed")
    service, _ = _service(auth, FakeLeaseStore([]))
    assert service.resolve(_call(), db, RESOLVE_BODY).status == 403


def test_another_targets_dispatch_is_refused_after_control_resolves_it(
    db: Session,
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    service, _ = _service(FakeOps(attempt, []), FakeLeaseStore([]))
    result = service.resolve(_call(OTHER_TARGET), db, RESOLVE_BODY)
    assert (result.status, result.body) == (403, {"error": "dispatch_not_for_target"})


# ── Slice C: the same admission for every operation ─────────────────────────

OPERATIONS = ["deploy", "rollback", "run_job"]


@pytest.mark.parametrize("operation", OPERATIONS)
def test_every_operation_passes_the_same_admission_in_the_same_order(
    db: Session, operation: str
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation=operation)
    log: list[str] = []
    ops = FakeOps(attempt, log)
    service, _ = _service(ops, FakeLeaseStore(log))
    result = service.consume(_call(), db, CONSUME_BODY)
    assert result.status == 200, result.body
    # resolve (re-resolve), re-verify the pair, the covering lease, then the
    # finalizer: verified AGAIN with the evidence the finalizer is about to use.
    assert log == [
        "parse_presentation",
        "resolve",
        "attest_pair",
        "verify_pair",
        f"covers:{LEASE}:{TARGET}#{DISPATCH}",
        "verify_pair",
        "finalize",
        "lookup_committed",
    ] + (["standing:host-a"] if operation == "run_job" else [])
    committed = result.body["committed"]
    assert committed["consumption_ref"] == f"control-dispatch:{DISPATCH}"  # type: ignore[index]
    if operation == "run_job":
        # epoch SECONDS, an int: Foundation refuses a job without it
        assert result.body["lease_expires_at"] == int(
            (NOW + timedelta(seconds=600)).timestamp()
        )
    else:
        assert "lease_expires_at" not in result.body


@pytest.mark.parametrize("operation", OPERATIONS)
def test_every_operation_is_refused_without_a_verified_pair_and_never_finalizes(
    db: Session, operation: str
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation=operation)
    log: list[str] = []
    ops = FakeOps(attempt, log, verify_refusal="trusted-host-source-signature-invalid")
    service, _ = _service(ops, FakeLeaseStore(log))
    result = service.consume(_call(), db, CONSUME_BODY)
    assert (result.status, result.body) == (
        409,
        {"error": "trusted-host-source-signature-invalid"},
    )
    assert "finalize" not in log and "lookup_committed" not in log
    assert not any(entry.startswith("covers") for entry in log)  # re-verify first


@pytest.mark.parametrize("operation", OPERATIONS)
@pytest.mark.parametrize("refusal", ["lease-expired", "lease-foreign-run"])
def test_every_operation_is_refused_without_a_covering_lease(
    db: Session, operation: str, refusal: str
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation=operation)
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log, refusal=refusal))
    result = service.consume(_call(), db, CONSUME_BODY)
    assert (result.status, result.body) == (409, {"error": "no_covering_lease"})
    assert "finalize" not in log


@pytest.mark.parametrize("operation", OPERATIONS)
def test_every_operation_surfaces_the_finalizers_refusal_and_records_nothing(
    db: Session, operation: str
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation=operation)
    log: list[str] = []
    ops = FakeOps(attempt, log, finalize_refusal="host_admission_evidence_changed")
    service, _ = _service(ops, FakeLeaseStore(log))
    result = service.consume(_call(), db, CONSUME_BODY)
    assert (result.status, result.body) == (
        409,
        {"error": "host_admission_evidence_changed"},
    )
    assert "lookup_committed" not in log


def test_the_finalizer_gets_stored_values_and_nothing_the_target_offered(
    db: Session,
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    ops = FakeOps(attempt, log)
    service, _ = _service(ops, FakeLeaseStore(log))
    assert service.consume(_call(), db, CONSUME_BODY).status == 200
    assert ops.finalized is not None
    (call,) = ops.finalized
    execution = call["execution"]
    # the signed pair is Control's stored bytes, never the body's
    assert execution.authorization_material_json == b"stored-authorization-bytes"
    assert execution.dispatch_material_json == b"stored-dispatch-bytes"
    # the facts are the resolved context's (Control's), the plan digest is the plan's
    assert execution.expected_context is ops.facts
    assert execution.expected_execution_plan_digest == EXEC_DIGEST
    assert execution.control_consumption_ref == f"control-dispatch:{DISPATCH}"
    # the pair the target presented is what was verified, verbatim
    assert ops.presented.candidate == CONSUME_BODY["presented"]["candidate"]
    assert ops.presented.installed == CONSUME_BODY["presented"]["installed"]
    foreign = call["foreign_evidence"]
    assert foreign.verified_candidate_root.key_id == "cand-key"
    assert foreign.verified_installed_root.key_id == "inst-key"
    assert call["context"].dispatch_id == DISPATCH


def test_an_absent_pair_member_is_handed_to_control_as_absent(db: Session) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    ops = FakeOps(attempt, log)
    service, _ = _service(ops, FakeLeaseStore(log))
    body = {
        **CONSUME_BODY,
        "presented": {**CONSUME_BODY["presented"], "installed": None},
    }
    assert service.consume(_call(), db, body).status == 200
    assert ops.presented.installed is None  # Control refuses `attestation-absent`


def test_resolve_is_repeatable_with_the_same_presentation(db: Session) -> None:
    """The bindings resolve again at every observation: same answer, no state."""
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    first = service.resolve(_call(), db, RESOLVE_BODY)
    second = service.resolve(_call(), db, RESOLVE_BODY)
    assert first.status == second.status == 200
    assert first.body == second.body
    assert not any(e.startswith(("finalize", "covers")) for e in log)


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("authorization_material_json", "decoy", "material_mismatch"),
        ("dispatch_material_json", "decoy", "material_mismatch"),
        (
            "expected_execution_plan_digest",
            "sha256:" + "f" * 64,
            "execution_plan_digest_mismatch",
        ),
        (
            "control_consumption_ref",
            "control-dispatch:other",
            "consumption_ref_mismatch",
        ),
        (
            "expected_context",
            {**FACTS, "plan_id": "someone-elses"},
            "expected_context_mismatch",
        ),
    ],
)
def test_a_claim_that_differs_from_controls_stored_value_is_refused_first(
    db: Session, field: str, value: object, code: str
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    result = service.consume(_call(), db, {**CONSUME_BODY, field: value})
    assert (result.status, result.body) == (409, {"error": code})
    assert "verify_pair" not in log and "finalize" not in log


@pytest.mark.parametrize("presented", [None, {}, {"presentation": {}}, "x"])
def test_the_presented_documents_are_a_closed_set(
    db: Session, presented: object
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    body = {k: v for k, v in CONSUME_BODY.items() if k != "presented"}
    if presented is not None:
        body["presented"] = presented
    result = service.consume(_call(), db, body)
    assert result.status == 400 and "finalize" not in log


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: {**b, "unknown": 1},
        lambda b: {k: v for k, v in b.items() if k != "lease_id"},
        lambda b: {**b, "presentation": PRESENTATION},  # the old top-level spelling
        lambda b: {**b, "presented": {**b["presented"], "extra": {}}},
    ],
)
def test_every_consume_body_is_a_closed_key_set(
    db: Session, mutate: Callable[[dict[str, Any]], dict[str, Any]]
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    result = service.consume(_call(), db, mutate(dict(CONSUME_BODY)))
    assert result.status == 400 and result.body == {"error": "bad_request"}
    assert log == [] or "finalize" not in log


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: {**b, "unknown": 1},
        lambda b: {**b, "presented": {}},  # a consume field is not a resolve field
        lambda b: {**b, "resolution_id": "x"},  # makes it a consume-shaped body
    ],
)
def test_every_resolve_body_is_a_closed_key_set(
    db: Session, mutate: Callable[[dict[str, Any]], dict[str, Any]]
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    result = service.resolve(_call(), db, mutate(dict(RESOLVE_BODY)))
    assert result.status == 400 and log == []


def test_run_job_uses_the_same_routes_and_closed_bodies_as_deploy(db: Session) -> None:
    """H2, server half. No new route (so no new Control request check): the
    bindings' `resolve_run_job` and `consume_run_job` post the SAME two bodies, and
    the operation is the PLAN's. resolve answers the job fields, consume answers the
    top-level `lease_expires_at` (epoch seconds)."""
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation="run_job")
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    resolved = service.resolve(_call(), db, RESOLVE_BODY)
    assert resolved.status == 200
    for key in (
        "operation",
        "dispatched_job",
        "image",
        "job_binding_names",
        "secrets_namespace",
        "descriptor_digest",
    ):
        assert key in resolved.body, key
    assert resolved.body["operation"] == "run_job"
    consumed = service.consume(_call(), db, CONSUME_BODY)
    assert consumed.status == 200
    assert type(consumed.body["lease_expires_at"]) is int
    # a replay is a 409 `already_consumed` with the marker, which D maps to refusal
    from vendor_cp.deployment.target_api.consumption import _ledger_key

    assert _ledger_key(DISPATCH) == f"control-dispatch:{DISPATCH}"


def test_a_standing_that_is_not_this_runs_lease_gives_no_deadline(db: Session) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation="run_job")
    log: list[str] = []
    store = FakeLeaseStore(log)
    original = store.standing

    def other_run(host_id: str) -> Any:
        row = original(host_id)
        row.dispatch_run = f"{TARGET}#someone-else"
        return row

    store.standing = other_run  # type: ignore[method-assign]
    service, _ = _service(FakeOps(attempt, log), store)
    result = service.consume(_call(), db, CONSUME_BODY)
    assert (result.status, result.body) == (409, {"error": "no_covering_lease"})


def test_an_unwrapped_backend_can_never_consume(db: Session) -> None:
    """The lease port is the 5c wrapper's: without it nothing is consumed."""
    backend = ProductionConsumptionBackend(FakeOps(uuid4(), []).build())
    with pytest.raises(ConsumptionRefused) as caught:
        backend.covers_lease(
            db,
            target_ref=TARGET,
            dispatch_id=DISPATCH,
            lease_id=LEASE,
            store_now=NOW,
        )
    assert (caught.value.status, caught.value.code) == (503, "lease_not_configured")


def test_a_run_job_consume_without_the_held_lease_is_refused(db: Session) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation="run_job")
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log, held=False))
    result = service.consume(_call(), db, CONSUME_BODY)
    assert (result.status, result.body) == (409, {"error": "no_covering_lease"})


# ── the lease port ──────────────────────────────────────────────────────────


def test_the_lease_plan_comes_from_the_frozen_snapshot_of_a_pending_dispatch(
    db: Session,
) -> None:
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation="run_job")
    port = ProductionLeasePort(FakeOps(attempt, []).build())
    plan = port.plan_for(db, target_ref=TARGET, dispatch_id=DISPATCH, at=NOW)
    assert plan is not None
    assert plan.operation == "run_job"
    assert plan.dispatched_job == {
        "name": "import",
        "timeout_seconds": 600,
        "role": "job",
        "argv": ["run"],
    }
    assert (plan.lease_ttl_seconds, plan.lease_max_seconds) == (900, 900)
    # another target, a consumed dispatch and an unknown id are all `None`
    assert (
        port.plan_for(db, target_ref=OTHER_TARGET, dispatch_id=DISPATCH, at=NOW) is None
    )
    assert (
        port.plan_for(db, target_ref=TARGET, dispatch_id=str(uuid4()), at=NOW) is None
    )
    _mark_consumed(db, DISPATCH)
    assert port.plan_for(db, target_ref=TARGET, dispatch_id=DISPATCH, at=NOW) is None
    assert port.dispatch_consumed(db, target_ref=TARGET, dispatch_id=DISPATCH)
    assert not port.dispatch_consumed(db, target_ref=OTHER_TARGET, dispatch_id=DISPATCH)
    assert not port.dispatch_consumed(db, target_ref=TARGET, dispatch_id="nonsense")


def test_the_reconcile_marker_is_only_a_digest_of_controls_own_decision() -> None:
    calls: list[dict[str, Any]] = []
    view = SimpleNamespace(
        target_ref=TARGET,
        dispatch_id=DISPATCH,
        outcome="reconciled",
        attempt_id=UUID(LEASE),
    )

    def decide(db: Any, **kwargs: Any) -> Any:
        calls.append(kwargs)
        return view if kwargs["expired_dispatch_consumed"] else None

    ops = FakeOps(uuid4(), []).build()
    port = ProductionLeasePort(replace(ops, reconcile_marker=decide))
    assert (
        port.reconcile_marker(
            None,
            target_ref=TARGET,
            dispatch_id=DISPATCH,
            expired_dispatch_consumed=False,
        )
        is None
    )
    marker = port.reconcile_marker(
        None, target_ref=TARGET, dispatch_id=DISPATCH, expired_dispatch_consumed=True
    )
    assert marker == reconcile_marker_digest(view)
    assert marker is not None and marker.startswith("sha256:") and len(marker) == 71
    other = SimpleNamespace(**{**vars(view), "attempt_id": UUID(DISPATCH)})
    assert reconcile_marker_digest(other) != marker  # another observation, another one
    assert calls[-1] == {
        "target_ref": TARGET,
        "dispatch_id": DISPATCH,
        "expired_dispatch_consumed": True,
    }


# ── the REAL Control pair verification: a tampered pair is refused ───────────


def _std_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _signed(key: Ed25519PrivateKey, document: dict[str, Any]) -> dict[str, Any]:
    from dotmac_deployment_control.digests import canonical_json

    signature = key.sign(canonical_json(document))
    return {**document, "signature": _std_b64(signature)}


def _real_pair() -> tuple[Any, dict[str, Any], dict[str, Any]]:
    """Control's REAL `verify_attestation_pair` inputs, with real Ed25519 keys."""
    from dotmac_deployment_control.digests import (
        AttestationDigestV1,
        AttestationKeyFingerprintV1,
    )

    def root(key: Ed25519PrivateKey, name: str, purpose: str, domain: str) -> Any:
        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        b64 = _std_b64(raw)
        return SimpleNamespace(
            public_key_base64=b64,
            public_key_fingerprint=AttestationKeyFingerprintV1.from_standard_base64(
                b64
            ).canonical,
            purpose=purpose,
            issuer=f"{name}-issuer",
            key_id=f"{name}-key",
            algorithm="ed25519",
            custody_domain=domain,
            root_version=f"{name}-root-1",
            not_before=NOW - timedelta(days=1),
            not_after=NOW + timedelta(days=30),
            revoked=False,
        )

    cand_key, inst_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    cand_root = root(
        cand_key, "cand", "dotmac.foundation.candidate-artifact.v2", "candidate_release"
    )
    inst_root = root(
        inst_key, "inst", "dotmac.foundation.installed-host.v2", "host_attester"
    )
    wheel = "sha256:" + "d" * 64
    cand_subject = {
        "package": "dotmac-deployment-foundation",
        "version": "0.4.0a2",
        "wheel_sha256": wheel,
        "source_revision": "e" * 40,
        "repository": "example.test/repo",
        "run_id": "1",
        "artifact_id": "2",
    }
    inst_subject = {
        "host_identity": "host-a",
        "package": "dotmac-deployment-foundation",
        "version": "0.4.0a2",
        "wheel_sha256": wheel,
        "candidate_subject_digest": AttestationDigestV1.over_document(
            dict(cand_subject)
        ).canonical,
    }

    def envelope(
        root_: Any, purpose: str, audience: str, subject: Any, oid: str
    ) -> Any:
        return {
            "schema": "TrustedHostAttestation.v2",
            "purpose": purpose,
            "issuer": root_.issuer,
            "key_id": root_.key_id,
            "algorithm": "ed25519",
            "public_key_fingerprint": root_.public_key_fingerprint,
            "custody_domain": root_.custody_domain,
            "trust_root_version": root_.root_version,
            "issued_at": "2026-11-22T09:55:00Z",
            "expires_at": "2026-11-22T10:55:00Z",
            "audience": audience,
            "observation_id": oid,
            "subject": subject,
        }

    candidate = _signed(
        cand_key,
        envelope(
            cand_root,
            "dotmac.foundation.candidate-artifact.v2",
            "dotmac-deployment-foundation",
            cand_subject,
            "candidate-1",
        ),
    )
    installed = _signed(
        inst_key,
        envelope(
            inst_root,
            "dotmac.foundation.installed-host.v2",
            "host-a",
            inst_subject,
            DISPATCH,
        ),
    )
    resolution = SimpleNamespace(
        candidate_root=cand_root,
        installed_root=inst_root,
        candidate_audience="dotmac-deployment-foundation",
        installed_audience="host-a",
        host_id="host-a",
        dispatch_id=DISPATCH,
        expected_foundation_package="dotmac-deployment-foundation",
        context_digest="sha256:" + "c" * 64,
    )
    return resolution, candidate, installed


def test_control_accepts_a_genuine_pair_through_cps_verifier() -> None:
    from dotmac_deployment_control import (
        PresentedAttestationPairV1,
        verify_attestation_pair,
    )

    resolution, candidate, installed = _real_pair()
    evidence = verify_attestation_pair(
        resolution,
        PresentedAttestationPairV1(candidate=candidate, installed=installed),
        verifier=production.AttestationEd25519Verifier(),
        now=NOW,
    )
    assert evidence.verified_observation_id == DISPATCH
    assert evidence.verified_host_identity == "host-a"


@pytest.mark.parametrize(
    "tamper",
    [
        "installed_wheel",
        "installed_signature",
        "candidate_subject",
        "wrong_dispatch",
        "swapped_roles",
        "installed_absent",
    ],
)
def test_control_refuses_a_tampered_pair_through_cps_verifier(tamper: str) -> None:
    from dotmac_deployment_control import (
        AttestationPairRefusedError,
        PresentedAttestationPairV1,
        verify_attestation_pair,
    )

    resolution, candidate, installed = _real_pair()
    candidate, installed = dict(candidate), dict(installed)
    if tamper == "installed_wheel":
        installed["subject"] = {
            **installed["subject"],
            "wheel_sha256": "sha256:" + "0" * 64,
        }
    elif tamper == "installed_signature":
        raw = bytearray(base64.b64decode(installed["signature"]))
        raw[0] ^= 1
        installed["signature"] = _std_b64(bytes(raw))
    elif tamper == "candidate_subject":
        candidate["subject"] = {**candidate["subject"], "version": "0.4.0a9"}
    elif tamper == "wrong_dispatch":
        installed["observation_id"] = str(uuid4())
    elif tamper == "swapped_roles":
        candidate, installed = installed, candidate
    else:
        installed = None  # type: ignore[assignment]
    with pytest.raises(AttestationPairRefusedError) as caught:
        verify_attestation_pair(
            resolution,
            PresentedAttestationPairV1(candidate=candidate, installed=installed),
            verifier=production.AttestationEd25519Verifier(),
            now=NOW,
        )
    assert str(caught.value.code).startswith("trusted-host-source-")


def test_the_verifier_refuses_every_malformed_input_as_false() -> None:
    verifier = production.AttestationEd25519Verifier()
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    signature = _std_b64(key.sign(b"message"))
    assert verifier.verify(
        public_key=raw, algorithm="ed25519", message=b"message", signature=signature
    )
    for bad in (
        {"algorithm": "rsa"},
        {"signature": "not base64!!"},
        {"signature": _std_b64(b"short")},
        {"public_key": b"short"},
        {"message": b"another message"},
    ):
        arguments = {
            "public_key": raw,
            "algorithm": "ed25519",
            "message": b"message",
            "signature": signature,
            **bad,
        }
        assert verifier.verify(**arguments) is False


# ── the execution plan digest, in Control's REAL spelling ───────────────────


def test_the_digest_is_compared_in_controls_canonical_spelling() -> None:
    """Control a19 stores `ExecutionPlanDigestV1` as `sha256:<64 lowercase hex>`,
    exactly as Foundation issued it (a bare or uppercase spelling is refused at
    propose, never repaired). The real parser decides here too."""
    from dotmac_deployment_control import ExecutionPlanDigestV1

    real = ExecutionPlanDigestV1.parse("sha256:" + "ab" * 32)
    text = real.canonical  # what Control stores and what Foundation forwards
    assert text == "sha256:" + "ab" * 32
    same = production._same_execution_plan_digest
    assert same(text, text) is True
    assert same(text, "sha256:" + "cd" * 32) is False
    # non-canonical spellings are refused, on either side, never normalised
    for bad in ("ab" * 32, "sha256:" + "AB" * 32, "sha256:" + "ab" * 31, "", None, 5):
        assert same(bad, text) is False, bad
        assert same(text, bad) is False, bad


def test_a_real_spelling_consume_passes_and_a_bare_hex_claim_is_refused(
    db: Session,
) -> None:
    assert EXEC_DIGEST.startswith("sha256:")  # Control's spelling, as stored
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    bare = {**CONSUME_BODY, "expected_execution_plan_digest": EXEC_DIGEST[7:]}
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    result = service.consume(_call(), db, bare)
    assert (result.status, result.body) == (
        409,
        {"error": "execution_plan_digest_mismatch"},
    )
    assert "finalize" not in log
    # the same body in Control's real spelling is admitted (same dispatch: the
    # refusal above recorded nothing)
    ok_log: list[str] = []
    service, _ = _service(FakeOps(attempt, ok_log), FakeLeaseStore(ok_log))
    assert service.consume(_call(), db, CONSUME_BODY).status == 200


@pytest.mark.parametrize("operation", ["deploy", "run_job"])
def test_the_answers_carry_exactly_the_specified_top_level_keys(
    db: Session, operation: str
) -> None:
    """The shared spec (`target_wire_v1.json`) against the REAL service answers."""
    import json
    from pathlib import Path

    wire = json.loads(
        (
            Path(__file__).resolve().parents[1]
            / "fixtures/target_api/target_wire_v1.json"
        ).read_text()
    )
    attempt = _seed(db, attempt_id=UUID(DISPATCH), operation=operation)
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    resolved = service.resolve(_call(), db, RESOLVE_BODY)
    assert resolved.status == 200
    expected = set(wire["resolve_answer"]) | (
        set(wire["run_job_resolve_adds"]) if operation == "run_job" else {"operation"}
    )
    assert set(resolved.body) == expected
    assert resolved.body["operation"] == operation
    assert set(resolved.body["context"]) == set(wire["context"])  # type: ignore[arg-type]
    consumed = service.consume(_call(), db, CONSUME_BODY)
    assert consumed.status == 200
    adds = set(wire["consume_answer_run_job_adds"]) if operation == "run_job" else set()
    assert set(consumed.body) == {"committed"} | adds
    if operation == "run_job":
        assert type(consumed.body["lease_expires_at"]) is int
        assert consumed.body["lease_expires_at"] >= 1
    replay = service.consume(_call(), db, CONSUME_BODY)
    assert (replay.status, replay.body["error"]) == (409, "already_consumed")


@pytest.mark.parametrize("missing", ["lease_ttl_seconds", "lease_max_seconds"])
def test_a_snapshot_without_a_lease_window_is_refused_not_defaulted(
    db: Session, missing: str
) -> None:
    from vendor_cp.deployment.deploy_lease import LeasePlanRefused, lease_bounds

    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    row = db.query(DeploymentPlan).one()
    snapshot = dict(row.snapshot)
    binding = dict(snapshot["deploy_binding"])
    del binding[missing]
    snapshot["deploy_binding"] = binding
    row.snapshot = snapshot
    db.flush()
    plan = ProductionLeasePort(FakeOps(attempt, []).build()).plan_for(
        db, target_ref=TARGET, dispatch_id=DISPATCH, at=NOW
    )
    assert plan is not None
    with pytest.raises(LeasePlanRefused):
        lease_bounds(
            operation=plan.operation,
            dispatched_job=plan.dispatched_job,
            lease_ttl_seconds=plan.lease_ttl_seconds,
            lease_max_seconds=plan.lease_max_seconds,
        )


def test_the_resolve_route_refuses_a_full_consume_body(db: Session) -> None:
    """R3b N7: `/resolve` is the resolve route; a consume-shaped body is refused
    before any Control call (it used to be accepted and answered)."""
    attempt = _seed(db, attempt_id=UUID(DISPATCH))
    log: list[str] = []
    service, _ = _service(FakeOps(attempt, log), FakeLeaseStore(log))
    result = service.resolve(_call(), db, dict(CONSUME_BODY))
    assert (result.status, result.body) == (400, {"error": "bad_request"})
    assert log == []
