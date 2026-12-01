"""AB-11: the operator surface for descriptor-backed targets (fakes, no database)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from types import ModuleType, SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from vendor_cp.cli import commands
from vendor_cp.cli.exits import Refusal
from vendor_cp.cli.io import render
from vendor_cp.deployment import adapter, descriptor_plans, dispatch_issuer
from vendor_cp.deployment.adapter import PlanInputDerivationUnavailable
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)

PRIVATE = Ed25519PrivateKey.generate()
PRIVATE_HEX = PRIVATE.private_bytes(
    Encoding.Raw, PrivateFormat.Raw, NoEncryption()
).hex()


class _Db:
    def __init__(self) -> None:
        self.commits = 0

    def commit(self) -> None:
        self.commits += 1


def _target(*, backed: bool) -> Any:
    return SimpleNamespace(
        id=uuid4(), desired_spec={"deploy_unit": {"x": 1}} if backed else {}
    )


@pytest.fixture
def db(monkeypatch: pytest.MonkeyPatch) -> _Db:
    fake = _Db()

    @contextmanager
    def session() -> Any:
        yield fake

    monkeypatch.setattr(commands, "platform_db", session)
    return fake


def _propose_args(**over: Any) -> argparse.Namespace:
    values: dict[str, Any] = {
        "command_id": "c1",
        "target_id": str(uuid4()),
        "policy_code": "p",
        "policy_version": 1,
        "actor_ref": None,
        "operation": None,
        "descriptor_digest": None,
        "execution_plan_digest": None,
        "lease_ttl": None,
        "loopback_port": None,
    }
    values.update(over)
    return argparse.Namespace(**values)


def test_a_generic_target_still_refuses_a6_4(
    monkeypatch: pytest.MonkeyPatch, db: _Db
) -> None:
    monkeypatch.setattr(adapter, "read_target", lambda d, t: _target(backed=False))
    with pytest.raises(PlanInputDerivationUnavailable):
        commands.deployment_propose(_propose_args())


def test_descriptor_flags_on_a_generic_target_are_refused(
    monkeypatch: pytest.MonkeyPatch, db: _Db
) -> None:
    monkeypatch.setattr(adapter, "read_target", lambda d, t: _target(backed=False))
    with pytest.raises(Refusal) as caught:
        commands.deployment_propose(_propose_args(operation="deploy"))
    assert caught.value.code == "usage.invalid_argument"


def test_a_descriptor_target_without_digests_is_refused_before_control(
    monkeypatch: pytest.MonkeyPatch, db: _Db
) -> None:
    monkeypatch.setattr(adapter, "read_target", lambda d, t: _target(backed=True))
    with pytest.raises(Refusal) as caught:
        commands.deployment_propose(_propose_args(operation="deploy"))
    assert caught.value.code == "usage.missing_input"
    assert "--descriptor-digest" in caught.value.message


def _fake_approval(monkeypatch: pytest.MonkeyPatch, seen: dict[str, Any]) -> None:
    approval = ModuleType("vendor_cp.deployment.foundation_execution_approval")
    approval.SUBJECT_TYPE = "foundation_execution_plan.v1"  # type: ignore[attr-defined]
    approval.ProposeFoundationPlan = lambda **kw: SimpleNamespace(**kw)  # type: ignore[attr-defined]
    approval.foundation_approval_subject = lambda plan: "v1|subject"  # type: ignore[attr-defined]

    def propose(db: Any, request: Any) -> Any:
        seen["propose"] = request
        return SimpleNamespace(
            id=uuid4(), plan_digest="sha256:" + "ab" * 32, operation=request.operation
        )

    approval.propose_foundation_plan = propose  # type: ignore[attr-defined]

    def approve(db: Any, **kw: Any) -> Any:
        seen.setdefault("order", []).append("approve")
        return SimpleNamespace()

    def rollout(db: Any, **kw: Any) -> Any:
        seen.setdefault("order", []).append("rollout")
        seen["signature"] = kw["signer"].sign(b"statement-bytes")
        return SimpleNamespace(id=seen["rollout_id"], rollout_ref=kw["rollout_ref"])

    approval.approve_foundation_plan = approve  # type: ignore[attr-defined]
    approval.request_foundation_rollout = rollout  # type: ignore[attr-defined]

    def dispatch(db: Any, **kw: Any) -> Any:
        seen["dispatch_signature"] = kw["dispatch_signer"].sign_dispatch(b"d")
        statement = SimpleNamespace(dispatch_id="dispatch-1", attempt_no=1)
        return SimpleNamespace(dispatch_envelope=SimpleNamespace(statement=statement))

    approval.dispatch_foundation_attempt = dispatch  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "vendor_cp.deployment.foundation_execution_approval", approval
    )


def _fake_control(
    monkeypatch: pytest.MonkeyPatch, seen: dict[str, Any], *, backed: bool = True
) -> None:
    seen["rollout_id"] = uuid4()
    real = sys.modules["dotmac_deployment_control"]
    envelope = SimpleNamespace(canonical_bytes=b'{"signature":"s","statement":{}}')
    plan = SimpleNamespace(id=uuid4(), target_id=uuid4(), approval_decision_ref=None)
    ns = ModuleType("dotmac_deployment_control")
    ns.__dict__.update(real.__dict__)
    ns.get_plan = lambda d, p: plan
    ns.get_target = lambda d, t: _target(backed=backed)
    ns.get_rollout = lambda d, r: SimpleNamespace(authorization_envelope=envelope)
    ns.rollouts_for_target = lambda d, t: [
        SimpleNamespace(id=seen["rollout_id"], rollout_ref="r-1")
    ]
    ns.AuthorizationSignerIdentity = lambda *a: SimpleNamespace(a=a)
    ns.AuthorizationSignature = lambda *a: SimpleNamespace(a=a)
    ns.DispatchSignerIdentity = lambda *a: SimpleNamespace(a=a)
    ns.DispatchSignature = lambda *a: SimpleNamespace(a=a)
    monkeypatch.setitem(sys.modules, "dotmac_deployment_control", ns)


def _custody() -> dispatch_issuer.Custody:
    from vendor_cp.deployment.verification_identities import PinnedVerificationIdentity

    def identity(key: Ed25519PrivateKey, purpose: str, key_id: str) -> Any:
        from cryptography.hazmat.primitives.serialization import PublicFormat

        raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return PinnedVerificationIdentity(
            key_id, "ed25519", purpose, raw, dispatch_issuer._b64url(raw), "sha256:aa"
        )

    disp = Ed25519PrivateKey.generate()
    return dispatch_issuer.Custody(
        identity(PRIVATE, "deployment_authorization", "a"),
        identity(disp, "deployment_dispatch", "d"),
        PRIVATE.sign,
        disp.sign,
    )


def test_a_descriptor_proposal_carries_the_digests_and_inputs_to_control(
    monkeypatch: pytest.MonkeyPatch, db: _Db
) -> None:
    seen: dict[str, Any] = {}
    _fake_approval(monkeypatch, seen)
    monkeypatch.setattr(adapter, "read_target", lambda d, t: _target(backed=True))
    import dotmac_deployment_control.deploy_binding as binding

    class _Inputs:
        def __init__(self, **kw: Any) -> None:
            seen["inputs"] = kw

    monkeypatch.setattr(binding, "DeployPlanInputs", _Inputs)
    _fake_control(monkeypatch, seen)
    digest = "sha256:" + "cd" * 32
    result = commands.deployment_propose(
        _propose_args(
            operation="deploy",
            descriptor_digest=digest,
            execution_plan_digest=digest,
            lease_ttl=900,
            loopback_port=5000,
        )
    )
    assert seen["propose"].descriptor_digest == digest  # byte for byte
    assert seen["inputs"] == {"lease_ttl_seconds": 900, "loopback_port": 5000}
    assert result.references["plan_id"]
    assert db.commits == 1


def test_authorize_without_custody_signs_nothing_and_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, db: _Db, tmp_path: Any
) -> None:
    seen: dict[str, Any] = {}
    _fake_approval(monkeypatch, seen)
    _fake_control(monkeypatch, seen)
    monkeypatch.setattr(dispatch_issuer, "_CUSTODY", None)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        descriptor_plans.authorize_descriptor_plan(
            db,
            command_id="c",
            plan_id=uuid4(),
            approval_request_id=uuid4(),
            rollout_ref="r-1",
            authorization_expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    assert caught.value.code is TargetRefusal.CUSTODY_NOT_CONFIGURED
    assert "order" not in seen and db.commits == 0


def test_authorize_approves_then_rolls_out_and_writes_a_private_envelope(
    monkeypatch: pytest.MonkeyPatch, db: _Db, tmp_path: Any
) -> None:
    seen: dict[str, Any] = {}
    _fake_approval(monkeypatch, seen)
    _fake_control(monkeypatch, seen)
    monkeypatch.setattr(
        sys.modules["dotmac_deployment_control"],
        "AuthorizationEnvelopeDigestV1",
        SimpleNamespace(
            over_bytes=lambda raw: SimpleNamespace(canonical="sha256:" + "ee" * 32)
        ),
        raising=False,
    )
    outcome = descriptor_plans.authorize_descriptor_plan(
        db,
        command_id="c",
        plan_id=uuid4(),
        approval_request_id=uuid4(),
        rollout_ref="r-1",
        authorization_expires_at=datetime.now(UTC) + timedelta(hours=1),
        custody=_custody(),
    )
    assert seen["order"] == ["approve", "rollout"]
    directory = tmp_path / "out"
    directory.mkdir(mode=0o700)
    path = descriptor_plans.write_envelope(
        directory / "env.json", outcome.envelope_bytes
    )
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    with pytest.raises(FoundationBindingsUnavailable):  # create-only
        descriptor_plans.write_envelope(path, b"x")
    # unpadded base64url signature, proven against the public identity
    assert "=" not in seen["signature"].a[3]
    rendered = render(
        commands.Result(
            command="deployment authorize",
            references={"envelope_digest": outcome.envelope_digest},
        ),
        "json",
    )
    assert PRIVATE_HEX not in rendered


def test_an_authorization_past_the_role_window_is_refused_before_signing(
    monkeypatch: pytest.MonkeyPatch, db: _Db
) -> None:
    seen: dict[str, Any] = {}
    _fake_approval(monkeypatch, seen)
    _fake_control(monkeypatch, seen)
    with pytest.raises(FoundationBindingsUnavailable):
        descriptor_plans.authorize_descriptor_plan(
            db,
            command_id="c",
            plan_id=uuid4(),
            approval_request_id=uuid4(),
            rollout_ref="r-1",
            authorization_expires_at=datetime.now(UTC) + timedelta(hours=5),
            custody=_custody(),
        )
    assert "order" not in seen


def test_the_cli_refuses_authorize_without_custody_flags(
    monkeypatch: pytest.MonkeyPatch, db: _Db, tmp_path: Any
) -> None:
    seen: dict[str, Any] = {}
    _fake_control(monkeypatch, seen)
    monkeypatch.setattr(
        adapter,
        "read_plan",
        lambda d, p: SimpleNamespace(target_id=uuid4()),
    )
    monkeypatch.setattr(adapter, "read_target", lambda d, t: _target(backed=True))
    args = argparse.Namespace(
        command_id="c",
        plan_id=str(uuid4()),
        approval_request_id=str(uuid4()),
        rollout_ref="r-1",
        reason=None,
        actor_ref=None,
        expect_plan_digest=None,
        expect_plan_version=None,
        expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        custody=None,
        custody_config=None,
        envelope_out=str(tmp_path / "e.json"),
    )
    with pytest.raises(Refusal) as caught:
        commands.deployment_authorize(args)
    assert "custody_not_configured" in caught.value.message
    assert not (tmp_path / "e.json").exists()


def test_dispatch_needs_exactly_one_rollout_and_signs_once(
    monkeypatch: pytest.MonkeyPatch, db: _Db
) -> None:
    seen: dict[str, Any] = {}
    _fake_approval(monkeypatch, seen)
    _fake_control(monkeypatch, seen)
    attempt = descriptor_plans.dispatch_descriptor_rollout(
        db, command_id="c", target_id=uuid4(), rollout_ref="r-1", custody=_custody()
    )
    assert attempt.dispatch_id == "dispatch-1"
    assert "=" not in seen["dispatch_signature"].a[4]
    with pytest.raises(FoundationBindingsUnavailable):
        descriptor_plans.dispatch_descriptor_rollout(
            db,
            command_id="c",
            target_id=uuid4(),
            rollout_ref="other",
            custody=_custody(),
        )


def test_a_non_descriptor_target_is_refused_by_every_new_function(
    monkeypatch: pytest.MonkeyPatch, db: _Db
) -> None:
    seen: dict[str, Any] = {}
    _fake_approval(monkeypatch, seen)
    _fake_control(monkeypatch, seen, backed=False)
    with pytest.raises(FoundationBindingsUnavailable):
        descriptor_plans.dispatch_descriptor_rollout(
            db, command_id="c", target_id=uuid4(), rollout_ref="r-1", custody=_custody()
        )
    with pytest.raises(FoundationBindingsUnavailable):
        descriptor_plans.authorize_descriptor_plan(
            db,
            command_id="c",
            plan_id=uuid4(),
            approval_request_id=uuid4(),
            rollout_ref="r-1",
            authorization_expires_at=datetime.now(UTC) + timedelta(hours=1),
            custody=_custody(),
        )
    assert json.dumps(seen, default=str).find(PRIVATE_HEX) == -1
