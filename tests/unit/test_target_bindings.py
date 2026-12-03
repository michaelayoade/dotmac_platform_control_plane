"""The target-side bindings over the one target API (P-CP1 AB12-T).

Foundation is not a CP dependency, so its types are stubbed at the import
boundary, exactly as `test_foundation_bindings` does; the CP half (the signed
answers, the verification of the dispatch envelope, the closed contexts, the
signed clock, the refusals) is real production code. The wire contract with the
server half is the one `target_providers` documents.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dotmac_deployment_control import target_api as c

from vendor_cp.deployment import foundation_bindings as fb
from vendor_cp.deployment import target_providers as tp
from vendor_cp.deployment.target_api.client import (
    AlreadyConsumedError,
    ConsumptionClientError,
    ControlRefusedError,
)
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)
from vendor_cp.deployment.verification_identities import PinnedVerificationIdentity

TARGET = "dotmac-erp-v2/production/host-a"
DISPATCH = "dispatch-0001"
ATTEMPT = "11111111-1111-4111-8111-111111111111"
NOW = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
ENROLMENT = "22222222-2222-4222-8222-222222222222"
INSTALLED_FP = "sha256:" + "i" * 8
UID = os.getuid()

_STATIC = {
    "HOST_ADMISSION_MATERIALS": "/nonexistent/admission.json",
    "EXECUTION_CONTEXT_MATERIALS": "/nonexistent/host-facts.json",
    "AUTHORIZATION_VERIFICATION_IDENTITY": "/nonexistent/authorization.json",
    "DISPATCH_VERIFICATION_IDENTITY": "/nonexistent/dispatch.json",
    "RELEASE_EVIDENCE_VERIFICATION_IDENTITY": "/nonexistent/evidence.json",
    "RELEASE_EVIDENCE_REPOSITORY": "example-org/example-repo",
}


# ── Foundation stubs ────────────────────────────────────────────────────────


@dataclasses.dataclass(frozen=True)
class _Facts:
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
    controller_ssh_fingerprint: str
    host_id: str
    host_incarnation: str
    host_enrolment_ref: str


@dataclasses.dataclass(frozen=True)
class _Pair:
    expected_observation_id: str
    verification_context_digest: str


@dataclasses.dataclass(frozen=True)
class _Trace:
    host_observation_id: str
    pair_verification_result: _Pair
    installed_signer_fingerprint: str
    installed_trust_root_version: str
    opaque_finalization: object = None


@dataclasses.dataclass(frozen=True)
class _Request:
    authorization_material_json: bytes
    dispatch_material_json: bytes
    host_source_trace: _Trace
    expected_execution_plan_digest: str
    control_consumption_ref: str


class _Envelope:
    @classmethod
    def from_mapping(cls, value: object) -> dict[str, object]:
        assert isinstance(value, dict)
        return {"parsed": value}


def _foundation(seen: list[dict[str, Any]] | None = None) -> tp.FoundationHostBindings:
    def admit(**kwargs: Any) -> tuple[object, object]:
        if seen is not None:
            seen.append(kwargs)
        pair = _Pair(
            kwargs["expected_observation_id"], kwargs["verification_context_digest"]
        )
        trace = _Trace(kwargs["expected_observation_id"], pair, INSTALLED_FP, ENROLMENT)
        return object(), trace

    return tp.FoundationHostBindings(
        admit_host_source=admit,
        trust_policy_from_context=lambda resolved: ("policy", resolved.dispatch_id),
        verifier=object(),
        trace_type=_Trace,
        pair_result_type=_Pair,
        consumption_request_type=_Request,
        execution_context_type=_Facts,
    )


@pytest.fixture(autouse=True)
def _foundation_module(monkeypatch: pytest.MonkeyPatch) -> None:
    package = ModuleType("dotmac_deployment_foundation")
    package.AttestationEnvelopeV2 = _Envelope  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "dotmac_deployment_foundation", package)


# ── documents ───────────────────────────────────────────────────────────────


def _root(version: str, fingerprint: str) -> dict[str, Any]:
    return {
        "public_key_fingerprint": fingerprint,
        "public_key_base64": "a2V5",
        "purpose": "p",
        "custody_domain": "d",
        "issuer": "i",
        "key_id": "k",
        "algorithm": "ed25519",
        "root_version": version,
        "not_before": "2026-11-01T00:00:00Z",
        "not_after": "2027-11-01T00:00:00Z",
        "revoked": False,
    }


def _context(**override: Any) -> dict[str, Any]:
    context: dict[str, Any] = {
        "host_id": "host-a",
        "context_digest": "sha256:" + "c" * 64,
        "expected_foundation_package": "dotmac-deployment-foundation==0.4.0a1",
        "candidate_root": _root("cand-v1", "sha256:cccccccc"),
        "installed_root": _root(ENROLMENT, INSTALLED_FP),
        "candidate_audience": "aud-c",
        "installed_audience": "aud-i",
        "product_code": "dotmac-erp-v2",
        "environment": "production",
        "target_id": "7",
        "target_ref": TARGET,
        "operation": "deploy",
        "release_ref": "release-1",
        "rollout_ref": "rollout-1",
        "plan_id": "plan-1",
        "approval_decision_ref": "decision-1",
        "control_plan_digest": "sha256:" + "d" * 64,
        "execution_sequence": 1,
        "attempt_no": 1,
    }
    context.update(override)
    return context


def _answer(**override: Any) -> dict[str, Any]:
    return {
        "dispatch_id": ATTEMPT,
        "resolution_id": "res-1",
        "store_now": "2026-12-01T10:00:00Z",
        "context": _context(**override),
    }


def _write(path: Path, document: object, mode: int = 0o600) -> str:
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(mode)
    return str(path)


class FakeClient:
    """Stands in for `ControlConsumptionClient`; every answer is canned."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.resolve_answers: list[Any] = [_answer()]
        self.consume_error: Exception | None = None
        self.materials_document: Mapping[str, Any] = {}
        self.signed = NOW
        self.time_error: Exception | None = None
        self.committed: Any = {"marker": 1}
        self.consume_answer: Mapping[str, Any] = {"committed": {"ok": True}}

    def resolve(self, request: Mapping[str, object]) -> Mapping[str, Any]:
        self.calls.append(("resolve", dict(request)))
        answer = (
            self.resolve_answers[0]
            if len(self.resolve_answers) == 1
            else (self.resolve_answers.pop(0))
        )
        if isinstance(answer, Exception):
            raise answer
        return answer

    def consume(self, request: Mapping[str, object]) -> Mapping[str, Any]:
        self.calls.append(("consume", dict(request)))
        if self.consume_error:
            raise self.consume_error
        return self.consume_answer

    def materials(self) -> Mapping[str, Any]:
        self.calls.append(("materials", None))
        return self.materials_document

    def lookup_committed(self, dispatch_id: str) -> Any:
        self.calls.append(("committed", dispatch_id))
        return self.committed

    def probe_signed_time(self, dispatch_id: str) -> datetime:
        self.calls.append(("time", dispatch_id))
        if self.time_error:
            raise self.time_error
        return self.signed


class Rig:
    """A runtime over static documents in a temp directory and a fake client."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp = tmp_path
        self.client = FakeClient()
        self.seen: list[dict[str, Any]] = []
        self.dispatch_key = Ed25519PrivateKey.generate()
        raw = self.dispatch_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self.dispatch_identity = PinnedVerificationIdentity(
            key_id="dispatch-key",
            algorithm="ed25519",
            purpose="dispatch",
            public_key=raw,
            public_key_b64url=c.b64u_encode(raw),
            public_key_fingerprint="sha256:" + "f" * 16,
        )
        self.facts_doc = {
            "host_id": "host-a",
            "host_incarnation": INSTALLED_FP,
            "host_enrolment_ref": ENROLMENT,
            "controller_ssh_fingerprint": "SHA256:ctl",
        }
        self.admission_doc = {
            "attempt_id": ATTEMPT,
            "presentation": {"statement": {"x": 1}, "signature": "sig"},
            "candidate": {"c": 1},
            "installed": {"i": 1},
        }
        self.config_doc = (
            f'cp_url = "https://cp.example.test"\ntarget_ref = "{TARGET}"\n'
            f'cp_spki_sha256 = ["{"ab" * 32}"]\n'
            'credential_id = "cred-1"\n'
            'cp_response_public_keys_b64url = ["'
            + c.b64u_encode(bytes(range(32)))
            + '"]\n'
            'argv = ["never", "read"]\n'
        )
        self.env: dict[str, str] = {}
        self.refresh(monkeypatch)

    def refresh(self, monkeypatch: pytest.MonkeyPatch | None = None) -> None:
        t = self.tmp
        config = t / "agent.toml"
        config.write_text(self.config_doc, encoding="utf-8")
        config.chmod(0o600)
        self.env = {
            **_STATIC,
            "HOST_ADMISSION_MATERIALS": _write(
                t / "admission.json", self.admission_doc
            ),
            "EXECUTION_CONTEXT_MATERIALS": _write(t / "facts.json", self.facts_doc),
            "DOTMAC_DEPLOY_AGENT_CONFIG": str(config),
            "DOTMAC_DEPLOY_DISPATCH_ID": DISPATCH,
            "DOTMAC_DEPLOY_TARGET_REF": TARGET,
            "DOTMAC_DEPLOY_LEASE_ID": "lease-1",
            "DOTMAC_DEPLOY_PARAMS_ENV": str(t / "params.env"),
        }

    def runtime(self, **kwargs: Any) -> tp.TargetRuntime:
        return tp.TargetRuntime(
            self.env,
            foundation=lambda: _foundation(self.seen),
            owner_uid=UID,
            client_factory=lambda _config, _env: self.client,
            local_now=lambda: NOW,
            identities=kwargs.pop("identities", None)
            or type("I", (), {"dispatch": self.dispatch_identity})(),
            # The signature, binding and plan checks are what these tests drive;
            # the `/2` shape check is Control a19's and is replayed below.
            materials_check=kwargs.pop("materials_check", c.check_materials_shape),
            **kwargs,
        )


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(tmp_path, monkeypatch)


def _admit(runtime: tp.TargetRuntime) -> tuple[object, _Trace]:
    return tp.TargetHostSourceProvider(runtime).admit_host_source()  # type: ignore[return-value]


def _request(trace: _Trace, *, ref: str | None = None) -> _Request:
    return _Request(
        authorization_material_json=b'{"a":1}',
        dispatch_material_json=b'{"d":1}',
        host_source_trace=trace,
        expected_execution_plan_digest="sha256:" + "e" * 64,
        control_consumption_ref=ref or f"control-dispatch:{ATTEMPT}",
    )


# ── bindings(): static only, lazy, no database ──────────────────────────────


def _patch_static(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        fb, "release_evidence_trust", lambda env, owner_uid=0: ("policy", "verifier")
    )
    monkeypatch.setattr(fb, "load_control_identities", lambda env, owner_uid=0: "ids")
    package = ModuleType("dotmac_deployment_foundation")
    submodule = ModuleType("dotmac_deployment_foundation.execution_bindings")
    recorded: dict[str, Any] = {}

    class _Bindings:
        def __init__(self, **kwargs: Any) -> None:
            recorded.update(kwargs)

    submodule.ExecutionBindings = _Bindings  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "dotmac_deployment_foundation", package)
    monkeypatch.setitem(
        sys.modules, "dotmac_deployment_foundation.execution_bindings", submodule
    )
    monkeypatch.setattr(
        tp, "_default_client", lambda *_a: pytest.fail("the client is composed lazily")
    )
    monkeypatch.setattr(sys.modules[__name__], "_RECORDED", recorded, raising=False)


def test_bindings_composes_from_static_names_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No documents, no network, no dispatch: the prestate path works."""
    _patch_static(monkeypatch)
    result = fb.bindings(environ=_STATIC)
    assert result is not None
    recorded = sys.modules[__name__]._RECORDED  # type: ignore[attr-defined]
    assert recorded["provider"] == fb.ENTRY_POINT_NAME
    assert isinstance(
        recorded["deployment_admission_provider"], tp.TargetHostSourceProvider
    )
    assert isinstance(recorded["authorization_v3_provider"], tp.TargetAuthorityProvider)
    assert callable(recorded["build_effects"])
    assert recorded["evidence_policy"] == "policy"
    assert recorded["evidence_verifier"] == "verifier"


@pytest.mark.parametrize(
    "name",
    [
        "DATABASE_URL",
        "PLATFORM_DATABASE_URL",
        "DISPATCH_CONSUMPTION_DATABASE_URL",
        "LANE3_LEASE_DATABASE_URL",
        "PGHOST",
        "PGPASSWORD",
    ],
)
def test_a_target_naming_a_database_refuses_first_and_never_echoes_it(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _patch_static(monkeypatch)
    secret = "postgresql://user:hunter2@db.example.test/cp"
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        fb.bindings(environ={**_STATIC, name: secret})
    assert caught.value.code is TargetRefusal.DATABASE_ENV_PRESENT
    assert name in str(caught.value)
    assert "hunter2" not in str(caught.value) and "db.example.test" not in str(
        caught.value
    )
    # first: even with every static name missing, the database refusal wins
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        fb.bindings(environ={name: secret})
    assert caught.value.code is TargetRefusal.DATABASE_ENV_PRESENT


def test_a_missing_static_name_is_listed_by_name_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_static(monkeypatch)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        fb.bindings(environ={})
    message = str(caught.value)
    for name in _STATIC:
        assert name in message
    assert "DATABASE" not in message and "AGENT_CONFIG" not in message


def test_the_static_identity_proofs_run_before_anything_else(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_static(monkeypatch)
    order: list[str] = []
    monkeypatch.setattr(
        fb,
        "release_evidence_trust",
        lambda env, owner_uid=0: order.append("evidence") or (1, 2),
    )
    monkeypatch.setattr(
        fb, "load_control_identities", lambda env, owner_uid=0: order.append("ids")
    )
    fb.bindings(environ=_STATIC)
    assert order == ["evidence", "ids"]

    def refuse(env: Any, owner_uid: int = 0) -> Any:
        raise FoundationBindingsUnavailable("evidence", code=TargetRefusal.UNSPECIFIED)

    monkeypatch.setattr(fb, "release_evidence_trust", refuse)
    with pytest.raises(FoundationBindingsUnavailable):
        fb.bindings(environ=_STATIC)


# ── the agent config ────────────────────────────────────────────────────────


def test_the_agent_config_yields_only_the_named_facts(rig: Rig) -> None:
    config = tp.load_agent_config(rig.env["DOTMAC_DEPLOY_AGENT_CONFIG"], owner_uid=UID)
    assert config.cp_url == "https://cp.example.test"
    assert config.target_ref == TARGET
    assert config.credential_id == "cred-1"
    assert len(config.response_keys_b64u) == 1
    assert config.ca_file is None
    assert config.spki_pins == ("ab" * 32,)
    assert not hasattr(config, "argv")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.replace("cp_url", "cp_urx"),
        lambda d: d.replace("credential_id", "cred"),
        lambda d: d.replace("cp_response_public_keys_b64url", "keys"),
        lambda d: d + 'cp_ca_file = ""\n',
        lambda d: d.replace("cp_spki_sha256", "cp_spki"),
        lambda d: d.replace('"' + "ab" * 32 + '"', '"AB"'),
        lambda d: d.replace('["' + "ab" * 32 + '"]', "[]"),
        lambda d: d.replace('["', '["x", "y", "z", "').replace('"x"', '"x"'),
    ],
)
def test_a_malformed_agent_config_refuses_typed(
    rig: Rig, mutate: Callable[[str], str]
) -> None:
    rig.config_doc = mutate(rig.config_doc)
    rig.refresh()
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.load_agent_config(rig.env["DOTMAC_DEPLOY_AGENT_CONFIG"], owner_uid=UID)
    assert caught.value.code is TargetRefusal.TARGET_API_CONFIG_INVALID


def test_an_agent_config_the_agent_could_rewrite_is_refused(rig: Rig) -> None:
    path = rig.env["DOTMAC_DEPLOY_AGENT_CONFIG"]
    os.chmod(path, 0o664)
    with pytest.raises(FoundationBindingsUnavailable):
        tp.load_agent_config(path, owner_uid=UID)
    os.chmod(path, 0o600)
    with pytest.raises(FoundationBindingsUnavailable):
        tp.load_agent_config(path, owner_uid=UID + 1)
    link = Path(path).parent / "link.toml"
    link.symlink_to(path)
    with pytest.raises(FoundationBindingsUnavailable):
        tp.load_agent_config(str(link), owner_uid=UID)


def test_the_config_target_must_be_the_dispatch_target(rig: Rig) -> None:
    rig.env["DOTMAC_DEPLOY_TARGET_REF"] = "dotmac-erp-v2/production/host-b"
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        rig.runtime().config  # noqa: B018
    assert caught.value.code is TargetRefusal.TARGET_API_CONFIG_INVALID


# ── the resolved context is a closed contract ───────────────────────────────


@pytest.mark.parametrize(
    "answer",
    [
        {**_answer(), "context": {**_context(), "surprise": "x"}},
        {
            **_answer(),
            "context": {k: v for k, v in _context().items() if k != "host_id"},
        },
        _answer(execution_sequence=0),
        _answer(attempt_no=True),
        _answer(plan_id=""),
        _answer(candidate_root={**_root("v", "f"), "revoked": "no"}),
        _answer(installed_root={**_root("v", "f"), "not_before": "yesterday"}),
        _answer(
            installed_root={k: v for k, v in _root("v", "f").items() if k != "issuer"}
        ),
        {**_answer(), "context": "text"},
        {k: v for k, v in _answer().items() if k != "resolution_id"},
    ],
)
def test_a_resolve_answer_off_the_contract_is_refused(answer: dict[str, Any]) -> None:
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.ResolvedContext.parse(answer)
    assert caught.value.code is TargetRefusal.CONTROL_CONTEXT_REJECTED


def test_a_wellformed_context_carries_the_fields_foundation_reads() -> None:
    resolved = tp.ResolvedContext.parse(_answer())
    assert resolved.installed_root.not_before.tzinfo is not None
    assert resolved.control_facts()["execution_sequence"] == 1
    assert set(resolved.control_facts()) == set(tp.CONTROL_FACT_NAMES)


# ── admission, observation and the host binding ─────────────────────────────


def test_admission_resolves_over_the_api_and_binds_the_continuation(rig: Rig) -> None:
    runtime = rig.runtime()
    _, trace = _admit(runtime)
    assert rig.client.calls[0] == (
        "resolve",
        {"dispatch_id": ATTEMPT, "presentation": rig.admission_doc["presentation"]},
    )
    kwargs = rig.seen[0]
    assert kwargs["expected_host_identity"] == "host-a"
    assert kwargs["expected_observation_id"] == ATTEMPT
    assert kwargs["expected_package"] == "dotmac-deployment-foundation==0.4.0a1"
    assert kwargs["candidate"] == {"parsed": rig.admission_doc["candidate"]}
    assert kwargs["now"] == NOW
    assert isinstance(trace.opaque_finalization, tp._Continuation)
    assert trace.opaque_finalization.trace is trace


def test_observe_joins_control_facts_with_the_static_host_facts(rig: Rig) -> None:
    facts = tp.TargetAuthorityProvider(rig.runtime()).observe()
    assert isinstance(facts, _Facts)
    assert facts.plan_id == "plan-1" and facts.execution_sequence == 1
    assert facts.controller_ssh_fingerprint == "SHA256:ctl"
    assert facts.host_incarnation == INSTALLED_FP


@pytest.mark.parametrize(
    "mutation",
    [
        {"host_id": "host-b"},
        {"host_incarnation": "sha256:zzzzzzzz"},
        {"host_enrolment_ref": "33333333-3333-4333-8333-333333333333"},
    ],
)
def test_host_facts_that_disagree_with_the_resolved_binding_refuse(
    rig: Rig, mutation: dict[str, str]
) -> None:
    rig.facts_doc.update(mutation)
    rig.refresh()
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.TargetAuthorityProvider(rig.runtime()).observe()
    assert caught.value.code is TargetRefusal.CONTROL_CONTEXT_REJECTED


def test_the_host_facts_file_is_closed(rig: Rig) -> None:
    for bad in ({**rig.facts_doc, "plan_id": "x"}, {"host_id": "h"}):
        rig.facts_doc = bad
        rig.refresh()
        with pytest.raises(FoundationBindingsUnavailable):
            tp.TargetAuthorityProvider(rig.runtime()).observe()


def test_the_admission_document_is_closed_and_never_echoed(rig: Rig) -> None:
    for bad in (
        {**rig.admission_doc, "extra": 1},
        {**rig.admission_doc, "attempt_id": "not-a-uuid"},
        {**rig.admission_doc, "presentation": "text"},
    ):
        rig.admission_doc = bad
        rig.refresh()
        with pytest.raises(FoundationBindingsUnavailable) as caught:
            tp.load_admission_document(rig.env["HOST_ADMISSION_MATERIALS"])
        assert "not-a-uuid" not in str(caught.value)
        assert str(rig.tmp) not in str(caught.value)


def test_a_resolve_for_another_dispatch_or_target_is_refused(rig: Rig) -> None:
    for answer in (
        {**_answer(), "dispatch_id": "other"},
        _answer(target_ref="dotmac-erp-v2/production/host-b"),
    ):
        rig.client.resolve_answers = [answer]
        with pytest.raises(FoundationBindingsUnavailable) as caught:
            _admit(rig.runtime())
        assert caught.value.code is TargetRefusal.CONTROL_CONTEXT_REJECTED


def test_a_refused_or_unreachable_resolve_is_typed_and_value_free(rig: Rig) -> None:
    rig.client.resolve_answers = [ControlRefusedError(403, "dispatch_not_for_target")]
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _admit(rig.runtime())
    assert caught.value.code is TargetRefusal.TARGET_API_REFUSED
    rig.client.resolve_answers = [
        ConsumptionClientError("cp_unreachable", retryable=True)
    ]
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _admit(rig.runtime())
    assert caught.value.code is TargetRefusal.TARGET_API_UNREACHABLE


# ── consume ─────────────────────────────────────────────────────────────────


def test_consume_sends_the_exact_materials_and_the_hosts_own_documents(
    rig: Rig,
) -> None:
    runtime = rig.runtime()
    _, trace = _admit(runtime)
    authority = tp.TargetAuthorityProvider(runtime)
    assert authority.consume_dispatch(request=_request(trace)) is None
    verb, body = rig.client.calls[-1]
    assert verb == "consume"
    assert set(body) == {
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
    assert body["dispatch_id"] == ATTEMPT and body["resolution_id"] == "res-1"
    assert body["lease_id"] == "lease-1"
    assert body["authorization_material_json"] == '{"a":1}'
    assert set(body["expected_context"]) == set(tp.CONTROL_FACT_NAMES)
    assert body["presented"] == {
        "presentation": rig.admission_doc["presentation"],
        "candidate": {"c": 1},
        "installed": {"i": 1},
    }
    # the target claims nothing about its own verification
    assert "pair" not in body and "verified" not in json.dumps(body)


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (AlreadyConsumedError({"m": 1}), TargetRefusal.DISPATCH_ALREADY_CONSUMED),
        (
            ControlRefusedError(409, "no_covering_lease"),
            TargetRefusal.TARGET_API_REFUSED,
        ),
        (
            ConsumptionClientError("cp_unreachable", retryable=True),
            TargetRefusal.TARGET_API_UNREACHABLE,
        ),
    ],
)
def test_every_consume_refusal_is_typed_and_this_run_does_not_proceed(
    rig: Rig, error: Exception, code: TargetRefusal
) -> None:
    runtime = rig.runtime()
    _, trace = _admit(runtime)
    rig.client.consume_error = error
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.TargetAuthorityProvider(runtime).consume_dispatch(request=_request(trace))
    assert caught.value.code is code


def test_consume_refuses_when_control_facts_moved_since_admission(rig: Rig) -> None:
    runtime = rig.runtime()
    _, trace = _admit(runtime)
    rig.client.resolve_answers = [_answer(execution_sequence=2)]
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.TargetAuthorityProvider(runtime).consume_dispatch(request=_request(trace))
    assert caught.value.code is TargetRefusal.CONTROL_CONTEXT_REJECTED
    assert all(call[0] != "consume" for call in rig.client.calls)


def test_consume_refuses_a_foreign_continuation_and_a_changed_coordinate(
    rig: Rig,
) -> None:
    runtime = rig.runtime()
    _, trace = _admit(runtime)
    authority = tp.TargetAuthorityProvider(runtime)
    other = rig.runtime()
    _, other_trace = _admit(other)
    for request in (
        _request(other_trace),  # a continuation another runtime owns
        _request(trace, ref="control-dispatch:other"),
        _request(dataclasses.replace(trace, opaque_finalization=None)),
        dataclasses.replace(_request(trace), host_source_trace=object()),  # type: ignore[arg-type]
    ):
        with pytest.raises(FoundationBindingsUnavailable):
            authority.consume_dispatch(request=request)
    with pytest.raises(FoundationBindingsUnavailable):
        authority.consume_dispatch(request=object())  # type: ignore[arg-type]
    assert all(call[0] != "consume" for call in rig.client.calls)


def test_consume_needs_the_lease_the_agent_handed_over(rig: Rig) -> None:
    runtime = rig.runtime()
    _, trace = _admit(runtime)
    del runtime.env["DOTMAC_DEPLOY_LEASE_ID"]
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.TargetAuthorityProvider(runtime).consume_dispatch(request=_request(trace))
    assert caught.value.code is TargetRefusal.DEPLOY_ENV_MISSING
    assert "DOTMAC_DEPLOY_LEASE_ID" in str(caught.value)


def test_lookup_committed_reads_the_marker_and_never_consumes(rig: Rig) -> None:
    authority = tp.TargetAuthorityProvider(rig.runtime())
    assert authority.lookup_committed(
        control_consumption_ref=f"control-dispatch:{ATTEMPT}"
    )
    assert rig.client.calls == [("committed", ATTEMPT)]
    with pytest.raises(FoundationBindingsUnavailable):
        authority.lookup_committed(control_consumption_ref="something-else")


# ── the clock ───────────────────────────────────────────────────────────────


def _clock(rig: Rig, **kwargs: Any) -> tuple[tp.SignedClock, list[float]]:
    ticks = [100.0]
    clock = tp.SignedClock(
        rig.client,
        probe_dispatch_id=lambda: DISPATCH,
        local_now=lambda: NOW + timedelta(seconds=ticks[0] - 100),
        monotonic=lambda: ticks[0],
        **kwargs,
    )
    return clock, ticks


def test_the_clock_is_signed_cp_time_advanced_by_the_monotonic_clock(rig: Rig) -> None:
    clock, ticks = _clock(rig)
    assert clock.now() == NOW
    ticks[0] += 3
    assert clock.now() == NOW + timedelta(seconds=3)
    assert [c_[0] for c_ in rig.client.calls] == ["time"]
    ticks[0] += 10  # older than five seconds: a fresh signed reading
    rig.client.signed = NOW + timedelta(seconds=13)
    assert clock.now() == NOW + timedelta(seconds=13)
    assert [c_[0] for c_ in rig.client.calls] == ["time", "time"]


def test_a_host_clock_off_by_more_than_the_limit_is_refused(rig: Rig) -> None:
    rig.client.signed = NOW + timedelta(seconds=30)
    clock, _ = _clock(rig, limit=timedelta(seconds=5))
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        clock.now()
    assert caught.value.code is TargetRefusal.CLOCK_SKEW_EXCEEDED


def test_the_clock_never_falls_back_to_the_local_clock(rig: Rig) -> None:
    rig.client.time_error = ConsumptionClientError("cp_unreachable", retryable=True)
    clock, _ = _clock(rig)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        clock.now()
    assert caught.value.code is TargetRefusal.CLOCK_UNAVAILABLE


def test_the_runtime_clock_uses_the_configured_skew_limit(rig: Rig) -> None:
    rig.env["DISPATCH_CLOCK_SKEW_LIMIT_SECONDS"] = "2"
    rig.client.signed = NOW + timedelta(seconds=3)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        rig.runtime().clock.now()
    assert caught.value.code is TargetRefusal.CLOCK_SKEW_EXCEEDED
    rig.env["DISPATCH_CLOCK_SKEW_LIMIT_SECONDS"] = "900"
    with pytest.raises(FoundationBindingsUnavailable):
        rig.runtime().clock  # noqa: B018


def test_the_attester_installs_control_security_on_the_signed_clock(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    installed: dict[str, Any] = {}
    import vendor_cp.deployment.control_security as cs

    monkeypatch.setattr(
        cs, "install_control_verification", lambda env, **kw: installed.update(kw)
    )
    runtime = rig.runtime()
    runtime.ensure_control_security()
    runtime.ensure_control_security()
    assert installed["clock"] == runtime.clock.now
    assert installed["owner_uid"] == UID


# ── the dispatch materials the bindings fetch and verify themselves ─────────


def _snapshot(digest: str, image: str = "registry.example.test/erp") -> dict[str, Any]:
    return {
        "target_ref": TARGET,
        "product_code": "dotmac-erp-v2",
        "environment": "production",
        "deploy_binding": {
            "primary_service": "app",
            "images": [
                {
                    "service": "app",
                    "planned_repository": image,
                    "planned_digest": "sha256:" + "a" * 64,
                    "source": "transfer",
                }
            ],
            "roles": [],
            "params_env_digest": digest,
        },
    }


def _materials(rig: Rig, *, params_text: str | None = None) -> dict[str, Any]:
    image = "registry.example.test/erp@sha256:" + "a" * 64
    text = params_text if params_text is not None else f"APP_IMAGE={image}\n"
    path = rig.tmp / "params.env"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    snapshot = _snapshot("sha256:" + hashlib.sha256(text.encode()).hexdigest())
    plan_digest = c.plan_snapshot_digest(snapshot)
    statement = {
        "dispatch_id": DISPATCH,
        "target_ref": TARGET,
        "product_code": "dotmac-erp-v2",
        "environment": "production",
        "plan_digest": plan_digest,
        "key_id": rig.dispatch_identity.key_id,
        "algorithm": "ed25519",
        "public_key_fingerprint": rig.dispatch_identity.public_key_fingerprint,
    }
    signature = c.b64u_encode(rig.dispatch_key.sign(tp._canonical(statement)))
    rig.env["DOTMAC_DEPLOY_PLAN_DIGEST"] = plan_digest
    return {
        "schema": c.MATERIALS_SCHEMA,
        "pending": True,
        "store_now": "2026-12-01T10:00:00Z",
        "target_ref": TARGET,
        "dispatch_id": DISPATCH,
        "params": [],
        "app_image": image,
        "dispatch_envelope": {"statement": statement, "signature": signature},
        "plan_snapshot": snapshot,
    }


def _verified(rig: Rig, document: Mapping[str, Any]) -> Mapping[str, Any]:
    rig.client.materials_document = document
    return tp.verified_dispatch_materials(rig.runtime())


def test_materials_signed_by_the_pinned_identity_are_believed(rig: Rig) -> None:
    document = _materials(rig)
    assert _verified(rig, document) is document


def _resign(rig: Rig, document: dict[str, Any], **statement: Any) -> dict[str, Any]:
    new = {**document["dispatch_envelope"]["statement"], **statement}
    document["dispatch_envelope"] = {
        "statement": new,
        "signature": c.b64u_encode(rig.dispatch_key.sign(tp._canonical(new))),
    }
    return document


@pytest.mark.parametrize(
    "tamper",
    [
        lambda rig, d: d["dispatch_envelope"].update(
            signature=c.b64u_encode(bytes(64))
        ),
        lambda rig, d: d["dispatch_envelope"]["statement"].update(key_id="other"),
        lambda rig, d: d["dispatch_envelope"]["statement"].update(
            public_key_fingerprint="sha256:" + "0" * 16
        ),
        lambda rig, d: d["dispatch_envelope"].update(extra="x"),
        lambda rig, d: d["dispatch_envelope"].update(signature="short"),
        lambda rig, d: d.update(params="not a list"),
        lambda rig, d: d.update(pending=False),
        lambda rig, d: d.update(dispatch_id="dispatch-0002"),
        lambda rig, d: d.update(surprise="x"),
        lambda rig, d: d["plan_snapshot"].update(environment="staging"),
    ],
)
def test_forged_or_malformed_materials_are_refused(
    rig: Rig, tamper: Callable[[Rig, dict[str, Any]], None]
) -> None:
    document = _materials(rig)
    tamper(rig, document)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _verified(rig, document)
    assert caught.value.code in {
        TargetRefusal.MATERIALS_REFUSED,
        TargetRefusal.DISPATCH_NOT_PENDING,
    }


def test_a_signed_pending_dispatch_for_another_run_is_refused(rig: Rig) -> None:
    document = _materials(rig)
    rig.env["DOTMAC_DEPLOY_DISPATCH_ID"] = "dispatch-0099"
    with pytest.raises(FoundationBindingsUnavailable):
        _verified(rig, document)
    rig.env["DOTMAC_DEPLOY_DISPATCH_ID"] = DISPATCH
    rig.env["DOTMAC_DEPLOY_PLAN_DIGEST"] = "sha256:" + "9" * 64
    with pytest.raises(FoundationBindingsUnavailable):
        _verified(rig, document)


def test_a_signature_by_some_other_key_is_refused_even_if_the_statement_matches(
    rig: Rig,
) -> None:
    document = _materials(rig)
    rig.dispatch_key = Ed25519PrivateKey.generate()
    _resign(rig, document)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _verified(rig, document)
    assert caught.value.code is TargetRefusal.MATERIALS_REFUSED


def test_no_pending_dispatch_is_a_typed_refusal(rig: Rig) -> None:
    idle = {
        "schema": c.MATERIALS_SCHEMA,
        "pending": False,
        "store_now": "2026-12-01T10:00:00Z",
        "target_ref": TARGET,
    }
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _verified(rig, idle)
    assert caught.value.code is TargetRefusal.DISPATCH_NOT_PENDING


def _foundation_effects(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    class ComposeHostEffects:
        def __init__(self, spec: Any, root: Path, **kwargs: Any) -> None:
            seen["effects"] = (spec, root, kwargs)

    modules = {
        "dotmac_deployment_foundation.providers": ModuleType("p"),
        "dotmac_deployment_foundation.providers.compose_host": ModuleType("c"),
        "dotmac_deployment_foundation.toolchain": ModuleType("t"),
    }
    modules[
        "dotmac_deployment_foundation.providers.compose_host"
    ].ComposeHostEffects = ComposeHostEffects  # type: ignore[attr-defined]
    toolchain = modules["dotmac_deployment_foundation.toolchain"]
    toolchain.DEFAULT_TOOLS = {"docker": "/usr/bin/docker", "git": "/usr/bin/git"}  # type: ignore[attr-defined]
    toolchain.resolve_tool = lambda configured, *, what: configured  # type: ignore[attr-defined]
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
    return seen


def test_effects_are_built_from_the_verified_plan_and_nothing_else(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _foundation_effects(monkeypatch)
    rig.client.materials_document = _materials(rig)
    deploy_dir = rig.tmp / "deploy"
    deploy_dir.mkdir()
    build = tp.build_effects_from_materials(rig.runtime())
    spec = object()
    effects = build(spec, deploy_dir)
    assert effects is not None
    _spec, root, kwargs = seen["effects"]
    assert root == deploy_dir
    assert kwargs["env_file"] == rig.tmp / "params.env"
    assert kwargs["pull_missing_images"] is False  # transfer: never a registry reach
    assert rig.client.calls == [("materials", None)]


def test_effects_refuse_a_params_env_that_is_not_the_plans(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _foundation_effects(monkeypatch)
    rig.client.materials_document = _materials(rig)
    (rig.tmp / "params.env").write_text("APP_IMAGE=evil\n", encoding="utf-8")
    (rig.tmp / "params.env").chmod(0o600)
    deploy_dir = rig.tmp / "deploy"
    deploy_dir.mkdir()
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.build_effects_from_materials(rig.runtime())(object(), deploy_dir)
    assert caught.value.code is TargetRefusal.PARAMS_ENV_DIGEST_MISMATCH


def test_effects_refuse_without_the_agents_params_env(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _foundation_effects(monkeypatch)
    rig.client.materials_document = _materials(rig)
    del rig.env["DOTMAC_DEPLOY_PARAMS_ENV"]
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.build_effects_from_materials(rig.runtime())(object(), rig.tmp)
    assert caught.value.code is TargetRefusal.DEPLOY_ENV_MISSING


def test_the_runtime_refuses_a_database_environment_at_construction(rig: Rig) -> None:
    rig.env["DATABASE_URL"] = "postgresql://x"
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        rig.runtime()
    assert caught.value.code is TargetRefusal.DATABASE_ENV_PRESENT


# ── materials/2: the check CP's server actually serves ─────────────────────

V3_FILE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "target_api"
    / "target_api_v3.json"
)
PINNED_V3_SHA256 = "5b68abdf2969c9f9d4d72059c9db039188d986463dfa6edbeb8ddab0c17e3196"


def _a19() -> Any:
    try:
        from dotmac_deployment_control import target_api_v3
    except ImportError:
        return None
    return target_api_v3


def test_the_vendored_v3_vectors_are_the_pinned_bytes() -> None:
    """ALWAYS RUNS: a replaced file cannot slip past a skipped replay."""
    assert hashlib.sha256(V3_FILE.read_bytes()).hexdigest() == PINNED_V3_SHA256


def test_without_a19_the_default_check_refuses_rather_than_falling_back_to_v1(
    rig: Rig,
) -> None:
    if _a19() is not None:
        pytest.skip("Control a19 is installed")
    document = _materials(rig)
    rig.client.materials_document = document
    runtime = tp.TargetRuntime(
        rig.env,
        foundation=lambda: _foundation(),
        owner_uid=UID,
        client_factory=lambda _c, _e: rig.client,
        identities=type("I", (), {"dispatch": rig.dispatch_identity})(),
    )
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        tp.verified_dispatch_materials(runtime)
    assert caught.value.code is TargetRefusal.MATERIALS_REFUSED
    assert "a19" in str(caught.value)


def test_the_default_check_is_a19s_v2_check_and_replays_the_vectors() -> None:
    v3 = _a19()
    if v3 is None:
        pytest.skip("Control a19 (target_api_v3) is not installed: pin not landed")
    assert tp._materials_check_v2() is v3.check_materials_shape_v2
    vectors = json.loads(V3_FILE.read_bytes())["materials"]
    v3.check_materials_shape_v2(vectors["ok"])
    v3.check_materials_shape_v2(vectors["idle"])
    for row in vectors["refused"]:
        if row["check"] == "v1":
            continue
        with pytest.raises(c.TargetApiError) as caught:
            tp._materials_check_v2()(row["document"])
        assert caught.value.code == row["code"], row["reason"]


# ── run_job (Foundation's operator-job entry point; H2) ─────────────────────


class _Req:
    """Foundation's `RunJobConsumptionRequest`, as the operator job builds it."""

    def __init__(self, **kwargs: Any) -> None:
        self.dispatch_id = ATTEMPT
        self.job = "import"
        self.target = TARGET
        self.authorization_material_json = b'{"a":1}'
        self.dispatch_material_json = b'{"d":1}'
        self.__dict__.update(kwargs)


def _job_answer(**override: Any) -> dict[str, Any]:
    answer = {
        **_answer(operation="run_job"),
        "operation": "run_job",
        "dispatched_job": {"name": "import"},
        "image": {
            "planned_repository": "registry.example.test/erp",
            "planned_digest": "sha256:" + "a" * 64,
            "source": "present",
        },
        "job_binding_names": ["IMPORT_TOKEN"],
        "secrets_namespace": "erp",
        "descriptor_digest": "sha256:" + "b" * 64,
    }
    answer.update(override)
    return answer


def _receipt(**override: Any) -> dict[str, Any]:
    context = tp.ResolvedContext.parse(_job_answer())
    receipt = {
        **context.control_facts(),
        "dispatch_id": ATTEMPT,
        "execution_plan_digest": "sha256:" + "7" * 64,
        "target_id": 7,  # Control's own type; compared as text
    }
    receipt.update(override)
    return receipt


@pytest.fixture
def job(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> tuple[Rig, tp.TargetAuthorityProvider]:
    rig.client.resolve_answers = [_job_answer()]
    rig.receipt = _receipt()  # type: ignore[attr-defined]
    monkeypatch.setattr(
        tp._LazyAttester,
        "attest_pair",
        lambda self, **kw: rig.receipt,  # type: ignore[attr-defined]
    )
    return rig, tp.TargetAuthorityProvider(rig.runtime())


def _resolve_job(authority: tp.TargetAuthorityProvider) -> Mapping[str, Any]:
    return authority.resolve_run_job(
        authorization_material={"a": 1}, dispatch_material={"d": 1}, target=TARGET
    )


def test_resolve_run_job_returns_exactly_the_seven_keys_foundation_reads(
    job: Any,
) -> None:
    rig, authority = job
    resolved = _resolve_job(authority)
    assert tuple(resolved) == tp.RUN_JOB_RESOLVED_KEYS
    assert resolved["operation"] == "run_job" and resolved["dispatch_id"] == ATTEMPT
    assert resolved["dispatched_job"] == {"name": "import"}
    assert rig.client.calls[0][0] == "resolve"
    # the same resolve request a deploy sends: no new route, no new body
    assert set(rig.client.calls[0][1]) == {"dispatch_id", "presentation"}


@pytest.mark.parametrize(
    "answer",
    [
        _job_answer(operation="deploy"),
        {k: v for k, v in _job_answer().items() if k != "dispatched_job"},
        {k: v for k, v in _job_answer().items() if k != "descriptor_digest"},
        {k: v for k, v in _job_answer().items() if k != "image"},
    ],
)
def test_resolve_run_job_refuses_an_incomplete_or_other_operation(
    job: Any, answer: dict[str, Any]
) -> None:
    rig, authority = job
    rig.client.resolve_answers = [answer]
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _resolve_job(authority)
    assert caught.value.code is TargetRefusal.CONTROL_CONTEXT_REJECTED


@pytest.mark.parametrize(
    "mutation",
    [
        {"dispatch_id": "other"},
        {"target_ref": "dotmac-erp-v2/production/host-b"},
        {"plan_id": "plan-2"},
        {"execution_sequence": 9},
    ],
)
def test_a_pair_that_disagrees_with_the_signed_context_is_refused(
    job: Any, mutation: dict[str, Any]
) -> None:
    rig, authority = job
    rig.receipt = _receipt(**mutation)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _resolve_job(authority)
    assert caught.value.code is TargetRefusal.CONTROL_CONTEXT_REJECTED


def test_a_target_other_than_the_receipts_is_refused(job: Any) -> None:
    _, authority = job
    with pytest.raises(FoundationBindingsUnavailable):
        authority.resolve_run_job(
            authorization_material={}, dispatch_material={}, target="elsewhere"
        )


def test_control_refusing_the_pair_is_typed_and_value_free(
    job: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, authority = job

    def refuse(self: Any, **kw: Any) -> Any:
        raise RuntimeError("secret detail hunter2")

    monkeypatch.setattr(tp._LazyAttester, "attest_pair", refuse)
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        _resolve_job(authority)
    assert "hunter2" not in str(caught.value)
    assert caught.value.code is TargetRefusal.CONTROL_SECURITY_REFUSED


def test_consume_run_job_carries_the_pair_and_returns_the_lease_deadline(
    job: Any,
) -> None:
    rig, authority = job
    rig.client.consume_answer = {
        "committed": {"ok": 1},
        "lease_expires_at": 1_790_000_000,
    }
    assert authority.consume_run_job(request=_Req()) == {
        "lease_expires_at": 1_790_000_000
    }
    verb, body = rig.client.calls[-1]
    assert verb == "consume"
    assert set(body) == {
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
    assert set(body["presented"]) == {"presentation", "candidate", "installed"}
    assert body["expected_execution_plan_digest"] == "sha256:" + "7" * 64
    assert body["expected_context"]["operation"] == "run_job"
    assert body["control_consumption_ref"] == f"control-dispatch:{ATTEMPT}"


@pytest.mark.parametrize(
    "answer",
    [
        {"committed": {}},
        {"lease_expires_at": "9"},
        {"lease_expires_at": True},
        {"lease_expires_at": 0},
    ],
)
def test_a_consume_answer_without_an_integer_lease_deadline_refuses(
    job: Any, answer: dict[str, Any]
) -> None:
    rig, authority = job
    rig.client.consume_answer = answer
    with pytest.raises(FoundationBindingsUnavailable):
        authority.consume_run_job(request=_Req())


def test_a_409_already_consumed_carries_status_409_for_the_operator_job(
    job: Any,
) -> None:
    rig, authority = job
    rig.client.consume_error = AlreadyConsumedError({"m": 1})
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        authority.consume_run_job(request=_Req())
    assert getattr(caught.value, "status", None) == 409
    assert caught.value.code is TargetRefusal.DISPATCH_ALREADY_CONSUMED


def test_consume_run_job_refuses_a_job_for_another_dispatch_or_target(job: Any) -> None:
    rig, authority = job
    for request in (_Req(dispatch_id="other"), _Req(target="elsewhere")):
        with pytest.raises(FoundationBindingsUnavailable):
            authority.consume_run_job(request=request)
    assert all(call[0] != "consume" for call in rig.client.calls)


def test_consume_run_job_refuses_non_json_material(job: Any) -> None:
    _, authority = job
    with pytest.raises(FoundationBindingsUnavailable):
        authority.consume_run_job(request=_Req(authorization_material_json=b"not json"))


def test_the_provider_still_satisfies_foundations_operator_job_protocol(
    job: Any,
) -> None:
    _, authority = job
    for method in ("resolve_run_job", "consume_run_job"):
        assert callable(getattr(authority, method))


# ── M8: the host-facts file is enrolment evidence ──────────────────────────


def test_a_host_facts_file_the_agent_could_rewrite_is_refused(rig: Rig) -> None:
    path = rig.env["EXECUTION_CONTEXT_MATERIALS"]
    os.chmod(path, 0o664)
    with pytest.raises(FoundationBindingsUnavailable):
        tp.TargetAuthorityProvider(rig.runtime()).observe()
    os.chmod(path, 0o602)  # noqa: S103 - the refusal under test
    with pytest.raises(FoundationBindingsUnavailable):
        tp.host_facts_source(path, owner_uid=UID)()
    os.chmod(path, 0o600)
    with pytest.raises(FoundationBindingsUnavailable):
        tp.host_facts_source(path, owner_uid=UID + 1)()
    assert tp.host_facts_source(path, owner_uid=UID)().host_id == "host-a"


def test_the_host_facts_default_owner_is_root(rig: Rig) -> None:
    if UID == 0:
        pytest.skip("running as root")
    with pytest.raises(FoundationBindingsUnavailable):
        tp.host_facts_source(rig.env["EXECUTION_CONTEXT_MATERIALS"])()
