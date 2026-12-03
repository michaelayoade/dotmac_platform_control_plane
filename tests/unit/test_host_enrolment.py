"""AB-10 (CP): the enrol surface for a persistent host's admission keys.

Throwaway keys only; Control's registry is a fake that records what it was asked.
"""

from __future__ import annotations

import base64
import sys
from datetime import UTC, datetime, timedelta
from types import ModuleType, SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vendor_cp.deployment import host_enrolment as he
from vendor_cp.deployment import lane3_e10 as lane3

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
KEY = Ed25519PrivateKey.generate()
RAW = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
NOT_AFTER = (NOW + timedelta(days=89)).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Enrol:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, db: Any, **kw: Any) -> tuple[str, str, bool]:
        self.calls.append(kw)
        return str(uuid4()), he.fingerprint_of(RAW), False


@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> _Enrol:
    fake = _Enrol()
    monkeypatch.setattr(he, "_enrol_root", fake)
    return fake


@pytest.fixture
def store(tmp_path: Any) -> he.ChallengeStore:
    directory = tmp_path / "challenges"
    directory.mkdir(mode=0o700)
    return he.ChallengeStore(directory)


def test_the_pop_domain_is_its_own_and_binds_host_key_expiry_and_nonce() -> None:
    assert he.HOST_ATTESTER_POP_PREFIX != lane3.INCARNATION_POP_PREFIX
    assert not he.HOST_ATTESTER_POP_PREFIX.startswith(b"{")
    base = he.pop_message("seabone-1", "sha256:aa", NOT_AFTER, b"n" * 32)
    for changed in (
        he.pop_message("seabone-2", "sha256:aa", NOT_AFTER, b"n" * 32),
        he.pop_message("seabone-1", "sha256:bb", NOT_AFTER, b"n" * 32),
        he.pop_message("seabone-1", "sha256:aa", "2027-01-01T00:00:00Z", b"n" * 32),
        he.pop_message("seabone-1", "sha256:aa", NOT_AFTER, b"m" * 32),
    ):
        assert changed != base
    assert base != lane3.incarnation_pop_message("seabone-1", b"n" * 32)


def _request(store: he.ChallengeStore, **over: Any) -> dict[str, Any]:
    issued = he.issue_attester_challenge(store, host_id="seabone-1", now=NOW)
    nonce = base64.urlsafe_b64decode(issued["nonce"] + "==")
    message = he.pop_message("seabone-1", he.fingerprint_of(RAW), NOT_AFTER, nonce)
    values: dict[str, Any] = {
        "host_id": "seabone-1",
        "transit_key": {
            "data": {
                "type": "ed25519",
                "exportable": False,
                "allow_plaintext_backup": False,
                "derived": False,
                "deletion_allowed": False,
                "keys": {"1": {"public_key": base64.b64encode(RAW).decode()}},
            }
        },
        "pop_signature": "vault:v1:" + base64.b64encode(KEY.sign(message)).decode(),
        "challenge_id": issued["challenge_id"],
        "pointer": "bao://transit-host-seabone-1/keys/attester",
        "issuer": "cp-host-enrolment",
        "attestation_key_id": "att-1",
        "not_after": NOT_AFTER,
    }
    values.update(over)
    return values


def test_a_valid_request_enrols_the_installed_root_and_prints_names_only(
    registry: _Enrol, store: he.ChallengeStore
) -> None:
    out = he.enrol_host_attester(object(), _request(store), store=store, now=NOW)
    (call,) = registry.calls
    assert call["host_id"] == "seabone-1"
    assert call["pointer"].startswith("bao://")
    assert he.ATTESTER_DOMAIN == "host_attester"
    assert he.INSTALLED_PURPOSE == "dotmac.foundation.installed-host.v2"
    assert set(out) == {"host_id", "enrolment_uuid", "fingerprint", "rotated"}
    assert out["rotated"] == "false"


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"not_after": "2026-11-30T00:00:00Z"}, "not-after-expired"),
        ({"not_after": "2027-06-01T00:00:00Z"}, "not-after-too-far"),
        ({"pointer": "file:///tmp/key"}, "pointer-invalid"),
        (
            {"pop_signature": "vault:v1:" + base64.b64encode(b"x" * 64).decode()},
            "pop-invalid",
        ),
        ({"host_id": "Not A Host"}, "host-id-invalid"),
        ({"challenge_id": "0" * 32}, "challenge-unknown-or-spent"),
        ({"challenge_id": 7}, "challenge-id-invalid"),
    ],
)
def test_refusals_register_nothing(
    over: dict[str, Any], code: str, registry: _Enrol, store: he.ChallengeStore
) -> None:
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_host_attester(object(), _request(store, **over), store=store, now=NOW)
    assert caught.value.code == code
    assert registry.calls == []


def test_an_exportable_transit_key_is_refused(
    registry: _Enrol, store: he.ChallengeStore
) -> None:
    request = _request(store)
    request["transit_key"]["data"]["exportable"] = True
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_host_attester(object(), request, store=store, now=NOW)
    assert caught.value.code == "transit-key-flag"


def test_the_same_key_twice_is_a_duplicate(monkeypatch: pytest.MonkeyPatch) -> None:
    module = ModuleType("dotmac_deployment_control.attestation_trust_registry")
    module.AttestationRefusedError = type("R", (Exception,), {})  # type: ignore[attr-defined]
    module.AttestationRootDescriptorTerms = lambda **kw: kw  # type: ignore[attr-defined]
    module.AttestationRootRefusal = SimpleNamespace(ABSENT="absent")  # type: ignore[attr-defined]
    module.resolve_current_root = lambda db, **kw: SimpleNamespace(  # type: ignore[attr-defined]
        root=SimpleNamespace(public_key_fingerprint=he.fingerprint_of(RAW)),
        refusal=None,
    )
    module.enrol_root = module.rotate_root = lambda *a, **k: pytest.fail("no write")  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "dotmac_deployment_control.attestation_trust_registry", module
    )
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he._enrol_root(
            object(),
            host_id="seabone-1",
            public_key_b64url=he._b64url(RAW),
            pointer="bao://m/keys/k",
            issuer="i",
            attestation_key_id="k",
            not_after=NOW,
            enrolled_at=NOW,
        )
    assert caught.value.code == "duplicate-root"


def test_a_published_a19_test_key_is_never_enrolled() -> None:
    denied = "zRSzf5VulTGU_3-3Oz2B3MVh1hp1OAlLfD4aZD7l86o"
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_presentation_key(
            object(),
            command_id="c",
            target_id=uuid4(),
            key_id="k-1",
            public_key_b64url=denied,
        )
    assert caught.value.code == "published-test-key"


def test_a_presentation_key_must_be_canonical_unpadded() -> None:
    padded = base64.urlsafe_b64encode(RAW).decode()
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_presentation_key(
            object(),
            command_id="c",
            target_id=uuid4(),
            key_id="k-1",
            public_key_b64url=padded + "=",
        )
    assert caught.value.code == "public-key-invalid"


def test_the_presentation_key_goes_to_control_as_ed25519_and_stays_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import dotmac_deployment_control as control

    seen: dict[str, Any] = {}

    def enrol(db: Any, command: Any) -> Any:
        seen["command"] = command
        return uuid4()

    monkeypatch.setattr(control, "enrol_host_admission_credential", enrol)
    out = he.enrol_presentation_key(
        object(),
        command_id="c",
        target_id=uuid4(),
        key_id="k-1",
        public_key_b64url=he._b64url(RAW),
    )
    assert seen["command"].algorithm == "ed25519"
    assert set(out) == {"credential_id", "fingerprint"}


def test_a_policy_needs_a_valid_current_host_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import dotmac_deployment_control as control

    monkeypatch.setattr(
        control,
        "resolve_current_target_host",
        lambda db, target_id: SimpleNamespace(host_id="seabone-1"),
    )
    module = ModuleType("dotmac_deployment_control.attestation_trust_registry")
    module.resolve_current_root = lambda db, **kw: SimpleNamespace(root=None)  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "dotmac_deployment_control.attestation_trust_registry", module
    )
    monkeypatch.setattr(
        control,
        "set_target_admission_policy",
        lambda *a: pytest.fail("a policy must not be set without a root"),
    )
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.set_admission_policy(
            object(),
            target_id=uuid4(),
            candidate_root_subject="s",
            candidate_audience="a",
            installed_audience="b",
            expected_foundation_package="p",
        )
    assert caught.value.code == "host-root-not-valid"


def test_a_policy_is_set_over_a_valid_root(monkeypatch: pytest.MonkeyPatch) -> None:
    import dotmac_deployment_control as control

    module = ModuleType("dotmac_deployment_control.attestation_trust_registry")
    module.resolve_current_root = lambda db, **kw: SimpleNamespace(  # type: ignore[attr-defined]
        root=SimpleNamespace(standing="valid", public_key_fingerprint="x")
    )
    monkeypatch.setitem(
        sys.modules, "dotmac_deployment_control.attestation_trust_registry", module
    )
    monkeypatch.setattr(
        control,
        "resolve_current_target_host",
        lambda db, target_id: SimpleNamespace(host_id="seabone-1"),
    )
    monkeypatch.setattr(control, "set_target_admission_policy", lambda db, c: uuid4())
    out = he.set_admission_policy(
        object(),
        target_id=uuid4(),
        candidate_root_subject="s",
        candidate_audience="a",
        installed_audience="b",
        expected_foundation_package="p",
    )
    assert out["host_id"] == "seabone-1"


def test_a_challenge_is_single_use_and_a_wrong_answer_spends_it(
    registry: _Enrol, store: he.ChallengeStore
) -> None:
    request = _request(
        store, pop_signature="vault:v1:" + base64.b64encode(b"x" * 64).decode()
    )
    with pytest.raises(he.HostEnrolmentRefused) as first:
        he.enrol_host_attester(object(), request, store=store, now=NOW)
    assert first.value.code == "pop-invalid"
    with pytest.raises(he.HostEnrolmentRefused) as again:
        he.enrol_host_attester(object(), request, store=store, now=NOW)
    assert again.value.code == "challenge-unknown-or-spent"
    assert registry.calls == []


def test_an_expired_challenge_is_refused(
    registry: _Enrol, store: he.ChallengeStore
) -> None:
    request = _request(store)
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_host_attester(
            object(), request, store=store, now=NOW + timedelta(minutes=11)
        )
    assert caught.value.code in {"challenge-expired", "not-after-expired"}
    assert registry.calls == []


def test_a_challenge_for_another_host_is_refused(
    registry: _Enrol, store: he.ChallengeStore
) -> None:
    other = he.issue_attester_challenge(store, host_id="seabone-2", now=NOW)
    request = _request(store, challenge_id=other["challenge_id"])
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_host_attester(object(), request, store=store, now=NOW)
    assert caught.value.code == "challenge-host-mismatch"


def test_a_signature_over_another_key_or_expiry_is_refused(
    registry: _Enrol, store: he.ChallengeStore
) -> None:
    request = _request(store)
    request["not_after"] = (NOW + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_host_attester(object(), request, store=store, now=NOW)
    assert caught.value.code == "pop-invalid"


def test_the_challenge_directory_must_be_owner_only(tmp_path: Any) -> None:
    open_dir = tmp_path / "open"
    open_dir.mkdir(mode=0o755)
    with pytest.raises(he.HostEnrolmentRefused):
        he.ChallengeStore(open_dir)


# ── H1: enrol and activate the target-API credential and the presentation key ──


class _Row:
    def __init__(self, purpose: str, key: bytes, target_id: Any) -> None:
        self.status = "pending"
        self.purpose = purpose
        self.key_id = "k-1"
        self.public_key_b64 = he._b64url(key)
        self.public_key_fingerprint = he.fingerprint_of(key)
        self.target_id = target_id


class _Signer:
    key_id = "k-1"
    deployment_ref = "example/staging/host-a"

    def sign(self, data: bytes) -> bytes:
        return KEY.sign(data)


def _control_with_row(
    monkeypatch: pytest.MonkeyPatch, kind: str, activated: list[Any]
) -> Any:
    import dotmac_deployment_control as control

    purpose = he._expected_purpose(kind)
    target_id = uuid4()
    row = _Row(purpose, RAW, target_id)
    monkeypatch.setattr(
        control,
        "get_target",
        lambda db, t: SimpleNamespace(target_ref="example/staging/host-a"),
    )
    monkeypatch.setattr(
        control, "activate_credential", lambda db, command: activated.append(command)
    )

    class _Db:
        def get(self, model: Any, ident: Any) -> Any:
            return row

    return _Db(), row


@pytest.mark.parametrize("kind", ["presentation", "target"])
def test_a_persistent_host_key_reaches_active_through_possession(
    monkeypatch: pytest.MonkeyPatch, store: he.ChallengeStore, kind: str
) -> None:
    from dotmac_kernel.licensing import answer_possession_challenge

    activated: list[Any] = []
    db, row = _control_with_row(monkeypatch, kind, activated)
    credential_id = uuid4()
    issued = he.issue_possession_challenge(
        db, store, credential_id=credential_id, kind=kind, now=NOW
    )
    assert set(issued) >= {"challenge_id", "key_id", "credential_id"}
    stored = __import__("json").loads(
        open(store._path(f"possession-{kind}", issued["challenge_id"])).read()
    )
    from dotmac_kernel.licensing import DeploymentPossessionChallenge

    challenge = DeploymentPossessionChallenge.from_wire(stored["wire"])
    response = answer_possession_challenge(challenge, signer=_Signer()).to_wire()
    out = he.activate_credential_by_possession(
        db,
        store,
        command_id="c",
        credential_id=credential_id,
        kind=kind,
        challenge_id=issued["challenge_id"],
        response=response,
        now=NOW + timedelta(minutes=1),
    )
    assert out["status"] == "active" and len(activated) == 1
    assert "private" not in " ".join(out)


def test_a_wrong_key_response_does_not_activate(
    monkeypatch: pytest.MonkeyPatch, store: he.ChallengeStore
) -> None:
    from dotmac_kernel.licensing import (
        DeploymentPossessionChallenge,
        answer_possession_challenge,
    )

    activated: list[Any] = []
    db, row = _control_with_row(monkeypatch, "presentation", activated)
    credential_id = uuid4()
    issued = he.issue_possession_challenge(
        db, store, credential_id=credential_id, kind="presentation", now=NOW
    )
    stored = __import__("json").loads(
        open(store._path("possession-presentation", issued["challenge_id"])).read()
    )
    challenge = DeploymentPossessionChallenge.from_wire(stored["wire"])

    class _Other(_Signer):
        def sign(self, data: bytes) -> bytes:
            return Ed25519PrivateKey.generate().sign(data)

    response = answer_possession_challenge(challenge, signer=_Other()).to_wire()
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.activate_credential_by_possession(
            db,
            store,
            command_id="c",
            credential_id=credential_id,
            kind="presentation",
            challenge_id=issued["challenge_id"],
            response=response,
            now=NOW,
        )
    assert caught.value.code == "possession-not-proven"
    assert activated == []


def test_a_credential_of_the_other_kind_is_refused(
    monkeypatch: pytest.MonkeyPatch, store: he.ChallengeStore
) -> None:
    db, _ = _control_with_row(monkeypatch, "target", [])
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.issue_possession_challenge(
            db, store, credential_id=uuid4(), kind="presentation", now=NOW
        )
    assert caught.value.code == "credential-purpose-mismatch"


def test_the_target_credential_goes_to_control_enrol_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import dotmac_deployment_control as control

    seen: dict[str, Any] = {}

    def enrol(db: Any, command: Any) -> Any:
        seen["command"] = command
        return uuid4()

    monkeypatch.setattr(control, "enrol_credential", enrol)
    out = he.enrol_target_credential(
        object(),
        command_id="c",
        target_id=uuid4(),
        key_id="k-1",
        public_key_b64url=he._b64url(RAW),
    )
    assert seen["command"].algorithm == "ed25519"
    assert set(out) == {"credential_id", "fingerprint"}
    with pytest.raises(he.HostEnrolmentRefused):
        he.enrol_target_credential(
            object(),
            command_id="c",
            target_id=uuid4(),
            key_id="k-1",
            public_key_b64url="zRSzf5VulTGU_3-3Oz2B3MVh1hp1OAlLfD4aZD7l86o",
        )


def test_spent_and_stale_challenge_files_are_swept_on_the_next_issue(
    store: he.ChallengeStore, tmp_path: Any
) -> None:
    import os

    directory = tmp_path / "challenges"
    first = he.issue_attester_challenge(store, host_id="seabone-1", now=NOW)
    store.take("attester", first["challenge_id"], now=NOW)  # leaves a .used file
    fresh = he.issue_attester_challenge(store, host_id="seabone-1", now=NOW)
    names = set(os.listdir(directory))
    old = NOW.timestamp() - 7200
    for name in names:
        os.utime(directory / name, (old, old))
    he.issue_attester_challenge(store, host_id="seabone-1", now=NOW)
    left = set(os.listdir(directory))
    assert not any(name.endswith(".used") for name in left)
    assert f"attester-{fresh['challenge_id']}.json" not in left
    assert len(left) == 1  # only the challenge just issued
