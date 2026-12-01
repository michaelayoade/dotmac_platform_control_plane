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
NONCE = lane3._b64url(b"\x07" * 32)


class _Enrol:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, db: Any, **kw: Any) -> tuple[str, str, bool]:
        self.calls.append(kw)
        return str(uuid4()), lane3.fingerprint_of(RAW), False


@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> _Enrol:
    fake = _Enrol()
    monkeypatch.setattr(he, "_enrol_root", fake)
    return fake


def test_the_pop_message_equals_the_gate2_one() -> None:
    assert he.pop_message("seabone-1", b"\x07" * 32) == lane3.incarnation_pop_message(
        "seabone-1", b"\x07" * 32
    )
    assert he.INCARNATION_POP_PREFIX == lane3.INCARNATION_POP_PREFIX


def _request(**over: Any) -> dict[str, Any]:
    message = lane3.incarnation_pop_message("seabone-1", b"\x07" * 32)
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
        "nonce": NONCE,
        "pointer": "bao://transit-host-seabone-1/keys/attester",
        "issuer": "cp-host-enrolment",
        "attestation_key_id": "att-1",
        "not_after": (NOW + timedelta(days=89)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    values.update(over)
    return values


def test_a_valid_request_enrols_the_installed_root_and_prints_names_only(
    registry: _Enrol,
) -> None:
    out = he.enrol_host_attester(object(), _request(), now=NOW)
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
    ],
)
def test_refusals_register_nothing(
    over: dict[str, Any], code: str, registry: _Enrol
) -> None:
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_host_attester(object(), _request(**over), now=NOW)
    assert caught.value.code == code
    assert registry.calls == []


def test_an_exportable_transit_key_is_refused(registry: _Enrol) -> None:
    request = _request()
    request["transit_key"]["data"]["exportable"] = True
    with pytest.raises(he.HostEnrolmentRefused) as caught:
        he.enrol_host_attester(object(), request, now=NOW)
    assert caught.value.code == "transit-key-flag"


def test_the_same_key_twice_is_a_duplicate(monkeypatch: pytest.MonkeyPatch) -> None:
    module = ModuleType("dotmac_deployment_control.attestation_trust_registry")
    module.AttestationRefusedError = type("R", (Exception,), {})  # type: ignore[attr-defined]
    module.AttestationRootDescriptorTerms = lambda **kw: kw  # type: ignore[attr-defined]
    module.AttestationRootRefusal = SimpleNamespace(ABSENT="absent")  # type: ignore[attr-defined]
    module.resolve_current_root = lambda db, **kw: SimpleNamespace(  # type: ignore[attr-defined]
        root=SimpleNamespace(public_key_fingerprint=lane3.fingerprint_of(RAW)),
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
            public_key_b64url=lane3._b64url(RAW),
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
        public_key_b64url=lane3._b64url(RAW),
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
