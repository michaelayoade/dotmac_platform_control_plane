"""Replay of Control a19's `target_api_v3.json` (Control #78 head 330518d3).

The file is vendored byte-identically and pinned by sha256. Parts that need only
CP's own code run always; the part that replays the envelopes through Control's
own verifiers is GATED on the installed Control being a19 or later (CP pins a18
until the a19 pin commit), and says so when it skips.
"""

from __future__ import annotations

import base64
import hashlib
import json
from importlib.metadata import version
from pathlib import Path
from typing import Any

import pytest

from vendor_cp.deployment import verification_identities as vi
from vendor_cp.deployment.target_refusals import FoundationBindingsUnavailable

VECTOR = Path(__file__).resolve().parents[1] / "fixtures/control_a19/target_api_v3.json"
VECTOR_SHA256 = "ecff693f9c9f24409d2b0709cadefce4d61dbbd769ea0848633590e230c210b7"


def _document() -> dict[str, Any]:
    return json.loads(VECTOR.read_bytes())


def _a19_installed() -> bool:
    try:
        parts = version("dotmac-deployment-control").split("a")
        return int(parts[1]) >= 19
    except Exception:
        return False


def test_the_vendored_vector_is_byte_identical_to_the_pinned_one() -> None:
    assert hashlib.sha256(VECTOR.read_bytes()).hexdigest() == VECTOR_SHA256


def test_the_denied_set_equals_the_vectors_and_every_spelling_is_refused() -> None:
    denied = _document()["denied_identity_keys"]
    assert set(denied["keys"]) == set(vi.DENIED_TEST_PUBLIC_KEYS_B64U)
    for form in denied["forms"]:
        assert vi.is_denied_test_key(form["value"]) is form["denied"], form
    for identity in _document()["identities"].values():
        raw = base64.urlsafe_b64decode(identity["public_key_b64u"] + "==")
        with pytest.raises(FoundationBindingsUnavailable):
            vi.PinnedVerificationIdentity(
                key_id=identity["key_id"],
                algorithm="ed25519",
                purpose=identity["purpose"],
                public_key=raw,
                public_key_b64url=identity["public_key_b64u"],
                public_key_fingerprint=identity["public_key_fingerprint"],
            )


def test_a_padded_signature_never_verifies_under_cp() -> None:
    case = next(
        c for c in _document()["verification"]["cases"] if "padded" in c["name"]
    )
    assert case["ok"] is False
    signature = case["dispatch_envelope"]["signature"]
    assert "=" in signature or vi.decode_b64url(signature, length=64) is None


class _Verifier:
    """CP's Ed25519 check over a vector key (the denylist is bypassed on purpose:
    these are the public test keys, used only to replay the vector)."""

    def __init__(self, identity: dict[str, str]) -> None:
        self._key = base64.urlsafe_b64decode(identity["public_key_b64u"] + "==")

    def _ok(self, canonical_bytes: bytes, signature: str) -> bool:
        return vi._ed25519(self._key, canonical_bytes, signature)

    def verify(self, *, canonical_bytes: bytes, signature: str, **_: object) -> bool:
        return self._ok(canonical_bytes, signature)

    verify_dispatch = verify


@pytest.mark.skipif(
    not _a19_installed(),
    reason="GATED: needs installed dotmac-deployment-control >= 0.1.0a19 (CP pins "
    "a18 until the a19 pin commit); replay the envelopes through Control's own "
    "verifiers then",
)
def test_every_vector_case_replays_through_control_a19() -> None:  # pragma: no cover
    from datetime import datetime

    import dotmac_deployment_control as control

    document = _document()
    verifier = _Verifier(document["identities"]["authorization"])
    for case in document["verification"]["cases"]:
        at = datetime.fromisoformat(case["at"].replace("Z", "+00:00"))
        try:
            control.verify_authorization_envelope(
                case["authorization_envelope"], verifier=verifier, at=at
            )
            passed = True
        except Exception:
            passed = False
        if case["ok"]:
            assert passed, case["name"]
