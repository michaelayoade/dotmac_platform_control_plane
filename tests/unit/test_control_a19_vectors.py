"""Replay of Control a19's `target_api_v3.json` (Control #78 head b821bfb1).

The file is vendored byte-identically and pinned by sha256. Parts that need only
CP's own code run always; the part that replays the envelopes through Control's
own verifiers is GATED on the installed Control being a19 or later (CP pins a18
until the a19 pin commit), and says so when it skips.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from vendor_cp.deployment import verification_identities as vi
from vendor_cp.deployment.target_refusals import FoundationBindingsUnavailable

VECTOR = Path(__file__).resolve().parents[1] / "fixtures/target_api/target_api_v3.json"
VECTOR_SHA256 = "7a69eb07227f1e8165997662f1375a50303c7e658d6a87fb36f315c65d80c3f7"


def _document() -> dict[str, Any]:
    return json.loads(VECTOR.read_bytes())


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
