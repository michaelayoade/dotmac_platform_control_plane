"""M5: every a19 verification case replayed through CP's pinned verifiers and
Control's own functions, with the refusal codes asserted, plus the join terms.

GATED on the installed Control carrying `target_api_v3` (a19). While a18 is
pinned this skips WITH its reason and is not a pass; under a19 it runs. To run it
before the pin lands, put an a19 `src/` first on `PYTHONPATH`. The fixture is the
canonical one (`tests/fixtures/target_api/target_api_v3.json`), sha256 5b68abdf,
Control a19 main adc09cbb.

The vector identities are published test keys, which CP refuses as pinned
identities. To replay the public vectors the test builds the identity objects
WITHOUT their constructor (the denylist guard), then drives CP's real
`AuthorizationEd25519Verifier` / `DispatchEd25519Verifier` over them.
"""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vendor_cp.deployment.verification_identities import (
    AuthorizationEd25519Verifier,
    DispatchEd25519Verifier,
    PinnedVerificationIdentity,
)

VECTOR = Path(__file__).resolve().parents[1] / "fixtures/target_api/target_api_v3.json"

try:
    from dotmac_deployment_control import authorization as auth_mod
    from dotmac_deployment_control import dispatch_envelope as dispatch_mod
    from dotmac_deployment_control import target_api_v3 as v3
except ImportError:  # a18: no v3 yet
    v3 = None  # type: ignore[assignment]

pytestmark = pytest.mark.skipif(
    v3 is None,
    reason="GATED: needs installed dotmac-deployment-control >= 0.1.0a19 "
    "(target_api_v3); CP pins a18 until the a19 pin commit (plan step B3)",
)

_V: dict[str, Any] = json.loads(VECTOR.read_bytes())


def _identity(document: dict[str, str], *, raw: bytes | None = None) -> Any:
    """A pinned identity built WITHOUT the denylist constructor (see module doc)."""
    from dotmac_deployment_control import PublicKeyFingerprintV1

    text = (
        document["public_key_b64u"]
        if raw is None
        else (base64.urlsafe_b64encode(raw).decode().rstrip("="))
    )
    public = raw if raw is not None else base64.urlsafe_b64decode(text + "==")
    identity = object.__new__(PinnedVerificationIdentity)
    fields = {
        "key_id": document["key_id"],
        "algorithm": "ed25519",
        "purpose": document["purpose"],
        "public_key": public,
        "public_key_b64url": text,
        "public_key_fingerprint": PublicKeyFingerprintV1.from_public_key_b64(
            text
        ).canonical,
    }
    for name, value in fields.items():
        object.__setattr__(identity, name, value)
    return identity


def _other(document: dict[str, str]) -> Any:
    key = Ed25519PrivateKey.generate().public_key()
    return _identity(document, raw=key.public_bytes(Encoding.Raw, PublicFormat.Raw))


def test_every_verification_case_replays_with_its_refusal_code() -> None:
    ids = _V["identities"]
    cases = _V["verification"]["cases"]
    assert len(cases) == 13
    for case in cases:
        auth_pin = (
            _identity(ids["authorization"])
            if case["authorization_pin"] == "vector"
            else _other(ids["authorization"])
        )
        disp_pin = (
            _identity(ids["dispatch"])
            if case["dispatch_pin"] == "vector"
            else _other(ids["dispatch"])
        )
        at = datetime.strptime(case["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        verifier = AuthorizationEd25519Verifier(auth_pin)
        try:
            auth_mod.verify_authorization_envelope(
                case["authorization_envelope"], verifier=verifier, at=at
            )
            dispatch_mod.verify_dispatch_envelope(
                case["dispatch_envelope"],
                authorization_envelope=case["authorization_envelope"],
                authorization_verifier=verifier,
                dispatch_verifier=DispatchEd25519Verifier(disp_pin),
                at=at,
            )
            got: dict[str, Any] = {"ok": True}
        except (
            auth_mod.AuthorizationEnvelopeRefusedError,
            dispatch_mod.DispatchEnvelopeRefusedError,
        ) as exc:
            got = {"ok": False, "code": exc.code.value}
        assert got == {k: case[k] for k in got}, case["name"]
        assert got["ok"] is case["ok"], case["name"]


def test_the_signature_spellings_cp_accepts_and_refuses() -> None:
    pair = _V["pair"]
    ids = _V["identities"]
    auth = _identity(ids["authorization"])
    message = auth_mod.AuthorizationEnvelopeV2.parse(
        pair["authorization_envelope"]
    ).statement
    del message  # parse proves the envelope shape; bytes below are Control's
    canonical = auth_mod.AuthorizationEnvelopeV2.parse(
        pair["authorization_envelope"]
    ).statement.canonical_bytes
    signature = pair["authorization_envelope"]["signature"]
    assert "=" not in signature
    assert auth.verify_signature(canonical, signature)
    padded = signature + "=" * (-len(signature) % 4)
    if padded != signature:
        assert not auth.verify_signature(canonical, padded)
    standard = base64.b64encode(base64.urlsafe_b64decode(signature + "==")).decode()
    assert standard == signature or not auth.verify_signature(canonical, standard)


def _projection_terms() -> list[str]:
    return list(_V["constants"]["joined_terms"])


@pytest.mark.parametrize("term", _projection_terms())
def test_every_joined_term_is_enforced_by_the_join(term: str) -> None:
    pair = _V["pair"]
    envelope = pair["authorization_envelope"]
    statement = copy.deepcopy(pair["dispatch_envelope"]["statement"])
    v3.check_authorization_join(envelope, statement)  # the genuine pair joins
    value = statement[term]
    if isinstance(value, list):
        statement[term] = [*value[:-1]] if value else ["x"]
    elif isinstance(value, int):
        statement[term] = value + 1
    else:
        statement[term] = (
            "sha256:" + "0" * 64
            if str(value).startswith("sha256:")
            else str(value) + "x"
        )
    with pytest.raises(Exception) as caught:
        v3.check_authorization_join(envelope, statement)
    code = getattr(caught.value, "code", None)
    assert code in set(v3.REFUSAL_CODES), (term, code)


def test_the_join_refuses_a_non_canonical_envelope_and_a_missing_digest() -> None:
    pair = _V["pair"]
    statement = copy.deepcopy(pair["dispatch_envelope"]["statement"])
    spaced = json.loads(json.dumps(pair["authorization_envelope"]))
    spaced["statement"]["version"] = 2.0  # parses, not canonical
    with pytest.raises(Exception) as caught:
        v3.check_authorization_join(spaced, statement)
    assert getattr(caught.value, "code", None) in set(v3.REFUSAL_CODES)
    del statement["authorization_envelope_digest"]
    with pytest.raises(Exception) as caught:
        v3.check_authorization_join(pair["authorization_envelope"], statement)
    assert caught.value.code == "authorization_digest_missing"


def test_every_materials_refusal_code_replays() -> None:
    codes = set()
    for case in _V["materials"]["refused"]:
        check = (
            v3.check_materials_shape_v2
            if case["check"] == "v2"
            else __import__(
                "dotmac_deployment_control.target_api", fromlist=["x"]
            ).check_materials_shape
        )
        with pytest.raises(Exception) as caught:
            check(case["document"])
        assert caught.value.code == case["code"], case["reason"]
        codes.add(case["code"])
    assert set(v3.REFUSAL_CODES) <= codes


def _run_check(inputs: dict[str, Any]) -> Any:
    from dotmac_deployment_control import target_api as api

    return api.check_request(
        method=inputs["method"],
        raw_path=inputs["raw_path"],
        query_string=inputs["query_string"],
        headers=(
            [tuple(pair) for pair in inputs["headers_pairs"]]
            if inputs.get("headers_pairs") is not None
            else inputs["headers"]
        ),
        body=inputs["body_utf8"].encode(),
        store_now=inputs["store_now"],
        credential_target_ref=inputs["credential_target_ref"],
        looked_up_credential_id=inputs["looked_up_credential_id"],
    )


def test_every_lease_request_vector_replays_and_renew_is_admitted() -> None:
    from dotmac_deployment_control import target_api as api

    lease = _V["lease_requests"]
    assert ["POST", "lease/renew", "agent"] in lease["routes"]
    assert {case["route"] for case in lease["ok"]} == {
        "lease/acquire",
        "lease/covers",
        "lease/renew",
        "lease/release",
        "lease/standing",
    }
    for case in lease["ok"]:
        found = _run_check(case["inputs"])
        assert found.route == case["route"]
        assert found.nonce_ledger_key == case["coordinates"]["nonce_ledger_key"]
        assert (
            found.signed_message.decode() == case["coordinates"]["signed_message_utf8"]
        )
    for case in lease["refused"]:
        with pytest.raises(api.TargetApiError) as caught:
            _run_check(case["inputs"])
        assert caught.value.code == case["code"], case["name"]
