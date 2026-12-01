"""`POST observations`: the envelope must be the caller's own (review ruling 5)."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from dotmac_kernel import PlatformAuditEvent
from dotmac_kernel.testing import create_test_engine, isolated_session
from sqlalchemy import select
from sqlalchemy.orm import Session
from target_api_support import (
    BASE,
    TARGET,
    StaticDirectory,
    b64u,
    build_runtime,
    client_for,
    record,
    request_headers,
    send,
)

from vendor_cp.deployment.target_api.consumption import (
    ConsumptionService,
    MaterialsHandler,
    ObservationHandler,
    TargetApiHandlers,
    UnwiredBackend,
)
from vendor_cp.deployment.target_api.credentials import (
    OBSERVATION_MISMATCH_ACTION,
    ControlObservationSink,
)

_SEED = bytes(range(1, 33))
_RESPONSE_SEED = b64u(bytes(range(100, 132)))


class _Refused(Exception):
    pass


def _pub() -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PrivateKey.from_private_bytes(_SEED)
    return b64u(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


@pytest.fixture
def db() -> Iterator[Session]:
    engine = create_test_engine()
    try:
        with isolated_session(engine) as session:
            yield session
    finally:
        engine.dispose()


def _post(db: Session, parse: Any, forwarded: list[Any]) -> Any:
    def fake_record(session: Session, command: Any) -> Any:
        forwarded.append(command)
        return SimpleNamespace(
            disposition="accepted",
            changed_state=False,
            attempt_id="a-1",
            receipt_id=None,
            verdict=None,
        )

    runtime = build_runtime(
        directory=StaticDirectory(record(public_key_b64u=_pub())),
        response_seed=_RESPONSE_SEED,
        handlers=TargetApiHandlers(
            consumption=ConsumptionService(UnwiredBackend()),
            materials=MaterialsHandler(None),
            observations=ObservationHandler(
                ControlObservationSink(claims=parse, record=fake_record)
            ),
        ),
        session=db,
    )
    path = f"{BASE}/targets/{TARGET}/observations"
    body = b'{"statement":{},"signature":"s"}'
    return send(
        client_for(runtime),
        method="POST",
        path=path,
        body=body,
        headers=request_headers(
            b64u(_SEED), method="POST", path=path, body=body, nonce=f"{1:032x}"
        ),
    )


def _parse_as(key_id: str, target_ref: str) -> Any:
    return lambda body: (key_id, target_ref)


def _audit(db: Session) -> list[PlatformAuditEvent]:
    return list(
        db.scalars(
            select(PlatformAuditEvent).where(
                PlatformAuditEvent.action == OBSERVATION_MISMATCH_ACTION
            )
        )
    )


def test_an_observation_for_the_callers_own_credential_and_target_is_forwarded(
    db: Session,
) -> None:
    forwarded: list[Any] = []
    response = _post(db, _parse_as("cred-0001", TARGET), forwarded)
    assert response.status_code == 200
    assert len(forwarded) == 1
    assert forwarded[0].actor_ref == "target-credential:cred-0001"
    assert _audit(db) == []


@pytest.mark.parametrize(
    ("key_id", "target_ref"),
    [
        ("cred-0002", TARGET),
        ("cred-0001", "dotmac-erp-v2/production/host-b"),
    ],
)
def test_observation_principal_mismatch_is_a_signed_403_with_an_audit_row(
    db: Session, key_id: str, target_ref: str
) -> None:
    forwarded: list[Any] = []
    response = _post(db, _parse_as(key_id, target_ref), forwarded)
    assert response.status_code == 403
    assert response.json()["error"] == "observation_principal_mismatch"
    assert "X-Dotmac-Response-Signature" in response.headers
    assert forwarded == []
    (event,) = _audit(db)
    assert event.entity_id == "cred-0001"
    assert event.details["claimed_key_id"] == key_id
    assert event.details["claimed_target_ref"] == target_ref


def test_an_unreadable_body_is_still_forwarded_to_control(db: Session) -> None:
    forwarded: list[Any] = []
    response = _post(db, lambda body: None, forwarded)
    assert response.status_code == 200
    assert len(forwarded) == 1
    assert _audit(db) == []


# ── the REAL Control parsers (CP pins a18: the a17 reader is gone) ──────────


def _agent_vectors() -> dict[str, Any]:
    import json
    from pathlib import Path

    path = (
        Path(__file__).resolve().parents[1] / "fixtures/target_api/target_api_v2.json"
    )
    return json.loads(path.read_bytes())["agent_observation"]  # type: ignore[no-any-return]


def test_claims_are_read_by_controls_own_parser_from_every_valid_envelope() -> None:
    from vendor_cp.deployment.target_api.credentials import observation_claims

    rows = _agent_vectors()["ok"]
    assert rows
    for row in rows:
        claims = observation_claims(row["wire_utf8"].encode("utf-8"))
        statement = row["statement"]
        assert claims == (statement["key_id"], statement["target_ref"])


def test_a_body_control_cannot_parse_has_no_claims_and_is_still_forwarded() -> None:
    from vendor_cp.deployment.target_api.credentials import observation_claims

    refused = _agent_vectors()["refused_parse"]
    assert refused
    for row in refused:
        assert observation_claims(bytes.fromhex(row["body_hex"])) is None, row["name"]
    # looks like an envelope to a hand-rolled reader, is not one to Control's
    assert observation_claims(b'{"statement":{},"signature":"s"}') is None
    assert observation_claims(b'{"statement":{"key_id":"k"},"signature":"s"}') is None


def _post_real(
    db: Session, body: bytes, credential_id: str, forwarded: list[Any]
) -> Any:
    runtime = build_runtime(
        directory=StaticDirectory(
            record(public_key_b64u=_pub(), credential_id=credential_id)
        ),
        response_seed=_RESPONSE_SEED,
        handlers=TargetApiHandlers(
            consumption=ConsumptionService(UnwiredBackend()),
            materials=MaterialsHandler(None),
            observations=ObservationHandler(
                ControlObservationSink(record=lambda s, cmd: forwarded.append(cmd))
            ),
        ),
        session=db,
    )
    path = f"{BASE}/targets/{TARGET}/observations"
    return send(
        client_for(runtime),
        method="POST",
        path=path,
        body=body,
        headers=request_headers(
            b64u(_SEED),
            method="POST",
            path=path,
            body=body,
            credential_id=credential_id,
            nonce=f"{2:032x}",
        ),
    )


def test_a_real_envelope_signed_for_another_credential_is_refused_before_control(
    db: Session,
) -> None:
    """The principal check on REAL bytes, with the default (Control's) parser."""
    row = _agent_vectors()["ok"][0]
    assert row["statement"]["key_id"] == "cred-0001"
    forwarded: list[Any] = []
    response = _post_real(db, row["wire_utf8"].encode("utf-8"), "cred-9999", forwarded)
    assert (response.status_code, response.json()["error"]) == (
        403,
        "observation_principal_mismatch",
    )
    assert forwarded == []
