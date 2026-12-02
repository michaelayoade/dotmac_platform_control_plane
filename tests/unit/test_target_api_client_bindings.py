"""The client facilities the target-side bindings rely on (P-CP1 AB12-T).

`GET materials`, two pinned response keys (rotation overlap) and a signed time
reading, against the real router. The consume/resolve behaviour itself is
`test_target_api_consumption`.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dotmac_kernel.testing import create_test_engine, isolated_session
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from target_api_support import (
    STORE_NOW,
    TARGET,
    SeedSigner,
    StaticDirectory,
    b64u,
    build_runtime,
    client_for,
    record,
    stamp,
)

from vendor_cp.deployment.target_api.client import (
    ConsumptionClientError,
    ControlConsumptionClient,
    ControlRefusedError,
    TransportResponse,
)
from vendor_cp.deployment.target_api.consumption import (
    ConsumptionService,
    MaterialsHandler,
    ObservationHandler,
    TargetApiHandlers,
    UnwiredBackend,
)

_POP_SEED = bytes(range(1, 33))
_RESPONSE_SEED = b64u(bytes(range(100, 132)))
_OTHER_SEED = b64u(bytes(range(40, 72)))
_POP_PUB = b64u(
    Ed25519PrivateKey.from_private_bytes(_POP_SEED)
    .public_key()
    .public_bytes(Encoding.Raw, PublicFormat.Raw)
)
_NONCES = itertools.count(5000)


class _Loopback:
    def __init__(self, http: TestClient) -> None:
        self._http = http

    def request(
        self, method: str, path: str, headers: Any, body: bytes
    ) -> TransportResponse:
        response = self._http.request(method, path, content=body, headers=list(headers))
        return TransportResponse(
            response.status_code, list(response.headers.items()), response.content
        )


@pytest.fixture
def db() -> Iterator[Session]:
    engine = create_test_engine()
    try:
        with isolated_session(engine) as session:
            yield session
    finally:
        engine.dispose()


def _http(session: Session | None = None) -> TestClient:
    runtime = build_runtime(
        directory=StaticDirectory(record(public_key_b64u=_POP_PUB)),
        response_seed=_RESPONSE_SEED,
        handlers=TargetApiHandlers(
            consumption=ConsumptionService(UnwiredBackend()),
            materials=MaterialsHandler(_IdleSource()),
            observations=ObservationHandler(None),
        ),
        session=session,
    )
    return client_for(runtime)


class _IdleSource:
    def pending(self, db: Any, *, target_ref: str, store_now: datetime) -> None:
        return None


def _client(
    *keys: str, local_now: datetime | None = None, session: Session | None = None
) -> ControlConsumptionClient:
    first, *rest = keys or (SeedSigner(_RESPONSE_SEED).public_key_b64u,)
    return ControlConsumptionClient(
        transport=_Loopback(_http(session)),
        target_ref=TARGET,
        credential_id="cred-0001",
        pop_seed=_POP_SEED,
        response_public_key_b64u=first,
        additional_response_public_keys_b64u=rest,
        clock=lambda: local_now or stamp(STORE_NOW),
        nonce=lambda: f"{next(_NONCES):032x}",
    )


def test_materials_is_the_signed_idle_document() -> None:
    document = _client().materials()
    assert document["pending"] is False
    assert document["target_ref"] == TARGET
    assert document["schema"] == "dotmac.deploy_target_materials/1"


def test_a_signed_time_reading_is_taken_from_a_verified_answer(db: Session) -> None:
    client = _client(session=db)
    assert client.signed_time() is None
    reading = client.probe_signed_time("dispatch-0001")
    assert reading == stamp(STORE_NOW)
    stored = client.signed_time()
    assert stored is not None and stored[0] == stamp(STORE_NOW)


def test_a_time_probe_answered_by_the_wrong_key_yields_no_reading(db: Session) -> None:
    other = SeedSigner(_OTHER_SEED).public_key_b64u
    client = _client(other, session=db)
    with pytest.raises(ConsumptionClientError) as caught:
        client.probe_signed_time("dispatch-0001")
    assert caught.value.code == "response_signature_invalid"
    assert client.signed_time() is None


def test_a_probe_is_refused_when_the_host_clock_disagrees_with_signed_time(
    db: Session,
) -> None:
    client = _client(local_now=stamp(STORE_NOW) + timedelta(seconds=300), session=db)
    with pytest.raises(ConsumptionClientError) as caught:
        client.probe_signed_time("dispatch-0001")
    assert caught.value.code == "clock_skew"
    assert client.signed_time() is None


def test_either_of_two_pinned_response_keys_is_believed() -> None:
    real = SeedSigner(_RESPONSE_SEED).public_key_b64u
    other = SeedSigner(_OTHER_SEED).public_key_b64u
    assert _client(other, real).materials()["pending"] is False
    assert _client(real, other).materials()["pending"] is False


def test_a_third_or_a_denied_response_key_is_refused() -> None:
    real = SeedSigner(_RESPONSE_SEED).public_key_b64u
    other = SeedSigner(_OTHER_SEED).public_key_b64u
    third = SeedSigner(b64u(bytes(range(7, 39)))).public_key_b64u
    with pytest.raises(ConsumptionClientError) as caught:
        _client(real, other, third)
    assert caught.value.code == "response_key_denied"


def test_a_refused_materials_call_stays_a_typed_signed_refusal() -> None:
    class _Down:
        def request(self, *_a: Any) -> TransportResponse:
            raise OSError

    client = ControlConsumptionClient(
        transport=_Down(),
        target_ref=TARGET,
        credential_id="cred-0001",
        pop_seed=_POP_SEED,
        response_public_key_b64u=SeedSigner(_RESPONSE_SEED).public_key_b64u,
    )
    with pytest.raises(ConsumptionClientError) as caught:
        client.materials()
    assert caught.value.code == "cp_unreachable" and caught.value.retryable
    assert ControlRefusedError(503, "x").retryable
