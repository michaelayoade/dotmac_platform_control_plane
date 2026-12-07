"""AB12-S: the production composition fails CLOSED, part by part.

A deployment that has not run the response-key ceremony, pinned the verification
identities, created the lease role or pinned Control a19 must answer
`503 *_not_configured` and do nothing else. Each part is proven absent, then
present, through the real router; the signed/unsigned distinction matters (an
unsigned 5xx is the contract's retryable transport fault, a signed refusal is an
answer), so both are asserted.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dotmac_deployment_control import target_api as c
from dotmac_deployment_control.models import Base
from dotmac_kernel.testing import create_test_engine, isolated_session
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from target_api_support import (
    BASE,
    STORE_NOW,
    TARGET,
    MemoryNonces,
    StaticDirectory,
    b64u,
    record,
    request_headers,
    send,
    stamp,
)

from vendor_cp.deployment import target_api_composition as composition
from vendor_cp.deployment.target_api import runtime as runtime_module
from vendor_cp.deployment.target_api.auth import (
    SlidingWindowRateLimiter,
    TargetRequestAuthenticator,
)
from vendor_cp.deployment.target_api.response_signing import (
    RESPONSE_KEY_FILE_ENV,
    RESPONSE_KEY_ID_ENV,
)
from vendor_cp.deployment.target_api.router import (
    TargetApiNotConfigured,
    TargetApiRuntime,
    build_router,
)

_POP_SEED = bytes(range(1, 33))
_POP_B64U = b64u(_POP_SEED)
_POP_PUB = b64u(
    Ed25519PrivateKey.from_private_bytes(_POP_SEED)
    .public_key()
    .public_bytes(Encoding.Raw, PublicFormat.Raw)
)
LEASE_URL_ENV = "VENDOR_TARGET_LEASE_DATABASE_URL"


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = create_test_engine()
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def _key_file(tmp_path: Path, *, mode: int = 0o600) -> dict[str, str]:
    path = tmp_path / "response-key"
    path.write_text(b64u(bytes(range(7, 39))), encoding="ascii")
    path.chmod(mode)
    return {RESPONSE_KEY_FILE_ENV: str(path), RESPONSE_KEY_ID_ENV: "cp-response-1"}


def _sessions(session: Session) -> Any:
    return lambda: nullcontext(session)


def _authenticated(runtime: TargetApiRuntime) -> TargetApiRuntime:
    """The composed runtime with a static credential directory (no Control rows)."""
    return replace(
        runtime,
        authenticator=TargetRequestAuthenticator(
            directory=StaticDirectory(record(public_key_b64u=_POP_PUB)),
            nonces=MemoryNonces(),
            clock=lambda db: stamp(STORE_NOW),
            limiter=SlidingWindowRateLimiter(limit=10_000),
        ),
    )


def _client(runtime: Any) -> TestClient:
    app = FastAPI()
    app.include_router(build_router(lambda: runtime))
    return TestClient(app)


class _N:
    n = 0

    @classmethod
    def next(cls) -> str:
        cls.n += 1
        return f"{cls.n:032x}"


def _call(client: TestClient, method: str, route: str, body: bytes = b"") -> Any:
    path = f"{BASE}/targets/{TARGET}/{route}"
    return send(
        client,
        method=method,
        path=path,
        body=body,
        headers=request_headers(
            _POP_B64U, method=method, path=path, body=body, nonce=_N.next()
        ),
    )


# ── the response key ────────────────────────────────────────────────────────


def test_without_a_response_key_everything_is_an_unsigned_503(
    tmp_path: Path, engine: Engine
) -> None:
    with isolated_session(engine) as db:
        result = composition.compose_target_api({}, sessions=_sessions(db))
    assert isinstance(result.runtime, TargetApiNotConfigured)
    assert result.runtime.code == "response_key_not_configured"
    assert result.parts == {
        "response_key": False,
        "consumption": False,
        "lease": False,
        "materials": False,
    }
    client = _client(result.runtime)
    for method, route in (
        ("GET", "materials"),
        ("POST", "resolve"),
        ("POST", "consume"),
        ("POST", "lease/acquire"),
        ("POST", "observations"),
    ):
        response = _call(client, method, route, b"{}" if method == "POST" else b"")
        assert response.status_code == 503, route
        assert response.json() == {"error": "response_key_not_configured"}
        # UNSIGNED: an unsigned 5xx is the retryable transport fault, never an answer
        assert c.H_RESPONSE_SIGNATURE not in response.headers, route


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o400 + 0o200 + 0o010])
def test_a_response_key_file_with_the_wrong_mode_is_the_closed_state(
    tmp_path: Path, mode: int
) -> None:
    env = _key_file(tmp_path, mode=mode)
    result = composition.compose_target_api(env, install_security=False)
    assert isinstance(result.runtime, TargetApiNotConfigured)
    assert result.runtime.code == "response_key_not_configured"


def test_a_published_test_seed_cannot_be_the_response_key(tmp_path: Path) -> None:
    from target_api_support import vectors

    path = tmp_path / "response-key"
    path.write_text(vectors()["keys"]["response"]["seed_b64u"], encoding="ascii")
    path.chmod(0o600)
    env = {RESPONSE_KEY_FILE_ENV: str(path), RESPONSE_KEY_ID_ENV: "x"}
    result = composition.compose_target_api(env, install_security=False)
    assert isinstance(result.runtime, TargetApiNotConfigured)


# ── part by part, behind a configured response key ──────────────────────────


def test_each_unconfigured_part_answers_a_signed_503_naming_itself(
    tmp_path: Path, engine: Engine
) -> None:
    env = _key_file(tmp_path)
    with isolated_session(engine) as db:
        result = composition.compose_target_api(
            env, sessions=_sessions(db), install_security=False
        )
        assert isinstance(result.runtime, TargetApiRuntime)
        assert result.parts["response_key"] is True
        assert result.parts["consumption"] is False
        assert result.parts["lease"] is False
        client = _client(_authenticated(result.runtime))
        expected = {
            ("GET", "materials"): "materials_not_configured",
            ("POST", "resolve"): "consumption_not_configured",
            ("POST", "consume"): "consumption_not_configured",
            ("POST", "lease/acquire"): "lease_not_configured",
            ("POST", "lease/covers"): "lease_not_configured",
            ("POST", "lease/release"): "lease_not_configured",
            ("GET", "lease/standing"): "lease_not_configured",
        }
        if result.parts["materials"]:
            expected.pop(("GET", "materials"))  # a19 present: serves `/2`
        for (method, route), code in expected.items():
            body = (
                b'{"dispatch_id":"dispatch-0001","presentation":{}}'
                if route == "resolve"
                else (
                    b'{"dispatch_id":"dispatch-0001","resolution_id":"r",'
                    b'"lease_id":"l"}'
                )
                if method == "POST"
                else b""
            )
            response = _call(client, method, route, body)
            assert (response.status_code, response.json()["error"]) == (503, code), (
                method,
                route,
            )
            # SIGNED under the response key: this is an answer, not a transport fault
            assert c.H_RESPONSE_SIGNATURE in response.headers, (method, route)


def test_consumption_needs_the_verification_identities_and_the_lease_role(
    tmp_path: Path, engine: Engine
) -> None:
    env = _key_file(tmp_path)
    lease_url = "postgresql+psycopg://platform_target_lease@127.0.0.1:1/none"
    with isolated_session(engine) as db:
        only_lease = composition.compose_target_api(
            {**env, LEASE_URL_ENV: lease_url},
            sessions=_sessions(db),
            install_security=False,
        )
        # the lease role alone: the lease routes are composed, consumption is not
        assert only_lease.parts["lease"] is True
        assert only_lease.parts["consumption"] is False
        client = _client(_authenticated(only_lease.runtime))  # type: ignore[arg-type]
        resolve = _call(client, "POST", "resolve", b"{}")
        assert resolve.json() == {
            "error": "consumption_not_configured",
            "store_now": STORE_NOW,
        }
        # an unknown dispatch is judged on the request's own session (no lease DB)
        acquire = _call(
            client, "POST", "lease/acquire", b'{"dispatch_run":"x","ttl_seconds":300}'
        )
        assert (acquire.status_code, acquire.json()["error"]) == (
            404,
            "unknown_dispatch",
        )


def test_a_lease_dsn_for_the_wrong_role_is_the_closed_state(
    tmp_path: Path, engine: Engine
) -> None:
    env = _key_file(tmp_path)
    for bad in (
        "postgresql+psycopg://platform_api@127.0.0.1:1/none",  # an app role
        "sqlite://",
        "not a url",
    ):
        with isolated_session(engine) as db:
            result = composition.compose_target_api(
                {**env, LEASE_URL_ENV: bad},
                sessions=_sessions(db),
                install_security=False,
            )
        assert result.parts["lease"] is False, bad


def test_materials_are_the_v2_contract_or_closed_never_a_v1_fallback(
    tmp_path: Path, engine: Engine
) -> None:
    from vendor_cp.deployment.target_api.production import materials_contract_v2

    env = _key_file(tmp_path)
    with isolated_session(engine) as db:
        result = composition.compose_target_api(
            env, sessions=_sessions(db), install_security=False
        )
    contract = materials_contract_v2()
    assert result.parts["materials"] is (contract is not None)
    if contract is None:
        # Control below a19: the agent calls `/2` only, so serving `/1` would be a
        # silent downgrade. The endpoint is closed, not degraded.
        assert not hasattr(c, "MATERIALS_SCHEMA_V2")
    else:
        assert contract.schema == "dotmac.deploy_target_materials/2"


def test_the_published_vector_identities_are_not_a_pinnable_identity() -> None:
    from types import SimpleNamespace

    ok = SimpleNamespace(
        public_key_b64url="JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0"
    )
    assert (
        composition.published_vector_identity(
            SimpleNamespace(authorization=ok, dispatch=ok)
        )
        is False
    )  # (and with a19 absent there is no list to ask)


# ── installation ────────────────────────────────────────────────────────────


@pytest.fixture
def clean_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime_module, "_runtime", None)


def test_an_uninstalled_runtime_answers_503_never_a_500(clean_runtime: None) -> None:
    assert runtime_module.runtime() == TargetApiNotConfigured(
        "target_api_not_installed"
    )
    client = _client(runtime_module.runtime())
    response = _call(client, "GET", "materials")
    assert (response.status_code, response.json()) == (
        503,
        {"error": "target_api_not_installed"},
    )


def test_install_never_raises_for_missing_configuration(
    clean_runtime: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in (RESPONSE_KEY_FILE_ENV, RESPONSE_KEY_ID_ENV, LEASE_URL_ENV):
        monkeypatch.delenv(name, raising=False)
    result = composition.install_target_api_runtime({})
    assert isinstance(result.runtime, TargetApiNotConfigured)
    assert runtime_module.runtime() == result.runtime


def test_install_serves_what_was_composed(clean_runtime: None, tmp_path: Path) -> None:
    env = {
        **_key_file(tmp_path),
        "PLATFORM_DATABASE_URL": "postgresql+psycopg://x@127.0.0.1:1/none",
    }
    result = composition.install_target_api_runtime(env)
    assert isinstance(result.runtime, TargetApiRuntime)
    assert runtime_module.runtime() is result.runtime


def test_without_a_platform_database_the_closed_state_is_named(
    tmp_path: Path,
) -> None:
    result = composition.compose_target_api(_key_file(tmp_path))
    assert result.runtime == TargetApiNotConfigured("database_not_configured")


def test_the_composition_reads_names_not_values() -> None:
    """No value of a setting reaches a message, a log or a result."""
    source = Path(composition.__file__).read_text(encoding="utf-8")
    assert "print(" not in source and "logging" not in source
    assert "os.environ" in source  # read only here, outside the target_api package


def test_the_second_pool_is_bounded_and_platform_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Michael accepted a second pool, bounded: the bound is explicit and pinned."""
    assert composition.POOL_BOUND == 4
    seen: dict[str, Any] = {}
    from dotmac_kernel import session_runtime

    real = session_runtime.DatabaseRuntime.from_urls

    def spy(**kwargs: Any) -> Any:
        seen.update(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(session_runtime.DatabaseRuntime, "from_urls", staticmethod(spy))
    composition._platform_sessions(
        {"PLATFORM_DATABASE_URL": "postgresql+psycopg://x@127.0.0.1:1/none"}
    )
    assert seen["platform_pool_size"] + seen["platform_max_overflow"] == 4
    # the unused app-side engine is pinned to one connection and never touched
    assert seen["pool_size"] + seen["max_overflow"] == 1
    assert seen["database_url"] == seen["platform_database_url"]


# ── lease/renew through CP's REAL router (R3b N10) ──────────────────────────


def test_a_signed_lease_renew_reaches_the_handler_through_the_router() -> None:
    """GATED on Control a19: its `check_request` admits `lease/renew`; a18's does
    not (the route is then unreachable, which is why this skips below a19)."""
    pytest.importorskip(
        "dotmac_deployment_control.target_api_v3",
        reason="Control a19 admits lease/renew in check_request; a18 does not",
    )
    from contextlib import contextmanager
    from types import SimpleNamespace

    from vendor_cp.deployment.deploy_lease_handlers import LeaseHandlers
    from vendor_cp.deployment.target_api.handlers import NotImplementedHandlers

    seen: list[tuple[str, str]] = []

    class _Store:
        def renew(self, *, lease_id: str, dispatch_run: str) -> Any:
            seen.append((lease_id, dispatch_run))
            return SimpleNamespace(granted_seconds=300)

    @contextmanager
    def stores(_db: Any) -> Iterator[_Store]:
        yield _Store()

    from target_api_support import build_runtime

    runtime = build_runtime(
        directory=StaticDirectory(record(public_key_b64u=_POP_PUB)),
        response_seed=b64u(bytes(range(100, 132))),
        handlers=LeaseHandlers(inner=NotImplementedHandlers(), stores=stores),
    )
    lease = "55555555-5555-4555-8555-555555555555"
    body = f'{{"lease_id":"{lease}","dispatch_run":"dispatch-0001"}}'.encode()
    response = _call(_client(runtime), "POST", "lease/renew", body)
    assert response.status_code == 200, response.json()
    assert response.json()["ttl_seconds"] == 300
    assert seen == [(lease, f"{TARGET}#dispatch-0001")]
    assert c.H_RESPONSE_SIGNATURE in response.headers
