"""The ledger probe's 404 predicate against the REAL kernel-composed app.

`create_app(build_spec())` at the pinned kernel produces the bytes the probe
sees in production; the predicate must admit the empty-ledger 404 and refuse
every other 404/503 the same app can emit. Only `_runtime` is stubbed.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from importlib.metadata import version
from types import SimpleNamespace

import pytest
from dotmac_kernel import create_app
from dotmac_kernel.config import settings
from dotmac_kernel.middleware import tenant as tenant_middleware
from dotmac_kernel.testing import (
    assembly_test_client,
    create_test_engine,
    isolated_session,
)

from vendor_cp.assembly import build_spec
from vendor_cp.deploy_agent import runtime
from vendor_cp.deploy_agent.contracts import ContractError, read_json
from vendor_cp.deployment import candidate_compose_inputs
from vendor_cp.deployment import cp_transition_host as module

KERNEL_ENVELOPE_KEYS = {"code", "message", "details", "request_id"}
# The probe sends the platform root host (CpTransitionHostConfig pins
# "platform.dotmac.io", the production root domain); the surface exists only on
# that host, so the test reads it from configuration as the console tests do.
READY_HOST = settings.platform_root_domain


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[object]:
    engine = create_test_engine()
    try:
        with isolated_session(engine) as session:

            @contextmanager
            def _resolver() -> Iterator[object]:
                yield session

            # The tenant middleware resolves the host through its own engine;
            # point it at the isolated session (no database is reachable here).
            monkeypatch.setattr(tenant_middleware, "resolver_session", _resolver)
            app = create_app(build_spec())
            with assembly_test_client(app, session=session) as test_client:
                yield test_client
    finally:
        engine.dispose()


def _probe_path() -> str:
    # Same derivation as the probe, without needing a configured host.
    url = module.ExistingCpTransitionHost._ledger_probe_url(
        SimpleNamespace(config=SimpleNamespace(app_port=1))
    )
    return url.removeprefix("http://127.0.0.1:1")


def _get(client, path: str, **headers: str):
    # The probe sends no Accept header; only the negative HTML case adds one.
    return client.get(f"http://{READY_HOST}{path}", headers=headers)


def _admitted(response) -> bool:
    # The probe parses with read_json; a parse error means it refuses.
    try:
        value = read_json(response.content)
    except ContractError:
        return False
    return module._ledger_absent_admitted(response.status_code, value, response.headers)


def test_kernel_is_the_pinned_a100_the_target_image_runs():
    assert version("dotmac-kernel") == "0.1.0a100"


def test_probe_host_is_the_pinned_production_root_domain():
    # The test serves under the CI root domain (settings), so equality with the
    # probe's Host is bound at its production source instead.
    default = module.CpTransitionHostConfig.__dataclass_fields__["ready_host"].default
    pinned = candidate_compose_inputs._REQUIRED_LITERAL["PLATFORM_ROOT_DOMAIN"]
    assert default == pinned == "platform.dotmac.io"


def test_empty_ledger_404_is_the_admitted_kernel_envelope(client, monkeypatch):
    monkeypatch.setattr(
        runtime, "_runtime", SimpleNamespace(latest=lambda *a, **k: None)
    )
    response = _get(client, _probe_path())
    assert response.status_code == 404
    body = response.json()
    assert set(body) == KERNEL_ENVELOPE_KEYS
    assert body["code"] == "not_found"
    assert body["message"] == "desired_state_absent"
    assert body["details"] is None
    assert body["request_id"] == response.headers["x-request-id"]
    assert _admitted(response) is True


def test_generic_kernel_404_is_refused_and_pins_the_envelope_key_set(
    client, monkeypatch
):
    monkeypatch.setattr(
        runtime, "_runtime", SimpleNamespace(latest=lambda *a, **k: None)
    )
    response = _get(client, "/platform/deploy/no-such-route")
    assert response.status_code == 404
    # Trips if a kernel bump changes the error envelope's key set.
    assert set(response.json()) == KERNEL_ENVELOPE_KEYS
    assert response.json()["message"] != "desired_state_absent"
    assert _admitted(response) is False


def test_disabled_runtime_503_is_refused(client, monkeypatch):
    monkeypatch.setattr(runtime, "_runtime", None)
    response = _get(client, _probe_path())
    assert response.status_code == 503
    assert _admitted(response) is False


def test_html_404_is_refused(client, monkeypatch):
    monkeypatch.setattr(
        runtime, "_runtime", SimpleNamespace(latest=lambda *a, **k: None)
    )
    response = _get(client, _probe_path(), Accept="text/html")
    assert response.status_code == 404
    assert _admitted(response) is False
