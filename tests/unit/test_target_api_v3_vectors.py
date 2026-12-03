"""Control a19's target-API v3 vectors (AB9-C), replayed by CP: GATED, NOT FINAL.

`contract/target_api_v3.json` is Control a19's contract file: the materials
document `dotmac.deploy_target_materials/2` (the rollout's authorization envelope
as one more pending key, joined to the signed dispatch), the closed refusal codes
of that join and the execution facts a CP `resolve` serves. It is vendored here
byte-identical under `tests/fixtures/target_api/` and pinned by sha256 below.

**Status.** Control a19 is published; the bytes vendored here are the published
file at Control main `adc09cbb` (sha256 `5b68abdf`, unpadded base64url
signatures, the full `/2` join, the denylist spellings), which supersedes
the earlier `7a69eb07` (PR #78 head `b821bfb1`) and `ecff693f` bytes. If Control
re-signs again this fixture and `PINNED_V3_SHA256` are replaced TOGETHER (a
mismatch fails the first test below, so a stale pin cannot hide behind a skip).

**The replay is gated** on the installed Control carrying `target_api_v3`, i.e. on
the a19 pin landing in this repository (plan step B3). While Control a18 is pinned
every replay test SKIPS with the reason below; it is not a pass. Once a19 is
pinned they run unconditionally. To run them against a19's source
before then, put its `src/` first on `PYTHONPATH`.

What CP replays (the server's half): the materials document through the real
router and handler, the closed refusal codes, and the resolve facts CP hands the
bindings. What CP does NOT replay here: the agent's pre-lease verification cases
(`verification`), which are the agent's and Foundation's checks.
"""

from __future__ import annotations

import hashlib
import json
from importlib import import_module
from typing import Any

import pytest
from dotmac_deployment_control import target_api as c
from target_api_support import (
    TARGET,
    VECTOR_FILE,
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
    MaterialsContract,
    MaterialsHandler,
    ObservationHandler,
    TargetApiHandlers,
    UnwiredBackend,
)

V3_FILE = VECTOR_FILE.with_name("target_api_v3.json")
PINNED_V3_SHA256 = "5b68abdf2969c9f9d4d72059c9db039188d986463dfa6edbeb8ddab0c17e3196"
GATE_REASON = (
    "Control a19 (target_api_v3) is not installed: the a19 pin has not landed "
    "(plan B3); the vendored v3 vectors are not final"
)


def _v3() -> Any:
    try:
        return import_module("dotmac_deployment_control.target_api_v3")
    except ImportError:
        pytest.skip(GATE_REASON)


def _vectors() -> dict[str, Any]:
    loaded = json.loads(V3_FILE.read_bytes())
    assert isinstance(loaded, dict)
    return loaded


def test_the_vendored_v3_vectors_are_the_pinned_bytes_and_say_what_they_are() -> None:
    """ALWAYS RUNS: a changed or replaced file cannot slip past a skipped replay."""
    assert hashlib.sha256(V3_FILE.read_bytes()).hexdigest() == PINNED_V3_SHA256
    v = _vectors()
    assert v["contract"] == "dotmac.target_api/3"
    assert v["file"] == "target_api_v3.json"
    assert v["materials"]["schema"] == "dotmac.deploy_target_materials/2"
    assert v["materials"]["added_pending_key"] == "authorization_envelope"
    assert set(v["execution_facts"]["fields"]) == set(_FACT_KEYS)


#: The twelve facts a resolve serves (Control a19 `EXECUTION_FACTS_SCHEMA`).
_FACT_KEYS = (
    "product_code",
    "environment",
    "target_id",
    "target_ref",
    "operation",
    "release_ref",
    "rollout_ref",
    "plan_id",
    "approval_decision_ref",
    "control_plan_digest",
    "execution_sequence",
    "attempt_no",
)


def test_cp_serves_exactly_the_facts_the_vectors_pin() -> None:
    """ALWAYS RUNS: `production._context_document` names the same twelve facts."""
    from types import SimpleNamespace

    from vendor_cp.deployment.target_api.production import _context_document

    root = SimpleNamespace(
        custody_domain="d",
        subject="s",
        issuer="i",
        key_id="k",
        purpose="p",
        root_version="v",
        not_before=_epoch(),
        not_after=_epoch(),
        algorithm="ed25519",
        public_key_base64="AA==",
        public_key_fingerprint="sha256:" + "0" * 64,
        standing="active",
        revoked=False,
    )
    facts = SimpleNamespace(**{k: k for k in _FACT_KEYS})
    context = SimpleNamespace(
        attempt_id="a",
        dispatch_id="d",
        dispatch_envelope_digest="x",
        target_id="t",
        target_ref="r",
        host_id="h",
        candidate_audience="ca",
        installed_audience="ia",
        expected_foundation_package="pkg",
        candidate_root=root,
        installed_root=root,
        context_digest="cd",
        execution_facts=facts,
    )
    served = _context_document(context)
    assert set(_FACT_KEYS) <= set(served)


def _epoch() -> Any:
    from datetime import UTC, datetime

    return datetime(2026, 12, 1, tzinfo=UTC)


# ── GATED replay ────────────────────────────────────────────────────────────


def test_v3_materials_vectors_replay_through_the_contract_check() -> None:
    v3 = _v3()
    m = _vectors()["materials"]
    v3.check_materials_shape_v2(m["ok"])
    v3.check_materials_shape_v2(m["idle"])
    assert set(m["pending_keys"]) == set(v3.MATERIALS_PENDING_V2)
    assert set(m["always_keys"]) == set(c.MATERIALS_ALWAYS)
    refused = 0
    for row in m["refused"]:
        check = (
            c.check_materials_shape
            if row["check"] == "v1"
            else v3.check_materials_shape_v2
        )
        with pytest.raises(c.TargetApiError) as caught:
            check(row["document"])
        assert caught.value.code == row["code"], row["reason"]
        refused += 1
    assert refused == len(m["refused"]) >= 20


class _Materials:
    def __init__(self, pending: Any) -> None:
        self._pending = pending

    def pending(self, db: Any, *, target_ref: str, store_now: Any) -> Any:
        return self._pending


_SEED = b64u(bytes(range(1, 33)))
_RESPONSE_SEED = b64u(bytes(range(100, 132)))


def _rig(pending: Any, contract: MaterialsContract) -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    seed = bytes(range(1, 33))
    public = b64u(
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    runtime = build_runtime(
        directory=StaticDirectory(record(public_key_b64u=public)),
        response_seed=_RESPONSE_SEED,
        store_now="2026-12-01T10:00:00Z",
        handlers=TargetApiHandlers(
            consumption=ConsumptionService(UnwiredBackend()),
            materials=MaterialsHandler(_Materials(pending), contract=contract),
            observations=ObservationHandler(None),
        ),
    )
    return client_for(runtime)


def _get(client: Any, n: int) -> Any:
    path = f"/platform/deploy/target/v1/targets/{TARGET}/materials"
    return send(
        client,
        method="GET",
        path=path,
        headers=request_headers(
            _SEED,
            method="GET",
            path=path,
            nonce=f"{n:032x}",
            issued_at="2026-12-01T10:00:00Z",
        ),
    )


def test_the_router_serves_the_v3_materials_vectors_byte_for_byte() -> None:
    v3 = _v3()
    m = _vectors()["materials"]
    contract = MaterialsContract(v3.MATERIALS_SCHEMA_V2, v3.check_materials_shape_v2)
    pending = {k: m["ok"][k] for k in m["pending_keys"]}
    response = _get(_rig(pending, contract), 1)
    assert response.status_code == 200
    assert response.json() == m["ok"]
    assert _get(_rig(None, contract), 2).json() == m["idle"]


def test_a_v3_producer_fault_is_a_500_never_a_document_the_agent_would_refuse() -> None:
    v3 = _v3()
    m = _vectors()["materials"]
    contract = MaterialsContract(v3.MATERIALS_SCHEMA_V2, v3.check_materials_shape_v2)
    # Without the authorization envelope the `/2` document is not servable: the
    # endpoint answers `materials_invalid`, not a `/1`-shaped fallback.
    without = {
        k: m["ok"][k] for k in m["pending_keys"] if k != "authorization_envelope"
    }
    response = _get(_rig(without, contract), 3)
    assert (response.status_code, response.json()["error"]) == (
        500,
        "materials_invalid",
    )


def test_the_resolve_facts_vectors_are_accepted_and_refused_as_pinned() -> None:
    v3 = _v3()
    body = _vectors()["execution_facts"]["resolve_body"]
    v3.check_execution_facts(body["ok"])
    assert set(body["ok"]) == set(_FACT_KEYS)
    for row in body["refused"]:
        with pytest.raises(c.TargetApiError):
            v3.check_execution_facts(row["body"])


def test_the_published_vector_identities_are_refused_as_a_pinned_identity() -> None:
    from vendor_cp.deployment import target_api_composition as composition

    v3 = _v3()
    keys = _vectors()["denied_identity_keys"]["keys"]
    assert set(keys) == set(v3.DENIED_IDENTITY_KEYS_B64U)
    from types import SimpleNamespace

    for key in keys:
        identity = SimpleNamespace(public_key_b64url=key)
        assert composition.published_vector_identity(
            SimpleNamespace(authorization=identity, dispatch=identity)
        )
