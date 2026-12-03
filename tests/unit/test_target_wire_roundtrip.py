"""The server and the bindings agree on ONE wire (REVIEW-WP6-R3 M6).

`tests/fixtures/target_api/target_wire_v1.json` is the single specification. Both
halves are pinned to it here, so a field added, renamed or dropped on either side
fails this test instead of an agent at seabone:

* the server's closed key sets (`production.RESOLVE_KEYS`, `CONSUME_KEYS`);
* the bindings' request builders, read from their source (`target_providers`);
* the bindings' parser, fed the server's real answer after a JSON round trip;
* the server's claim check, fed a body shaped exactly as the bindings build it.

Builder D's branch carries the same file in its own copy of this test; the fixture
is byte-identical on both.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_target_bindings import (  # noqa: F401  (fixtures and builders, imported)
    ATTEMPT,
    TARGET,
    Rig,
    _admit,
    _foundation_module,
    _Req,
    _request,
    job,
    rig,
)

from vendor_cp.deployment import target_providers as bindings
from vendor_cp.deployment import target_providers as tp
from vendor_cp.deployment.target_api import production

ROOT = Path(__file__).resolve().parents[2]
WIRE: dict[str, Any] = json.loads(
    (ROOT / "tests/fixtures/target_api/target_wire_v1.json").read_text()
)
NOW = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def test_the_server_pins_the_specified_request_key_sets() -> None:
    assert production.RESOLVE_KEYS == set(WIRE["resolve_request"])
    assert production.CONSUME_KEYS == set(WIRE["consume_request"])
    assert production._PRESENTED_KEYS == set(WIRE["presented"])


def test_the_bindings_RUN_their_builders_and_the_server_accepts_what_they_send(
    request: pytest.FixtureRequest,
) -> None:
    """The builders are EXECUTED (not read): the bodies they really send are fed
    to the server's closed-set and presented checks. `consume_run_job` MUST exist:
    its absence fails here (an AttributeError), it is never tolerated."""
    deploy_rig: Rig = request.getfixturevalue("rig")
    job_pair = request.getfixturevalue("job")
    # deploy: admit, resolve, consume
    runtime = deploy_rig.runtime()
    _, trace = _admit(runtime)
    authority = tp.TargetAuthorityProvider(runtime)
    assert authority.consume_dispatch(request=_request(trace)) is None
    calls = [c for c in deploy_rig.client.calls if c[0] in {"resolve", "consume"}]
    resolve_body = next(body for verb, body in calls if verb == "resolve")
    deploy_body = next(body for verb, body in calls if verb == "consume")
    # run_job: its own resolve and consume
    job_rig, job_authority = job_pair
    job_rig.client.consume_answer = {"committed": {}, "lease_expires_at": 1_790_000_000}
    job_authority.resolve_run_job(
        authorization_material={"a": 1}, dispatch_material={"d": 1}, target=TARGET
    )
    job_authority.consume_run_job(request=_Req())
    job_calls = [c for c in job_rig.client.calls if c[0] in {"resolve", "consume"}]
    job_resolve = next(body for verb, body in job_calls if verb == "resolve")
    job_consume = next(body for verb, body in job_calls if verb == "consume")

    for body in (resolve_body, job_resolve):
        assert production._wire_keys(body) == production.RESOLVE_KEYS
        assert set(body) == set(WIRE["resolve_request"])
    for body in (deploy_body, job_consume):
        assert production._wire_keys(body) == production.CONSUME_KEYS
        assert set(body) == set(WIRE["consume_request"])
        assert set(production._presented(body)) == set(WIRE["presented"])
        assert set(body["expected_context"]) == set(WIRE["facts"])


def test_the_bindings_accept_exactly_the_specified_answer() -> None:
    assert set(bindings._CONTEXT_FIELDS) == set(WIRE["context"])
    assert set(bindings._ROOT_FIELDS) == set(WIRE["root"])
    assert set(bindings.CONTROL_FACT_NAMES) == set(WIRE["facts"])
    assert set(production._FACT_NAMES) == set(WIRE["facts"])


def _root(name: str) -> SimpleNamespace:
    return SimpleNamespace(
        public_key_fingerprint=f"sha256:{name}",
        public_key_base64="AA==",
        purpose=f"{name}-purpose",
        custody_domain=f"{name}-custody",
        issuer=f"{name}-issuer",
        key_id=f"{name}-key",
        algorithm="ed25519",
        root_version=f"{name}-1",
        not_before=NOW,
        not_after=NOW,
        revoked=False,
    )


def _server_answer(**plan: object) -> dict[str, Any]:
    facts = {
        name: (7 if name in {"execution_sequence", "attempt_no"} else f"{name}-v")
        for name in WIRE["facts"]
    }
    context = SimpleNamespace(
        host_id="host-a",
        context_digest="sha256:" + "c" * 64,
        expected_foundation_package="pkg",
        candidate_root=_root("cand"),
        installed_root=_root("inst"),
        candidate_audience="ca",
        installed_audience="host-a",
        execution_facts=SimpleNamespace(**facts),
    )
    answer = {
        "dispatch_id": "d-1",
        "resolution_id": context.context_digest,
        "context": production._context_document(context),
        **plan,
    }
    # exactly what travels: the signed JSON body, not the Python objects
    return json.loads(json.dumps(answer, sort_keys=True))


def test_the_bindings_parse_what_the_server_serves_after_a_json_round_trip() -> None:
    answer = _server_answer()
    assert set(answer) == set(WIRE["resolve_answer"])
    assert set(answer["context"]) == set(WIRE["context"])
    resolved = bindings.ResolvedContext.parse(answer)
    assert resolved.control_facts() == production._facts_document(
        SimpleNamespace(
            execution_facts=SimpleNamespace(
                **{n: answer["context"][n] for n in WIRE["facts"]}
            )
        )
    )


def test_a_field_either_side_adds_is_refused_by_the_other() -> None:
    answer = _server_answer()
    answer["context"]["extra"] = "x"
    with pytest.raises(bindings.FoundationBindingsUnavailable):
        bindings.ResolvedContext.parse(answer)
    extra = {**{k: "v" for k in WIRE["consume_request"]}, "extra": 1}
    with pytest.raises(production.ConsumptionRefused):
        production._wire_keys(extra)
    short = {k: "v" for k in WIRE["consume_request"] if k != "lease_id"}
    with pytest.raises(production.ConsumptionRefused):
        production._wire_keys(short)


def test_run_job_resolve_carries_the_specified_job_fields() -> None:
    from vendor_cp.deployment.target_api.consumption import Resolution, _plan_fields

    resolution = Resolution(
        dispatch_id="d",
        target_ref="t",
        resolution_id="r",
        context={},
        operation="run_job",
        plan_snapshot={
            "deploy_binding": {
                "dispatched_job": {"name": "import"},
                "job_binding_names": [],
                "secrets_namespace": "erp",
                "primary_service": "app",
                "images": [
                    {
                        "service": "app",
                        "planned_repository": "r/x",
                        "planned_digest": "sha256:" + "1" * 64,
                        "source": "transfer",
                    }
                ],
            },
            "descriptor_digest": "sha256:" + "2" * 64,
        },
        authorization_descriptor_digest="sha256:" + "2" * 64,
    )
    assert set(_plan_fields(resolution)) == set(WIRE["run_job_resolve_adds"])
