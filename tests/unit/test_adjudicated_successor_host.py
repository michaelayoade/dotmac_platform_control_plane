"""Successor host composition: live reads, closed bindings, no echoed pins.

The gh/Docker/PG/fence transports are fixture boundaries; the real successor
context from the core fixtures is bound. Hosted CI only for the host module.
"""

# ruff: noqa: F811 - imported pytest fixtures intentionally retain owner names
from __future__ import annotations

import copy
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_cp_adjudicated_post_acl_recovery import adjudicated  # noqa: F401
from test_cp_adjudicated_successor_recovery import successor  # noqa: F401
from test_cp_committed_continuation import committed  # noqa: F401
from test_cp_failed_candidate_recovery import failed, failed_v1  # noqa: F401
from test_cp_post_acl_recovery import post_acl  # noqa: F401
from test_cp_transition import request, store, trust  # noqa: F401

from vendor_cp.deploy_agent.contracts import ContractError, canonical_json, read_json
from vendor_cp.deployment import cp_transition as cp
from vendor_cp.deployment import cp_transition_host as module


@pytest.fixture
def live(successor, tmp_path, monkeypatch):
    context, value, *_ = successor
    monkeypatch.setattr(
        module,
        "_protected_executable_digest",
        lambda path: (
            "sha256:" + ("5" * 64 if path == Path("/usr/bin/docker") else "6" * 64)
        ),
    )
    config = module.CpTransitionHostConfig(
        repository_root=tmp_path,
        deploy_directory=tmp_path,
        target_descriptor=tmp_path / "target.toml",
        source_image=f"{module.IMAGE_REPOSITORY}@sha256:{'1' * 64}",
        target_image=f"{module.IMAGE_REPOSITORY}@sha256:{'2' * 64}",
        postgres_image=f"postgres@sha256:{'3' * 64}",
        maintenance_helper=tmp_path / "maintenance",
        maintenance_helper_digest="sha256:" + "4" * 64,
        external_ready_url=module.EXTERNAL_READY_URL,
        candidate_port=18100,
        docker_binary_digest="sha256:" + "5" * 64,
        git_binary=Path("/usr/bin/git"),
        git_binary_digest="sha256:" + "6" * 64,
        operator_revision=value["operator_revision"],
    )
    host = module.ExistingCpTransitionHost(
        config,
        store=cp.ArtifactStore(tmp_path),
        recovery={},
        post_acl_recovery_context=context,
        post_acl_contexts={context.context_digest: context},
    )
    events: list[object] = []
    state = SimpleNamespace(
        host=host,
        request=value,
        context=context,
        measurement=copy.deepcopy(context.present_measurement),
        catalogue=context.prior_store.read(context.measurement["catalogue_digest"]),
        rowset=context.adjudication["current_heartbeat"]["rowset_digest"],
        row_count=1,
        holding=True,
        events=events,
        nonce="7" * 64,
        writers_stopped_calls=0,
    )
    connection = SimpleNamespace(
        execute=lambda statement: SimpleNamespace(all=lambda: [])
    )
    monkeypatch.setattr(host, "_connect", lambda *a: nullcontext(connection))
    monkeypatch.setattr(host, "_identity", lambda *a: events.append("identity"))
    monkeypatch.setattr(host, "_check_fence_baseline", lambda *a: events.append("acl"))
    monkeypatch.setattr(
        host, "_strict", lambda *a: events.append("strict") or host.proof
    )
    monkeypatch.setattr(host, "_http", lambda *a, **k: events.append("http"))
    monkeypatch.setattr(host, "_inspect_installation", lambda *a: events.append("inst"))
    monkeypatch.setattr(
        host,
        "_post_acl_target_runtime",
        lambda request, *, stopped: events.append(("runtime", stopped)),
    )
    monkeypatch.setattr(
        module, "read_current_migration_heads", lambda c: value["target"]["heads"]
    )
    monkeypatch.setattr(
        module.candidate_roles,
        "require_planned_target_only_connect",
        lambda *a, **k: events.append("forecast"),
    )

    def measure(c):
        events.append("measure")
        measured = copy.deepcopy(state.measurement)
        measured.pop("catalogue_digest")
        measured["catalogue_bytes"] = state.catalogue
        return measured

    monkeypatch.setattr(module, "measure_candidate_quiescence", measure)
    monkeypatch.setattr(
        module,
        "measure_complete_heartbeat_rowset",
        lambda c: (state.rowset, state.row_count),
    )
    monkeypatch.setattr(
        module.transition_fence,
        "fence_is_holding",
        lambda c, proof: events.append("holding") or state.holding,
    )
    monkeypatch.setattr(
        module.transition_fence,
        "fence_writers",
        lambda *a, **k: pytest.fail("unapproved fence mutation"),
    )
    monkeypatch.setattr(host.store, "put", lambda raw: cp.raw_digest(raw))
    monkeypatch.setattr(
        host.store,
        "read",
        lambda *a, **k: canonical_json({"host_nonce": state.nonce}),
    )
    return state


def reading(state):
    return read_json(
        state.host.inspect_adjudicated_successor_recovery(state.request, state.context)
    )


def refused(state, document):
    with pytest.raises(ContractError):
        cp._validate_adjudicated_successor_inspection(
            document, state.request, state.context
        )


def test_inspection_is_computed_from_live_reads_and_admitted(live, monkeypatch):
    # Poison the expectation: the host must not consult it to build its reading.
    monkeypatch.setattr(
        cp,
        "_adjudicated_successor_inspection_expected",
        lambda *a: pytest.fail("host echoed the expectation"),
    )
    document = reading(live)
    monkeypatch.undo()
    cp._validate_adjudicated_successor_inspection(document, live.request, live.context)
    assert document["fence"] == {
        "holding": True,
        "fence_id": live.context.proof.fence_id,
        "fence_digest": live.context.proof.digest(),
    }
    assert "measure" in live.events and "holding" in live.events
    assert live.host._request is live.request


@pytest.mark.parametrize(
    "fault",
    [
        "counter",
        "catalogue",
        "server-start",
        "rowset",
        "zero-rows",
        "two-rows",
        "fence-not-holding",
    ],
)
def test_each_live_input_changes_the_reading_and_is_refused(live, fault):
    baseline = reading(live)
    cp._validate_adjudicated_successor_inspection(baseline, live.request, live.context)
    if fault == "counter":
        live.measurement["relations"][0][5] += 1
    elif fault == "catalogue":
        live.catalogue += b"changed"
    elif fault == "server-start":
        live.measurement["server_start"] = "changed"
    elif fault == "rowset":
        live.rowset = "sha256:" + "a" * 64
    elif fault == "zero-rows":
        live.row_count = 0
    elif fault == "two-rows":
        live.row_count = 2
    else:
        live.holding = False
    perturbed = reading(live)
    assert perturbed != baseline
    refused(live, perturbed)


def test_unavailable_live_measurement_cannot_claim_admission(live, monkeypatch):
    def unavailable(connection):
        raise RuntimeError("statistics unavailable")

    monkeypatch.setattr(module, "measure_candidate_quiescence", unavailable)
    with pytest.raises(RuntimeError):
        reading(live)
    assert live.host._request is None


def test_bound_refuses_an_unknown_schema(live):
    unknown = copy.deepcopy(live.request)
    unknown["schema"] = "dotmac.cp_unknown_request/1"
    live.host._request = unknown
    with pytest.raises(ContractError, match="host_request_schema_unsupported"):
        live.host._bound(unknown, live.nonce)
    missing = {"database": "cp"}
    live.host._request = missing
    with pytest.raises(ContractError, match="host_request_schema_unsupported"):
        live.host._bound(missing, live.nonce)


def test_binding_refuses_crossed_contexts_and_requests(live):
    other = copy.deepcopy(live.request)
    other["basis"]["context_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ContractError, match="adjudicated_successor_context_mismatch"):
        live.host.inspect_adjudicated_successor_recovery(other, live.context)
    with pytest.raises(ContractError, match="adjudicated_successor_context_mismatch"):
        live.host.inspect_adjudicated_successor_recovery(
            live.request, copy.copy(live.context)
        )
    live.host._post_acl_recovery_context = live.context.predecessor
    with pytest.raises(ContractError, match="adjudicated_successor_context_required"):
        live.host._bound(live.request, live.nonce)


def test_operator_revision_must_match_the_signed_request(live):
    live.host.config = replace(live.host.config, operator_revision="0" * 40)
    with pytest.raises(ContractError, match="post_acl_operator_revision_mismatch"):
        live.host.inspect_adjudicated_successor_recovery(live.request, live.context)


def test_stop_and_drain_marks_the_successor_as_post_acl(live, monkeypatch):
    monkeypatch.setattr(live.host, "_writers", lambda: [])
    live.host.inspect_adjudicated_successor_recovery(live.request, live.context)
    live.host.stop_and_drain_writers(live.request, live.nonce)
    assert live.host._post_acl_writers_stopped is True
    assert ("runtime", False) in live.events


def test_candidate_ready_has_an_explicit_successor_branch(live):
    live.host.inspect_adjudicated_successor_recovery(live.request, live.context)
    # The synthetic runtime stops it later; the point is that the successor
    # schema is dispatched, never refused as an unsupported candidate request.
    with pytest.raises(ContractError) as refused:
        live.host.candidate_ready(live.request, live.nonce)
    assert refused.value.code in {"recovery_missing", "image_identity_mismatch"}


def drift_after_stop(live, fault):
    live.host.inspect_adjudicated_successor_recovery(live.request, live.context)
    live.host._writers = lambda: []
    live.host.stop_and_drain_writers(live.request, live.nonce)
    if fault == "counter":
        live.measurement["relations"][0][5] += 1
    elif fault == "rowset":
        live.rowset = "sha256:" + "a" * 64
    elif fault == "restart":
        live.measurement["server_start"] = "changed"
    elif fault == "rows":
        live.row_count = 2
    else:
        live.holding = False


@pytest.mark.parametrize("fault", ["counter", "rowset", "restart", "rows", "fence"])
def test_post_stop_movement_refuses_before_any_fence_mutation(live, fault):
    drift_after_stop(live, fault)
    with pytest.raises(ContractError):
        live.host.rebind_adjudicated_successor_recovery(
            live.request, live.nonce, live.context
        )
    assert live.host._post_acl_writers_stopped is False


def test_rebind_retains_live_boundaries_and_fences_from_the_context_proof(
    live, monkeypatch
):
    live.host.inspect_adjudicated_successor_recovery(live.request, live.context)
    live.host._writers = lambda: []
    live.host.stop_and_drain_writers(live.request, live.nonce)
    proof = replace(live.context.proof, fence_id=live.nonce)
    calls = []

    def fence(connection, **kwargs):
        calls.append(kwargs)
        return proof

    monkeypatch.setattr(module.transition_fence, "fence_writers", fence)
    monkeypatch.setattr(
        live.host,
        "_evidence",
        lambda r, n, k, v: canonical_json(
            {
                "schema": "dotmac.cp_transition_evidence/2",
                "request_digest": cp.request_digest(r),
                "host_nonce": n,
                "kind": k,
                "result": v,
            }
        ),
    )
    observed = read_json(
        live.host.rebind_adjudicated_successor_recovery(
            live.request, live.nonce, live.context
        )
    )
    assert calls[0]["prior"] is live.context.proof
    assert calls[0]["expected_prior_fence_id"] == live.context.host_nonce
    assert observed["kind"] == "adjudicated-successor-rebound"
    cp._validate_adjudicated_successor_evidence(
        observed,
        request=live.request,
        nonce=live.nonce,
        kind="adjudicated-successor-rebound",
        store=live.context.prior_store,
        evidence={},
        recovery={},
        context=live.context,
    )


def test_rebind_requires_stopped_writers_and_a_new_nonce(live):
    live.host.inspect_adjudicated_successor_recovery(live.request, live.context)
    with pytest.raises(ContractError, match="post_acl_writers_stop_required"):
        live.host.rebind_adjudicated_successor_recovery(
            live.request, live.nonce, live.context
        )


def test_current_database_refuses_the_wrong_context_type(live):
    with pytest.raises(ContractError, match="adjudicated_successor_context_required"):
        live.host._post_acl_current_database(
            SimpleNamespace(execute=lambda s: SimpleNamespace(all=lambda: [])),
            live.request,
            live.context.predecessor,
        )
