"""R' successor generation: request admission, claim writer and execution.

Synthetic protected-verifier fixtures exercise source contracts, never authority
for a host or acceptance of a real interval.
"""

# ruff: noqa: F811 - imported pytest fixtures intentionally retain owner names
from __future__ import annotations

import copy
import os
from dataclasses import replace
from datetime import timedelta

import pytest
from test_cp_adjudicated_post_acl_recovery import (
    AdjudicatedHost,
    adjudicated,  # noqa: F401
)
from test_cp_adjudicated_successor_recovery import (
    successor,  # noqa: F401
    successor_distinct,  # noqa: F401
)
from test_cp_committed_continuation import committed, fresh_store  # noqa: F401
from test_cp_failed_candidate_recovery import failed, failed_v1  # noqa: F401
from test_cp_post_acl_recovery import post_acl, sign  # noqa: F401
from test_cp_transition import request, store, trust  # noqa: F401

from vendor_cp.deploy_agent.contracts import ContractError, canonical_json, digest
from vendor_cp.deployment import cp_transition as cp


class SuccessorHost(AdjudicatedHost):
    """Reuses R's synthetic suffix host; only the generation hooks differ."""

    def inspect_adjudicated_successor_recovery(self, request, context):
        self.request = request
        self.events.append("inspect-present")
        return canonical_json(
            cp._adjudicated_successor_inspection_expected(request, context)
            | self.inspection_override
        )

    inspection_override: dict = {}

    def stop_and_drain_writers(self, request, nonce):
        self.request, self.nonce = request, nonce
        # Every target-writer mutation follows durable exclusive consumption.
        self.context.prior_store.read(
            cp.adjudicated_successor_frontier_key(self.context), kind="reservation"
        )
        return self.envelope(
            "writers-stopped", {"running_writers": [], "restart_enabled": []}
        )

    def rebind_adjudicated_successor_recovery(self, request, nonce, context):
        basis = request["basis"]
        return self.envelope(
            "adjudicated-successor-rebound",
            {
                "prior_fence_id": basis["current_fence_id"],
                "fence_id": nonce,
                "original_fence_digest": basis["original_fence_digest"],
                "current_fence_digest": basis["current_fence_digest"],
                "historical_measurement_digest": digest(context.measurement),
                "present_measurement_digest": digest(context.present_measurement),
                "adjudication_digest": digest(context.adjudication),
                "measurement": context.present_measurement,
                "heartbeat_rowset_digest": context.adjudication["current_heartbeat"][
                    "rowset_digest"
                ],
                "heartbeat_row_count": 1,
            },
        )


def run(
    successor, *, name="successor-success", fail=None, host_type=SuccessorHost, **kw
):
    context, value, now, verifier, path = successor
    fresh = kw.pop("store", None) or fresh_store(context.original, name)
    host = host_type(context, fresh, fail=fail)
    result = cp.execute_adjudicated_successor_recovery(
        canonical_json(value),
        request_path=path,
        bundle_path=None,
        verifier=verifier,
        host=host,
        store=fresh,
        recovery={},
        context=context,
        clock=lambda: now,
    )
    return fresh, host, result


def snapshot(root):
    return {
        p.name: (p.read_bytes(), p.stat().st_mtime_ns)
        for p in sorted(root.iterdir())
        if p.is_file()
    }


def code(excinfo):
    return excinfo.value.code


# ---- request admission (F3) -------------------------------------------------


def test_request_validates_and_dispatches(successor):
    context, value, now, verifier, _ = successor
    identity = verifier.policy.identity
    checked = cp.validate_adjudicated_successor_request(
        value, identity=identity, now=now
    )
    assert checked == value
    assert cp.validate_any_request(value, identity=identity, now=now) == value
    assert (
        cp.load_adjudicated_successor_request(
            canonical_json(value), identity=identity, now=now
        )
        == value
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "plan",
        "identity",
        "expired",
        "future",
        "run",
        "heads",
        "image",
        "adj-digest",
        "present",
        "rowset",
        "frontier",
        "same-measurements",
        "relation",
        "acl-restored",
        "failure",
        "context-alias",
        "fence-nonce",
        "schema",
        "extra",
    ],
)
def test_request_admission_refusals(successor, mutation):
    _, value, now, verifier, _ = successor
    crossed = copy.deepcopy(value)
    when = now
    if mutation == "plan":
        crossed["plan_digest"] = digest({"plan": 1})
    elif mutation == "identity":
        crossed["host"] = "another-host"
    elif mutation == "expired":
        when = now + timedelta(days=2)
    elif mutation == "future":
        when = now - timedelta(days=2)
    elif mutation == "run":
        crossed["authorization_run_id"] = 0
    elif mutation == "heads":
        crossed["target"]["heads"] = ["b", "a"]
    elif mutation == "image":
        crossed["target"]["image_digest"] = crossed["source"]["image_digest"]
    elif mutation == "adj-digest":
        crossed["basis"]["adjudication_digest"] = digest({"x": 1})
    elif mutation == "present":
        crossed["basis"]["present_measurement_digest"] = digest({"x": 2})
    elif mutation == "rowset":
        crossed["basis"]["current_heartbeat_rowset_digest"] = digest({"x": 3})
    elif mutation == "frontier":
        crossed["basis"]["frontier_measurement_digest"] = digest({"x": 4})
    elif mutation == "same-measurements":
        crossed["adjudication"]["present_measurement_digest"] = crossed["adjudication"][
            "historical_measurement_digest"
        ]
    elif mutation == "relation":
        crossed["adjudication"]["permitted_difference"]["relation_identity_digest"] = (
            digest(["public", "other"])
        )
    elif mutation == "acl-restored":
        crossed["basis"]["acl_restored_digest"] = digest({"x": 5})
    elif mutation == "failure":
        crossed["basis"]["failure_digest"] = digest({"x": 6})
    elif mutation == "context-alias":
        crossed["basis"]["context_digest"] = crossed["basis"][
            "predecessor_context_digest"
        ]
    elif mutation == "fence-nonce":
        crossed["basis"]["failed_host_nonce"] = "d" * 64
    elif mutation == "schema":
        crossed["schema"] = "dotmac.cp_adjudicated_post_acl_request/1"
    else:
        crossed["unexpected"] = True
    if mutation not in {"plan", "schema", "extra"}:
        crossed["plan_digest"] = cp.transition_plan_digest(crossed)
    with pytest.raises(ContractError):
        cp.validate_any_request(crossed, identity=verifier.policy.identity, now=when)


# ---- claim writer (F2) ------------------------------------------------------


def test_claim_is_exclusive_created_in_the_derived_store_only(successor):
    context, value, *_ = successor
    earlier = {
        s.root: snapshot(s.root) for s in cp._adjudicated_successor_stores(context)[1:]
    }
    own = set(os.listdir(context.prior_store.root))
    raw = context.prior_store.reserve_adjudicated_successor_frontier(
        context, value, host_nonce="a" * 64, fresh_reservation_digest=digest({"r": 1})
    )
    key = cp.adjudicated_successor_frontier_key(context)
    assert context.prior_store.read(key, kind="reservation") == raw
    assert set(os.listdir(context.prior_store.root)) - own == {
        context.prior_store._name(key, "reservation")
    }
    assert all(snapshot(root) == before for root, before in earlier.items())
    with pytest.raises(FileExistsError):
        context.prior_store.reserve_adjudicated_successor_frontier(
            context,
            value,
            host_nonce="b" * 64,
            fresh_reservation_digest=digest({"r": 2}),
        )
    assert context.prior_store.read(key, kind="reservation") == raw


@pytest.mark.parametrize("which", [1, 2, 3, 4])
def test_claim_aimed_at_an_earlier_store_refuses_and_writes_nothing(successor, which):
    context, value, *_ = successor
    target = cp._adjudicated_successor_stores(context)[which]
    before = snapshot(target.root)
    with pytest.raises(ContractError) as refused:
        target.reserve_adjudicated_successor_frontier(
            context,
            value,
            host_nonce="a" * 64,
            fresh_reservation_digest=digest({"r": 1}),
        )
    assert code(refused) == "adjudicated_successor_claim_store_refused"
    assert snapshot(target.root) == before
    assert not list(target.root.glob("*.reservation.json")) or all(
        cp.adjudicated_successor_frontier_key(context) not in name
        for name in os.listdir(target.root)
    )


def test_claim_writer_refuses_the_wrong_generation_and_shape(successor):
    context, value, *_ = successor
    with pytest.raises(ContractError) as refused:
        context.prior_store.reserve_adjudicated_successor_frontier(
            context.predecessor,
            value,
            host_nonce="a" * 64,
            fresh_reservation_digest=digest({"r": 1}),
        )
    assert code(refused) == "unsupported_recovery_generation"
    bad = copy.deepcopy(value)
    bad["extra"] = 1
    with pytest.raises(ContractError):
        context.prior_store.reserve_adjudicated_successor_frontier(
            context,
            bad,
            host_nonce="a" * 64,
            fresh_reservation_digest=digest({"r": 1}),
        )


def test_claim_writer_requires_the_derived_store(successor, monkeypatch, tmp_path):
    context, value, *_ = successor
    monkeypatch.setattr(
        cp, "_adjudicated_successor_store_path", lambda _r: tmp_path / "elsewhere"
    )
    before = snapshot(context.prior_store.root)
    with pytest.raises(ContractError) as refused:
        context.prior_store.reserve_adjudicated_successor_frontier(
            context,
            value,
            host_nonce="a" * 64,
            fresh_reservation_digest=digest({"r": 1}),
        )
    assert code(refused) == "adjudicated_successor_canonical_store_mismatch"
    assert snapshot(context.prior_store.root) == before


# ---- execution ---------------------------------------------------------------


def test_success_consumes_one_claim_and_keeps_every_earlier_store_read_only(
    successor,
):
    context, value, *_ = successor
    earlier = {
        s.root: snapshot(s.root) for s in cp._adjudicated_successor_stores(context)[1:]
    }
    own = snapshot(context.prior_store.root)
    cp.verify_adjudicated_successor_frontier(context, value)
    assert snapshot(context.prior_store.root) == own
    fresh, host, result = run(successor)
    receipt = cp.verify_any_receipt(
        fresh.read(result, kind="receipt"),
        store=fresh,
        request=value,
        host_nonce=host.nonce,
        recovery={},
        routing_gate=True,
        post_acl_contexts={context.context_digest: context},
    )
    assert receipt["phase"] == "complete"
    assert receipt["predecessor_context_digest"] == context.predecessor.context_digest
    assert receipt["successor_context_digest"] == context.context_digest
    assert all(flag is False for flag in receipt["unavailable_assurance"].values())
    assert host.events.count("inspect-present") == 2
    assert host.events.index("writers-stopped") < host.events.index(
        "adjudicated-successor-rebound"
    )
    assert host.events.index("pre-routing-verified") < host.events.index(
        "routing-restored"
    )
    assert all(snapshot(root) == before for root, before in earlier.items())
    after = snapshot(context.prior_store.root)
    assert set(after) - set(own) == {
        context.prior_store._name(
            cp.adjudicated_successor_frontier_key(context), "reservation"
        )
    }
    assert all(after[name] == own[name] for name in own)


def test_complete_receipt_can_anchor_next_ordinary_transition(successor):
    context, value, *_ = successor
    fresh, _, result = run(successor)
    future = request()
    future["source"] = value["target"]
    future["previous_receipt_digest"] = result
    cp.verify_predecessor(
        future,
        store=fresh,
        recovery={},
        post_acl_contexts={context.context_digest: context},
    )
    with pytest.raises(ContractError, match="adjudicated_successor_context_missing"):
        cp.verify_predecessor(future, store=fresh, recovery={})


def test_receipt_registry_refuses_crossed_context_types(successor, adjudicated):
    context, value, *_ = successor
    fresh, host, result = run(successor)
    with pytest.raises(ContractError, match="adjudicated_successor_context_missing"):
        cp.verify_any_receipt(
            fresh.read(result, kind="receipt"),
            store=fresh,
            request=value,
            host_nonce=host.nonce,
            recovery={},
            post_acl_contexts={context.context_digest: context.predecessor},
        )


@pytest.mark.parametrize(
    "failure",
    [
        "adjudicated-successor-rebound",
        "migrated-target-heads",
        "candidate-ready",
        "candidate-removed-fenced",
        "acl-restored",
        "full-ready",
        "pre-routing-verified",
        "routing-restored",
    ],
)
def test_failure_consumes_the_single_claim_and_compensates(successor, failure):
    context, value, *_ = successor
    with pytest.raises(RuntimeError, match=failure):
        run(successor, fail=failure)
    context.prior_store.read(
        cp.adjudicated_successor_frontier_key(context), kind="reservation"
    )
    # The contained attempt is consumed; this generation's failure is not a
    # predecessor, and no second attempt can verify or be admitted.
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)
    with pytest.raises(FileExistsError):
        context.prior_store.reserve_adjudicated_successor_frontier(
            context,
            value,
            host_nonce="a" * 64,
            fresh_reservation_digest=digest({"r": 1}),
        )


# ---- fresh store (F2) -------------------------------------------------------


@pytest.mark.parametrize("which", [0, 1, 2, 3, 4])
def test_fresh_store_cannot_be_any_earlier_store(successor, which):
    context, *_ = successor
    reused = cp._adjudicated_successor_stores(context)[which]
    claims = {
        s.root: snapshot(s.root) for s in cp._adjudicated_successor_stores(context)
    }
    with pytest.raises(ContractError) as refused:
        run(successor, store=reused)
    assert code(refused) == "recovery_store_reused"
    assert all(snapshot(root) == before for root, before in claims.items())


def test_fresh_store_alias_by_symlink_is_refused(successor, tmp_path):
    context, *_ = successor
    link = tmp_path / "alias"
    link.symlink_to(context.prior_store.root)
    with pytest.raises(ContractError) as refused:
        run(successor, store=cp.ArtifactStore(link))
    assert code(refused) == "recovery_store_reused"


def test_fresh_store_must_be_empty(successor):
    context, *_ = successor
    used = fresh_store(context.original, "not-empty")
    used.put(canonical_json({"leftover": True}))
    with pytest.raises(ContractError) as refused:
        run(successor, store=used)
    assert code(refused) == "recovery_store_not_fresh"
    assert not list(context.prior_store.root.glob("*.reservation.json")) or (
        cp.adjudicated_successor_frontier_key(context)
        not in "".join(os.listdir(context.prior_store.root))
    )


# ---- live pins bound in the request (F3) ------------------------------------


@pytest.mark.parametrize(
    "override",
    [
        {"measurement": "other"},
        {"heartbeat_rowset_digest": "sha256:" + "1" * 64},
        {"heartbeat_row_count": 2},
        {"heartbeat_row_count": 0},
        {"fence": {"holding": False}},
        {"fence": {"holding": True, "fence_id": "e" * 64, "fence_digest": "x"}},
        {"extra": 1},
    ],
)
def test_live_pins_refuse_before_any_claim_or_host_mutation(successor, override):
    context, value, *_ = successor
    expected = cp._adjudicated_successor_inspection_expected(value, context)

    class DriftHost(SuccessorHost):
        def inspect_adjudicated_successor_recovery(self, request, context):
            self.events.append("inspect-present")
            document = copy.deepcopy(expected)
            if override.get("measurement") == "other":
                document["measurement"] = cp.read_json(
                    canonical_json(context.measurement)
                )
                document["measurement"]["relations"][0][5] += 1
            else:
                document.update(override)
            return canonical_json(document)

    before = snapshot(context.prior_store.root)
    with pytest.raises(ContractError):
        run(successor, host_type=DriftHost)
    assert snapshot(context.prior_store.root) == before


def test_pins_come_from_the_request_not_from_constants(successor):
    context, value, *_ = successor
    # A differently pinned (but internally consistent) request needs a different
    # context; the same host reading is then refused, so nothing is hard-coded.
    other = replace(
        context,
        adjudication={
            **context.adjudication,
            "current_heartbeat": {
                "row_count": 1,
                "rowset_digest": digest({"rowset": "different"}),
            },
        },
    )
    host_reading = cp._adjudicated_successor_inspection_expected(value, context)
    with pytest.raises(ContractError):
        cp._validate_adjudicated_successor_inspection(host_reading, value, other)
    cp._validate_adjudicated_successor_inspection(host_reading, value, context)


# ---- F5: recursion closure --------------------------------------------------


def test_successor_context_is_refused_by_every_r_generation(successor):
    context, value, *_ = successor
    for call in (
        lambda: cp._post_acl_ancestors(context),
        lambda: cp.adjudicated_post_acl_basis(context),
        lambda: cp.verify_adjudicated_post_acl_frontier(context, value),
        lambda: context.prior_store.reserve_adjudicated_post_acl_frontier(
            context, value, host_nonce="a" * 64, fresh_reservation_digest="x"
        ),
    ):
        with pytest.raises(ContractError) as refused:
            call()
        assert code(refused) == "unsupported_recovery_generation"
    with pytest.raises(ContractError) as refused:
        cp.verify_adjudicated_successor_frontier(context.predecessor, value)
    assert code(refused) == "unsupported_recovery_generation"


@pytest.mark.parametrize(
    "fault", ["measurement", "rowset", "row-count", "fence-not-holding"]
)
def test_second_inspection_drift_refuses_fails_closed_and_keeps_the_claim(
    successor, fault
):
    """Drift after writers are stopped is the live-state race R' must close."""
    context, value, *_ = successor
    hosts = []

    class SecondDriftHost(SuccessorHost):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            hosts.append(self)
            self.inspections = 0

        def inspect_adjudicated_successor_recovery(self, request, context):
            self.inspections += 1
            document = cp._adjudicated_successor_inspection_expected(request, context)
            if self.inspections == 2:
                document = copy.deepcopy(document)
                if fault == "measurement":
                    document["measurement"]["relations"][0][5] += 1
                elif fault == "rowset":
                    document["heartbeat_rowset_digest"] = digest({"drift": 1})
                elif fault == "row-count":
                    document["heartbeat_row_count"] = 2
                else:
                    document["fence"]["holding"] = False
            self.events.append("inspect-present")
            return canonical_json(document)

    with pytest.raises(ContractError):
        run(successor, host_type=SecondDriftHost)
    host = hosts[0]
    assert host.inspections == 2
    # Writers were stopped before the drift was seen, so the attempt compensated.
    assert "writers-stopped" in host.events
    assert "failure" in host.events
    assert "adjudicated-successor-rebound" not in host.events
    # The single claim stays consumed: no second attempt, and this generation's
    # failure is not a predecessor.
    context.prior_store.read(
        cp.adjudicated_successor_frontier_key(context), kind="reservation"
    )
    with pytest.raises(FileExistsError):
        context.prior_store.reserve_adjudicated_successor_frontier(
            context,
            value,
            host_nonce="a" * 64,
            fresh_reservation_digest=digest({"r": 1}),
        )
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)


def test_end_to_end_through_the_real_store_derivation_with_distinct_revisions(
    successor_distinct, monkeypatch, tmp_path
):
    context, value, *_ = successor_distinct
    failed_revision = context.request["operator_revision"]
    older = context.historical.request["operator_revision"]
    assert failed_revision != older and failed_revision[:8] != older[:8]
    derived = cp.POST_ACL_INSTALLATION_ROOT / failed_revision[:8] / "artifact-store"
    assert context.prior_store.root == derived
    assert cp._adjudicated_successor_store_path(context.request) == derived
    cp.verify_adjudicated_successor_frontier(context, value)
    fresh, host, result = run(successor_distinct)
    receipt = cp.verify_any_receipt(
        fresh.read(result, kind="receipt"),
        store=fresh,
        request=value,
        host_nonce=host.nonce,
        recovery={},
        routing_gate=True,
        post_acl_contexts={context.context_digest: context},
    )
    assert receipt["phase"] == "complete"
    # A different installation root re-derives another location and refuses.
    monkeypatch.setattr(cp, "POST_ACL_INSTALLATION_ROOT", tmp_path / "elsewhere")
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)
