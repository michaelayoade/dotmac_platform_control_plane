"""R' successor generation: core context, frontier verifier and Variant N ruling.

Synthetic protected-verifier fixtures exercise source contracts, never authority
for a host or acceptance of a real interval. Receipt/execute, operator and host
behaviour belong to later commits.
"""

# ruff: noqa: F811 - imported pytest fixtures intentionally retain owner names
from __future__ import annotations

import copy
import json
from dataclasses import replace

import pytest
from test_cp_adjudicated_post_acl_recovery import (
    AdjudicatedHost,
    adjudicated,  # noqa: F401
)
from test_cp_committed_continuation import committed, fresh_store  # noqa: F401
from test_cp_failed_candidate_recovery import failed, failed_v1  # noqa: F401
from test_cp_post_acl_recovery import post_acl, sign  # noqa: F401
from test_cp_transition import request, store, trust  # noqa: F401

from vendor_cp.deploy_agent.contracts import ContractError, canonical_json, digest
from vendor_cp.deployment import cp_transition as cp

ASSURANCES = list(cp.AclOpenIntervalAssuranceV1.__annotations__)


def ruling_for(historical, present, *, acl_restored, failure, report=None, result=None):
    return {
        "schema": "dotmac.cp_acl_open_interval_adjudication/1",
        "acknowledgement": "ACL_OPEN_INTERVAL_NOT_ATTRIBUTED",
        "historical_measurement_digest": digest(historical),
        "present_measurement_digest": digest(present),
        "permitted_difference": {
            "schema": "public",
            "relation": "relay_heartbeats",
            "relation_identity_digest": digest(["public", "relay_heartbeats"]),
            "counter": "n_tup_upd",
            "direction": "increase",
        },
        "current_heartbeat": {"row_count": 1, "rowset_digest": digest({"rowset": 2})},
        "interval": {
            "acl_restored_digest": acl_restored,
            "failure_digest": failure,
            "failed_result_digest": result or digest({"result": "failed"}),
        },
        "evidence": {"m0_report_digest": report or digest({"m0": "report"})},
        "unavailable_assurance": dict.fromkeys(ASSURANCES, False),
    }


def bump_heartbeat(measurement, amount=5):
    present = copy.deepcopy(measurement)
    row = next(
        r for r in present["relations"] if r[:2] == ["public", "relay_heartbeats"]
    )
    row[5] += amount
    return present


def build_successor(adjudicated, trust, monkeypatch, *, revision=None):
    """Materialize a failed adjudicated attempt and the successor request.

    With `revision` the failed attempt is signed by a distinct workflow revision,
    so its store is derived at a path distinct from every earlier generation and
    the real derivation (no monkeypatch of it) is exercised end to end.
    """
    predecessor, prior, now, verifier, path = adjudicated
    _, _, _, cert, files = trust
    original_verifier = verifier
    original_revision = cert["buildSignerDigest"]
    if revision is not None:
        proof_path = verifier.policy.environment_protection_proof.with_name(
            "protection-distinct.json"
        )
        proof_bytes = canonical_json(
            {
                **cp.read_json(files[verifier.policy.environment_protection_proof]),
                "workflow_revision": revision,
            }
        )
        files[proof_path] = proof_bytes
        verifier = cp.GhAttestationVerifier(
            replace(
                verifier.policy,
                workflow_revision=revision,
                environment_protection_proof=proof_path,
                environment_protection_digest=cp.raw_digest(proof_bytes),
            )
        )
        prior = copy.deepcopy(prior)
        prior["operator_revision"] = revision
        prior["plan_digest"] = cp.transition_plan_digest(prior)
        for key in ("buildSignerDigest", "sourceRepositoryDigest", "buildConfigDigest"):
            cert[key] = revision
        sign(prior, trust, path)
    fresh = fresh_store(predecessor.historical.original, "adjudicated-failed")
    historical = cp.HistoricalCommittedAuthorization(
        verifier.policy,
        verifier.verify(
            prior, request_path=path, bundle_path=None, now=now
        ).verification_bytes,
        now,
        now,
        "request.json",
        cp._read_protected(verifier.policy.environment_protection_proof),
        digest({"authority": "failed adjudicated attempt"}),
    )
    host = AdjudicatedHost(predecessor, fresh, fail="full-ready")
    with pytest.raises(RuntimeError, match="full-ready"):
        cp.execute_adjudicated_post_acl_recovery(
            canonical_json(prior),
            request_path=path,
            bundle_path=None,
            verifier=verifier,
            host=host,
            store=fresh,
            recovery={},
            context=predecessor,
            clock=lambda: now,
        )
    for key in ("buildSignerDigest", "sourceRepositoryDigest", "buildConfigDigest"):
        cert[key] = original_revision
    proof = replace(predecessor.historical.proof, fence_id=host.nonce)
    fresh.put(canonical_json(proof.to_document()))
    if revision is None:
        # The synthetic fixture shares one operator revision, so the store location
        # is pinned here; the derivation itself is exercised below and by the
        # distinct-revision fixture.
        canonical = predecessor.historical.prior_store.root.parent / "successor-store"
        monkeypatch.setattr(
            cp, "_adjudicated_successor_store_path", lambda _r: canonical
        )
    else:
        canonical = cp._adjudicated_successor_store_path(prior)
        canonical.parent.mkdir(parents=True)
    fresh.root.rename(canonical)
    fresh.root = canonical
    evidence = {}
    for item in fresh.root.glob("*.evidence.json"):
        document = json.loads(item.read_bytes())
        if (
            isinstance(document, dict)
            and document.get("schema") == "dotmac.cp_transition_evidence/2"
        ):
            evidence[document["kind"]] = cp.raw_digest(item.read_bytes())
    cleanup = cp.read_json(fresh.read(evidence["candidate-removed-fenced"]))["result"]
    receipts = list(fresh.root.glob("*.receipt.json"))
    assert len(receipts) == 1
    spent = predecessor.historical.prior_store.read(
        cp.post_acl_recovery_frontier_key(predecessor.historical), kind="reservation"
    )
    present = bump_heartbeat(predecessor.present_measurement)
    ruling = ruling_for(
        predecessor.present_measurement,
        present,
        acl_restored=evidence["acl-restored"],
        failure=evidence["failure"],
    )
    context = cp.AdjudicatedSuccessorRecoveryContext(
        predecessor=predecessor,
        prior_store=fresh,
        request=prior,
        host_nonce=host.nonce,
        historical_authorization=historical,
        proof=proof,
        predecessor_frontier_claim_digest=cp.raw_digest(spent),
        pre_routing_receipt_digest=cp.raw_digest(receipts[0].read_bytes()),
        evidence=evidence,
        quiescence_digest=cleanup["quiescence_digest"],
        inventory={p.name: cp.raw_digest(p.read_bytes()) for p in fresh.root.iterdir()},
        adjudication=ruling,
        present_measurement=present,
        context_digest=digest({"successor": "context"}),
    )
    value = copy.deepcopy(adjudicated[1])
    value.update(
        schema="dotmac.cp_adjudicated_successor_request/1",
        authorization_run_id=902,
        basis=cp.adjudicated_successor_basis(context),
        adjudication=ruling,
    )
    value["plan_digest"] = cp.transition_plan_digest(value)
    sign(value, trust, path)
    return context, value, now, original_verifier, path


@pytest.fixture
def successor(adjudicated, trust, monkeypatch):
    return build_successor(adjudicated, trust, monkeypatch)


@pytest.fixture
def successor_distinct(adjudicated, trust, monkeypatch):
    return build_successor(adjudicated, trust, monkeypatch, revision="d" * 40)


def claim_for(context, value, nonce="a" * 64):
    reservation = digest({"fresh": "reservation"})
    return canonical_json(
        cp._adjudicated_successor_claim(context, value, nonce, reservation)
    )


def test_successor_frontier_verifies_and_pins_exactly_the_failed_attempt(successor):
    context, value, *_ = successor
    cp.verify_adjudicated_successor_frontier(context, value)
    assert set(context.evidence) == (
        cp.ADJUDICATED_POST_ACL_PRE_ACL_EVIDENCE | {"acl-restored", "failure"}
    )
    assert context.historical.proof.digest() != context.proof.digest()
    assert value["basis"]["predecessor_basis"] == context.request["basis"]
    assert value["basis"]["current_fence_id"] == context.host_nonce


def test_successor_plan_digest_is_domain_separated(successor):
    _, value, *_ = successor
    other = copy.deepcopy(value)
    other["schema"] = "dotmac.cp_adjudicated_post_acl_request/1"
    assert cp.transition_plan_digest(value) != cp.transition_plan_digest(other)
    changed = copy.deepcopy(value)
    changed["adjudication"]["evidence"]["m0_report_digest"] = digest({"x": 1})
    assert cp.transition_plan_digest(changed) != value["plan_digest"]


@pytest.mark.parametrize("field", list(cp.AdjudicatedSuccessorBasisV1.__annotations__))
def test_every_successor_basis_binding_refuses(successor, field):
    context, value, *_ = successor
    value = copy.deepcopy(value)
    if field == "predecessor_basis":
        value["basis"][field]["context_digest"] = "sha256:" + "f" * 64
    else:
        value["basis"][field] = (
            "f" * 64
            if field.endswith("_id") or field.endswith("_nonce")
            else "sha256:" + "f" * 64
        )
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)


def test_adjudication_substitution_in_request_refuses(successor):
    context, value, *_ = successor
    value = copy.deepcopy(value)
    value["adjudication"]["evidence"]["m0_report_digest"] = digest({"other": 1})
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)


@pytest.mark.parametrize("field", ASSURANCES)
def test_unavailable_assurance_cannot_be_promoted_to_proof(successor, field):
    context, value, *_ = successor
    crossed = copy.deepcopy(value)
    crossed["adjudication"]["unavailable_assurance"][field] = True
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(
            replace(context, adjudication=crossed["adjudication"]), crossed
        )


def test_assurance_set_is_closed_and_has_no_variant_l_fields():
    assert ASSURANCES == [
        "actor_attribution_proven",
        "external_effects_excluded",
        "intermediate_writes_excluded",
        "business_row_equality_proven",
        "harmlessness_proven",
    ]
    assert not hasattr(cp, "permitted_differences")


def validate(context, ruling, **overrides):
    arguments = {
        "historical_measurement": context.measurement,
        "present_measurement": context.present_measurement,
        "acl_restored_digest": context.evidence["acl-restored"],
        "failure_digest": context.evidence["failure"],
    }
    arguments.update(overrides)
    cp.validate_acl_open_interval_adjudication(ruling, **arguments)


def test_variant_n_ruling_is_admitted(successor):
    context, *_ = successor
    validate(context, context.adjudication)


@pytest.mark.parametrize(
    "mutation",
    [
        "missing-ack",
        "wrong-ack",
        "r-ack",
        "extra",
        "r-schema",
        "relation",
        "counter",
        "direction",
        "row-count",
        "historical",
        "present",
        "acl-restored",
        "failure",
        "no-interval",
        "no-report",
        "bad-result-digest",
        "bad-report-digest",
        "legacy-evidence",
    ],
)
def test_closed_ruling_and_crossed_bindings_refuse(successor, mutation):
    context, *_ = successor
    ruling = copy.deepcopy(context.adjudication)
    if mutation == "missing-ack":
        del ruling["acknowledgement"]
    elif mutation == "wrong-ack":
        ruling["acknowledgement"] = "HARMLESS"
    elif mutation == "r-ack":
        ruling["acknowledgement"] = "HISTORICAL_INTERVAL_NOT_ATTRIBUTED"
    elif mutation == "extra":
        ruling["waiver"] = True
    elif mutation == "r-schema":
        ruling["schema"] = "dotmac.cp_heartbeat_drift_adjudication/1"
    elif mutation in {"relation", "counter", "direction"}:
        ruling["permitted_difference"][mutation] = "different"
    elif mutation == "row-count":
        ruling["current_heartbeat"]["row_count"] = 2
    elif mutation in {"historical", "present"}:
        ruling[mutation + "_measurement_digest"] = digest({"crossed": mutation})
    elif mutation == "acl-restored":
        ruling["interval"]["acl_restored_digest"] = digest({"crossed": 1})
    elif mutation == "failure":
        ruling["interval"]["failure_digest"] = digest({"crossed": 2})
    elif mutation == "no-interval":
        del ruling["interval"]
    elif mutation == "no-report":
        ruling["evidence"] = {}
    elif mutation == "bad-result-digest":
        ruling["interval"]["failed_result_digest"] = "sha256:short"
    elif mutation == "bad-report-digest":
        ruling["evidence"]["m0_report_digest"] = "not-a-digest"
    else:
        ruling["evidence"] = {
            "qualification_assessment_digest": digest({"a": 1}),
            "comparison_digest": digest({"b": 2}),
            "decoder_result_digest": digest({"c": 3}),
        }
    with pytest.raises(ContractError):
        validate(context, ruling)


@pytest.mark.parametrize(
    "mutation",
    [
        "same",
        "decrease",
        "other-counter",
        "insert",
        "other-relation",
        "two-cells",
        "catalogue",
        "reset",
        "restart",
        "track",
        "storage",
    ],
)
def test_measurement_difference_is_decided_by_rs_comparator(successor, mutation):
    context, *_ = successor
    historical = context.measurement
    present = copy.deepcopy(historical)
    heartbeat = ["public", "relay_heartbeats"]
    row = next(r for r in present["relations"] if r[:2] == heartbeat)
    other = next(r for r in present["relations"] if r[:2] != heartbeat)
    if mutation == "same":
        pass
    elif mutation == "decrease":
        row[5] -= 1
    elif mutation == "other-counter":
        row[4] += 1
    elif mutation == "insert":
        row[4] += 1
        row[5] += 1
    elif mutation == "other-relation":
        row[5] += 1
        other[5] += 1
    elif mutation == "two-cells":
        row[5] += 1
        row[6] += 1
    elif mutation == "catalogue":
        row[5] += 1
        present["catalogue_digest"] = digest({"changed": 1})
    elif mutation == "reset":
        row[5] += 1
        present["stats_reset"] = "other"
    elif mutation == "restart":
        row[5] += 1
        present["server_start"] = "other"
    elif mutation == "track":
        row[5] += 1
        present["track_counts"] = not present["track_counts"]
    else:
        row[5] += 1
        row[3] += 1
    ruling = ruling_for(
        historical,
        present,
        acl_restored=context.evidence["acl-restored"],
        failure=context.evidence["failure"],
    )
    with pytest.raises(ContractError):
        validate(context, ruling, present_measurement=present)


def test_validator_delegates_to_rs_comparator_unchanged(successor, monkeypatch):
    context, *_ = successor
    seen = []
    real = cp.validate_heartbeat_drift_adjudication

    def spy(adjudication, **kwargs):
        seen.append(adjudication)
        return real(adjudication, **kwargs)

    monkeypatch.setattr(cp, "validate_heartbeat_drift_adjudication", spy)
    validate(context, context.adjudication)
    assert len(seen) == 1
    assert seen[0]["schema"] == "dotmac.cp_heartbeat_drift_adjudication/1"
    assert all(flag is False for flag in seen[0]["unavailable_assurance"].values())
    assert set(seen[0]["unavailable_assurance"]) == set(
        cp.UnavailableHistoricalAssuranceV1.__annotations__
    )


def test_frontier_key_shares_the_attempt_domain_and_is_distinct(successor):
    context, *_ = successor
    key = cp.adjudicated_successor_frontier_key(context)
    assert key == cp.adjudicated_successor_frontier_key(context)
    assert key != cp.post_acl_recovery_frontier_key(context.historical)
    assert key == digest(
        {
            "schema": "dotmac.cp_failed_candidate_frontier_key/1",
            "original_frontier_key": cp.committed_frontier_key(context.original),
            "failed_request_digest": digest(context.request),
            "failed_host_nonce": context.host_nonce,
        }
    )
    crossed = replace(context, host_nonce="b" * 64)
    assert cp.adjudicated_successor_frontier_key(crossed) != key


def test_canonical_store_is_derived_from_the_signed_revision(successor, monkeypatch):
    context, *_ = successor
    monkeypatch.undo()
    expected = (
        cp.POST_ACL_INSTALLATION_ROOT
        / context.request["operator_revision"][:8]
        / "artifact-store"
    )
    assert cp._adjudicated_successor_store_path(context.request) == expected
    with pytest.raises(ContractError):
        cp._adjudicated_successor_canonical_store(context)


def test_other_store_than_the_derived_one_refuses(successor, monkeypatch, tmp_path):
    context, value, *_ = successor
    monkeypatch.setattr(
        cp, "_adjudicated_successor_store_path", lambda _r: tmp_path / "elsewhere"
    )
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)


def test_owned_claim_verifies_and_closes_the_inventory(successor):
    context, value, *_ = successor
    claim = claim_for(context, value)
    key = cp.adjudicated_successor_frontier_key(context)
    store = context.prior_store
    with pytest.raises((ContractError, FileNotFoundError)):
        cp.verify_adjudicated_successor_frontier(
            context, value, owned_successor_claim=claim
        )
    store._create(store._name(key, "reservation"), claim)
    cp.verify_adjudicated_successor_frontier(
        context, value, owned_successor_claim=claim
    )
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)


def test_owned_claim_with_a_reused_ancestor_nonce_refuses(successor):
    context, value, *_ = successor
    claim = claim_for(context, value, nonce=context.host_nonce)
    key = cp.adjudicated_successor_frontier_key(context)
    store = context.prior_store
    store._create(store._name(key, "reservation"), claim)
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(
            context, value, owned_successor_claim=claim
        )


def test_claim_bound_to_another_request_refuses(successor):
    context, value, *_ = successor
    other = copy.deepcopy(value)
    other["authorization_run_id"] = 903
    claim = claim_for(context, other)
    key = cp.adjudicated_successor_frontier_key(context)
    store = context.prior_store
    store._create(store._name(key, "reservation"), claim)
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(
            context, value, owned_successor_claim=claim
        )


def test_extra_file_in_the_store_refuses(successor):
    context, value, *_ = successor
    (context.prior_store.root / ("e" * 64 + ".evidence.json")).write_bytes(b"{}")
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, value)


@pytest.mark.parametrize("name", ["inspection", "authorization", "failure"])
def test_retained_record_tamper_refuses(successor, name):
    context, value, *_ = successor
    path = context.prior_store.root / context.prior_store._name(
        context.evidence[name], "evidence"
    )
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises((ContractError, ValueError)):
        cp.verify_adjudicated_successor_frontier(context, value)


@pytest.mark.parametrize(
    "mutation",
    [
        "predecessor-type",
        "spent-claim",
        "pre-receipt",
        "evidence-missing",
        "evidence-extra",
        "quiescence",
        "fence-id",
        "inventory",
        "nonce-reuse",
        "present-same",
    ],
)
def test_crossed_context_fields_refuse(successor, mutation):
    context, value, *_ = successor
    if mutation == "predecessor-type":
        crossed = replace(context, predecessor=context.historical)
    elif mutation == "spent-claim":
        crossed = replace(
            context, predecessor_frontier_claim_digest=digest({"other": "claim"})
        )
    elif mutation == "pre-receipt":
        crossed = replace(
            context, pre_routing_receipt_digest=digest({"other": "receipt"})
        )
    elif mutation == "evidence-missing":
        crossed = replace(
            context,
            evidence={k: v for k, v in context.evidence.items() if k != "failure"},
        )
    elif mutation == "evidence-extra":
        crossed = replace(
            context, evidence={**context.evidence, "adjudicated-successor-rebound": "x"}
        )
    elif mutation == "quiescence":
        crossed = replace(context, quiescence_digest=digest({"other": "quiescence"}))
    elif mutation == "fence-id":
        crossed = replace(context, proof=replace(context.proof, fence_id="c" * 64))
    elif mutation == "inventory":
        crossed = replace(context, inventory={})
    elif mutation == "nonce-reuse":
        crossed = replace(context, host_nonce=context.historical.host_nonce)
    else:
        crossed = replace(context, present_measurement=context.measurement)
    with pytest.raises((ContractError, FileNotFoundError)):
        cp.verify_adjudicated_successor_frontier(crossed, value)


def test_successor_request_cannot_reuse_a_prior_authorization_attempt(successor):
    context, value, *_ = successor
    crossed = copy.deepcopy(value)
    crossed["authorization_run_id"] = context.request["authorization_run_id"]
    crossed["authorization_run_attempt"] = context.request["authorization_run_attempt"]
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, crossed)


@pytest.mark.parametrize("field", cp.PLAN_FIELDS)
def test_target_and_identity_must_match_the_contained_attempt(successor, field):
    context, value, *_ = successor
    crossed = copy.deepcopy(value)
    crossed[field] = None if crossed[field] is not None else "x"
    with pytest.raises(ContractError):
        cp.verify_adjudicated_successor_frontier(context, crossed)


def test_historical_authorization_accepts_the_adjudicated_request(successor):
    context, *_ = successor
    context.historical_authorization.verify(context.request)


def test_successor_context_is_not_an_r_ancestor_type():
    """R' closes recursion: R's ancestor check refuses this generation."""
    assert cp.AdjudicatedSuccessorRecoveryContext not in (
        cp.PostAclRecoveryContext,
        cp.AdjudicatedPostAclRecoveryContext,
    )
    with pytest.raises(ContractError):
        cp._post_acl_ancestors(object())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        ("spent-claim", "adjudicated_successor_spent_claim_mismatch"),
        ("evidence-missing", "adjudicated_successor_prefix_mismatch"),
        ("quiescence", "adjudicated_successor_quiescence_mismatch"),
        ("inventory", "adjudicated_successor_inventory"),
        ("nonce-reuse", "adjudicated_successor_reservation_mismatch"),
        ("present-same", "adjudication_measurement_digest_mismatch"),
    ],
)
def test_crossed_context_fields_refuse_at_the_intended_guard(
    successor, mutation, expected
):
    context, value, *_ = successor
    if mutation == "spent-claim":
        crossed = replace(
            context, predecessor_frontier_claim_digest=digest({"other": "claim"})
        )
    elif mutation == "evidence-missing":
        crossed = replace(
            context,
            evidence={k: v for k, v in context.evidence.items() if k != "failure"},
        )
    elif mutation == "quiescence":
        crossed = replace(context, quiescence_digest=digest({"other": "quiescence"}))
    elif mutation == "inventory":
        crossed = replace(context, inventory={})
    elif mutation == "nonce-reuse":
        crossed = replace(context, host_nonce=context.historical.host_nonce)
    else:
        crossed = replace(context, present_measurement=context.measurement)
    with pytest.raises(ContractError) as refused:
        cp.verify_adjudicated_successor_frontier(crossed, value)
    assert refused.value.code == expected


def rebased(context, value, **changes):
    crossed = replace(context, **changes)
    value = copy.deepcopy(value)
    value["basis"] = cp.adjudicated_successor_basis(crossed)
    return crossed, value


def test_context_digest_cannot_alias_an_ancestor(successor):
    context, value, *_ = successor
    for alias in (
        context.predecessor.context_digest,
        context.historical.context_digest,
        context.historical.predecessor.context_digest,
        context.original.context_digest,
    ):
        crossed, request = rebased(context, value, context_digest=alias)
        with pytest.raises(ContractError) as refused:
            cp.verify_adjudicated_successor_frontier(crossed, request)
        assert refused.value.code == "duplicate_recovery_context"


def test_authorization_context_cannot_alias_an_ancestor(successor):
    context, value, *_ = successor
    alias = replace(
        context.historical_authorization,
        context_digest=context.historical.historical_authorization.context_digest,
    )
    crossed, request = rebased(context, value, historical_authorization=alias)
    with pytest.raises(ContractError) as refused:
        cp.verify_adjudicated_successor_frontier(crossed, request)
    assert refused.value.code == "duplicate_authorization_context"


def test_run_attempt_pair_cannot_repeat(successor):
    context, value, *_ = successor
    crossed = copy.deepcopy(value)
    crossed["authorization_run_id"] = context.request["authorization_run_id"]
    crossed["authorization_run_attempt"] = context.request["authorization_run_attempt"]
    with pytest.raises(ContractError) as refused:
        cp.verify_adjudicated_successor_frontier(context, crossed)
    assert refused.value.code == "failed_candidate_authorization_reused"


def test_earlier_stores_stay_read_only_through_verification(successor):
    """The spent claim 64bf1835 and its whole store are only ever read."""
    context, value, *_ = successor
    stores = [x.prior_store for x in (context.historical,)]
    stores += [
        context.historical.predecessor.prior_store,
        context.historical.predecessor.predecessor.prior_store,
        context.original.prior_store,
    ]

    def state():
        return {
            s.root: {
                p.name: (p.read_bytes(), p.stat().st_mtime_ns)
                for p in sorted(s.root.iterdir())
                if p.is_file()
            }
            for s in stores
        }

    before = state()
    cp.verify_adjudicated_successor_frontier(context, value)
    claim = claim_for(context, value)
    key = cp.adjudicated_successor_frontier_key(context)
    context.prior_store._create(context.prior_store._name(key, "reservation"), claim)
    cp.verify_adjudicated_successor_frontier(
        context, value, owned_successor_claim=claim
    )
    assert state() == before
