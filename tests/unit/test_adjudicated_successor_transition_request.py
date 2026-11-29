"""Protected authoring binds the successor intent without granting authority."""

# ruff: noqa: F811 - fixtures are composed from the existing owner suites
from __future__ import annotations

import copy
from datetime import timedelta

import pytest
from test_cp_adjudicated_post_acl_recovery import adjudicated  # noqa: F401
from test_cp_adjudicated_successor_recovery import successor  # noqa: F401
from test_cp_committed_continuation import committed  # noqa: F401
from test_cp_failed_candidate_recovery import failed, failed_v1  # noqa: F401
from test_cp_post_acl_recovery import post_acl  # noqa: F401
from test_cp_transition import request, store, trust  # noqa: F401
from test_transition_request import NOW, REVISION, context

from vendor_cp.deploy_agent.contracts import ContractError, canonical_json
from vendor_cp.deployment import cp_transition as cp
from vendor_cp.deployment import transition_request as producer

RUNNER_FIELDS = (
    "authorization_run_id",
    "authorization_run_attempt",
    "trusted_actor",
    "expires_at",
)


def plan_from(value):
    plan = {
        key: copy.deepcopy(value[key]) for key in cp.ADJUDICATED_SUCCESSOR_PLAN_FIELDS
    }
    plan["schema"] = "dotmac.cp_adjudicated_successor_plan/1"
    plan["plan_digest"] = value["plan_digest"]
    return plan


def redigest(plan):
    plan["basis"]["adjudication_digest"] = cp.digest(plan["adjudication"])
    plan["plan_digest"] = cp.digest(
        {
            "schema": plan["schema"],
            **{key: plan[key] for key in cp.ADJUDICATED_SUCCESSOR_PLAN_FIELDS},
        }
    )


def author(plan):
    return producer.author_request(
        canonical_json(plan), context=context(), expected_revision=REVISION, now=NOW
    )


def test_distinct_request_binds_the_ruling_and_runner_owned_identity(successor):
    plan = plan_from(successor[1])
    authored = author(plan)
    assert authored["schema"] == "dotmac.cp_adjudicated_successor_request/1"
    assert authored["basis"] == plan["basis"]
    assert authored["adjudication"] == plan["adjudication"]
    assert authored["plan_digest"] == cp.transition_plan_digest(authored)
    assert authored["authorization_run_id"] == 123
    assert authored["authorization_run_attempt"] == 2
    assert authored["trusted_actor"] == producer.REPOSITORY_OWNER
    assert cp.timestamp(authored["expires_at"]) == NOW + timedelta(hours=23)
    assert not any(authored["adjudication"]["unavailable_assurance"].values())
    assert cp.validate_any_request(
        authored,
        identity=cp.CpTransitionIdentity(
            authored["host"],
            authored["database"],
            authored["cluster_system_identifier"],
            authored["database_oid"],
        ),
        now=NOW,
    )


@pytest.mark.parametrize("field", RUNNER_FIELDS)
def test_plan_cannot_supply_protected_runner_fields(successor, field):
    plan = plan_from(successor[1])
    plan[field] = "operator controlled"
    with pytest.raises(ContractError):
        author(plan)


@pytest.mark.parametrize("field", list(cp.AclOpenIntervalAssuranceV1.__annotations__))
def test_plan_cannot_turn_the_acknowledgment_into_forensic_proof(successor, field):
    plan = plan_from(successor[1])
    plan["adjudication"]["unavailable_assurance"][field] = True
    redigest(plan)
    with pytest.raises(ContractError):
        author(plan)


@pytest.mark.parametrize(
    "mutation",
    [
        "ack",
        "schema",
        "extra",
        "present",
        "historical",
        "acl-restored",
        "failure",
        "plan-digest",
    ],
)
def test_crossed_or_nonclosed_plans_refuse_even_with_a_new_digest(successor, mutation):
    plan = plan_from(successor[1])
    if mutation == "ack":
        plan["adjudication"]["acknowledgement"] = "HISTORICAL_INTERVAL_NOT_ATTRIBUTED"
    elif mutation == "schema":
        plan["adjudication"]["schema"] = "dotmac.cp_heartbeat_drift_adjudication/1"
    elif mutation == "extra":
        plan["adjudication"]["waiver"] = True
    elif mutation == "present":
        plan["adjudication"]["present_measurement_digest"] = "sha256:" + "a" * 64
    elif mutation == "historical":
        plan["adjudication"]["historical_measurement_digest"] = "sha256:" + "b" * 64
    elif mutation == "acl-restored":
        plan["adjudication"]["interval"]["acl_restored_digest"] = "sha256:" + "c" * 64
    elif mutation == "failure":
        plan["adjudication"]["interval"]["failure_digest"] = "sha256:" + "d" * 64
    else:
        plan["plan_digest"] = "sha256:" + "e" * 64
        with pytest.raises(ContractError):
            author(plan)
        return
    redigest(plan)
    with pytest.raises(ContractError):
        author(plan)


def test_successor_plan_is_not_accepted_as_an_r_plan(successor):
    plan = plan_from(successor[1])
    plan["schema"] = "dotmac.cp_adjudicated_post_acl_plan/1"
    with pytest.raises(ContractError):
        author(plan)
