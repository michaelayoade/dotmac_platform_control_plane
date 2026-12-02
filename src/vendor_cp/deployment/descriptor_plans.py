"""The operator workflow for descriptor-backed targets (AB-11, sweep design 2.4).

`deployment propose`, `deployment authorize` and `deployment dispatch` for a
target whose desired state carries `deploy_unit`. For every other target the
A6.4 refusals in `vendor_cp.deployment.adapter` stand exactly as before: this
module is only reached after the CLI has read the target and seen the
`deploy_unit` marker Control itself derived from a verified release descriptor.

Nothing here decides a plan, an approval or a rollout. It builds the arguments
and carries the answers back:

* `propose`: the Foundation-rendered `descriptor_digest` and
  `execution_plan_digest` are SUPPLIED by the operator (Control has no renderer),
  with the two inputs Control accepts for a descriptor plan (`lease_ttl_seconds`,
  `loopback_port`). Control derives and freezes everything else.
* `authorize`: carry the held approval into the plan (#261 lifecycle), then
  request the rollout so Control signs the authorization through custody. The
  signed envelope is public; it is returned for the operator to write 0600.
* `dispatch`: Control signs the dispatch through custody for an authorized
  rollout and returns the dispatch id.

Custody signs; this module never sees a key and prints no key material.
Authorization and dispatch are separate acts with separate custody use, so each
needs its own piped token.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from datetime import datetime
from importlib import import_module
from pathlib import Path
from typing import Any
from uuid import UUID

from vendor_cp.approvals_authority import bare_content_hash
from vendor_cp.deployment import dispatch_issuer
from vendor_cp.deployment.dispatch_issuer import Custody
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)

__all__ = [
    "AuthorizedRollout",
    "DispatchedAttempt",
    "ProposeDescriptorPlan",
    "ProposedDescriptorPlan",
    "authorize_descriptor_plan",
    "dispatch_descriptor_rollout",
    "is_descriptor_backed",
    "propose_descriptor_plan",
    "write_envelope",
]


def _refuse(message: str) -> FoundationBindingsUnavailable:
    return FoundationBindingsUnavailable(message, code=TargetRefusal.MATERIALS_REFUSED)


def is_descriptor_backed(target: Any) -> bool:
    """True when Control derived `deploy_unit` into the target's desired spec."""
    return (getattr(target, "desired_spec", None) or {}).get("deploy_unit") is not None


@dataclass(frozen=True, slots=True)
class ProposeDescriptorPlan:
    command_id: str
    target_id: UUID
    operation: str
    descriptor_digest: str
    execution_plan_digest: str
    approval_policy_code: str
    approval_policy_version: int
    lease_ttl_seconds: int
    loopback_port: int | None = None
    expected_desired_revision: int | None = None
    actor_ref: str | None = None


@dataclass(frozen=True, slots=True)
class ProposedDescriptorPlan:
    plan_id: UUID
    plan_digest: str
    approval_subject_type: str
    approval_subject_id: str
    approval_content_hash: str
    operation: str


def propose_descriptor_plan(
    db: Any,
    request: ProposeDescriptorPlan,
    *,
    release_source: object | None = None,
) -> ProposedDescriptorPlan:
    """Freeze a descriptor-backed target through Control's `propose_plan`.

    Refuses a target that is not descriptor-backed and any missing digest before
    Control is asked. Both digests are carried byte for byte, never recomputed.
    """
    control = import_module("dotmac_deployment_control")
    approval = import_module("vendor_cp.deployment.foundation_execution_approval")
    target = control.get_target(db, request.target_id)
    if target is None or not is_descriptor_backed(target):
        raise _refuse("the target is not descriptor-backed")
    for name in ("descriptor_digest", "execution_plan_digest"):
        if not getattr(request, name):
            raise _refuse(f"{name} is required for a descriptor-backed plan")
    if request.lease_ttl_seconds <= 0:
        raise _refuse("a positive lease ttl is required")
    inputs = import_module("dotmac_deployment_control.deploy_binding").DeployPlanInputs(
        lease_ttl_seconds=request.lease_ttl_seconds,
        loopback_port=request.loopback_port,
    )
    plan = approval.propose_foundation_plan(
        db,
        approval.ProposeFoundationPlan(
            command_id=request.command_id,
            target_id=request.target_id,
            operation=request.operation,
            descriptor_digest=request.descriptor_digest,
            execution_plan_digest=request.execution_plan_digest,
            approval_policy_code=request.approval_policy_code,
            approval_policy_version=request.approval_policy_version,
            expected_desired_revision=request.expected_desired_revision,
            actor_ref=request.actor_ref,
            deploy_inputs=inputs,
            release_source=release_source,
        ),
    )
    db.commit()
    return ProposedDescriptorPlan(
        plan_id=plan.id,
        plan_digest=plan.plan_digest,
        approval_subject_type=approval.SUBJECT_TYPE,
        approval_subject_id=approval.foundation_approval_subject(plan),
        approval_content_hash=bare_content_hash(plan.plan_digest),
        operation=plan.operation,
    )


@dataclass(frozen=True, slots=True)
class AuthorizedRollout:
    rollout_id: UUID
    rollout_ref: str
    envelope_digest: str
    #: The signed authorization envelope, canonical bytes. PUBLIC (signed, no
    #: secret); written 0600 by the caller so it can be copied (A9-B).
    envelope_bytes: bytes


def _descriptor_plan(db: Any, plan_id: UUID) -> Any:
    control = import_module("dotmac_deployment_control")
    plan = control.get_plan(db, plan_id)
    if plan is None:
        raise _refuse("the plan does not exist")
    target = control.get_target(db, plan.target_id)
    if target is None or not is_descriptor_backed(target):
        raise _refuse("the plan's target is not descriptor-backed")
    return plan


def authorize_descriptor_plan(
    db: Any,
    *,
    command_id: str,
    plan_id: UUID,
    approval_request_id: UUID,
    rollout_ref: str,
    authorization_expires_at: datetime,
    custody: Custody | None = None,
) -> AuthorizedRollout:
    """Approve through the held lifecycle if needed, then request the rollout."""
    control = import_module("dotmac_deployment_control")
    approval = import_module("vendor_cp.deployment.foundation_execution_approval")
    # Custody and expiry are judged before anything is written.
    held = custody or dispatch_issuer.require_custody()
    dispatch_issuer.check_expiry(authorization_expires_at)
    plan = _descriptor_plan(db, plan_id)
    if plan.approval_decision_ref is None:
        approval.approve_foundation_plan(
            db,
            command_id=f"{command_id}-approve",
            plan_id=plan_id,
            approval_request_id=approval_request_id,
        )
        db.commit()
    elif plan.approval_decision_ref != str(approval_request_id):
        raise _refuse("the plan is approved under a different decision")
    rollout = dispatch_issuer.issue_authorization(
        db,
        command_id=f"{command_id}-rollout",
        plan_id=plan_id,
        rollout_ref=rollout_ref,
        authorization_expires_at=authorization_expires_at,
        custody=held,
    )
    envelope = control.get_rollout(db, rollout.id).authorization_envelope
    if envelope is None:
        raise _refuse("the rollout carries no authorization envelope")
    raw = envelope.canonical_bytes
    digest = control.AuthorizationEnvelopeDigestV1.over_bytes(raw).canonical
    return AuthorizedRollout(
        rollout_id=rollout.id,
        rollout_ref=rollout.rollout_ref,
        envelope_digest=digest,
        envelope_bytes=raw,
    )


@dataclass(frozen=True, slots=True)
class DispatchedAttempt:
    dispatch_id: str
    rollout_id: UUID
    attempt_no: int


def dispatch_descriptor_rollout(
    db: Any,
    *,
    command_id: str,
    target_id: UUID,
    rollout_ref: str,
    custody: Custody | None = None,
) -> DispatchedAttempt:
    """Dispatch the attempt for an authorized rollout of a descriptor target."""
    control = import_module("dotmac_deployment_control")
    held = custody or dispatch_issuer.require_custody()
    target = control.get_target(db, target_id)
    if target is None or not is_descriptor_backed(target):
        raise _refuse("the target is not descriptor-backed")
    matching = [
        r
        for r in control.rollouts_for_target(db, target_id)
        if r.rollout_ref == rollout_ref
    ]
    if len(matching) != 1:
        raise _refuse("exactly one rollout must carry that ref on this target")
    intent = dispatch_issuer.issue_dispatch(
        db, command_id=command_id, rollout_id=matching[0].id, custody=held
    )
    statement = intent.dispatch_envelope.statement
    return DispatchedAttempt(
        dispatch_id=str(statement.dispatch_id),
        rollout_id=matching[0].id,
        attempt_no=int(statement.attempt_no),
    )


def write_envelope(path: str | Path, raw: bytes) -> Path:
    """Create-only, 0600, in an owner-only directory this process owns."""
    target = Path(path)
    parent = os.lstat(target.parent)
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != os.getuid()
        or parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise _refuse("the envelope directory must be owner-only and owned by us")
    try:
        fd = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
    except OSError:
        raise _refuse("the envelope file cannot be created (it may exist)") from None
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
    return target
