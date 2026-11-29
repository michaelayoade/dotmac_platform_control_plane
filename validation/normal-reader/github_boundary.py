"""Offline proposals only; caller-supplied API observations are not authenticated here.

No function performs I/O. Applying policy, creating a ref, dispatching either
workflow, and uploading private bytes as a public-repository artifact each need
later explicit approval. Passing these validators is not live qualification.
"""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Callable

REPOSITORY = "michaelayoade/dotmac_platform_control_plane"
REPOSITORY_ID = 1317527604
ENVIRONMENT = "dependency-bundle"
WORKFLOW = ".github/workflows/private-artifact-produce.yml"
MAIN_SHA = "09be955befd66232d8e452474873dbf5c85ddab0"
REVIEWED_HEAD = "ecfeed3fb2fe978614dc12c9c78cc0ff7b54bfb5"
WORKFLOW_SHA256 = "fe1d53b2eb2b11b0761f141c9fd8b2100ab251ef747058b62e39ad1d5aceaaf9"
REVIEWER_ID = 32591929
CANARY_BRANCH = "qualification/dependency-bundle-denial-20261129"
ENVIRONMENT_SETTINGS_URL = "https://github.com/michaelayoade/dotmac_platform_control_plane/settings/environments"


class Refusal(ValueError):
    pass


def require(condition: Any, reason: str) -> None:
    if not condition:
        raise Refusal(reason)


def repository(value: Any) -> None:
    require(
        isinstance(value, dict)
        and type(value.get("id")) is int
        and value["id"] == REPOSITORY_ID
        and value.get("full_name") == REPOSITORY
        and value.get("private") is False,
        "fixed public repository observation required",
    )


def environment_body() -> dict[str, Any]:
    """Exact proposed create/update body; never issued by this module."""
    return {
        "wait_timer": 0,
        "prevent_self_review": False,
        "reviewers": [{"type": "User", "id": REVIEWER_ID}],
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }


def verify_environment(repo: Any, environment: Any, branches: Any) -> None:
    """Check full environment and complete selected-branch API readbacks.

    `branches` is the complete GET deployment-branch-policies response, not a
    hand-selected row. Only main *branch*, never a tag or glob, is permitted.
    """
    repository(repo)
    require(isinstance(environment, dict), "environment readback required")
    require(environment.get("name") == ENVIRONMENT, "environment differs")
    require(environment.get("can_admins_bypass") is False, "admin bypass enabled")
    require(
        environment.get("deployment_branch_policy")
        == environment_body()["deployment_branch_policy"],
        "custom selected branch policy required",
    )
    require(
        environment["deployment_branch_policy"]["protected_branches"] is False
        and environment["deployment_branch_policy"]["custom_branch_policies"] is True,
        "branch policy flags must be booleans",
    )
    rules = environment.get("protection_rules")
    require(isinstance(rules, list) and len(rules) == 2, "protection rules differ")
    require(all(isinstance(rule, dict) for rule in rules), "malformed rules")
    require(
        sorted(rule.get("type", "") for rule in rules)
        == ["branch_policy", "required_reviewers"],
        "protection rule types differ",
    )
    review = next(rule for rule in rules if rule["type"] == "required_reviewers")
    require(review.get("prevent_self_review") is False, "self-review policy differs")
    reviewers = review.get("reviewers")
    require(isinstance(reviewers, list) and len(reviewers) == 1, "reviewers differ")
    row = reviewers[0]
    require(
        isinstance(row, dict)
        and row.get("type") == "User"
        and isinstance(row.get("reviewer"), dict)
        and type(row["reviewer"].get("id")) is int
        and row["reviewer"]["id"] == REVIEWER_ID
        and row["reviewer"].get("login") == "michaelayoade",
        "required Michael reviewer differs",
    )
    require(
        isinstance(branches, dict)
        and type(branches.get("total_count")) is int
        and branches["total_count"] == 1
        and isinstance(branches.get("branch_policies"), list)
        and len(branches["branch_policies"]) == 1,
        "complete singleton branch listing required",
    )
    policy = branches["branch_policies"][0]
    require(
        isinstance(policy, dict)
        and policy.get("name") == "main"
        and policy.get("type") == "branch",
        "only exact main branch allowed",
    )


def prepare_environment(repo: Any, *, existing_policy: Any) -> dict[str, Any]:
    """Explicitly acknowledge absence or validate an already identical policy.

    Any existing different policy refuses: this proposal cannot authorize an
    overwrite or quietly replace a reviewer decision.
    """
    repository(repo)
    require(isinstance(existing_policy, dict), "explicit existing policy required")
    if existing_policy == {"state": "absent"}:
        pass
    else:
        require(
            set(existing_policy) == {"state", "environment", "branches"}
            and existing_policy["state"] == "present",
            "existing policy declaration differs",
        )
        verify_environment(
            repo, existing_policy["environment"], existing_policy["branches"]
        )
    return {
        "repository": REPOSITORY,
        "environment": ENVIRONMENT,
        "body": environment_body(),
        "selected_branch_body": {"name": "main", "type": "branch"},
        "existing_policy": deepcopy(existing_policy),
        "approval_required": True,
        "required_separate_ui_step": {
            "settings_url": ENVIRONMENT_SETTINGS_URL,
            "environment_id": "derive from approved new-environment response",
            "action": "Uncheck Allow administrators to bypass configured protection rules",
            "before": "canary dispatch or any credential placement/use",
            "mandatory_get_readback": {"can_admins_bypass": False},
            "approval_required": True,
        },
        "runtime_unknown_formats": "STOP; reconcile read-only before proceeding",
    }


def prepare_canary(repo: Any) -> dict[str, Any]:
    repository(repo)
    # Entire replacement, deliberately no main-only condition or acquired data.
    workflow = (
        "name: Environment branch policy denial canary\n"
        "on:\n  workflow_dispatch:\n"
        "    inputs:\n"
        "      reviewed_pr:\n"
        "        required: true\n"
        "        type: string\n"
        "      reviewed_head:\n"
        "        required: true\n"
        "        type: string\n"
        "permissions: {}\n"
        "jobs:\n  deny-canary:\n"
        "    environment: dependency-bundle\n"
        "    runs-on: ubuntu-24.04\n"
        "    steps:\n      - name: Must never execute\n"
        "        run: exit 1\n"
    )
    return {
        "repository": REPOSITORY,
        "base_sha": MAIN_SHA,
        "branch": CANARY_BRANCH,
        "workflow_path": WORKFLOW,
        "workflow": workflow,
        "dispatch_body": {
            "ref": CANARY_BRANCH,
            "inputs": {"reviewed_pr": "276", "reviewed_head": REVIEWED_HEAD},
        },
        "approval_required": True,
        "runtime_unknown_formats": "STOP; reconcile read-only before proceeding",
        "denial_phrase_status": "unverified; confirm observed native GitHub phrase before any token",
    }


def denial_phrase() -> str:
    """Unverified strict candidate phrase; never evidence of live qualification."""
    return (
        f'Branch "{CANARY_BRANCH}" is not allowed to deploy to {ENVIRONMENT} '
        "due to environment protection rules."
    )


def verify_denial(
    repo: Any, run: Any, job: Any, denial: Any, *, canary_sha: str
) -> None:
    """Validate later evidence; do not treat untrusted documents as attestation.

    `denial` must be an authoritative GitHub check annotation or job-log
    observation, independently collected and bound to this run/job. Normal job
    skipping, pending review, and a failed executed canary step prove nothing.
    This whitelist is provisional: confirm the observed native phrase and API
    format by read-only reconciliation before any token. Unknown formats STOP;
    accepting a matching supplied document does not establish live qualification.
    """
    repository(repo)
    require(
        isinstance(canary_sha, str)
        and re.fullmatch(r"[0-9a-f]{40}", canary_sha)
        and canary_sha != MAIN_SHA,
        "alternate canary commit required",
    )
    require(isinstance(run, dict) and isinstance(job, dict), "run/job missing")
    repository(run.get("repository"))
    repository(run.get("head_repository"))
    require(
        type(run.get("id")) is int
        and run["id"] > 0
        and run.get("path") == WORKFLOW
        and run.get("event") == "workflow_dispatch"
        and run.get("head_branch") == CANARY_BRANCH
        and run.get("head_sha") == canary_sha
        and run.get("status") == "completed"
        and run.get("conclusion") == "failure",
        "not a terminal failed alternate-ref dispatch",
    )
    require(
        type(job.get("id")) is int
        and job["id"] > 0
        and type(job.get("run_id")) is int
        and job["run_id"] == run["id"]
        and job.get("name") == "deny-canary"
        and job.get("status") == "completed"
        and job.get("conclusion") == "failure"
        and isinstance(job.get("steps"), list),
        "failed canary job metadata required",
    )
    for step in job["steps"]:
        require(
            isinstance(step, dict)
            and step.get("status") == "completed"
            and step.get("conclusion") == "skipped"
            and step.get("started_at") is None
            and step.get("completed_at") is None,
            "executed or indeterminate step refuses denial",
        )
    require(
        isinstance(denial, dict)
        and denial.get("source") in {"github_check_annotation", "github_job_log"}
        and type(denial.get("run_id")) is int
        and denial["run_id"] == run["id"]
        and type(denial.get("job_id")) is int
        and denial["job_id"] == job["id"]
        and denial.get("environment") == ENVIRONMENT
        and denial.get("message") == denial_phrase(),
        "authoritative branch-policy denial observation required",
    )


def prepare_producer_dispatch(repo: Any) -> dict[str, Any]:
    repository(repo)
    return {
        "repository": REPOSITORY,
        "workflow_path": WORKFLOW,
        "expected_main_sha": MAIN_SHA,
        "expected_workflow_sha256": WORKFLOW_SHA256,
        "body": {
            "ref": "main",
            "inputs": {"reviewed_pr": "276", "reviewed_head": REVIEWED_HEAD},
        },
        "approval_required": True,
        "public_repository_artifact_upload_requires_separate_approval": True,
        "runtime_unknown_formats": "STOP; reconcile read-only before proceeding",
    }


def prepare_normal_profile(
    repo: Any, run: Any, artifact: Any, *, admit_metadata: Callable[..., Any], now: Any
) -> dict[str, str]:
    """Delegate admission to trusted scripts.normal_private_inputs.admit_metadata.

    The injected callable is a trusted integration dependency, never a user
    choice. Coordinator must bind it to the reviewed owner. This helper does
    not import that module, download artifacts, or duplicate its admission.
    """
    repository(repo)
    require(isinstance(run, dict) and isinstance(artifact, dict), "metadata required")
    require(
        type(run.get("id")) is int
        and run["id"] > 0
        and type(run.get("run_attempt")) is int
        and run["run_attempt"] > 0,
        "run coordinates malformed",
    )
    require(run.get("head_sha") == MAIN_SHA, "producer main differs")
    profile = {
        "run_id": str(run["id"]),
        "run_attempt": str(run["run_attempt"]),
        "producer_sha": MAIN_SHA,
        "workflow_sha256": WORKFLOW_SHA256,
    }
    require(callable(admit_metadata), "trusted metadata owner required")
    admitted = admit_metadata(deepcopy(run), deepcopy(artifact), dict(profile), now=now)
    require(admitted == artifact, "metadata owner did not admit selected artifact")
    return profile
