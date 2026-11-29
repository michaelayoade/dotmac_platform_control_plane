"""Pure offline tests. No package bytes, subprocesses, API, or credentials."""

from copy import deepcopy
from datetime import UTC, datetime
import unittest
from unittest.mock import Mock

import github_boundary as boundary


REPO = {
    "id": boundary.REPOSITORY_ID,
    "full_name": boundary.REPOSITORY,
    "private": False,
}


def environment():
    return {
        "name": boundary.ENVIRONMENT,
        "can_admins_bypass": False,
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
        "protection_rules": [
            {"type": "branch_policy"},
            {
                "type": "required_reviewers",
                "prevent_self_review": False,
                "reviewers": [
                    {
                        "type": "User",
                        "reviewer": {
                            "id": boundary.REVIEWER_ID,
                            "login": "michaelayoade",
                        },
                    }
                ],
            },
        ],
    }


def branches():
    return {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}


def evidence():
    run = {
        "id": 100,
        "run_attempt": 1,
        "repository": deepcopy(REPO),
        "head_repository": deepcopy(REPO),
        "path": boundary.WORKFLOW,
        "head_sha": "a" * 40,
        "head_branch": boundary.CANARY_BRANCH,
        "event": "workflow_dispatch",
        "status": "completed",
        "conclusion": "failure",
    }
    job = {
        "id": 200,
        "run_id": 100,
        "name": "deny-canary",
        "status": "completed",
        "conclusion": "failure",
        "steps": [],
    }
    denial = {
        "source": "github_check_annotation",
        "run_id": 100,
        "job_id": 200,
        "environment": boundary.ENVIRONMENT,
        "message": boundary.denial_phrase(),
    }
    return run, job, denial


class EnvironmentTests(unittest.TestCase):
    def test_absence_and_identical_existing_policy_are_explicit(self):
        proposal = boundary.prepare_environment(
            REPO, existing_policy={"state": "absent"}
        )
        self.assertTrue(proposal["approval_required"])
        self.assertEqual(
            proposal["selected_branch_body"], {"name": "main", "type": "branch"}
        )
        self.assertEqual(
            proposal["body"]["reviewers"], [{"type": "User", "id": 32591929}]
        )
        self.assertIs(proposal["body"]["prevent_self_review"], False)
        self.assertNotIn("can_admins_bypass", proposal["body"])
        ui = proposal["required_separate_ui_step"]
        self.assertEqual(ui["settings_url"], boundary.ENVIRONMENT_SETTINGS_URL)
        self.assertEqual(ui["mandatory_get_readback"], {"can_admins_bypass": False})
        self.assertTrue(ui["approval_required"])
        self.assertIn("canary", ui["before"])
        declaration = {
            "state": "present",
            "environment": environment(),
            "branches": branches(),
        }
        boundary.prepare_environment(REPO, existing_policy=declaration)
        declaration["environment"]["can_admins_bypass"] = True
        with self.assertRaises(boundary.Refusal):
            boundary.prepare_environment(REPO, existing_policy=declaration)
        for value in (
            None,
            {},
            {"state": "unknown"},
            {"state": "absent", "extra": True},
        ):
            with self.subTest(value=value), self.assertRaises(boundary.Refusal):
                boundary.prepare_environment(REPO, existing_policy=value)

    def test_reject_changed_environment_and_incomplete_branch_listing(self):
        mutations = [
            lambda e, b: e.update(name="production"),
            lambda e, b: e.update(can_admins_bypass=True),
            lambda e, b: e.pop("can_admins_bypass"),
            lambda e, b: e["deployment_branch_policy"].update(protected_branches=True),
            lambda e, b: e["deployment_branch_policy"].update(
                custom_branch_policies=False
            ),
            lambda e, b: e["protection_rules"][1].update(prevent_self_review=True),
            lambda e, b: e["protection_rules"][1]["reviewers"][0]["reviewer"].update(
                id=123
            ),
            lambda e, b: e["protection_rules"][1]["reviewers"][0].update(type="Team"),
            lambda e, b: e["protection_rules"].append(
                {"type": "wait_timer", "wait_timer": 0}
            ),
            lambda e, b: b.update(total_count=2),
            lambda e, b: b["branch_policies"][0].update(name="*"),
            lambda e, b: b["branch_policies"][0].update(type="tag"),
            lambda e, b: b["branch_policies"].append(
                {"name": "other", "type": "branch"}
            ),
        ]
        for mutate in mutations:
            env, policy = environment(), branches()
            mutate(env, policy)
            with self.subTest(mutation=mutate), self.assertRaises(boundary.Refusal):
                boundary.verify_environment(REPO, env, policy)

    def test_all_entrypoints_refuse_other_repository(self):
        bad = dict(REPO, id=1)
        calls = [
            lambda: boundary.verify_environment(bad, environment(), branches()),
            lambda: boundary.prepare_environment(
                bad, existing_policy={"state": "absent"}
            ),
            lambda: boundary.prepare_canary(bad),
            lambda: boundary.prepare_producer_dispatch(bad),
            lambda: boundary.prepare_normal_profile(
                bad, {}, {}, admit_metadata=Mock(), now=None
            ),
            lambda: boundary.verify_denial(bad, *evidence(), canary_sha="a" * 40),
        ]
        for call in calls:
            with self.assertRaises(boundary.Refusal):
                call()
        for change in ({"id": True}, {"private": True}, {"full_name": "someone/else"}):
            with self.assertRaises(boundary.Refusal):
                boundary.prepare_canary(dict(REPO, **change))


class CanaryTests(unittest.TestCase):
    def test_minimal_entire_workflow_requests_environment_and_only_exits(self):
        proposal = boundary.prepare_canary(REPO)
        self.assertEqual(proposal["workflow_path"], boundary.WORKFLOW)
        self.assertEqual(proposal["base_sha"], boundary.MAIN_SHA)
        self.assertEqual(
            proposal["dispatch_body"],
            {
                "ref": boundary.CANARY_BRANCH,
                "inputs": {
                    "reviewed_pr": "276",
                    "reviewed_head": boundary.REVIEWED_HEAD,
                },
            },
        )
        workflow = proposal["workflow"]
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn(
            "      reviewed_pr:\n        required: true\n        type: string\n",
            workflow,
        )
        self.assertIn(
            "      reviewed_head:\n        required: true\n        type: string\n",
            workflow,
        )
        self.assertIn("permissions: {}", workflow)
        self.assertIn("environment: dependency-bundle", workflow)
        self.assertIn("runs-on: ubuntu-24.04", workflow)
        self.assertEqual(workflow.count("run:"), 1)
        self.assertIn("run: exit 1\n", workflow)
        for forbidden in (
            "if:",
            "uses:",
            "secrets",
            "github.token",
            "checkout",
            "import",
            "acquire",
            "${{",
            "inputs.",
        ):
            self.assertNotIn(forbidden, workflow)

    def test_authoritative_denial_with_zero_executed_steps(self):
        run, job, denial = evidence()
        boundary.verify_denial(REPO, run, job, denial, canary_sha="a" * 40)
        denial["source"] = "github_job_log"
        boundary.verify_denial(REPO, run, job, denial, canary_sha="a" * 40)

    def test_pending_skipped_and_executed_steps_never_prove_denial(self):
        mutations = [
            lambda r, j, d: r.update(status="queued", conclusion=None),
            lambda r, j, d: r.update(status="waiting", conclusion=None),
            lambda r, j, d: r.update(conclusion="skipped"),
            lambda r, j, d: j.update(status="waiting", conclusion=None),
            lambda r, j, d: j.update(conclusion="skipped"),
            lambda r, j, d: j.update(
                steps=[
                    {
                        "status": "completed",
                        "conclusion": "failure",
                        "started_at": "now",
                    }
                ]
            ),
            lambda r, j, d: j.update(
                steps=[{"status": "completed", "conclusion": "success"}]
            ),
            lambda r, j, d: j.update(steps=[{"status": "queued", "conclusion": None}]),
            lambda r, j, d: j.update(
                steps=[
                    {
                        "status": "completed",
                        "conclusion": "skipped",
                        "started_at": "now",
                    }
                ]
            ),
            lambda r, j, d: d.update(
                message="Job skipped because the condition was false"
            ),
            lambda r, j, d: d.update(source="operator_note"),
            lambda r, j, d: d.update(job_id=201),
            lambda r, j, d: r.update(head_branch="main"),
            lambda r, j, d: r["head_repository"].update(id=2),
            lambda r, j, d: r.update(path=".github/workflows/other.yml"),
        ]
        for mutate in mutations:
            run, job, denial = evidence()
            mutate(run, job, denial)
            with self.subTest(mutation=mutate), self.assertRaises(boundary.Refusal):
                boundary.verify_denial(REPO, run, job, denial, canary_sha="a" * 40)


class ProducerTests(unittest.TestCase):
    def test_dispatch_is_fixed_and_public_upload_is_still_held(self):
        proposal = boundary.prepare_producer_dispatch(REPO)
        self.assertEqual(
            proposal["body"],
            {
                "ref": "main",
                "inputs": {
                    "reviewed_pr": "276",
                    "reviewed_head": boundary.REVIEWED_HEAD,
                },
            },
        )
        self.assertTrue(proposal["approval_required"])
        self.assertTrue(
            proposal["public_repository_artifact_upload_requires_separate_approval"]
        )

    def test_normal_profile_delegates_exact_owner_api_shape(self):
        run = {"id": 101, "run_attempt": 2, "head_sha": boundary.MAIN_SHA}
        artifact = {"id": 202, "name": "mock selected artifact"}
        owner = Mock(return_value=artifact)
        now = datetime(2026, 11, 29, tzinfo=UTC)
        profile = boundary.prepare_normal_profile(
            REPO, run, artifact, admit_metadata=owner, now=now
        )
        self.assertEqual(
            profile,
            {
                "run_id": "101",
                "run_attempt": "2",
                "producer_sha": boundary.MAIN_SHA,
                "workflow_sha256": boundary.WORKFLOW_SHA256,
            },
        )
        owner.assert_called_once_with(run, artifact, profile, now=now)

    def test_owner_refusal_propagates_and_wrong_main_never_calls_owner(self):
        owner = Mock(side_effect=ValueError("owner rejects metadata"))
        run = {"id": 101, "run_attempt": 2, "head_sha": boundary.MAIN_SHA}
        with self.assertRaisesRegex(ValueError, "owner rejects"):
            boundary.prepare_normal_profile(
                REPO, run, {}, admit_metadata=owner, now=None
            )
        owner.reset_mock()
        for changes in ({"head_sha": "b" * 40}, {"id": True}, {"run_attempt": 0}):
            with self.assertRaises(boundary.Refusal):
                boundary.prepare_normal_profile(
                    REPO, dict(run, **changes), {}, admit_metadata=owner, now=None
                )
        owner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
