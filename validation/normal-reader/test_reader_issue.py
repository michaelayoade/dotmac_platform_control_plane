"""Synthetic effect tests only: no registry, GitHub, SSH, Docker or real secrets."""

import base64
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import reader_delivery as delivery
import github_boundary as boundary
import reader_backend as reader_backend
import reader_issue as issue
import reader_revocation_sql as sql
import remote_reader as remote

spec = importlib.util.spec_from_file_location(
    "frozen_issue_core", Path(__file__).parent / "frozen/orchestrator.py"
)
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
TOKEN = "c" * 40


class Journal:
    def __init__(self, fault=None):
        self.events = []
        self.fault = fault

    def write(self, stage, **fields):
        if self.fault == stage:
            raise OSError("synthetic journal failure")
        self.events.append({"stage": stage, **fields})


class IO:
    def __init__(self, fault=None):
        self.fault = fault
        self.before = {"users": [{"id": 10, "name": issue.USER}], "tokens": []}
        self.meta = copy.deepcopy(self.before)
        self.calls = []
        self.minted = self.revoked = self.secret = False

    def require_admission(self):
        self.calls.append("admission")
        if self.fault == "admission":
            raise ValueError("synthetic")

    def metadata(self, user):
        assert user == issue.USER
        return copy.deepcopy(self.meta)

    def require_ready(self, meta, zero_tokens=True):
        assert len(meta["tokens"]) == (0 if zero_tokens else 1)

    def status(self, value):
        self.calls.append("status")
        if value in (None, "0" * 40):
            return 401
        if self.revoked:
            return 401
        return 403 if self.fault == "positive" else 200

    def mint(self, user, name, scope):
        self.calls.append("mint")
        assert (user, name, scope) == (issue.USER, issue.NAME, issue.SCOPE)
        assert not self.minted
        self.minted = True
        self.meta["tokens"] = [
            {
                "id": 32,
                "uid": 10,
                "name": name,
                "scope": scope,
                "created_unix": int(time.time()),
            }
        ]
        if self.fault == "lost-mint":
            raise OSError("lost response")
        return (TOKEN + "\n").encode()

    def validate_binding(self, binding):
        sql.build_revocation_sql(binding)

    def deliver(self, value):
        self.calls.append("deliver")
        assert value == TOKEN
        self.secret = True
        if self.fault in ("delivery", "sink-and-revoke"):
            raise OSError("uncertain delivery")

    def verify_delivery(self, binding):
        self.calls.append("verify")
        if self.fault == "verify":
            raise ValueError("synthetic")

    def revoke_once(self, binding):
        self.calls.append("revoke")
        assert self.calls.count("revoke") == 1
        if self.fault in ("revoke", "sink-and-revoke"):
            raise OSError("uncertain revoke")
        self.revoked = True
        self.meta = copy.deepcopy(self.before)

    def remove_delivery_if_owned(self):
        self.calls.append("sink-cleanup")
        if self.fault == "sink-and-revoke":
            raise OSError("uncertain sink")
        self.secret = False


class IssueTests(unittest.TestCase):
    def test_success_retains_only_new_reader_and_nonsecret_binding(self):
        io = IO()
        log = Journal()
        result = issue.issue(io, log, core.__dict__)
        self.assertEqual(result["status"], "ISSUED")
        self.assertEqual(result["binding"]["token_id"], 32)
        self.assertTrue(io.secret)
        self.assertFalse(io.revoked)
        self.assertNotIn(TOKEN, json.dumps(log.events) + json.dumps(result))
        self.assertLess(io.calls.index("admission"), io.calls.index("mint"))
        self.assertLess(
            [e["stage"] for e in log.events].index("token_bound"),
            [e["stage"] for e in log.events].index("reader_delivered"),
        )

    def test_pre_mint_failure_has_no_cleanup_or_mint(self):
        io = IO("admission")
        with self.assertRaises(issue.Stopped):
            issue.issue(io, Journal(), core.__dict__)
        self.assertFalse(io.minted)
        self.assertNotIn("revoke", io.calls)

    def test_failures_reconcile_one_new_binding_and_cleanup_once(self):
        for fault in ("lost-mint", "positive", "delivery", "verify"):
            with self.subTest(fault=fault):
                io = IO(fault)
                log = Journal()
                with self.assertRaises(issue.Stopped):
                    issue.issue(io, log, core.__dict__)
                self.assertTrue(io.revoked)
                self.assertFalse(io.secret)
                self.assertEqual(io.calls.count("mint"), 1)
                self.assertEqual(io.calls.count("revoke"), 1)
                self.assertNotIn(TOKEN, json.dumps(log.events))
                contained = next(
                    e for e in log.events if e["stage"] == "failure_contained"
                )
                self.assertEqual(contained["same_token_401"], fault != "lost-mint")

    def test_sink_failure_does_not_skip_revoke(self):
        io = IO("sink-and-revoke")
        with self.assertRaisesRegex(issue.Stopped, "cleanup_uncertain"):
            issue.issue(io, Journal(), core.__dict__)
        self.assertIn("sink-cleanup", io.calls)
        self.assertEqual(io.calls.count("revoke"), 1)

    def test_journal_failure_does_not_skip_remote_durable_cleanup(self):
        io = IO("delivery")
        with self.assertRaises(issue.Stopped):
            issue.issue(io, Journal("before_failure_cleanup"), core.__dict__)
        self.assertTrue(io.revoked)
        self.assertFalse(io.secret)

    def test_exact_new_sql_binding_refuses_other_tokens_and_owner(self):
        b = {
            "kind": "reader",
            "token_id": 32,
            "user_id": 10,
            "username": issue.USER,
            "token_name": issue.NAME,
            "scope": issue.SCOPE,
            "created_unix": int(time.time()),
        }
        text = sql.build_revocation_sql(b)
        self.assertIn("COMMIT;", text)
        self.assertEqual(text.count("DELETE FROM access_token"), 1)
        for key, value in [
            ("token_id", 31),
            ("user_id", 1),
            ("username", "dotmac-admin"),
            ("token_name", "old-token"),
            ("scope", "all"),
            ("kind", "bootstrap"),
            ("created_unix", True),
        ]:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    sql.build_revocation_sql({**b, key: value})

    def test_remote_mint_marker_refuses_replay_before_mint(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(
            remote, "ROOT", Path(t)
        ):
            backend = mock.Mock()
            backend.metadata.return_value = {"tokens": []}
            backend.mint.return_value = b"c" * 40
            self.assertEqual(remote.action("mint", backend), b"c" * 40)
            with self.assertRaises(FileExistsError):
                remote.action("mint", backend)
            self.assertEqual(backend.mint.call_count, 1)

    def test_remote_revoke_durable_intent_refuses_uncertain_retry(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(
            remote, "ROOT", Path(t)
        ):
            backend = mock.Mock()
            backend.sql = {"build_revocation_sql": lambda b: "SQL"}
            backend.revoke.side_effect = OSError("lost commit response")
            data = mock.Mock()
            data.buffer = io.BytesIO(b'{"token_id":32}')
            with mock.patch.object(remote.sys, "stdin", data):
                with self.assertRaises(OSError):
                    remote.action("revoke", backend)
            data.buffer = io.BytesIO(b'{"token_id":32}')
            with mock.patch.object(remote.sys, "stdin", data):
                with self.assertRaises(FileExistsError):
                    remote.action("revoke", backend)
            self.assertEqual(backend.revoke.call_count, 1)


class DeliveryBoundaryTests(unittest.TestCase):
    def test_compare_exception_is_exact_and_requires_valid_canary(self):
        io = object.__new__(delivery.IO)
        io.gh = "/approved/gh"
        io.canary_sha = "a" * 40
        root = "repos/" + delivery.REPO
        compare = root + "/compare/" + delivery.MAIN + "..." + io.canary_sha
        with mock.patch.object(
            delivery.subprocess,
            "run",
            return_value=mock.Mock(returncode=0, stdout=b"{}"),
        ) as run:
            self.assertEqual(io.gh_json(compare), {})
            self.assertEqual(run.call_args.args[0], [io.gh, "api", compare])
        refused = (
            compare.replace(delivery.MAIN, "b" * 40),
            compare.replace(io.canary_sha, "c" * 40),
            compare + "/../commits/main",
            compare + "?ref=other",
            compare.replace(root, root + "-other"),
            root + "/compare/../commits/main",
        )
        with mock.patch.object(delivery.subprocess, "run") as run:
            for path in refused:
                with self.subTest(path=path):
                    with self.assertRaisesRegex(delivery.Stopped, "API_scope"):
                        io.gh_json(path)
            for invalid in (None, "a" * 39, "A" * 40, "a" * 39 + "/../x"):
                io.canary_sha = invalid
                with self.subTest(canary_sha=invalid):
                    with self.assertRaisesRegex(delivery.Stopped, "API_scope"):
                        io.gh_json(compare)
            run.assert_not_called()

    def test_full_admission_reads_through_mocked_api_transport(self):
        # Minimal synthetic native run/job/annotation shapes; real validators run.
        io = object.__new__(delivery.IO)
        io.gh = "/approved/gh"
        io.canary_run, io.canary_sha = 100, "a" * 40
        io.modules = {"github_boundary": boundary}
        io.before_environment = None
        root = "repos/" + delivery.REPO
        env_path = root + "/environments/" + delivery.ENV
        repo = {"id": boundary.REPOSITORY_ID, "full_name": delivery.REPO, "private": False}
        environment = {
            "name": delivery.ENV,
            "can_admins_bypass": False,
            "deployment_branch_policy": boundary.environment_body()["deployment_branch_policy"],
            "protection_rules": [
                {"type": "branch_policy"},
                {
                    "type": "required_reviewers",
                    "prevent_self_review": False,
                    "reviewers": [{"type": "User", "reviewer": {
                        "id": boundary.REVIEWER_ID, "login": "michaelayoade",
                    }}],
                },
            ],
        }
        branches = {"total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]}
        run = {
            "id": io.canary_run, "repository": repo, "head_repository": repo,
            "path": boundary.WORKFLOW, "event": "workflow_dispatch",
            "head_branch": boundary.CANARY_BRANCH, "head_sha": io.canary_sha,
            "status": "completed", "conclusion": "failure",
        }
        job = {
            "id": 200, "run_id": io.canary_run, "name": "deny-canary",
            "status": "completed", "conclusion": "failure", "steps": [],
            "check_run_url": "https://api.github.com/" + root + "/check-runs/200",
        }
        checks = (
            "check", "image", "postgres", "kernel-pin", "installed-sshd",
            "rehearsal-issuer-harness", "Dotmac engineering standards",
            "Governance pin is a real approved revision",
        )
        responses = {
            root: repo,
            root + "/commits/main": {"sha": delivery.MAIN},
            root + "/commits/" + delivery.MAIN + "/check-runs?per_page=100": {
                "check_runs": [{"name": name, "status": "completed", "conclusion": "success"}
                               for name in checks],
            },
            env_path: environment,
            env_path + "/deployment-branch-policies?per_page=100": branches,
            env_path + "/secrets?per_page=100": {"total_count": 0, "secrets": []},
            env_path + "/variables?per_page=100": {"total_count": 0, "variables": []},
            root + "/actions/secrets": {"total_count": 0},
            root + "/actions/runs/100": run,
            root + "/commits/" + io.canary_sha: {"parents": [{"sha": delivery.MAIN}]},
            root + "/compare/" + delivery.MAIN + "..." + io.canary_sha: {
                "total_commits": 1, "files": [{"filename": boundary.WORKFLOW, "status": "modified"}],
            },
            root + "/contents/" + boundary.WORKFLOW + "?ref=" + io.canary_sha: {
                "content": base64.b64encode(boundary.prepare_canary(repo)["workflow"].encode()).decode(),
            },
            root + "/actions/runs/100/jobs?per_page=100": {"total_count": 1, "jobs": [job]},
            root + "/check-runs/200/annotations?per_page=100": [
                {"message": boundary.denial_phrase()},
                {"message": "The deployment was rejected or didn't satisfy other protection rules."},
            ],
        }

        def api(argv, **kwargs):
            self.assertEqual(argv[:2], [io.gh, "api"])
            self.assertEqual(len(argv), 3)
            return mock.Mock(returncode=0, stdout=json.dumps(responses[argv[2]]).encode())

        with mock.patch.object(delivery.subprocess, "run", side_effect=api) as transport:
            io.require_admission()
        self.assertEqual([call.args[0][2] for call in transport.call_args_list], list(responses))
        self.assertEqual(io.before_environment, {
            "environment": environment, "branches": branches,
            "secrets": {"total_count": 0, "secrets": []},
            "variables": {"total_count": 0, "variables": []},
        })

    def test_repository_root_and_child_api_paths_use_exact_transport(self):
        io = object.__new__(delivery.IO)
        io.gh = "/approved/gh"
        root = "repos/" + delivery.REPO
        for path in (root, root + "/commits/main"):
            with self.subTest(path=path), mock.patch.object(
                delivery.subprocess,
                "run",
                return_value=mock.Mock(returncode=0, stdout=b'{"id": 1}'),
            ) as run:
                self.assertEqual(io.gh_json(path), {"id": 1})
                self.assertEqual(run.call_args.args[0], [io.gh, "api", path])

    def test_repository_api_scope_still_refuses_other_roots_and_unsafe_paths(self):
        io = object.__new__(delivery.IO)
        root = "repos/" + delivery.REPO
        paths = (
            root + "-other",
            root + "-other/commits/main",
            "repos/another-owner/dotmac_platform_control_plane",
            root + "/../other",
            root + "/\\other",
            root + "/commits/main\n",
        )
        with mock.patch.object(delivery.subprocess, "run") as run:
            for path in paths:
                with self.subTest(path=path):
                    with self.assertRaisesRegex(delivery.Stopped, "API_scope"):
                        io.gh_json(path)
            run.assert_not_called()

    def test_all_repository_metadata_reads_omit_trailing_slash(self):
        for method in ("require_admission", "deliver", "verify_delivery"):
            with self.subTest(method=method):
                io = object.__new__(delivery.IO)
                io.gh = "/approved/gh"
                io.packet = {"expires": delivery.CUTOFF_TEXT}
                io.canary_run, io.canary_sha = 1, "a" * 40
                io.modules = {"github_boundary": mock.Mock()}
                io.environment = mock.Mock(
                    return_value={"environment": {}, "branches": {}}
                )
                io.before_environment = {}
                with mock.patch.object(
                    delivery.time, "time", return_value=delivery.CUTOFF - 1
                ), mock.patch.object(
                    delivery.subprocess,
                    "run",
                    side_effect=RuntimeError("stop_after_root_read"),
                ) as run:
                    args = () if method == "require_admission" else (TOKEN,)
                    with self.assertRaisesRegex(RuntimeError, "stop_after_root_read"):
                        getattr(io, method)(*args)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(
                    run.call_args.args[0],
                    [io.gh, "api", "repos/" + delivery.REPO],
                )

    def test_pre_delivery_drift_never_sets_or_deletes_an_unowned_sink(self):
        for fault in ("occupied", "policy", "variables"):
            with self.subTest(fault=fault):
                io = object.__new__(delivery.IO)
                base = {
                    "environment": {
                        "id": 1,
                        "name": "dependency-bundle",
                        "can_admins_bypass": False,
                    },
                    "branches": {
                        "branch_policies": [{"name": "main", "type": "branch"}]
                    },
                    "secrets": {"total_count": 0, "secrets": []},
                    "variables": {"total_count": 0, "variables": []},
                }
                io.packet = {"expires": delivery.CUTOFF_TEXT}
                io.before_environment = copy.deepcopy(base)
                changed = copy.deepcopy(base)
                if fault == "occupied":
                    changed["secrets"] = {
                        "total_count": 1,
                        "secrets": [{"name": delivery.SECRET}],
                    }
                if fault == "policy":
                    changed["environment"]["can_admins_bypass"] = True
                if fault == "variables":
                    changed["variables"]["total_count"] = 1
                io.environment = lambda: changed
                io.gh_json = lambda path: {}
                io.modules = {"github_boundary": mock.Mock()}
                io.delivery_attempted = False
                with mock.patch.object(delivery.subprocess, "run") as run:
                    with self.assertRaises(delivery.Stopped):
                        io.deliver(TOKEN)
                    io.remove_delivery_if_owned()
                    run.assert_not_called()
                self.assertFalse(io.delivery_attempted)

    def test_debug_and_python_path_environment_are_not_forwarded(self):
        with mock.patch.dict(
            delivery.os.environ,
            {
                "GH_DEBUG": "api",
                "PYTHONPATH": "/evil",
                "BASH_ENV": "/evil",
                "FORGEJO_BUNDLE_READ_TOKEN": "synthetic",
            },
        ):
            env = delivery.clean_environment()
            self.assertFalse(
                set(env)
                & {"GH_DEBUG", "PYTHONPATH", "BASH_ENV", "FORGEJO_BUNDLE_READ_TOKEN"}
            )

    def test_registry_clock_and_status_shape_refuse_before_mint(self):
        for response in (
            {"status": 401, "observed_unix": int(time.time()) - 300},
            {"status": True, "observed_unix": int(time.time())},
            {"status": 401},
        ):
            io = object.__new__(delivery.IO)
            io.remote = lambda operation, value: json.dumps(response).encode()
            with self.assertRaises(delivery.Stopped):
                io.status(None)

    def test_packet_interpreter_mismatch_refuses_before_source_import(self):
        packet = {
            "expires": delivery.CUTOFF_TEXT,
            "python_binary": "/unapproved/python",
            "python_binary_sha256": "0" * 64,
        }
        raw = json.dumps(packet).encode()
        with mock.patch.object(delivery, "protected", return_value=raw):
            import hashlib

            with self.assertRaisesRegex(delivery.Stopped, "python_binary"):
                delivery.load(hashlib.sha256(raw).hexdigest())


class CutoffTests(unittest.TestCase):
    def test_expired_packet_refuses_before_module_import(self):
        raw = json.dumps({"expires": delivery.CUTOFF_TEXT}).encode()
        import hashlib

        with mock.patch.object(
            delivery, "protected", return_value=raw
        ), mock.patch.object(delivery.time, "time", return_value=delivery.CUTOFF + 1):
            with self.assertRaisesRegex(delivery.Stopped, "packet_expired"):
                delivery.load(hashlib.sha256(raw).hexdigest())

    def test_expired_mint_and_delivery_never_invoke_effect(self):
        io = object.__new__(delivery.IO)
        io.packet = {"expires": delivery.CUTOFF_TEXT}
        io.remote = mock.Mock()
        io.delivery_attempted = False
        with mock.patch.object(delivery.time, "time", return_value=delivery.CUTOFF + 1):
            with self.assertRaisesRegex(delivery.Stopped, "packet_expired"):
                io.mint(issue.USER, issue.NAME, issue.SCOPE)
            with self.assertRaisesRegex(delivery.Stopped, "packet_expired"):
                io.deliver(TOKEN)
        io.remote.assert_not_called()
        self.assertFalse(io.delivery_attempted)

    def test_remote_expired_mint_refuses_before_metadata(self):
        backend = mock.Mock()
        with mock.patch.object(remote.time, "time", return_value=remote.CUTOFF + 1):
            with self.assertRaisesRegex(remote.Refused, "packet_expired"):
                remote.action("mint", backend)
        backend.metadata.assert_not_called()
        backend.mint.assert_not_called()

    def test_container_inspection_crossing_cutoff_refuses_mint_transport(self):
        clock = [reader_backend.CUTOFF - 1]

        class Base:
            def __init__(self, cfg, *args):
                self.cfg = cfg

            def check_container(self, kind):
                clock[0] = reader_backend.CUTOFF + 1

        docker = mock.Mock()
        backend = reader_backend.make_reader_backend(
            {"cp_require_restricted": False, "forgejo_container_id": "fixed"},
            {"Backend": Base},
            {"docker": docker},
            {},
            {},
            {},
            None,
            None,
        )
        with mock.patch.object(
            reader_backend.time, "time", side_effect=lambda: clock[0]
        ):
            with self.assertRaisesRegex(reader_backend.Refused, "packet_expired"):
                backend.mint(issue.USER, issue.NAME, issue.SCOPE)
        docker.assert_not_called()

    def test_exact_cleanup_stays_available_after_cutoff(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(
            remote, "ROOT", Path(t)
        ), mock.patch.object(remote.time, "time", return_value=remote.CUTOFF + 1):
            baseline = {"tokens": []}
            (Path(t) / "mint-intent.json").write_text(
                json.dumps({"baseline": baseline})
            )
            backend = mock.Mock()
            backend.sql = {"build_revocation_sql": lambda b: "guardedSQL"}
            backend.metadata.return_value = baseline
            data = mock.Mock()
            data.buffer = io.BytesIO(b'{"token_id":32}')
            with mock.patch.object(remote.sys, "stdin", data), mock.patch.object(
                remote, "protected", side_effect=lambda p: p.read_bytes()
            ):
                result = remote.action("revoke", backend)
            self.assertEqual(result["status"], "COMMITTED_ABSENCE_VERIFIED")
            backend.revoke.assert_called_once()


if __name__ == "__main__":
    unittest.main()
