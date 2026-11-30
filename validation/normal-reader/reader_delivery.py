"""Workstation CP reader delivery. Plan-only unless exact packet hash is supplied.

A token exists only in process memory, SSH stdin/stdout and gh secret-set stdin.
All source modules are hash-verified and loaded before mint; no venv is admitted.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import resource
import re
import stat
import subprocess
import sys
import time
import types
from datetime import datetime, timezone

HERE = Path(__file__).resolve().parent
REPO = "michaelayoade/dotmac_platform_control_plane"
ENV = "dependency-bundle"
SECRET = "FORGEJO_BUNDLE_READ_TOKEN"
MAIN = "09be955befd66232d8e452474873dbf5c85ddab0"
CUTOFF_TEXT = "2026-12-06T00:00:00Z"
CUTOFF = datetime(2026, 12, 6, tzinfo=timezone.utc).timestamp()


class Stopped(Exception):
    pass


def check_expiry(packet):
    if packet.get("expires") != CUTOFF_TEXT or time.time() >= CUTOFF:
        raise Stopped("packet_expired")


def protected(path, limit=1048576):
    for p in (path, *path.parents):
        st = p.lstat()
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            raise Stopped("source_ancestry")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
        raise Stopped("source_protection")
    raw = path.read_bytes()
    if len(raw) > limit:
        raise Stopped("source_size")
    return raw


def clean_environment():
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        in {
            "HOME",
            "GH_CONFIG_DIR",
            "XDG_CONFIG_HOME",
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "SSH_AUTH_SOCK",
        }
    }
    env.update(
        PATH="/usr/bin:/bin",
        GH_HOST="github.com",
        GH_PROMPT_DISABLED="1",
        GIT_TERMINAL_PROMPT="0",
    )
    return env


def load(packet_sha):
    raw = protected(HERE / "execution-packet.json")
    if hashlib.sha256(raw).hexdigest() != packet_sha:
        raise Stopped("packet_hash")
    packet = json.loads(raw)
    check_expiry(packet)
    interpreter = Path(packet["python_binary"])
    if (
        Path(sys.executable).resolve() != interpreter
        or hashlib.sha256(interpreter.read_bytes()).hexdigest()
        != packet["python_binary_sha256"]
    ):
        raise Stopped("python_binary")
    payloads = {name: protected(HERE / name) for name in packet["source_pins"]}
    if any(
        hashlib.sha256(payloads[name]).hexdigest() != digest
        for name, digest in packet["source_pins"].items()
    ):
        raise Stopped("source_hash")
    config_raw = payloads["remote-config.json"]
    if (
        hashlib.sha256(config_raw).hexdigest() != packet["remote_config_sha256"]
        or json.loads(config_raw) != packet["remote_config"]
    ):
        raise Stopped("remote_config_binding")
    gh = Path(packet["gh_binary"])
    if (
        not gh.is_absolute()
        or hashlib.sha256(gh.read_bytes()).hexdigest() != packet["gh_binary_sha256"]
    ):
        raise Stopped("gh_binary")
    modules = {}
    for name, filename in [
        ("runtime", "frozen/runtime.py"),
        ("audit", "frozen/audit.py"),
        ("host_gate", "frozen/host_gate.py"),
        ("orchestrator", "frozen/orchestrator.py"),
        ("reader_revocation_sql", "reader_revocation_sql.py"),
        ("reader_backend", "reader_backend.py"),
        ("reader_issue", "reader_issue.py"),
        ("github_boundary", "github_boundary.py"),
    ]:
        module = types.ModuleType("cp_live_" + name)
        module.__file__ = str(HERE / filename)
        sys.modules[module.__name__] = module
        exec(compile(payloads[filename], module.__file__, "exec"), module.__dict__)
        modules[name] = module
    return packet, modules


class Journal:
    def __init__(self, root):
        root.mkdir(mode=0o700, parents=False, exist_ok=False)
        self.root, self.n = root, 0

    def write(self, stage, **fields):
        self.n += 1
        path = self.root / ("%02d-%s.json" % (self.n, stage))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump({"stage": stage, **fields}, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        fd = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class IO:
    def __init__(self, packet, modules, canary_run, canary_sha):
        self.packet, self.modules = packet, modules
        self.canary_run, self.canary_sha = canary_run, canary_sha
        self.gh = packet["gh_binary"]
        self.remote_calls = set()
        self.delivery_attempted = False
        self.before_environment = None
        self.started = int(time.time())
        self.validator = modules["reader_backend"].make_reader_backend(
            packet["remote_config"],
            modules["host_gate"].__dict__,
            {},
            modules["audit"].__dict__,
            modules["reader_revocation_sql"].__dict__,
            modules["orchestrator"].__dict__,
            None,
            None,
        )

    def gh_json(self, path):
        repo_path = "repos/" + REPO
        canary_sha = getattr(self, "canary_sha", None)
        exact_compare = (
            isinstance(canary_sha, str)
            and re.fullmatch(r"[0-9a-f]{40}", canary_sha) is not None
            and path == repo_path + "/compare/" + MAIN + "..." + canary_sha
        )
        if (
            (path != repo_path and not path.startswith(repo_path + "/"))
            or (".." in path and not exact_compare)
            or "\\" in path
            or any(ord(c) < 32 for c in path)
        ):
            raise Stopped("API_scope")
        q = subprocess.run(
            [self.gh, "api", path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=45,
            env=clean_environment(),
            check=False,
        )
        if q.returncode or len(q.stdout) > 1048576:
            raise Stopped("API_read")
        return json.loads(q.stdout)

    def environment(self):
        base = "repos/" + REPO + "/environments/" + ENV
        return {
            "environment": self.gh_json(base),
            "branches": self.gh_json(base + "/deployment-branch-policies?per_page=100"),
            "secrets": self.gh_json(base + "/secrets?per_page=100"),
            "variables": self.gh_json(base + "/variables?per_page=100"),
        }

    def require_admission(self):
        if (
            type(self.canary_run) is not int
            or self.canary_run <= 0
            or not isinstance(self.canary_sha, str)
            or re.fullmatch(r"[0-9a-f]{40}", self.canary_sha) is None
        ):
            raise Stopped("canary_coordinates")
        b = self.modules["github_boundary"]
        repo = self.gh_json("repos/" + REPO)
        main = self.gh_json("repos/" + REPO + "/commits/main")
        if main["sha"] != MAIN:
            raise Stopped("main_drift")
        checks = self.gh_json(
            "repos/" + REPO + "/commits/" + MAIN + "/check-runs?per_page=100"
        )
        expected = {
            "check",
            "image",
            "postgres",
            "kernel-pin",
            "installed-sshd",
            "rehearsal-issuer-harness",
            "Dotmac engineering standards",
            "Governance pin is a real approved revision",
        }
        normal = [x for x in checks["check_runs"] if x["name"] in expected]
        if (
            len(normal) != 8
            or {x["name"] for x in normal} != expected
            or any(
                x["status"] != "completed" or x["conclusion"] != "success"
                for x in normal
            )
        ):
            raise Stopped("main_checks")
        before = self.environment()
        b.verify_environment(repo, before["environment"], before["branches"])
        if (
            before["secrets"].get("total_count") != 0
            or before["secrets"].get("secrets") != []
            or before["variables"].get("total_count") != 0
        ):
            raise Stopped("environment_not_empty")
        if self.gh_json("repos/" + REPO + "/actions/secrets").get("total_count") != 0:
            raise Stopped("repository_secret_projection")
        run = self.gh_json("repos/" + REPO + "/actions/runs/" + str(self.canary_run))
        commit = self.gh_json("repos/" + REPO + "/commits/" + self.canary_sha)
        if [p["sha"] for p in commit["parents"]] != [MAIN]:
            raise Stopped("canary_parent")
        comparison = self.gh_json(
            "repos/" + REPO + "/compare/" + MAIN + "..." + self.canary_sha
        )
        if (
            comparison.get("total_commits") != 1
            or len(comparison.get("files", [])) != 1
            or comparison["files"][0].get("filename") != b.WORKFLOW
            or comparison["files"][0].get("status") != "modified"
        ):
            raise Stopped("canary_diff_scope")
        blob = self.gh_json(
            "repos/" + REPO + "/contents/" + b.WORKFLOW + "?ref=" + self.canary_sha
        )
        if (
            base64.b64decode(blob["content"], validate=False).decode()
            != b.prepare_canary(repo)["workflow"]
        ):
            raise Stopped("canary_source")
        jobs = self.gh_json(
            "repos/"
            + REPO
            + "/actions/runs/"
            + str(self.canary_run)
            + "/jobs?per_page=100"
        )
        if jobs.get("total_count") != 1 or len(jobs.get("jobs", [])) != 1:
            raise Stopped("canary_jobs")
        job = jobs["jobs"][0]
        prefix = "https://api.github.com/repos/" + REPO + "/check-runs/"
        url = job.get("check_run_url", "")
        if not url.startswith(prefix) or not url[len(prefix) :].isdigit():
            raise Stopped("check_run_scope")
        annotations = self.gh_json(
            url.removeprefix("https://api.github.com/") + "/annotations?per_page=100"
        )
        matches = [a for a in annotations if a.get("message") == b.denial_phrase()]
        if len(matches) != 1:
            raise Stopped("unknown_denial_format_reconcile_readonly")
        denial = {
            "source": "github_check_annotation",
            "run_id": run["id"],
            "job_id": job["id"],
            "environment": ENV,
            "message": matches[0]["message"],
        }
        b.verify_denial(repo, run, job, denial, canary_sha=self.canary_sha)
        self.before_environment = before

    def remote(self, operation, value=b""):
        if operation not in {"mint", "revoke", "metadata", "status"}:
            raise Stopped("remote_operation_scope")
        if operation in {"mint", "revoke"}:
            if operation in self.remote_calls:
                raise Stopped("effect_retry_forbidden")
            self.remote_calls.add(operation)
        packet = self.packet
        kh = Path(packet["known_hosts_file"])
        if hashlib.sha256(protected(kh)).hexdigest() != packet["known_hosts_sha256"]:
            raise Stopped("known_hosts_drift")
        cmd = (
            "/usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -S -B /root/cp-normal-live-20261129-r1/remote_reader.py "
            + operation
            + " --apply --expect-config-sha256 "
            + packet["remote_config_sha256"]
        )
        q = subprocess.run(
            [*packet["ssh_argv"], cmd],
            input=value,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=240,
            env=clean_environment(),
            check=False,
        )
        if q.returncode or len(q.stdout) > 1048576:
            raise Stopped("remote_effect_uncertain_no_retry")
        return q.stdout

    def metadata(self, username):
        if username != "cp-bundle-reader":
            raise Stopped("reader_scope")
        return json.loads(self.remote("metadata"))

    def require_ready(self, metadata, zero_tokens=True):
        self.validator.require_reader_ready(metadata, zero_tokens=zero_tokens)

    def status(self, value):
        raw = b"" if value is None else value.encode("ascii")
        response = json.loads(self.remote("status", raw))
        if (
            set(response) != {"status", "observed_unix"}
            or type(response["status"]) is not int
            or not 100 <= response["status"] <= 599
            or type(response["observed_unix"]) is not int
            or abs(response["observed_unix"] - int(time.time())) > 30
        ):
            raise Stopped("registry_status_or_clock")
        return response["status"]

    def mint(self, username, name, scope):
        if (username, name, scope) != (
            "cp-bundle-reader",
            "cp-normal-bundle-20261129-r1",
            "read:package",
        ):
            raise Stopped("mint_scope")
        check_expiry(self.packet)
        return self.remote("mint")

    def validate_binding(self, binding):
        self.modules["reader_revocation_sql"].build_revocation_sql(binding)

    def deliver(self, value):
        check_expiry(self.packet)
        current = self.environment()
        before = self.before_environment
        self.modules["github_boundary"].verify_environment(
            self.gh_json("repos/" + REPO),
            current["environment"],
            current["branches"],
        )
        policy_fields = (
            "id",
            "node_id",
            "name",
            "deployment_branch_policy",
            "can_admins_bypass",
            "protection_rules",
        )
        if (
            current["secrets"].get("total_count") != 0
            or current["secrets"].get("secrets") != []
            or current["variables"] != before["variables"]
            or current["branches"] != before["branches"]
            or any(
                current["environment"].get(k) != before["environment"].get(k)
                for k in policy_fields
            )
        ):
            raise Stopped("pre_delivery_policy_or_sink_drift")
        check_expiry(self.packet)
        self.delivery_attempted = True
        q = subprocess.run(
            [self.gh, "secret", "set", SECRET, "--env", ENV, "--repo", REPO],
            input=value.encode("ascii"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
            env=clean_environment(),
            check=False,
        )
        if q.returncode:
            raise Stopped("secret_delivery_uncertain")

    def verify_delivery(self, binding):
        current = self.environment()
        before = self.before_environment
        self.modules["github_boundary"].verify_environment(
            self.gh_json("repos/" + REPO),
            current["environment"],
            current["branches"],
        )
        names = current["secrets"]
        if names.get("total_count") != 1 or [x["name"] for x in names["secrets"]] != [
            SECRET
        ]:
            raise Stopped("delivery_name")
        policy_fields = (
            "id",
            "node_id",
            "name",
            "deployment_branch_policy",
            "can_admins_bypass",
            "protection_rules",
        )
        if (
            any(
                current["environment"].get(k) != before["environment"].get(k)
                for k in policy_fields
            )
            or current["branches"] != before["branches"]
            or current["variables"] != before["variables"]
        ):
            raise Stopped("delivery_policy_drift")

    def revoke_once(self, binding):
        result = json.loads(self.remote("revoke", json.dumps(binding).encode()))
        if result != {"status": "COMMITTED_ABSENCE_VERIFIED", "binding": binding}:
            raise Stopped("revoke_receipt")

    def remove_delivery_if_owned(self):
        if not self.delivery_attempted:
            return
        # Exclusive sink window was verified empty before this single attempt.
        # Never touch another environment or secret name.
        names = self.environment()["secrets"]
        if names.get("total_count") == 0:
            return
        if names.get("total_count") != 1 or [x["name"] for x in names["secrets"]] != [
            SECRET
        ]:
            raise Stopped("sink_ownership_uncertain")
        q = subprocess.run(
            [self.gh, "secret", "delete", SECRET, "--env", ENV, "--repo", REPO],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
            env=clean_environment(),
            check=False,
        )
        if q.returncode or self.environment()["secrets"].get("total_count") != 0:
            raise Stopped("sink_cleanup_uncertain")


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--expect-packet-sha256")
    parser.add_argument("--canary-run", type=int)
    parser.add_argument("--canary-sha")
    args = parser.parse_args()
    if not args.apply:
        print("PLAN_ONLY_NO_CONTACT_NO_AUTHORITY")
        return 0
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        raise Stopped("isolated_runtime_required")
    packet, modules = load(args.expect_packet_sha256)
    io = IO(packet, modules, args.canary_run, args.canary_sha)
    journal = Journal(HERE / "issuance-receipts-r2")
    result = modules["reader_issue"].issue(
        io, journal, modules["orchestrator"].__dict__
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print(
            "STOP: reader delivery refused; retain all state, no retry", file=sys.stderr
        )
        raise SystemExit(2)
