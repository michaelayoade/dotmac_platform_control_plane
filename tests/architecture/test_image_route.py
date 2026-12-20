"""The one-image route: every refusal, the one accepted case, and the proof that
each guard is what refuses.

A test that cannot fail is no proof. Each refusal below is therefore paired
with a mutation: the guard it exercises is removed from a copy of the code (or
the text it reads) and the same case must then be ACCEPTED. Only a guard whose
removal changes the verdict is shown to be tested.

Synthetic data only: documentation-range names, throwaway Git repositories, no
network, no registry, no secret.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import normal_private_inputs as consumer  # noqa: E402
import warm_reviewed_private_artifacts as producer  # noqa: E402

GATE_PATH = ROOT / ".github" / "candidate" / "release_route_gate.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "production-image.yml"
ROUTE_PARENT = "183fcaa254e9031e7f40ce4aaf1c4264b76fb640"
HEAD = "b" * 40
SECOND = "c" * 40


def load_gate(source: str | None = None) -> types.ModuleType:
    text = source if source is not None else GATE_PATH.read_text(encoding="utf-8")
    module = types.ModuleType("release_route_gate_under_test")
    module.__file__ = str(GATE_PATH)
    sys.modules[module.__name__] = module
    exec(compile(text, str(GATE_PATH), "exec"), module.__dict__)  # noqa: S102
    return module


gate = load_gate()


def good_env() -> dict[str, str]:
    return {
        "GITHUB_ACTIONS": "true",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": "example/repo",
        "GITHUB_WORKFLOW_REF": (
            "example/repo/.github/workflows/production-image.yml@refs/heads/main"
        ),
        "GITHUB_SHA": HEAD,
        "GITHUB_RUN_ATTEMPT": "1",
        "REQUESTED_REVISION": HEAD,
        "ROUTE_FIRST_PARENT": ROUTE_PARENT,
        "CP_PRIVATE_INPUTS_PROFILE": '{"run_id": "1"}',
    }


# ── the gate: one accepted case, then each refusal ──────────────────────────


def test_the_one_admitted_start_is_accepted() -> None:
    assert gate.decide(good_env(), HEAD, [ROUTE_PARENT, SECOND]) == HEAD


#: (name, environment change, head, parents) - each must be refused, and each is
#: tied to the guard (by its reason text) whose removal must let it through.
REFUSALS: list[tuple[str, dict[str, str | None], str, list[str], str]] = [
    (
        "push event",
        {"GITHUB_EVENT_NAME": "push"},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "manual start only",
    ),
    (
        "workflow_run event",
        {"GITHUB_EVENT_NAME": "workflow_run"},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "manual start only",
    ),
    (
        "branch ref",
        {"GITHUB_REF": "refs/heads/feature"},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "start from main only",
    ),
    (
        "tag ref",
        {"GITHUB_REF": "refs/tags/v1"},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "start from main only",
    ),
    (
        "other workflow file",
        {
            "GITHUB_WORKFLOW_REF": (
                "example/repo/.github/workflows/ci.yml@refs/heads/main"
            )
        },
        HEAD,
        [ROUTE_PARENT, SECOND],
        "not started from the image workflow on main",
    ),
    (
        "workflow file from a branch",
        {
            "GITHUB_WORKFLOW_REF": (
                "example/repo/.github/workflows/production-image.yml@refs/heads/other"
            )
        },
        HEAD,
        [ROUTE_PARENT, SECOND],
        "not started from the image workflow on main",
    ),
    (
        "not a hosted run",
        {"GITHUB_ACTIONS": "false"},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "not a hosted run",
    ),
    (
        "short run revision",
        {"GITHUB_SHA": "abc", "REQUESTED_REVISION": "abc"},
        "abc",
        [ROUTE_PARENT, SECOND],
        "run revision is not a full commit id",
    ),
    (
        "typed revision differs",
        {"REQUESTED_REVISION": "d" * 40},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "typed revision is not this run's",
    ),
    (
        "typed revision empty",
        {"REQUESTED_REVISION": None},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "typed revision is not this run's",
    ),
    (
        "checkout differs from run revision",
        {},
        "d" * 40,
        [ROUTE_PARENT, SECOND],
        "checkout is not this run's revision",
    ),
    (
        "rerun",
        {"GITHUB_RUN_ATTEMPT": "2"},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "a rerun is refused",
    ),
    (
        "route parent unset",
        {"ROUTE_FIRST_PARENT": None},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "route parent is not configured",
    ),
    ("one parent", {}, HEAD, [ROUTE_PARENT], "revision is not a merge commit"),
    (
        "three parents",
        {},
        HEAD,
        [ROUTE_PARENT, SECOND, "d" * 40],
        "revision is not a merge commit",
    ),
    (
        "wrong first parent (a later merge)",
        {},
        HEAD,
        ["e" * 40, SECOND],
        "first parent is not the route's parent",
    ),
    (
        "route parent as second parent only",
        {},
        HEAD,
        [SECOND, ROUTE_PARENT],
        "first parent is not the route's parent",
    ),
    (
        "profile variable unset",
        {"CP_PRIVATE_INPUTS_PROFILE": None},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "admitted-input profile is not configured",
    ),
    (
        "profile variable blank",
        {"CP_PRIVATE_INPUTS_PROFILE": "  "},
        HEAD,
        [ROUTE_PARENT, SECOND],
        "admitted-input profile is not configured",
    ),
]


ALSO_REMOVED = {
    "route parent unset": ("first parent is not the route's parent",),
}


def apply(change: dict[str, str | None]) -> dict[str, str]:
    env = good_env()
    for key, value in change.items():
        if value is None:
            env.pop(key)
        else:
            env[key] = value
    return env


@pytest.mark.parametrize("case", REFUSALS, ids=[case[0] for case in REFUSALS])
def test_every_start_but_the_one_is_refused(case: tuple[Any, ...]) -> None:
    _name, change, head, parents, reason = case
    with pytest.raises(gate.Refusal, match=re.escape(reason)):
        gate.decide(apply(change), head, parents)


def without_guard(source: str, reason: str) -> str:
    """The gate's source with the one `need(...)` carrying `reason` deleted."""
    tree = ast.parse(source)
    removed = 0

    class Strip(ast.NodeTransformer):
        def visit_Expr(self, node: ast.Expr) -> ast.AST | None:
            call = node.value
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == "need"
                and len(call.args) == 2
                and isinstance(call.args[1], ast.Constant)
                and call.args[1].value == reason
            ):
                nonlocal removed
                removed += 1
                return ast.Pass()
            return node

    stripped = ast.fix_missing_locations(Strip().visit(tree))
    assert removed == 1, f"expected exactly one guard for {reason!r}, found {removed}"
    return ast.unparse(stripped)


@pytest.mark.parametrize("case", REFUSALS, ids=[case[0] for case in REFUSALS])
def test_each_refusal_is_proven_by_its_own_guard(case: tuple[Any, ...]) -> None:
    """With the guard removed the same start is accepted: the refusal above can
    fail, and it fails because of this guard and no other."""
    name, change, head, parents, reason = case
    source = GATE_PATH.read_text(encoding="utf-8")
    # An unset parent is refused twice over (not configured, and no parent can
    # equal it); both guards go for the case to be accepted.
    for extra in ALSO_REMOVED.get(name, ()):
        source = without_guard(source, extra)
    mutant = load_gate(without_guard(source, reason))
    try:
        mutant.decide(apply(change), head, parents)
    except mutant.Refusal as error:  # a different guard also refuses: not isolated
        pytest.fail(f"another guard also refused: {error}")


# ── the gate against a real Git history ─────────────────────────────────────


def git(repo: Path, *arguments: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(  # noqa: S603
        ["/usr/bin/git", *arguments],
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def history(tmp_path: Path) -> dict[str, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "topic")
    git(repo, "commit", "-q", "--allow-empty", "-m", "topic")
    topic = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "topic")
    merge = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "later", "topic")
    git(repo, "commit", "-q", "--allow-empty", "-m", "later")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge two", "later")
    second_merge = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "plain", base)
    git(repo, "commit", "-q", "--allow-empty", "-m", "plain")
    plain = git(repo, "rev-parse", "HEAD")
    return {
        "repo": str(repo),
        "base": base,
        "topic": topic,
        "merge": merge,
        "second_merge": second_merge,
        "plain": plain,
    }


def run_gate(
    facts: dict[str, str],
    checkout: str,
    tmp_path: Path,
    **change: str,
):
    repo = Path(facts["repo"])
    git(repo, "checkout", "-q", "--detach", checkout)
    output = tmp_path / "output"
    output.write_text("")
    env = {
        **os.environ,
        **good_env(),
        "GITHUB_SHA": checkout,
        "REQUESTED_REVISION": checkout,
        "ROUTE_FIRST_PARENT": facts["base"],
        "GITHUB_OUTPUT": str(output),
        **change,
    }
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(GATE_PATH), "revision"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, output.read_text()


def test_real_history_accepts_only_the_merge_with_the_route_parent(
    tmp_path: Path,
) -> None:
    facts = history(tmp_path)
    ok, written = run_gate(facts, facts["merge"], tmp_path)
    assert ok.returncode == 0, ok.stderr
    assert written == f"source_sha={facts['merge']}\n"
    for name, reason in (
        ("second_merge", "first parent is not the route's parent"),  # main moved on
        ("plain", "not a merge commit"),
        ("base", "not a merge commit"),
    ):
        bad, written = run_gate(facts, facts[name], tmp_path)
        assert bad.returncode == 1 and reason in bad.stderr, bad.stderr
        assert written == ""
    # The typed revision names a commit other than the checkout.
    bad, written = run_gate(
        facts, facts["merge"], tmp_path, REQUESTED_REVISION=facts["second_merge"]
    )
    assert bad.returncode == 1 and written == ""


# ── receipt and image already there ─────────────────────────────────────────


def listing(count: int) -> dict[str, Any]:
    return {"total_count": count, "artifacts": [{}] * count}


def test_receipt_check_accepts_an_empty_listing_and_refuses_the_rest() -> None:
    env = {**good_env(), "GITHUB_TOKEN": "synthetic"}
    seen: list[str] = []

    def fetch(path: str, _token: str) -> Any:
        seen.append(path)
        return listing(0)

    gate.receipt_absent(env, fetch)
    assert f"name=release-receipt-{HEAD}" in seen[0]

    def boom(_path: str, _token: str) -> Any:
        raise OSError("unreachable")

    for fetcher, reason in (
        (lambda *_: listing(1), "a release receipt already exists"),
        (lambda *_: {"total_count": 0}, "unexpected shape"),
        (lambda *_: ["not", "a", "dict"], "unexpected shape"),
        (boom, "could not be read"),
    ):
        with pytest.raises(gate.Refusal, match=reason):
            gate.receipt_absent(env, fetcher)
    with pytest.raises(gate.Refusal, match="unavailable"):
        gate.receipt_absent({**env, "GITHUB_TOKEN": ""}, lambda *_: listing(0))


def answer(code: int, stderr: str = "") -> Callable[..., Any]:
    return lambda _arguments: subprocess.CompletedProcess([], code, "", stderr)


REFERENCE = f"registry.example.invalid/team/image:{HEAD}"
CONTROL = "registry.example.invalid/team/image:" + "9" * 40


def registry(
    control_code: int = 0, code: int = 1, stderr: str = ""
) -> Callable[..., Any]:
    """A registry that answers the control tag and the new tag separately."""

    def run(arguments: Any) -> Any:
        if arguments[-1] == CONTROL:
            return subprocess.CompletedProcess([], control_code, "{}", "")
        assert arguments[-1] == REFERENCE
        return subprocess.CompletedProcess([], code, "", stderr)

    return run


def test_image_check_accepts_only_an_explicit_absence_of_this_reference() -> None:
    for stderr in (
        f"ERROR: {REFERENCE}: not found",
        f"ERROR: something\nERROR: {REFERENCE}: not found\n",
        f"ERROR: manifest unknown: {REFERENCE}",
    ):
        gate.image_absent(REFERENCE, CONTROL, registry(stderr=stderr))
    with pytest.raises(gate.Refusal, match="already exists"):
        gate.image_absent(REFERENCE, CONTROL, registry(code=0))
    for stderr in (
        "",
        "denied: permission_denied",
        "i/o timeout",
        "exec: docker: executable file not found in $PATH",
        "404 page not found",
        "token endpoint not found",
        "ERROR: registry.example.invalid/team/image:" + "8" * 40 + ": not found",
        f"prefix ERROR: {REFERENCE}: not found",
        "ERROR: manifest unknown",
    ):
        with pytest.raises(gate.Refusal, match="did not say the tag is absent"):
            gate.image_absent(REFERENCE, CONTROL, registry(stderr=stderr))


def test_a_blind_registry_cannot_look_like_no_image() -> None:
    """A sign-in that cannot read even the known published tag is refused,
    however the new tag's answer is worded."""
    blind = registry(control_code=1, stderr=f"ERROR: {REFERENCE}: not found")
    with pytest.raises(gate.Refusal, match="known published tag is not readable"):
        gate.image_absent(REFERENCE, CONTROL, blind)


def test_image_references_must_be_revision_tags() -> None:
    for reference, control in (
        ("image:latest", CONTROL),
        (f"image:{HEAD[:12]}", CONTROL),
        ("Bad Ref:" + HEAD, CONTROL),
        (REFERENCE, REFERENCE),
        (REFERENCE, "no-tag"),
    ):
        with pytest.raises(gate.Refusal, match="not revision tags"):
            gate.image_absent(reference, control, registry())


def test_receipt_and_image_refusals_are_proven_by_their_guards() -> None:
    env = {**good_env(), "GITHUB_TOKEN": "synthetic"}
    source = GATE_PATH.read_text(encoding="utf-8")
    exists = without_guard(source, "a release receipt already exists for this revision")
    load_gate(exists).receipt_absent(env, lambda *_: listing(1))
    present = without_guard(source, "an image already exists for this revision")
    load_gate(present).image_absent(
        REFERENCE, CONTROL, registry(code=0, stderr=f"ERROR: {REFERENCE}: not found")
    )
    silent = without_guard(source, "the registry did not say the tag is absent")
    load_gate(silent).image_absent(REFERENCE, CONTROL, registry(stderr="denied"))
    unread = without_guard(source, "the known published tag is not readable")
    blind = registry(control_code=1, stderr=f"ERROR: {REFERENCE}: not found")
    load_gate(unread).image_absent(REFERENCE, CONTROL, blind)
    # The receipt shape guard is not isolated: without it the next line fails on
    # a missing key, which is also a refusal to proceed. It is tested above only.


# ── the live tip of main, read from the API ─────────────────────────────────

MOVED = "e" * 40
TIP_ENV = {**good_env(), "GITHUB_TOKEN": "synthetic"}


def tip_answer(
    sha: str = HEAD, ref: str = "refs/heads/main", kind: str = "commit"
) -> Any:
    return {"ref": ref, "object": {"type": kind, "sha": sha}}


def test_the_live_tip_is_accepted_only_when_it_is_this_revision() -> None:
    seen: list[str] = []

    def fetch(path: str, _token: str) -> Any:
        seen.append(path)
        return tip_answer()

    gate.tip_is_this_revision(TIP_ENV, fetch)
    assert seen == ["/repos/example/repo/git/ref/heads/main"]


def unreachable(*_: Any) -> Any:
    raise OSError("unreachable")


#: (name, fetcher, reason) - every one refused.
TIP_REFUSALS: list[tuple[str, Callable[..., Any], str]] = [
    ("main one merge ahead", lambda *_: tip_answer(MOVED), "not the tip of main"),
    ("wrong ref", lambda *_: tip_answer(ref="refs/heads/other"), "unexpected shape"),
    ("a tag object", lambda *_: tip_answer(kind="tag"), "unexpected shape"),
    ("short sha", lambda *_: tip_answer(sha="abc"), "unexpected shape"),
    ("not a dict", lambda *_: ["x"], "unexpected shape"),
    ("empty answer", lambda *_: {}, "unexpected shape"),
    ("no object", lambda *_: {"ref": "refs/heads/main"}, "unexpected shape"),
    ("unreadable", unreachable, "could not be read"),
]


@pytest.mark.parametrize("case", TIP_REFUSALS, ids=[c[0] for c in TIP_REFUSALS])
def test_the_tip_check_refuses_everything_else(case: tuple[Any, ...]) -> None:
    _name, fetcher, reason = case
    with pytest.raises(gate.Refusal, match=reason):
        gate.tip_is_this_revision(TIP_ENV, fetcher)


def test_the_tip_check_needs_a_token_and_a_full_revision() -> None:
    for change in ({"GITHUB_TOKEN": ""}, {"GITHUB_SHA": "abc"}):
        with pytest.raises(gate.Refusal, match="tip check unavailable"):
            gate.tip_is_this_revision({**TIP_ENV, **change}, lambda *_: tip_answer())


def test_each_tip_refusal_is_proven_by_its_own_guard() -> None:
    source = GATE_PATH.read_text(encoding="utf-8")
    moved = load_gate(without_guard(source, "revision is not the tip of main"))
    moved.tip_is_this_revision(TIP_ENV, lambda *_: tip_answer(MOVED))
    shape = load_gate(without_guard(source, "the tip of main has an unexpected shape"))
    for fetcher in (
        lambda *_: tip_answer(ref="refs/heads/other"),
        lambda *_: tip_answer(kind="tag"),
    ):
        shape.tip_is_this_revision(TIP_ENV, fetcher)


def test_the_reviewers_case_a_checkout_that_overwrites_the_remote_ref(
    tmp_path: Path,
) -> None:
    """The checkout action rewrites its remote-tracking ref to the run's own
    commit when main has moved, so the clone says "this is the tip" while main
    is one merge ahead. Only the live answer from the API can refuse this."""
    facts = history(tmp_path)
    repo = Path(facts["repo"])
    git(repo, "checkout", "-q", "--detach", facts["merge"])
    git(repo, "update-ref", "refs/remotes/origin/main", facts["merge"])
    assert git(repo, "rev-parse", "refs/remotes/origin/main") == facts["merge"]
    env = {**TIP_ENV, "GITHUB_SHA": facts["merge"]}
    with pytest.raises(gate.Refusal, match="not the tip of main"):
        gate.tip_is_this_revision(env, lambda *_: tip_answer(facts["second_merge"]))
    assert "refs/remotes" not in GATE_PATH.read_text(encoding="utf-8")


def run_main(
    monkeypatch: pytest.MonkeyPatch, command: str, source: str | None = None
) -> tuple[int, list[str]]:
    module = load_gate(source)
    calls: list[str] = []
    for key, value in {
        **TIP_ENV,
        "IMAGE_REPOSITORY": "registry.example.invalid/team/image",
        "POSITIVE_CONTROL_TAG": "9" * 40,
        "GITHUB_SHA": HEAD,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(module, "api_get", lambda *_: tip_answer(MOVED))
    monkeypatch.setattr(module, "receipt_absent", lambda *_: calls.append("receipt"))
    monkeypatch.setattr(module, "image_absent", lambda *_: calls.append("registry"))
    return module.main(["gate", command]), calls


@pytest.mark.parametrize(
    "command,reached", [("receipt", "receipt"), ("image", "registry")]
)
def test_the_tip_is_read_at_the_start_and_again_before_the_push(
    monkeypatch: pytest.MonkeyPatch, command: str, reached: str
) -> None:
    code, calls = run_main(monkeypatch, command)
    assert code == 1 and calls == []  # refused before the receipt or registry
    # With the tip read removed from that subcommand the same run goes through.
    source = GATE_PATH.read_text(encoding="utf-8")
    needle = (
        f'elif command == "{command}":\n            tip_is_this_revision(os.environ)\n'
    )
    assert source.count(needle) == 1
    mutant = source.replace(needle, f'elif command == "{command}":\n')
    code, calls = run_main(monkeypatch, command, mutant)
    assert code == 0 and calls == [reached]


# ── admission: the consumer accepts a main dispatch only at the approved merge ─


APPROVED = "a" * 40
MERGE = "d" * 40
ROUTE_REF = (
    f"{producer.REPOSITORY}/.github/workflows/production-image.yml@refs/heads/main"
)


def hosted_dispatch() -> tuple[dict[str, str], dict[str, Any]]:
    env = {
        "CI_BOOTSTRAP_APPROVED_HEAD": APPROVED,
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": producer.REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(producer.BOOTSTRAP_REPOSITORY_ID),
        "GITHUB_SHA": MERGE,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": ROUTE_REF,
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    event = {
        "ref": "refs/heads/main",
        "repository": {
            "id": producer.BOOTSTRAP_REPOSITORY_ID,
            "full_name": producer.REPOSITORY,
        },
    }
    return env, event


def test_main_dispatch_is_admitted_at_the_approved_merge() -> None:
    env, event = hosted_dispatch()
    identity = producer.bootstrap_identity(env, event, MERGE, [ROUTE_PARENT, APPROVED])
    assert identity["event"] == "workflow_dispatch"
    assert identity["approved_head"] == APPROVED


ADMISSION_REFUSALS: list[tuple[str, Callable[[dict, dict], tuple[str, list[str]]]]] = [
    (
        "other workflow",
        lambda e, v: (
            e.update(GITHUB_WORKFLOW_REF=ROUTE_REF.replace("production-image", "ci")),
            (MERGE, [ROUTE_PARENT, APPROVED]),
        )[1],
    ),
    (
        "workflow file from another ref",
        lambda e, v: (
            e.update(GITHUB_WORKFLOW_REF=ROUTE_REF.replace("heads/main", "heads/x")),
            (MERGE, [ROUTE_PARENT, APPROVED]),
        )[1],
    ),
    (
        "no workflow ref",
        lambda e, v: (e.pop("GITHUB_WORKFLOW_REF"), (MERGE, [ROUTE_PARENT, APPROVED]))[
            1
        ],
    ),
    (
        "event ref differs",
        lambda e, v: (
            v.update(ref="refs/heads/other"),
            (MERGE, [ROUTE_PARENT, APPROVED]),
        )[1],
    ),
    (
        "moved main: approved head is the first parent",
        lambda e, v: (MERGE, [APPROVED, ROUTE_PARENT]),
    ),
    ("wrong second parent", lambda e, v: (MERGE, [ROUTE_PARENT, "e" * 40])),
    ("one parent", lambda e, v: (MERGE, [APPROVED])),
    ("no parents", lambda e, v: (MERGE, [])),
    ("three parents", lambda e, v: (MERGE, [ROUTE_PARENT, APPROVED, "e" * 40])),
    (
        "checkout is not the run revision",
        lambda e, v: (e.update(GITHUB_SHA="e" * 40), (MERGE, [ROUTE_PARENT, APPROVED]))[
            1
        ],
    ),
    (
        "approved head not configured",
        lambda e, v: (
            e.update(CI_BOOTSTRAP_APPROVED_HEAD=""),
            (MERGE, [ROUTE_PARENT, APPROVED]),
        )[1],
    ),
    (
        "other repository",
        lambda e, v: (
            e.update(GITHUB_REPOSITORY="example/other"),
            (MERGE, [ROUTE_PARENT, APPROVED]),
        )[1],
    ),
    (
        "push start is not this rule",
        lambda e, v: (
            e.update(GITHUB_EVENT_NAME="workflow_run"),
            (MERGE, [ROUTE_PARENT, APPROVED]),
        )[1],
    ),
]


@pytest.mark.parametrize(
    "name,build", ADMISSION_REFUSALS, ids=[name for name, _ in ADMISSION_REFUSALS]
)
def test_main_dispatch_is_refused_everywhere_else(
    name: str, build: Callable[[dict, dict], tuple[str, list[str]]]
) -> None:
    env, event = hosted_dispatch()
    head, parents = build(env, event)
    with pytest.raises(producer.owner.Refusal):
        producer.bootstrap_identity(env, event, head, parents)


def test_the_consumer_binds_the_main_dispatch_to_the_bundle_s_reviewed_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the consumer's own entry, with Git state faked: the reviewed head
    in the admitted bundle, not a variable, is what the second parent must be."""
    env, event = hosted_dispatch()
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event))
    env["GITHUB_EVENT_PATH"] = str(path)
    monkeypatch.setattr(consumer.os, "environ", env)
    monkeypatch.delenv("CI_BOOTSTRAP_APPROVED_HEAD", raising=False)

    def fake_git(parents: list[str]) -> Callable[..., Any]:
        def run(arguments: list[str], **_: Any) -> Any:
            out = MERGE if arguments[1] == "rev-parse" else " ".join([MERGE, *parents])
            return subprocess.CompletedProcess(arguments, 0, stdout=out)

        return run

    binding = {"reviewed-head": APPROVED, "reviewed-pr": "1"}
    monkeypatch.setattr(consumer.subprocess, "run", fake_git([ROUTE_PARENT, APPROVED]))
    assert consumer.checkout_identity(binding)["approved_head"] == APPROVED
    with pytest.raises(consumer.Refusal):
        consumer.checkout_identity({**binding, "reviewed-head": "e" * 40})
    monkeypatch.setattr(consumer.subprocess, "run", fake_git([ROUTE_PARENT, "e" * 40]))
    with pytest.raises(consumer.Refusal):
        consumer.checkout_identity(binding)


def test_branch_dispatch_keeps_todays_rule() -> None:
    env, event = hosted_dispatch()
    env.update(GITHUB_REF="refs/heads/bootstrap", GITHUB_SHA=APPROVED)
    event["ref"] = "refs/heads/bootstrap"
    # The workflow-file rule does not apply to a branch run, and the merge rule
    # does not leak into it: only the approved branch head is admitted.
    env.pop("GITHUB_WORKFLOW_REF")
    assert producer.bootstrap_identity(env, event, APPROVED, [ROUTE_PARENT])[
        "event"
    ] == ("workflow_dispatch")
    with pytest.raises(producer.owner.Refusal):
        producer.bootstrap_identity(env, event, MERGE, [ROUTE_PARENT, APPROVED])


def admission_without(operand: str) -> types.ModuleType:
    """The admission module with one operand of the new rule deleted."""
    path = ROOT / "scripts" / "warm_reviewed_private_artifacts.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    removed = 0
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_bootstrap_require"
            and node.args
            and isinstance(node.args[1], ast.Constant)
            and str(node.args[1].value).startswith("main dispatch is admitted")
        ):
            expression = node.args[0]
            assert isinstance(expression, ast.BoolOp)
            kept = [v for v in expression.values if ast.unparse(v) != operand]
            removed += len(expression.values) - len(kept)
            expression.values = kept
    assert removed == 1, operand
    module = types.ModuleType("admission_mutant")
    sys.modules[module.__name__] = module
    exec(  # noqa: S102
        compile(ast.fix_missing_locations(tree), str(path), "exec"), module.__dict__
    )
    module.owner = producer.owner  # the same Refusal class
    return module


OPERANDS = {
    "other workflow": "env.get('GITHUB_WORKFLOW_REF') == IMAGE_ROUTE_WORKFLOW_REF",
    "workflow file from another ref": (
        "env.get('GITHUB_WORKFLOW_REF') == IMAGE_ROUTE_WORKFLOW_REF"
    ),
    "no workflow ref": "env.get('GITHUB_WORKFLOW_REF') == IMAGE_ROUTE_WORKFLOW_REF",
    "event ref differs": "event.get('ref') == ref",
    "moved main: approved head is the first parent": "parents[1] == approved",
    "wrong second parent": "parents[1] == approved",
    # "one parent" shares this operand but cannot be probed without it: with the
    # length guard gone, a single-element list is an IndexError, not an accept.
    "three parents": "len(parents) == 2",
}


@pytest.mark.parametrize("name", list(OPERANDS))
def test_each_admission_refusal_is_proven_by_its_own_operand(name: str) -> None:
    build = dict(ADMISSION_REFUSALS)[name]
    mutant = admission_without(OPERANDS[name])
    env, event = hosted_dispatch()
    head, parents = build(env, event)
    mutant.bootstrap_identity(env, event, head, parents)


# ── the workflow itself ─────────────────────────────────────────────────────


#: Every step, in order. A step added, dropped, renamed or moved is a decision.
STEP_NAMES = [
    "Check out the revision this run started from",
    "Refuse every revision except the one this route admits",
    "Refuse a revision that is not main's tip or already has a receipt",
    "Fetch and admit reviewed private inputs",
    "Verify the source revision earned its way here",
    "Build the candidate",
    "Record the candidate's identity",
    "Build the immutable historical test fixture",
    "Accept the candidate, or refuse it",
    "Retain native artifact acceptance evidence",
    "Authenticate to GHCR",
    "Refuse a revision that is not main's tip or already has an image",
    "Publish the accepted candidate",
    "Prove the registry holds the accepted candidate",
    "Emit the release receipt",
    "Upload the receipt and the candidate identity",
    "Remove the disposable historical test image",
]
CI_CHECK = """        run: |
          set -euo pipefail
          python3 .github/candidate/verify_source_revision.py \\
            --run-id "${CI_RUN_ID}" \\
            --repository "${GITHUB_REPOSITORY}" \\
            --workflow-path .github/workflows/ci.yml \\
            --branch main \\
            --expect-head "${{ steps.select.outputs.source_sha }}"
"""


def ci_fetch_line() -> str:
    """The one input-admission line every CI job runs, read from `ci.yml`."""
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    lines = {
        line.strip()
        for line in ci.splitlines()
        if "normal_private_inputs.py fetch" in line
    }
    assert len(lines) == 1, lines
    return lines.pop()


def check_workflow(text: str) -> None:
    """Every property of the route that lives in the workflow's text. Raises
    AssertionError on the first one that does not hold."""
    commands = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    head, body = commands.split("\njobs:\n", 1)
    # Manual start only: one trigger, no inherited events.
    assert re.search(r"^on:\n  workflow_dispatch:\n", head, re.MULTILINE)
    assert not re.search(
        r"^  (?!workflow_dispatch:)[a-z_]+:\n",
        head.split("on:", 1)[1].split("\npermissions:", 1)[0],
        re.MULTILINE,
    )
    assert "workflow_run" not in commands and "pull_request" not in commands
    # Least permissions, spelled out.
    assert re.search(
        r"^permissions:\n  contents: read\n  packages: write\n"
        r"  checks: read\n  actions: read\n\n",
        head,
        re.MULTILINE,
    )
    # The route's parent is written in the file, as a full commit id.
    assert f"  ROUTE_FIRST_PARENT: {ROUTE_PARENT}\n" in head
    jobs = re.split(r"^  ([a-z][a-z-]*):\n", body, flags=re.MULTILINE)[1:]
    assert jobs[0] == "candidate" and len(jobs) == 2
    job = jobs[1]
    header, steps_text = job.split("    steps:\n", 1)
    # Approval stays, and the start is refused again at job level.
    assert "    environment: production\n" in header
    assert (
        "    if: github.event_name == 'workflow_dispatch' && "
        "github.ref == 'refs/heads/main'\n" in header
    )
    assert "CP_PRIVATE_INPUTS_PROFILE: ${{ vars.CP_PRIVATE_INPUTS_PROFILE }}" in header
    steps = re.split(r"^      - ", steps_text, flags=re.MULTILINE)[1:]
    names = [step.splitlines()[0].removeprefix("name: ") for step in steps]

    def at(fragment: str) -> int:
        matches = [i for i, step in enumerate(steps) if fragment in step]
        assert len(matches) == 1, (fragment, matches)
        return matches[0]

    first = steps[0]
    assert "uses: actions/checkout@" in first
    assert "persist-credentials: false" in first and "fetch-depth: 0" in first
    assert "ref:" not in first  # the checkout is the commit the run started from
    # No registry secret anywhere; the only secret is the workflow's own token.
    assert "FORGEJO" not in commands and "--secret" not in commands
    secret_uses = set(re.findall(r"secrets\.([A-Za-z_]+)", commands))
    assert secret_uses == {"GITHUB_TOKEN"}, secret_uses
    assert not re.search(r"secrets\s*\[", commands)
    # Order: gate, receipt, inputs, CI check, build, acceptance, login, image
    # check, push. Nothing is pushed before the candidate is accepted.
    gate_step = at("release_route_gate.py revision")
    assert gate_step == 1 and "id: select" in steps[gate_step]
    assert "GITHUB_TOKEN" not in steps[gate_step]
    order = [
        gate_step,
        at("release_route_gate.py receipt"),
        at("normal_private_inputs.py fetch"),
        at("verify_source_revision.py"),
        at("docker buildx build"),
        at(".github/candidate/acceptance.sh"),
        at("docker login"),
        at("release_route_gate.py image"),
        at("docker push"),
    ]
    assert order == sorted(order) and len(set(order)) == len(order), order
    assert commands.count("docker push") == 1 and commands.count("docker login") == 1
    assert ":latest" not in commands
    # Built from the admitted inputs exactly as the CI image job does.
    build = steps[at("docker buildx build")]
    assert '--build-context cp_private="$RUNNER_TEMP/cp-ci-inputs"' in build
    assert (
        '--build-arg "SOURCE_REVISION=${{ steps.select.outputs.source_sha }}"' in build
    )
    fixture = steps[at("build_native_source_fixture.sh")]
    assert "CP_BOOTSTRAP_INPUTS: ${{ runner.temp }}/cp-ci-inputs" in fixture
    fetch = steps[at("normal_private_inputs.py fetch")]
    assert "GITHUB_TOKEN: ${{ github.token }}" in fetch
    assert "if:" not in fetch and "continue-on-error" not in fetch
    # The CI check is on the exact admitted revision.
    assert (
        '--expect-head "${{ steps.select.outputs.source_sha }}"'
        in steps[at("verify_source_revision.py")]
    )
    # A disabled gate looks exactly like a passing one, so nothing may soften
    # failure anywhere in the file, and the steps that decide must say exactly
    # what they run, with no suffix and no override of the values they read.
    assert "continue-on-error" not in commands
    assert not re.search(r"^\s+shell:", commands, re.MULTILINE)
    assert "set +e" not in commands and "set +o errexit" not in commands
    # The only tolerated `|| true` are the local image removals in the read-back.
    for line in commands.splitlines():
        if re.search(r"\|\|\s*(?:true|:|exit\s+0)\b", line):
            assert line.lstrip().startswith("docker image rm"), line
    assert not re.search(r";\s*(?:true|exit\s+0)\b", commands)
    assert not re.search(
        r"^\s+GITHUB_(?:SHA|REPOSITORY|REF|EVENT_NAME|RUN_ATTEMPT|WORKFLOW_REF|ACTIONS):",
        commands,
        re.MULTILINE,
    )
    assert commands.count("ROUTE_FIRST_PARENT:") == 1
    assert commands.count("POSITIVE_CONTROL_TAG:") == 1
    assert len(re.findall(r"^    if:", header, re.MULTILINE)) == 1
    assert set(re.findall(r"^    ([a-z-]+):", header, re.MULTILINE)) == {
        "if",
        "environment",
        "env",
        "runs-on",
        "timeout-minutes",
        "outputs",
    }
    exact = {
        "release_route_gate.py revision": (
            "run: python3 .github/candidate/release_route_gate.py revision",
            {"REQUESTED_REVISION"},
        ),
        "release_route_gate.py receipt": (
            "run: python3 .github/candidate/release_route_gate.py receipt",
            {"GITHUB_TOKEN"},
        ),
        "release_route_gate.py image": (
            "run: python3 .github/candidate/release_route_gate.py image",
            {"GITHUB_TOKEN"},
        ),
        # Whatever CI's own jobs run: the two must not drift apart.
        "normal_private_inputs.py fetch": (ci_fetch_line(), {"GITHUB_TOKEN"}),
        ".github/candidate/acceptance.sh": (
            'run: .github/candidate/acceptance.sh "${CANDIDATE_TAG}"',
            {"CANDIDATE_SOURCE_REVISION"},
        ),
    }
    for fragment, (run_line, env_keys) in exact.items():
        step = steps[at(fragment)]
        runs = re.findall(r"^        run: .*$", step, re.MULTILINE)
        assert runs == ["        " + run_line], (fragment, runs)
        assert "run: |" not in step and "if:" not in step
        assert (
            set(re.findall(r"^          ([A-Za-z_]+):", step, re.MULTILINE)) == env_keys
        )
    assert names == STEP_NAMES
    # The CI check decides too: its whole command, nothing after it.
    assert steps[at("verify_source_revision.py")].rstrip().endswith(CI_CHECK.rstrip())
    # One run at a time, and no setting that changes how every step behaves.
    assert (
        "\nconcurrency:\n  group: vendor-control-plane-production-image\n"
        "  cancel-in-progress: false\n" in head
    )
    assert "defaults:" not in commands and "--push" not in commands
    assert "docker image push" not in commands
    assert set(
        re.findall(r"^  ([A-Z_]+):", head.split("\nenv:\n", 1)[1], re.MULTILINE)
    ) == {
        "IMAGE_REPOSITORY",
        "CANDIDATE_TAG",
        "CI_RUN_ID",
        "ROUTE_FIRST_PARENT",
        "POSITIVE_CONTROL_TAG",
    }
    assert re.findall(r"^      ([A-Z_]+):", header, re.MULTILINE) == [
        "CP_PRIVATE_INPUTS_PROFILE"
    ]
    # Only cleanup may run after a failure.
    for step, name in zip(steps, names, strict=True):
        if re.search(r"^        if:", step, re.MULTILINE):
            assert name in {
                "Retain native artifact acceptance evidence",
                "Remove the disposable historical test image",
            }, name


def test_the_workflow_holds_every_property_of_the_route() -> None:
    check_workflow(WORKFLOW_PATH.read_text(encoding="utf-8"))


def mutate(text: str, old: str, new: str) -> str:
    assert text.count(old) >= 1, old
    return text.replace(old, new, 1)


def move_step_before(text: str, step: str, before: str) -> str:
    """Cut the step beginning `step` and paste it ahead of the step `before`."""
    start = text.index(f"      - name: {step}")
    end = text.index("      - name:", start + 1)
    block, text = text[start:end], text[:start] + text[end:]
    at = text.index(f"      - name: {before}")
    return text[:at] + block + text[at:]


def after_name(text: str, name: str, line: str) -> str:
    """Insert `line` (already indented) straight after a step's `- name:` line."""
    marker = f"      - name: {name}\n"
    assert text.count(marker) == 1, name
    return text.replace(marker, marker + line + "\n")


def suffix_run(text: str, run_line: str, suffix: str) -> str:
    assert text.count(run_line) == 1, run_line
    return text.replace(run_line, run_line + suffix)


GATE = "Refuse every revision except the one this route admits"
IMAGE_CHECK = "Refuse a revision that is not main's tip or already has an image"
ACCEPT = "Accept the candidate, or refuse it"
GATE_RUN = "run: python3 .github/candidate/release_route_gate.py revision"
IMAGE_RUN = "run: python3 .github/candidate/release_route_gate.py image"
ACCEPT_RUN = 'run: .github/candidate/acceptance.sh "${CANDIDATE_TAG}"'

WORKFLOW_MUTANTS: dict[str, Callable[[str], str]] = {
    # The reviewer's six weakened versions.
    "continue-on-error on the gate": lambda t: after_name(
        t, GATE, "        continue-on-error: true"
    ),
    "continue-on-error on acceptance": lambda t: after_name(
        t, ACCEPT, "        continue-on-error: true"
    ),
    "continue-on-error on the job": lambda t: t.replace(
        "    environment: production\n",
        "    environment: production\n    continue-on-error: true\n",
    ),
    "|| true after the gate": lambda t: suffix_run(t, GATE_RUN, " || true"),
    "|| true after the image check": lambda t: suffix_run(t, IMAGE_RUN, " || true"),
    "|| true after acceptance": lambda t: suffix_run(t, ACCEPT_RUN, " || true"),
    # Siblings.
    "continue-on-error on the image check": lambda t: after_name(
        t, IMAGE_CHECK, "        continue-on-error: true"
    ),
    "continue-on-error on the fetch": lambda t: after_name(
        t, "Fetch and admit reviewed private inputs", "        continue-on-error: true"
    ),
    "if always on the gate": lambda t: after_name(t, GATE, "        if: always()"),
    "if always on the image check": lambda t: after_name(
        t, IMAGE_CHECK, "        if: always()"
    ),
    "if failure on acceptance": lambda t: after_name(
        t, ACCEPT, "        if: failure()"
    ),
    "if always on the job": lambda t: t.replace(
        "    if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'\n",  # noqa: E501
        "    if: always() && github.event_name == 'workflow_dispatch'\n",
    ),
    "|| : after the gate": lambda t: suffix_run(t, GATE_RUN, " || :"),
    "; true after the gate": lambda t: suffix_run(t, GATE_RUN, "; true"),
    "|| exit 0 after the gate": lambda t: suffix_run(t, GATE_RUN, " || exit 0"),
    "gate run turned into a block that swallows failure": lambda t: t.replace(
        GATE_RUN,
        "run: |\n          set +e\n          python3 .github/candidate/release_route_gate.py revision",  # noqa: E501
    ),
    "a shell override on the gate": lambda t: after_name(
        t, GATE, "        shell: bash {0}"
    ),
    "the gate reads an overridden revision": lambda t: t.replace(
        "          REQUESTED_REVISION: ${{ inputs.revision }}\n",
        "          REQUESTED_REVISION: ${{ inputs.revision }}\n          GITHUB_SHA: ${{ inputs.revision }}\n",  # noqa: E501
    ),
    "the image check reads another token": lambda t: t.replace(
        "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n        run: python3 .github/candidate/release_route_gate.py image",  # noqa: E501
        "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n          POSITIVE_CONTROL_TAG: ${{ inputs.revision }}\n        run: python3 .github/candidate/release_route_gate.py image",  # noqa: E501
    ),
    "the job gains a permissions override": lambda t: t.replace(
        "    environment: production\n",
        "    environment: production\n    permissions: write-all\n",
    ),
    "a workflow_run start returns": lambda t: mutate(
        t,
        "\npermissions:",
        "  workflow_run:\n    workflows: [CI]\n    types: [completed]\n\npermissions:",
    ),
    "a pull_request start returns": lambda t: mutate(
        t, "\npermissions:", "  pull_request:\n\npermissions:"
    ),
    "the production environment is dropped": lambda t: mutate(
        t, "    environment: production\n", ""
    ),
    "the branch condition is dropped": lambda t: mutate(
        t, " && github.ref == 'refs/heads/main'", ""
    ),
    "the route parent changes": lambda t: mutate(t, ROUTE_PARENT, "e" * 40),
    "the route parent is not written": lambda t: mutate(
        t, f"  ROUTE_FIRST_PARENT: {ROUTE_PARENT}\n", ""
    ),
    "the registry secret returns": lambda t: mutate(
        t,
        "      - name: Build the candidate\n",
        "      - name: Build the candidate\n        env:\n"
        "          FORGEJO_READ_TOKEN: ${{ secrets.FORGEJO_READ_TOKEN }}\n",
    ),
    "another secret is named": lambda t: mutate(
        t,
        "      - name: Build the candidate\n",
        "      - name: Build the candidate\n        env:\n"
        "          OTHER: ${{ secrets.OTHER_TOKEN }}\n",
    ),
    "packages permission widens": lambda t: mutate(
        t, "  checks: read\n", "  checks: read\n  id-token: write\n"
    ),
    "the build ignores the admitted inputs": lambda t: mutate(
        t, '            --build-context cp_private="$RUNNER_TEMP/cp-ci-inputs" \\\n', ""
    ),
    "the gate step is removed": lambda t: mutate(
        t, "python3 .github/candidate/release_route_gate.py revision", "true"
    ),
    "the gate runs after the inputs are fetched": lambda t: move_step_before(
        t,
        "Refuse every revision except the one this route admits",
        "Verify the source revision earned its way here",
    ),
    "the receipt check is removed": lambda t: mutate(
        t, "python3 .github/candidate/release_route_gate.py receipt", "true"
    ),
    "the image check is removed": lambda t: mutate(
        t, "python3 .github/candidate/release_route_gate.py image", "true"
    ),
    "the push moves ahead of acceptance": lambda t: move_step_before(
        t, "Publish the accepted candidate", "Accept the candidate, or refuse it"
    ),
    "a second push appears": lambda t: mutate(
        t,
        '          docker push "$tag"\n',
        '          docker push "$tag"\n          docker push "$tag"\n',
    ),
    "the CI check follows a different revision": lambda t: mutate(
        t,
        '--expect-head "${{ steps.select.outputs.source_sha }}"',
        "--expect-head main",
    ),
    "the checkout is pinned to a ref": lambda t: mutate(
        t,
        "          fetch-depth: 0\n          persist-credentials: false\n",
        "          ref: main\n          fetch-depth: 0\n"
        "          persist-credentials: false\n",
    ),
}


@pytest.mark.parametrize("name", list(WORKFLOW_MUTANTS))
def test_each_workflow_property_fails_when_its_guard_is_removed(name: str) -> None:
    mutant = WORKFLOW_MUTANTS[name](WORKFLOW_PATH.read_text(encoding="utf-8"))
    with pytest.raises(AssertionError):
        check_workflow(mutant)


def test_the_gate_script_prints_no_token() -> None:
    tree = ast.parse(GATE_PATH.read_text(encoding="utf-8"))
    printed = [
        ast.unparse(node)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "print"
    ]
    assert printed and all("token" not in line.lower() for line in printed), printed
