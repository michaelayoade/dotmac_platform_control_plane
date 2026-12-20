#!/usr/bin/env python3
"""Refuse every image build except the one this route was opened for.

The image workflow is manual only. Before it touches any input it asks this
gate, which passes for exactly one commit: a merge whose FIRST parent is the
revision written into the workflow file. The next merge to main has a different
first parent, so the route closes itself and needs no second change to shut.

Three questions, three subcommands, each exiting non-zero with a reason:

* `revision`  - is this run the one admitted start? (event, ref, workflow file,
  typed revision, checkout, parents, attempt, input profile present)
* `receipt`   - is the revision still main's live tip, and does no release
  receipt exist yet for it?
* `image`     - is it still the live tip, and does the registry (shown able to
  read a known tag) say no image exists under this revision's tag?

Anything that cannot be told apart from "already there" is refused: an
unreadable registry or listing is not evidence of absence. No secret is read
from the command line, printed or written; the token is read from the
environment and sent only to the GitHub API.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final

SHA: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{40}")
WORKFLOW_FILE: Final[str] = ".github/workflows/production-image.yml"
#: The branch whose live tip the run's commit must still be.
MAIN_REF: Final[str] = "refs/heads/main"


class Refusal(Exception):
    """The route is closed for this run."""


def need(condition: object, reason: str) -> None:
    if not condition:
        raise Refusal(reason)


def decide(env: Mapping[str, str], head: str, parents: Sequence[str]) -> str:
    """The revision to build, or a refusal. Pure: callers supply Git state."""
    repository = env.get("GITHUB_REPOSITORY", "")
    sha = env.get("GITHUB_SHA", "")
    first_parent = env.get("ROUTE_FIRST_PARENT", "")
    need(env.get("GITHUB_ACTIONS") == "true", "not a hosted run")
    need(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "manual start only")
    need(env.get("GITHUB_REF") == "refs/heads/main", "start from main only")
    need(
        repository
        and env.get("GITHUB_WORKFLOW_REF")
        == f"{repository}/{WORKFLOW_FILE}@refs/heads/main",
        "not started from the image workflow on main",
    )
    need(SHA.fullmatch(sha), "run revision is not a full commit id")
    need(env.get("REQUESTED_REVISION") == sha, "typed revision is not this run's")
    need(head == sha, "checkout is not this run's revision")
    need(env.get("GITHUB_RUN_ATTEMPT") == "1", "a rerun is refused")
    need(SHA.fullmatch(first_parent), "route parent is not configured")
    need(len(parents) == 2, "revision is not a merge commit")
    need(parents[0] == first_parent, "first parent is not the route's parent")
    need(
        env.get("CP_PRIVATE_INPUTS_PROFILE", "").strip(),
        "admitted-input profile is not configured",
    )
    return sha


def git(*arguments: str) -> str:
    return subprocess.run(  # noqa: S603 - fixed git arguments
        ["/usr/bin/git", *arguments],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env={
            "PATH": os.defpath,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_OPTIONAL_LOCKS": "0",
        },
    ).stdout.strip()


def checkout_state() -> tuple[str, list[str]]:
    head = git("rev-parse", "HEAD")
    parts = git("rev-list", "--parents", "-n", "1", "HEAD").split()
    need(parts and parts[0] == head, "actual checkout unavailable")
    return head, parts[1:]


def tip_is_this_revision(
    env: Mapping[str, str], fetch: Callable[[str, str], Any] | None = None
) -> None:
    """The live tip of main, read from the API now, is this run's commit.

    The checkout action rewrites its own remote-tracking ref, so nothing read
    from the local clone can answer this. Any error or odd answer is a refusal.
    """
    sha = env.get("GITHUB_SHA", "")
    repository = env.get("GITHUB_REPOSITORY", "")
    token = env.get("GITHUB_TOKEN", "")
    need(SHA.fullmatch(sha) and repository and token, "tip check unavailable")
    path = f"/repos/{repository}/git/ref/heads/main"
    try:
        answer = (fetch or api_get)(path, token)
    except Exception:  # noqa: BLE001 - any failure to read is a refusal
        raise Refusal("the tip of main could not be read") from None
    target = answer.get("object") if isinstance(answer, dict) else None
    need(
        isinstance(target, dict)
        and answer.get("ref") == MAIN_REF
        and target.get("type") == "commit"
        and isinstance(target.get("sha"), str)
        and SHA.fullmatch(target["sha"]),
        "the tip of main has an unexpected shape",
    )
    need(target["sha"] == sha, "revision is not the tip of main")


def receipt_absent(
    env: Mapping[str, str], fetch: Callable[[str, str], Any] | None = None
) -> None:
    """No uploaded receipt for this revision. Unreadable listing is a refusal."""
    sha = env.get("GITHUB_SHA", "")
    repository = env.get("GITHUB_REPOSITORY", "")
    token = env.get("GITHUB_TOKEN", "")
    need(SHA.fullmatch(sha) and repository and token, "receipt check unavailable")
    query = urllib.parse.urlencode({"name": f"release-receipt-{sha}", "per_page": 100})
    path = f"/repos/{repository}/actions/artifacts?{query}"
    try:
        listing = (fetch or api_get)(path, token)
    except Exception:  # noqa: BLE001 - any failure to read is a refusal
        raise Refusal("receipt listing could not be read") from None
    need(
        isinstance(listing, dict)
        and type(listing.get("total_count")) is int
        and isinstance(listing.get("artifacts"), list),
        "receipt listing has an unexpected shape",
    )
    need(
        listing["total_count"] == 0 and not listing["artifacts"],
        "a release receipt already exists for this revision",
    )


def api_get(path: str, token: str) -> Any:
    request = urllib.request.Request(
        f"https://api.github.com{path}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "dotmac-candidate-gate",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        return json.load(response)


def image_absent(
    reference: str,
    control: str,
    run: Callable[[Sequence[str]], subprocess.CompletedProcess[str]] | None = None,
) -> None:
    """The registry, shown able to read this package, says this tag is absent.

    `control` is a tag known to be published. Reading it first proves the
    credential can see the package, so a refusal to answer cannot be mistaken
    for an absent image. Only the registry client's exact "not found" line for
    this very reference, or a "manifest unknown" naming it, counts as absent.
    """
    shape = r"[a-z0-9./_-]+:[0-9a-zA-Z._-]+"
    need(
        re.fullmatch(r"[a-z0-9./_-]+:[0-9a-f]{40}", reference)
        and re.fullmatch(shape, control)
        and control != reference,
        "image references are not revision tags",
    )

    def default(arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed docker arguments
            arguments, capture_output=True, text=True, timeout=120, check=False
        )

    def inspect(target: str) -> subprocess.CompletedProcess[str]:
        return (run or default)(
            ["docker", "buildx", "imagetools", "inspect", "--raw", target]
        )

    need(inspect(control).returncode == 0, "the known published tag is not readable")
    result = inspect(reference)
    need(result.returncode != 0, "an image already exists for this revision")
    lines = [line.strip() for line in (result.stderr or "").splitlines()]
    need(
        any(
            line == f"ERROR: {reference}: not found"
            or ("manifest unknown" in line.lower() and reference in line)
            for line in lines
        ),
        "the registry did not say the tag is absent",
    )


def main(argv: Sequence[str]) -> int:
    command = argv[1] if len(argv) == 2 else ""
    try:
        if command == "revision":
            sha = decide(os.environ, *checkout_state())
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
                handle.write(f"source_sha={sha}\n")
        elif command == "receipt":
            tip_is_this_revision(os.environ)
            receipt_absent(os.environ)
        elif command == "image":
            tip_is_this_revision(os.environ)
            repository = os.environ.get("IMAGE_REPOSITORY", "")
            image_absent(
                f"{repository}:{os.environ.get('GITHUB_SHA', '')}",
                f"{repository}:{os.environ.get('POSITIVE_CONTROL_TAG', '')}",
            )
        else:
            raise Refusal("usage: release_route_gate.py revision|receipt|image")
    except (Refusal, KeyError, subprocess.SubprocessError, OSError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 1
    print(f"ACCEPTED: {command}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
