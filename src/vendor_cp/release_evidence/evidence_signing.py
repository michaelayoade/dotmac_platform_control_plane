"""AB6-CP: sign `ReleaseEvidence.v1` for a CI run this repository's registered
product ran, after a pinned `gh` check of that run (AB-6 design 3.2).

The per-release attended act. Two steps, in this order, and neither is optional:

1. **Check the run.** Through a pinned, hash-checked `gh` (absolute path, sha256
   verified, fixed argv, no shell, bounded time), read the Actions run and require
   every one of: the registered repository, the product's workflow path, event
   `workflow_dispatch` on `main`, `head_sha == source_revision`, status
   `completed` and conclusion `success`. Fork discrimination
   (`repository.id == head_repository.id`) is left to
   `evidence_producer.release_evidence_document`, which refuses a foreign run.
2. **Sign.** `evidence_producer.sign_release_evidence` over the facts GitHub
   reported (never over facts the caller typed), through a custody `sign`
   callable. This module never sees a key. With no custody installed it refuses
   (`custody_not_configured`) before `gh` is run.

Custody (Michael, R3 H3): the `platform_release_evidence` key is a dedicated,
non-exportable TRANSIT key with its own policy and one-use token role
(`transit_custody.build_evidence_signer`), never a KV secret read onto a machine.
The key is created in the Q-W6 ceremony and is not built here: until a custody
config names it, `release sign-evidence` refuses `custody_not_configured`. The
repository, workflow and source revision are derived from the catalogue's record
of the release (`registered_expectation`), never typed.

The frozen `deploy_agent/candidates.py` is not edited; its `gh` pattern is
generalised here.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any, Final

from vendor_cp.deployment.evidence_producer import sign_release_evidence
from vendor_cp.deployment.signers import ReleaseEvidenceSignerPointer
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)

#: The build-once image workflow every product repository carries (AB-6 design 3.2:
#: "the workflow path is ERP v2's `image.yml`"). A constant, never typed.
IMAGE_WORKFLOW_PATH: Final = ".github/workflows/image.yml"
#: The identity label of the release-evidence key (dossier row 4). The key itself
#: is a dedicated transit key (R3 H3); this string is a name, not a place to read.
EVIDENCE_POINTER: Final = "secret/dotmac/platform-cp/release-evidence-signing/primary"
_GHCR: Final = re.compile(
    r"ghcr\.io/(?P<repo>[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9][a-z0-9._-]{0,99})@sha256:[0-9a-f]{64}"
)

__all__ = [
    "EVIDENCE_POINTER",
    "IMAGE_WORKFLOW_PATH",
    "registered_expectation",
    "EvidenceCustody",
    "GhRunRefused",
    "PinnedGh",
    "RunExpectation",
    "check_run",
    "install_evidence_custody",
    "sign_checked_run",
]

GH_TIMEOUT_SECONDS: Final = 60


class GhRunRefused(Exception):
    """The CI run is not the one this release may be evidenced by. Names only."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class RunExpectation:
    repository: str
    workflow_path: str
    source_revision: str
    run_id: str


Runner = Callable[[list[str]], bytes]


class PinnedGh:
    """A `gh` executable pinned by absolute path and sha256 (never PATH)."""

    def __init__(self, executable: str, sha256: str, *, runner: Runner | None = None):
        path = Path(executable)
        if not path.is_absolute() or not path.is_file():
            raise GhRunRefused("gh-unavailable")
        if not sha256.startswith("sha256:") or (
            "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() != sha256
        ):
            raise GhRunRefused("gh-digest-mismatch")
        self._executable = str(path)
        self._runner = runner or self._run

    def _run(self, argv: list[str]) -> bytes:
        try:
            result = subprocess.run(  # noqa: S603 - pinned executable, fixed argv
                [self._executable, *argv],
                capture_output=True,
                timeout=GH_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise GhRunRefused("gh-unavailable") from None
        if result.returncode != 0:
            raise GhRunRefused("gh-unavailable")
        return result.stdout

    def run_document(self, repository: str, run_id: str) -> Mapping[str, Any]:
        raw = self._runner(
            [
                "api",
                "--hostname",
                "github.com",
                f"repos/{repository}/actions/runs/{run_id}",
            ]
        )
        try:
            document = json.loads(raw)
        except ValueError:
            raise GhRunRefused("run-unreadable") from None
        if not isinstance(document, dict):
            raise GhRunRefused("run-unreadable")
        return document


def check_run(gh: PinnedGh, expected: RunExpectation) -> dict[str, str]:
    """The run facts GitHub reported, or a refusal. Never caller-typed facts."""
    run = gh.run_document(expected.repository, expected.run_id)
    repository = run.get("repository")
    head = run.get("head_repository")
    if not (
        isinstance(repository, dict)
        and isinstance(head, dict)
        and repository.get("full_name") == expected.repository
    ):
        raise GhRunRefused("run-repository-mismatch")
    wanted = {
        "path": expected.workflow_path,
        "event": "workflow_dispatch",
        "head_branch": "main",
        "head_sha": expected.source_revision,
        "status": "completed",
        "conclusion": "success",
    }
    for field, value in wanted.items():
        if run.get(field) != value:
            raise GhRunRefused(f"run-{field.replace('_', '-')}-mismatch")
    if str(run.get("id")) != expected.run_id:
        raise GhRunRefused("run-id-mismatch")
    return {
        "revision": expected.source_revision,
        "repository": expected.repository,
        # Both ids come from the run; a blank or unequal pair is refused by the
        # producer, never defaulted.
        "repository_id": str(repository.get("id", "")),
        "head_repository_id": str(head.get("id", "")),
        "ref": "refs/heads/main",
        "run_id": expected.run_id,
        "workflow": expected.workflow_path,
        "conclusion": "success",
    }


def registered_expectation(
    db: Any, *, product_code: str, product_version: str, run_id: str
) -> RunExpectation:
    """The run this RELEASE may be evidenced by, from the catalogue (R3 M2).

    The repository comes from the catalogued container image's own reference
    (`ghcr.io/<owner>/<repo>@sha256:...`), the source revision from the
    catalogued artifact, and the workflow is the fixed image workflow. Nothing
    here is typed by the operator, so the evidence key cannot be pointed at
    another repository's green run. Exactly one container image must exist for
    the release; a reference that is not ghcr.io, or an artifact with no source
    revision, refuses.
    """
    from dotmac_release_catalog import ArtifactKind, ReleaseArtifact
    from sqlalchemy import select

    rows = list(
        db.scalars(
            select(ReleaseArtifact).where(
                ReleaseArtifact.product_code == product_code,
                ReleaseArtifact.version == product_version,
                ReleaseArtifact.artifact_kind == ArtifactKind.CONTAINER_IMAGE.value,
            )
        )
    )
    if len(rows) != 1:
        raise GhRunRefused("release-not-exactly-one-image")
    artifact = rows[0]
    match = _GHCR.fullmatch(str(artifact.artifact_ref))
    if match is None:
        raise GhRunRefused("release-image-not-ghcr")
    revision = artifact.source_revision
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise GhRunRefused("release-has-no-source-revision")
    return RunExpectation(
        repository=match.group("repo"),
        workflow_path=IMAGE_WORKFLOW_PATH,
        source_revision=revision,
        run_id=run_id,
    )


@dataclass(frozen=True, slots=True)
class EvidenceCustody:
    """The release-evidence identity plus the callable that signs for it."""

    signer: ReleaseEvidenceSignerPointer
    sign: Callable[[bytes], bytes]


_LOCK = Lock()
_CUSTODY: EvidenceCustody | None = None


def install_evidence_custody(custody: EvidenceCustody) -> None:
    global _CUSTODY
    with _LOCK:
        if _CUSTODY is not None:
            raise FoundationBindingsUnavailable(
                "release-evidence custody is already installed",
                code=TargetRefusal.CUSTODY_NOT_CONFIGURED,
            )
        _CUSTODY = custody


def sign_checked_run(
    gh: PinnedGh,
    expected: RunExpectation,
    *,
    custody: EvidenceCustody | None = None,
) -> dict[str, dict[str, Any]]:
    """Check the run, then sign. Returns `{revision: envelope}`.

    Idempotent by construction: Ed25519 is deterministic and the document is a
    function of the run's facts, so a replay yields identical bytes.
    """
    held = custody or _CUSTODY
    if held is None:
        raise FoundationBindingsUnavailable(
            "release-evidence custody is not configured; nothing is signed",
            code=TargetRefusal.CUSTODY_NOT_CONFIGURED,
        )
    facts = check_run(gh, expected)
    envelope = sign_release_evidence(facts, signer=held.signer, sign=held.sign)
    return {expected.source_revision: envelope}
