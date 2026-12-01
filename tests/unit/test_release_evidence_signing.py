"""AB6-CP: the pinned `gh` run check, then the signature (throwaway key, fake gh)."""

from __future__ import annotations

import base64
import hashlib
import json
import stat
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vendor_cp.deployment.evidence_producer import (
    EvidenceRefusal,
    EvidenceRefused,
    canonical_bytes,
)
from vendor_cp.deployment.signers import ReleaseEvidenceSignerPointer
from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)
from vendor_cp.release_evidence import evidence_signing as ev

REVISION = "a" * 40
REPO = "example-org/example-product"
WORKFLOW = ".github/workflows/image.yml"
KEY = Ed25519PrivateKey.generate()
POINTER = ReleaseEvidenceSignerPointer(
    "secret/dotmac/platform-cp/release-evidence-signing/primary", "evidence-key-1"
)


def _run(**over: Any) -> dict[str, Any]:
    run: dict[str, Any] = {
        "id": 42,
        "path": WORKFLOW,
        "event": "workflow_dispatch",
        "head_branch": "main",
        "head_sha": REVISION,
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": REPO, "id": 7},
        "head_repository": {"full_name": REPO, "id": 7},
    }
    run.update(over)
    return run


def _gh(tmp_path: Path, run: dict[str, Any], calls: list[list[str]]) -> ev.PinnedGh:
    exe = tmp_path / "gh"
    exe.write_bytes(b"#!/bin/sh\n")
    digest = "sha256:" + hashlib.sha256(exe.read_bytes()).hexdigest()

    def runner(argv: list[str]) -> bytes:
        calls.append(argv)
        return json.dumps(run).encode()

    return ev.PinnedGh(str(exe), digest, runner=runner)


EXPECTED = ev.RunExpectation(REPO, WORKFLOW, REVISION, "42")


def _custody() -> ev.EvidenceCustody:
    return ev.EvidenceCustody(POINTER, KEY.sign)


def test_a_genuine_run_is_signed_and_verifies(tmp_path: Path) -> None:
    out = ev.sign_checked_run(_gh(tmp_path, _run(), []), EXPECTED, custody=_custody())
    envelope = out[REVISION]
    assert set(envelope) == {"document", "signature", "key_id"}
    assert "=" not in envelope["signature"]
    raw = base64.urlsafe_b64decode(envelope["signature"] + "==")
    KEY.public_key().verify(raw, canonical_bytes(envelope["document"]))
    assert envelope["document"]["ref"] == "refs/heads/main"
    # replay is byte-identical (deterministic signature over deterministic facts)
    again = ev.sign_checked_run(_gh(tmp_path, _run(), []), EXPECTED, custody=_custody())
    assert again == out


def test_no_custody_refuses_before_gh_is_run(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr(ev, "_CUSTODY", None)
    calls: list[list[str]] = []
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        ev.sign_checked_run(_gh(tmp_path, _run(), calls), EXPECTED)
    assert caught.value.code is TargetRefusal.CUSTODY_NOT_CONFIGURED
    assert calls == []


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"conclusion": "failure"}, "run-conclusion-mismatch"),
        ({"head_branch": "feature"}, "run-head-branch-mismatch"),
        ({"head_sha": "b" * 40}, "run-head-sha-mismatch"),
        ({"path": ".github/workflows/other.yml"}, "run-path-mismatch"),
        ({"event": "push"}, "run-event-mismatch"),
        ({"status": "in_progress"}, "run-status-mismatch"),
        (
            {"repository": {"full_name": "someone/else", "id": 7}},
            "run-repository-mismatch",
        ),
    ],
)
def test_a_run_that_is_not_the_release_is_refused_and_nothing_is_signed(
    tmp_path: Path, over: dict[str, Any], code: str
) -> None:
    signed: list[bytes] = []
    custody = ev.EvidenceCustody(POINTER, lambda m: signed.append(m) or b"x" * 64)
    with pytest.raises(ev.GhRunRefused) as caught:
        ev.sign_checked_run(_gh(tmp_path, _run(**over), []), EXPECTED, custody=custody)
    assert caught.value.code == code
    assert signed == []


def test_a_fork_run_is_refused_by_the_producer(tmp_path: Path) -> None:
    run = _run(head_repository={"full_name": REPO, "id": 8})
    with pytest.raises(EvidenceRefused) as caught:
        ev.sign_checked_run(_gh(tmp_path, run, []), EXPECTED, custody=_custody())
    assert caught.value.refusal is EvidenceRefusal.FOREIGN_RUN


def test_the_gh_pin_is_checked(tmp_path: Path) -> None:
    exe = tmp_path / "gh"
    exe.write_bytes(b"x")
    with pytest.raises(ev.GhRunRefused) as caught:
        ev.PinnedGh(str(exe), "sha256:" + "0" * 64)
    assert caught.value.code == "gh-digest-mismatch"
    with pytest.raises(ev.GhRunRefused):
        ev.PinnedGh("gh", "sha256:" + "0" * 64)  # not absolute: never PATH


def test_output_names_no_key_material(tmp_path: Path) -> None:
    out = ev.sign_checked_run(_gh(tmp_path, _run(), []), EXPECTED, custody=_custody())
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    seed = KEY.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    assert seed.hex() not in json.dumps(out)
    assert base64.urlsafe_b64encode(seed).decode().rstrip("=") not in json.dumps(out)
    _ = stat  # file-mode behaviour is covered by the CLI verb's O_EXCL 0600 open
