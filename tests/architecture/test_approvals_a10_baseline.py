"""The approvals a10 / kernel a100 normal-input baseline, beside the a8 one.

A baseline is selected only from the exact (manifest sha256, lock sha256) pair.
These tests plant the refusals: near-miss and mixed pairs, a changed byte, the
unfilled placeholder, a bootstrap path that must not take the new pair, and the
a8 baseline that must keep working unchanged. The a10 pair itself does not exist
until the protected lock job has produced it, so a SYNTHETIC pair is derived
from the repository's current pair and registered through the module constants.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import kernel_lock as owner  # noqa: E402
import normal_private_inputs as consumer  # noqa: E402
import normal_private_producer as producer  # noqa: E402
import warm_reviewed_private_artifacts as baseline  # noqa: E402

PAIR = tuple[bytes, bytes]
A8, A10 = "0.1.0a8", "0.1.0a10"
_FILES = {
    A8: {
        "dotmac_approvals-0.1.0a8-py3-none-any.whl": baseline.BOOTSTRAP_MEMBERS[
            "files/dotmac_approvals-0.1.0a8-py3-none-any.whl"
        ][0],
        "dotmac_approvals-0.1.0a8.tar.gz": baseline.BOOTSTRAP_MEMBERS[
            "files/dotmac_approvals-0.1.0a8.tar.gz"
        ][0],
    },
    A10: {
        name.removeprefix("files/"): record[0]
        for name, record in baseline.A10_ARCHIVES.items()
    },
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _approvals_version(manifest: bytes) -> str:
    match = re.search(rb'dotmac-approvals = \{ version = "([^"]+)"', manifest)
    assert match, "the manifest declares no approvals pin"
    return match.group(1).decode()


def _with_approvals(pair: PAIR, version: str) -> PAIR:
    """The pair with ONLY the approvals pin, lock version and file records moved."""
    manifest, lock = pair
    moved = re.subn(
        rb'(dotmac-approvals = \{ version = ")[^"]+(")',
        rb"\g<1>" + version.encode() + rb"\g<2>",
        manifest,
    )
    assert moved[1] == 1
    text = lock.decode()
    block = re.search(
        r'\[\[package\]\]\nname = "dotmac-approvals"\nversion = "[^"]+"\n.*?'
        r"files = \[\n.*?\n\]\n",
        text,
        re.DOTALL,
    )
    assert block
    records = "".join(
        f'    {{file = "{name}", hash = "sha256:{digest}"}},\n'
        for name, digest in _FILES[version].items()
    )
    edited = re.sub(
        r'(?m)^version = "[^"]+"$', f'version = "{version}"', block[0], count=1
    )
    edited = re.sub(
        r"files = \[\n.*?\n\]\n",
        lambda _: f"files = [\n{records}]\n",
        edited,
        flags=re.DOTALL,
    )
    return moved[0], (text[: block.start()] + edited + text[block.end() :]).encode()


@pytest.fixture
def pairs(monkeypatch: pytest.MonkeyPatch) -> tuple[PAIR, PAIR]:
    """(a8 pair, a10 pair), whichever of them the repository holds today; the
    other is derived from it. The a8 constants are re-registered when the a8 pair
    is the derived one, exactly as the a10 fixture registers its own."""
    repo = (ROOT / "pyproject.toml").read_bytes(), (ROOT / "poetry.lock").read_bytes()
    version = _approvals_version(repo[0])
    assert version in {A8, A10}, version
    if version == A8:
        pair8, pair10 = repo, _with_approvals(repo, A10)
    else:
        pair8, pair10 = _with_approvals(repo, A8), repo
        monkeypatch.setattr(baseline, "MANIFEST_SHA256S", frozenset({_sha(pair8[0])}))
        monkeypatch.setattr(baseline, "LOCK_SHA256", _sha(pair8[1]))
        monkeypatch.setattr(
            baseline,
            "BOOTSTRAP_PAIR_HASHES",
            {**baseline.BOOTSTRAP_PAIR_HASHES, "bootstrap-main": _sha(pair8[0])},
        )
    return pair8, pair10


@pytest.fixture
def a10(monkeypatch: pytest.MonkeyPatch, pairs: tuple[PAIR, PAIR]) -> PAIR:
    """Register the a10 pair through the constants, as filling them does."""
    manifest, lock = pairs[1]
    monkeypatch.setattr(baseline, "A10_MANIFEST_SHA256", _sha(manifest))
    monkeypatch.setattr(baseline, "A10_MANIFEST_SIZE", len(manifest))
    monkeypatch.setattr(baseline, "A10_LOCK_SHA256", _sha(lock))
    monkeypatch.setattr(baseline, "A10_LOCK_SIZE", len(lock))
    return manifest, lock


# ── the a8 baseline is unchanged ────────────────────────────────────────────


def test_the_committed_a8_pair_is_still_admitted_and_selects_a8(
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
) -> None:
    (manifest, lock), _ = pairs
    selected = baseline.select_baseline(_sha(manifest), _sha(lock))
    assert selected.name == baseline.A8_NAME
    plan, artifacts = baseline.closed_plan(manifest, lock)
    assert plan == baseline.PRIVATE and len(artifacts) == 14
    assert plan["dotmac-approvals"] == "0.1.0a8"


def test_the_a8_baseline_counts_and_constants_are_unchanged() -> None:
    a8 = baseline.a8_baseline()
    assert len(a8.archives()) == 16
    assert len(a8.fixed) == 20
    assert len(a8.data_names()) == 27
    assert a8.current_lane == "bootstrap-main"
    assert a8.private == baseline.PRIVATE
    assert a8.closed_manifests == baseline.MANIFEST_SHA256S
    assert a8.lock_sha256 == baseline.LOCK_SHA256
    assert a8.supplementary == {owner.KERNEL: "0.1.0a99"}
    assert {name for name in a8.fixed if name.startswith("pairs/")} == {
        "pairs/bootstrap-main/pyproject.toml",
        "pairs/bootstrap-main/poetry.lock",
        "pairs/historical/pyproject.toml",
        "pairs/historical/poetry.lock",
    }


# ── the a10 baseline's shape ────────────────────────────────────────────────


def test_the_a10_baseline_adds_two_archives_and_drops_the_former_main_pair() -> None:
    a8, a10 = baseline.a8_baseline(), baseline.a10_baseline()
    assert len(a10.archives()) == 18
    assert len(a10.fixed) == 22
    assert len(a10.data_names()) == 29
    assert len(a10.data_names()) + 1 == 30
    assert set(a8.archives()) < set(a10.archives())
    assert set(a10.archives()) - set(a8.archives()) == {
        "dotmac_approvals-0.1.0a10-py3-none-any.whl",
        "dotmac_approvals-0.1.0a10.tar.gz",
    }
    assert a10.private["dotmac-approvals"] == "0.1.0a10"
    assert a10.private["dotmac-kernel"] == "0.1.0a100"
    assert {name for name in a10.fixed if name.startswith("pairs/")} == {
        "pairs/approvals-a10/pyproject.toml",
        "pairs/approvals-a10/poetry.lock",
        "pairs/historical/pyproject.toml",
        "pairs/historical/poetry.lock",
    }
    # Existing records are inherited byte for byte, never re-stated.
    for name, record in a8.fixed.items():
        if name.startswith("files/") or name.startswith("pairs/historical/"):
            assert a10.fixed[name] == record, name


def test_the_a10_archive_hashes_are_the_release_runs() -> None:
    assert baseline.A10_ARCHIVES == {
        "files/dotmac_approvals-0.1.0a10-py3-none-any.whl": (
            "43f5c2f55e35ed78f88af34583b9d6246e6a4273c1c1c0787eb035b63a26f835",
            50519,
        ),
        "files/dotmac_approvals-0.1.0a10.tar.gz": (
            "0ee90c827f6e8cd9100a658637f3a954010a2b60cfb79f5fe366682d1e86ed05",
            44135,
        ),
    }


def test_an_a10_bundle_installs_only_its_own_and_the_historical_pair() -> None:
    a10 = baseline.a10_baseline()
    assert a10.allowed_pairs == {
        (a10.current_manifest, a10.lock_sha256),
        (baseline.BOOTSTRAP_PAIR_HASHES["historical"], baseline.LOCK_SHA256),
    }
    former_main = (
        baseline.BOOTSTRAP_PAIR_HASHES["bootstrap-main"],
        baseline.LOCK_SHA256,
    )
    assert former_main not in a10.allowed_pairs
    assert a10.supplementary == {
        owner.KERNEL: "0.1.0a99",
        "dotmac-approvals": "0.1.0a8",
    }
    assert a10.index_versions["dotmac-approvals"] == ("0.1.0a10", "0.1.0a8")


# ── the unfilled placeholders admit nothing ─────────────────────────────────


@pytest.mark.parametrize("unfilled", ["manifest", "lock", "lock-size"])
def test_a_placeholder_is_never_selected_even_by_its_own_value(
    unfilled: str, monkeypatch: pytest.MonkeyPatch, a10: PAIR, tmp_path: Path
) -> None:
    """Set by monkeypatch, so this still guards once the real values are filled.
    Each placeholder alone makes the baseline pending, and a pending baseline is
    refused by the selectors, the producer and the consumer."""
    manifest, lock = a10
    assert not baseline.a10_baseline().pending
    chosen = {"manifest": _sha(manifest), "lock": _sha(lock)}
    if unfilled == "manifest":
        monkeypatch.setattr(baseline, "A10_MANIFEST_SHA256", baseline.PENDING_SHA256)
        chosen["manifest"] = baseline.PENDING_SHA256
    elif unfilled == "lock":
        monkeypatch.setattr(baseline, "A10_LOCK_SHA256", baseline.PENDING_SHA256)
        chosen["lock"] = baseline.PENDING_SHA256
    else:
        monkeypatch.setattr(baseline, "A10_LOCK_SIZE", 1)
    assert baseline.a10_baseline().pending
    for select in (baseline.select_baseline, baseline.select_current):
        with pytest.raises(owner.Refusal, match="outside the reviewed baseline"):
            select(chosen["manifest"], chosen["lock"])
    # The producer refuses the same bytes before any download.
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "pyproject.toml").write_bytes(manifest)
    (snapshot / "poetry.lock").write_bytes(lock)
    if unfilled == "lock-size":
        with pytest.raises(owner.Refusal, match="outside the reviewed baseline"):
            producer.current_pair_bytes(snapshot)
    # The consumer refuses a receipt naming the pending pair.
    binding = _binding(baseline.a10_baseline())
    with pytest.raises(consumer.Refusal):
        consumer.receipt(binding, PROFILE)


# ── exact-pair selection (synthetic a10 pair) ───────────────────────────────


def test_each_exact_pair_selects_its_own_baseline(
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
    a10: tuple[bytes, bytes],
) -> None:
    (m8, l8), (m10, l10) = pairs
    assert not baseline.a10_baseline().pending
    assert baseline.select_baseline(_sha(m8), _sha(l8)).name == baseline.A8_NAME
    assert baseline.select_baseline(_sha(m10), _sha(l10)).name == baseline.A10_NAME
    assert baseline.select_current(_sha(m10), _sha(l10)).name == baseline.A10_NAME
    plan, artifacts = baseline.closed_plan(m10, l10)
    assert plan["dotmac-approvals"] == "0.1.0a10" and len(artifacts) == 14
    # The a8 pair is still admitted, with a8 versions, beside it.
    assert baseline.closed_plan(m8, l8)[0]["dotmac-approvals"] == "0.1.0a8"


def test_mixed_pairs_are_refused(
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
    a10: tuple[bytes, bytes],
) -> None:
    (m8, l8), (m10, l10) = pairs
    for manifest, lock in ((m10, l8), (m8, l10)):
        with pytest.raises(owner.Refusal, match="outside the reviewed baseline"):
            baseline.closed_plan(manifest, lock)
        with pytest.raises(owner.Refusal):
            baseline.select_baseline(_sha(manifest), _sha(lock))


@pytest.mark.parametrize("which", ["manifest", "lock"])
def test_one_changed_byte_in_either_a10_file_is_refused(
    which: str,
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
    a10: tuple[bytes, bytes],
) -> None:
    _, (m10, l10) = pairs
    changed = (m10 + b"\n", l10) if which == "manifest" else (m10, l10 + b"\n")
    with pytest.raises(owner.Refusal, match="outside the reviewed baseline"):
        baseline.closed_plan(*changed)


@pytest.mark.parametrize("which", ["manifest", "lock"])
def test_one_changed_byte_in_either_a8_file_is_still_refused(
    which: str,
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
) -> None:
    (m8, l8), _ = pairs
    changed = (m8 + b"\n", l8) if which == "manifest" else (m8, l8 + b"\n")
    with pytest.raises(owner.Refusal, match="outside the reviewed baseline"):
        baseline.closed_plan(*changed)


def test_an_a10_lock_naming_a_different_approvals_file_hash_is_refused_by_the_producer(
    monkeypatch: pytest.MonkeyPatch, pairs: tuple[PAIR, PAIR], tmp_path: Path
) -> None:
    """A registered lock whose approvals wheel hash is not the release run's
    fails the producer's closure before any download."""
    (_, lock8), (manifest, lock) = pairs
    wheel = baseline.A10_ARCHIVES["files/dotmac_approvals-0.1.0a10-py3-none-any.whl"]
    bad = lock.decode().replace(wheel[0], "1" * 64).encode()
    assert bad != lock
    monkeypatch.setattr(baseline, "A10_MANIFEST_SHA256", _sha(manifest))
    monkeypatch.setattr(baseline, "A10_MANIFEST_SIZE", len(manifest))
    monkeypatch.setattr(baseline, "A10_LOCK_SHA256", _sha(bad))
    monkeypatch.setattr(baseline, "A10_LOCK_SIZE", len(bad))

    def no_download(*unused: Any, **unused_keywords: Any) -> None:
        raise AssertionError("a download was attempted")

    monkeypatch.setattr(baseline, "acquire", no_download)
    monkeypatch.setattr(owner, "acquire", no_download)
    snapshot, historical = tmp_path / "snapshot", tmp_path / "historical"
    snapshot.mkdir()
    historical.mkdir()
    (snapshot / "pyproject.toml").write_bytes(manifest)
    (snapshot / "poetry.lock").write_bytes(bad)
    (historical / "pyproject.toml").write_bytes(b"synthetic historical manifest")
    (historical / "poetry.lock").write_bytes(lock8)
    monkeypatch.setattr(
        producer, "HISTORICAL_MANIFEST", _sha(b"synthetic historical manifest")
    )
    assert _sha(lock8) == baseline.LOCK_SHA256
    with pytest.raises(owner.Refusal, match="archive plan differs"):
        producer.acquire(snapshot, historical, tmp_path / "out", "281", "c" * 40)
    assert not (tmp_path / "out").exists()


def test_the_bootstrap_path_refuses_the_a10_pair_and_names_no_other_baseline(
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
    a10: tuple[bytes, bytes],
) -> None:
    _, (m10, l10) = pairs
    with pytest.raises(owner.Refusal, match="not a finite bootstrap baseline"):
        baseline.bootstrap_pair(m10, l10)
    # With its own baseline the a10 pair is accepted by the same checks.
    assert baseline.bootstrap_pair(m10, l10, baseline.a10_baseline())


def test_the_a8_pair_stays_installable_by_the_bootstrap_path(
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
) -> None:
    (m8, l8), _ = pairs
    assert baseline.bootstrap_pair(m8, l8)


# ── the producer's closure for a10 ──────────────────────────────────────────


def test_the_producer_closes_fourteen_locked_plus_four_supplementary_archives(
    pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]],
    a10: tuple[bytes, bytes],
    tmp_path: Path,
) -> None:
    _, (m10, l10) = pairs
    directory = tmp_path / "snapshot"
    directory.mkdir()
    (directory / "pyproject.toml").write_bytes(m10)
    (directory / "poetry.lock").write_bytes(l10)
    pair, selected = producer.current_pair_bytes(directory)
    assert selected.name == baseline.A10_NAME and pair == (m10, l10)
    _, locked = baseline.closed_plan(*pair)
    everything = producer.reviewed_archives(selected)
    extra = {
        name: digest
        for name, digest in everything.items()
        if any(
            owner.artifact_belongs_to(name, package, version)
            for package, version in selected.supplementary.items()
        )
    }
    assert len(locked) == 14 and len(extra) == 4 and len(everything) == 18
    assert not set(locked) & set(extra)
    assert locked | extra == everything
    # a8 keeps its own closure: fourteen plus the two excluded-kernel archives.
    assert len(producer.reviewed_archives()) == 16


def test_the_producer_refuses_a_snapshot_that_names_no_baseline(
    tmp_path: Path,
) -> None:
    directory = tmp_path / "snapshot"
    directory.mkdir()
    (directory / "pyproject.toml").write_bytes(b"synthetic")
    (directory / "poetry.lock").write_bytes(b"synthetic")
    with pytest.raises(owner.Refusal):
        producer.current_pair_bytes(directory)


# ── the consumer's closure for a10 ──────────────────────────────────────────

PROFILE = {
    "run_id": "123",
    "run_attempt": "1",
    "producer_sha": "a" * 40,
    "workflow_sha256": "b" * 64,
}


def _binding(selected: baseline.Baseline, **override: str) -> dict[str, str]:
    result = {
        "repository": consumer.REPOSITORY,
        "reviewed-pr": "281",
        "reviewed-head": "c" * 40,
        "tooling-revision": baseline.TOOLING_REVISION,
        "tooling-sha256": baseline.BINDER_SHA256,
        "github_run_id": PROFILE["run_id"],
        "github_run_attempt": PROFILE["run_attempt"],
        "trusted-main-sha": PROFILE["producer_sha"],
        "workflow-ref": f"{consumer.REPOSITORY}/{consumer.WORKFLOW}@refs/heads/main",
        "workflow-sha": PROFILE["producer_sha"],
        "workflow-file-sha256": PROFILE["workflow_sha256"],
        "manifest-sha256": selected.current_manifest,
        "lock-sha256": selected.lock_sha256,
    }
    result.update(override)
    return result


def test_the_receipt_names_the_baseline_its_pair_names(
    a10: tuple[bytes, bytes],
) -> None:
    for selected in (baseline.a8_baseline(), baseline.a10_baseline()):
        binding = _binding(selected)
        assert consumer.binding_baseline(binding).name == selected.name
        assert consumer.receipt(binding, PROFILE) == binding


def test_a_mixed_or_unknown_receipt_pair_is_refused(a10: tuple[bytes, bytes]) -> None:
    a8, a10_baseline = baseline.a8_baseline(), baseline.a10_baseline()
    for binding in (
        _binding(a10_baseline, **{"lock-sha256": a8.lock_sha256}),
        _binding(a8, **{"lock-sha256": a10_baseline.lock_sha256}),
        _binding(a10_baseline, **{"manifest-sha256": "e" * 64}),
    ):
        with pytest.raises(consumer.Refusal):
            consumer.receipt(binding, PROFILE)


def _archive(
    monkeypatch: pytest.MonkeyPatch, selected: baseline.Baseline
) -> tuple[bytes, dict[str, Any], dict[str, bytes]]:
    """A synthetic normal bundle for `selected`: container mechanics only."""
    payloads = {name: ("synthetic:" + name).encode() for name in selected.data_names()}
    fixed = {
        name: (_sha(payloads[name]), len(payloads[name])) for name in selected.fixed
    }
    monkeypatch.setattr(consumer, "fixed_files", lambda chosen=None: dict(fixed))
    document = {
        "schema": consumer.SCHEMA,
        "binding": _binding(selected),
        "excluded_kernel": "0.1.0a99",
        "files": {
            name: {"sha256": _sha(data), "size": len(data)}
            for name, data in payloads.items()
        },
    }
    payloads["normal-inputs.json"] = json.dumps(document, sort_keys=True).encode()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, data in payloads.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    data = stream.getvalue()
    artifact = {"size_in_bytes": len(data), "digest": "sha256:" + _sha(data)}
    return data, artifact, payloads


def test_an_a10_bundle_has_thirty_members_and_an_a8_bundle_twenty_eight(
    monkeypatch: pytest.MonkeyPatch, a10: tuple[bytes, bytes]
) -> None:
    for selected, count in (
        (baseline.a8_baseline(), 28),
        (baseline.a10_baseline(), 30),
    ):
        data, artifact, payloads = _archive(monkeypatch, selected)
        assert len(payloads) == count
        members = consumer.archive_members(data, artifact, PROFILE)
        assert set(members) == set(payloads)


def test_a_bundle_with_the_other_baselines_closure_is_refused(
    monkeypatch: pytest.MonkeyPatch, a10: tuple[bytes, bytes]
) -> None:
    """An a10 receipt over the a8 file set, and the reverse, never closes."""
    a8, new = baseline.a8_baseline(), baseline.a10_baseline()
    data, artifact, payloads = _archive(monkeypatch, a8)
    document = json.loads(payloads["normal-inputs.json"])
    document["binding"] = _binding(new)
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, payload in payloads.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o100644 << 16
            archive.writestr(
                info,
                json.dumps(document, sort_keys=True).encode()
                if name == "normal-inputs.json"
                else payload,
            )
    swapped = stream.getvalue()
    swapped_artifact = {
        "size_in_bytes": len(swapped),
        "digest": "sha256:" + _sha(swapped),
    }
    with pytest.raises(consumer.Refusal, match="ZIP closure"):
        consumer.archive_members(swapped, swapped_artifact, PROFILE)
    assert consumer.archive_members(data, artifact, PROFILE)
