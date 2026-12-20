"""The kernel-lock workflow's refusals, each planted against.

`.github/workflows/kernel-lock.yml` holds `FORGEJO_BUNDLE_READ_TOKEN` and resolves a
caller-supplied commit. Four defects were found in it before it had ever been
dispatched, and three of them were invisible precisely because the checks lived
inside `run:` blocks, where nothing can plant a defect against them:

1. the resolver tooling was loaded from the ref under resolution, so a dispatch
   against an untrusted commit executed that commit's composite action in a job
   holding the credential;
2. the drift gate compared `(name, version)` and file hashes, so an unrelated
   package repointed at a different index resolved clean;
3. the evidence scan was `grep -q -- "${TOKEN}"`, which with an unconfigured
   secret searches for the empty pattern — it cannot tell "no credential is
   present" from "there was no credential to look for";
4. the lock was uploaded without the manifest whose content-hash it carries.

An independent review of that repair then found credential-bound paths its
tests did not reach, and this file grew the plants for them:

5. `manifest_problems` refused off-index dependencies only in the forms it
   happened to look at — not `file`, not a LIST of constraint tables, not
   legacy `[tool.poetry.dev-dependencies]`, not PEP 621 `[project]`, not
   PEP 735 `[dependency-groups]`. An omitted form bypassed the guard entirely;
6. a candidate `poetry.toml` configured the Poetry that was about to resolve
   the candidate;
7. `actions/checkout` wrote the workflow token into `.git/config` of the
   UNTRUSTED tree;
8. `resolver.log` was uploaded on the strength of a scan its own docstring
   said could not prove absence;
9. the drift gate exempted the `dotmac-kernel` entry ENTIRELY, so the one entry
   the change is about was the one place a repointed source or an added
   dependency could arrive unread;
10. the simple-index links the job downloaded were index-controlled and
    unvalidated, with `--netrc` in play;
11. the credential and the resolver shared a job, so a package build backend
    executed with the credential in reach;
12. and splitting them removed the credential from the backend's reach without
    removing the backend. The resolver still reached public PyPI, so what stood
    between a published sdist's build backend and this runner was a scan for
    what its execution left behind. `wheel_only_problems` prevents the
    execution instead, at three points, and `_wheel_only_gate_problems` plants
    both its removal and — the subtler defect — its demotion to a check that
    runs after `poetry lock` and can only report a build that already happened.

`test_the_comparison_this_replaced_could_not_see_a_repointed_source` keeps
defect 2 as a permanent negative control: it re-implements the old gate and
shows it silent on the plant the new one names.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import sys
import tomllib
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "kernel-lock.yml"
sys.path.insert(0, str(ROOT / "scripts"))

import kernel_lock  # noqa: E402
from kernel_lock import (  # noqa: E402
    ARCHIVE_MAX_CENTRAL_DIRECTORY_BYTES,
    ARCHIVE_MAX_MEMBERS,
    ARCHIVE_MAX_NAME_BYTES,
    ARTIFACT_MAX_BYTES,
    ARTIFACT_ORIGIN,
    DECLARABLE_DEPENDENCIES,
    INDEX_SOURCE_NAME,
    INDEX_URL,
    INDEX_USERNAME,
    KERNEL,
    METADATA_MAX_COMPRESSION_RATIO,
    OFF_INDEX_DEPENDENCY_KEYS,
    DependencyDelta,
    PublishedArtifactUnrecorded,
    Refusal,
    acquire,
    acquired_matches_lock,
    acquisition_plan,
    approved_artifact_url,
    artifact_belongs_to,
    build_evidence,
    checkout_problems,
    credential_encodings,
    credential_sightings,
    curl_argv,
    declared_version_problems,
    dependency_declarations,
    drift_problems,
    hash_problems,
    index_links,
    kernel_artifact_names,
    lock_wheel_problems,
    manifest_problems,
    metadata_binding_problems,
    metadata_dependencies,
    pair_binding,
    parse_core_metadata,
    parse_dependency_delta,
    parseable_wheels,
    point_at_mirror,
    publish_atomically,
    replace_dependency_version,
    replace_kernel_version,
    requires_dist,
    restore_index_url,
    set_content_hash,
    sha256_hex,
    sha256sums,
    transfer_problems,
    wheel_metadata,
    wheel_only_problems,
    zip_central_directory,
    zip_central_directory_bytes,
)

# ── fixtures for the lock comparison ────────────────────────────────────────


#: Positions in `_before()`: an ordinary public package, a package that
#: already carries a `[package.source]`, and the kernel itself.
ATTRS, CATALOGUE, KERNEL_ENTRY = 0, 1, 2

_INDEX_SOURCE = {"type": "legacy", "url": INDEX_URL, "reference": INDEX_SOURCE_NAME}


def _package(name: str, version: str, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": name,
        "version": version,
        "description": f"{name}, for the comparison",
        "optional": False,
        "python-versions": ">=3.12",
        "groups": ["main"],
        "files": [
            {"file": f"{name}-{version}.whl", "hash": f"sha256:{name}-whl"},
            {"file": f"{name}-{version}.tar.gz", "hash": f"sha256:{name}-sdist"},
        ],
    }
    entry.update(extra)
    return entry


def _lock(packages: list[dict[str, Any]], content_hash: str) -> dict[str, Any]:
    return {
        "package": packages,
        "metadata": {
            "lock-version": "2.1",
            "python-versions": ">=3.12,<3.14",
            "content-hash": content_hash,
        },
    }


def _before() -> dict[str, Any]:
    return _lock(
        [
            _package("attrs", "24.2.0"),
            _package("dotmac-release-catalog", "0.1.0a4", source=_INDEX_SOURCE),
            _package(KERNEL, "0.1.0a98", source=_INDEX_SOURCE),
        ],
        "content-hash-before",
    )


def _after() -> dict[str, Any]:
    """The only clean shape: the kernel entry moved, the content-hash moved."""

    resolved = _before()
    resolved["package"][KERNEL_ENTRY] = _package(
        KERNEL, "0.1.0a99", source=_INDEX_SOURCE
    )
    resolved["metadata"]["content-hash"] = "content-hash-after"
    return resolved


def _plant(index: int, field: str, value: Any) -> dict[str, Any]:
    """A clean resolution with exactly one thing wrong with it."""

    resolved = _after()
    resolved["package"][index][field] = value
    return resolved


# ── the near-miss ───────────────────────────────────────────────────────────


def test_a_resolution_that_moved_only_the_kernel_is_accepted() -> None:
    """SENSITIVITY. A gate that refuses everything proves nothing about the
    thing it is supposed to catch, so the accepted shape is asserted first."""

    assert drift_problems(_before(), _after()) == []


# ── defect 2: the drift comparison sees the whole lock ──────────────────────


_ELSEWHERE = {
    "type": "legacy",
    "url": "https://elsewhere.example/simple",
    "reference": "forgejo",
}


def test_a_repointed_source_on_an_unrelated_package_is_named() -> None:
    """THE plant this repair exists for.

    Same name, same version, same files, different index. A package silently
    repointed at a host the tree does not otherwise name is a supply-chain
    substitution, and it arrived inside a change whose whole claim is that
    only the kernel moved.
    """

    resolved = _plant(CATALOGUE, "source", _ELSEWHERE)
    problems = drift_problems(_before(), resolved)
    assert problems, "a repointed source was not seen at all"
    assert any(
        "dotmac-release-catalog" in problem and "source" in problem
        for problem in problems
    ), problems


def _pre_repair_drift(before: dict[str, Any], after: dict[str, Any]) -> set[str]:
    """The comparison at origin/main, kept verbatim as a negative control."""

    def packages(lock: dict[str, Any]) -> dict[tuple[str, str], tuple[str, ...]]:
        return {
            (entry["name"], entry["version"]): tuple(
                sorted(item["hash"] for item in entry.get("files", []))
            )
            for entry in lock["package"]
        }

    before_map, after_map = packages(before), packages(after)
    moved = {name for name, _ in set(before_map) ^ set(after_map)}
    changed = {
        key[0]
        for key in set(before_map) & set(after_map)
        if before_map[key] != after_map[key]
    }
    return (moved | changed) - {KERNEL}


def test_the_comparison_this_replaced_could_not_see_a_repointed_source() -> None:
    """Why the repair was needed, as a check rather than as a claim."""

    resolved = _plant(CATALOGUE, "source", _ELSEWHERE)
    assert _pre_repair_drift(_before(), resolved) == set()
    assert drift_problems(_before(), resolved) != []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("dependencies", {"anything": "*"}),
        ("extras", {"testing": ["pytest"]}),
        ("python-versions", ">=3.13"),
        ("optional", True),
        ("groups", ["main", "dev"]),
        ("description", "quietly rewritten"),
    ],
)
def test_every_other_field_of_an_unrelated_entry_is_compared(
    field: str, value: Any
) -> None:
    resolved = _plant(ATTRS, field, value)
    problems = drift_problems(_before(), resolved)
    named = [problem for problem in problems if "attrs" in problem]
    assert named, f"a changed `{field}` on an unrelated package was not named"
    assert field in named[0], named
    # And it was genuinely invisible before, so this row is a plant.
    assert _pre_repair_drift(_before(), resolved) == set()


# ── AMENDMENT 5: the kernel entry is not a blank cheque either ──────────────


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source", _ELSEWHERE),
        ("dependencies", {"anything": "*"}),
        ("extras", {"surprise": ["anything"]}),
        ("optional", True),
        ("groups", ["main", "dev"]),
        ("python-versions", ">=3.13"),
        ("description", "quietly rewritten"),
    ],
)
def test_metadata_drift_on_the_kernel_entry_itself_is_refused(
    field: str, value: Any
) -> None:
    """THE plant for the review's fifth finding.

    The gate compared every entry EXCEPT this one, and then let this one change
    arbitrarily. So the single entry the whole change is about was the one place
    a repointed source, a widened `python-versions`, an added dependency table
    or a flipped `optional` could arrive unread — inside a diff whose entire
    claim is "the kernel moved".
    """

    resolved = _plant(KERNEL_ENTRY, field, value)
    problems = drift_problems(_before(), resolved)
    named = [problem for problem in problems if KERNEL in problem]
    assert named, f"a changed `{field}` on the kernel entry was not named"
    assert any(field in problem for problem in named), named


def test_the_kernel_may_still_move_its_version_and_its_files() -> None:
    """SENSITIVITY the other way. A gate that refused a moved `files` list
    would refuse every real run, which is the whole purpose of the workflow."""

    resolved = _after()
    resolved["package"][KERNEL_ENTRY]["files"] = [
        {"file": "dotmac_kernel-0.1.0a99-py3-none-any.whl", "hash": "sha256:new"}
    ]
    assert drift_problems(_before(), resolved) == []


def test_a_kernel_resolved_from_another_index_is_refused() -> None:
    resolved = _after()
    resolved["package"][KERNEL_ENTRY]["source"] = _ELSEWHERE
    problems = drift_problems(_before(), resolved)
    assert any("elsewhere.example" in problem for problem in problems), problems


def test_a_changed_file_hash_on_an_unrelated_package_is_named() -> None:
    swapped = [{"file": "attrs-24.2.0.whl", "hash": "sha256:swapped"}]
    resolved = _plant(ATTRS, "files", swapped)
    assert any("attrs" in problem for problem in drift_problems(_before(), resolved))


def test_an_added_or_removed_package_is_named() -> None:
    added = _after()
    added["package"].append(_package("left-pad", "1.0.0"))
    assert any("left-pad" in problem for problem in drift_problems(_before(), added))

    removed = _after()
    del removed["package"][0]
    assert any("attrs" in problem for problem in drift_problems(_before(), removed))


@pytest.mark.parametrize("field", ["lock-version", "python-versions"])
def test_lock_metadata_is_compared(field: str) -> None:
    resolved = _after()
    resolved["metadata"][field] = "rewritten"
    assert any(field in problem for problem in drift_problems(_before(), resolved))


def test_an_unchanged_content_hash_is_a_refusal() -> None:
    """The manifest edit MUST reach the lock. If it did not, the lock does not
    describe the manifest that will be applied beside it."""

    resolved = _after()
    resolved["metadata"]["content-hash"] = _before()["metadata"]["content-hash"]
    problems = drift_problems(_before(), resolved)
    assert any("content-hash" in problem for problem in problems), problems


def test_a_new_top_level_table_in_the_lock_is_named() -> None:
    resolved = _after()
    resolved["extras"] = {"surprise": ["anything"]}
    assert any("extras" in problem for problem in drift_problems(_before(), resolved))


def test_the_kernel_not_moving_is_still_a_refusal() -> None:
    """Kernel-only dispatch: no declared movement, so an unmoved kernel is
    still a lock that says nothing."""
    resolved = _after()
    resolved["package"][KERNEL_ENTRY] = _package(
        KERNEL, "0.1.0a98", source=_INDEX_SOURCE
    )
    problems = drift_problems(_before(), resolved)
    assert any("did not move" in problem for problem in problems), problems


def test_two_entries_for_one_name_and_version_refuse() -> None:
    resolved = _after()
    resolved["package"].append(_package("attrs", "24.2.0"))
    with pytest.raises(Refusal):
        drift_problems(_before(), resolved)


# ── declaring one additional dependency movement ────────────────────────────
#
# `dotmac-deployment-control` a6->a13 must move TOGETHER with the kernel
# a98->a100 because `scripts/kernel_floor.py` makes the kernel pin equal the
# composed maximum. The drift gate is right to refuse an undeclared movement
# of it — the repair is a CLOSED, verified way for a caller to declare one.

CONTROL = "dotmac-deployment-control"
CONTROL_DELTA = DependencyDelta(name=CONTROL, before="0.1.0a6", after="0.1.0a13")


def _before_with_control() -> dict[str, Any]:
    lock = _before()
    lock["package"].append(_package(CONTROL, "0.1.0a6", source=_INDEX_SOURCE))
    return lock


def _after_with_control() -> dict[str, Any]:
    lock = _after()
    lock["package"].append(_package(CONTROL, "0.1.0a13", source=_INDEX_SOURCE))
    return lock


def test_a_well_formed_kernel_and_control_delta_produces_no_problems(
    tmp_path: Path,
) -> None:
    """THE POSITIVE CONTROL. Without this, a gate that refused everything
    below would pass every plant in this section for the wrong reason."""

    bundle = tmp_path / "bundle"
    (bundle / "files").mkdir(parents=True)
    wheel = _control_wheel(bundle / "files")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (bundle / "digests.json").write_text(json.dumps({wheel.name: digest}))
    control = _entry(wheel, dict(_GOOD_DEPS))
    before_control = dict(
        control,
        version="0.1.0a6",
        dependencies={"dotmac-kernel": ">=0.1.0a98", "sqlalchemy": ">=2.0,<3.0"},
    )
    before = _lock(
        [_package(KERNEL, "0.1.0a98", source=_INDEX_SOURCE), before_control], "A"
    )
    after = _lock([_package(KERNEL, "0.1.0a100", source=_INDEX_SOURCE), control], "B")
    assert drift_problems(before, after, CONTROL_DELTA, bundle) == []


def test_a_declared_movement_may_leave_an_identical_kernel_unmoved(
    tmp_path: Path,
) -> None:
    """A chained second run: the kernel already moved in the first, so only the
    declared module moves here. POSITIVE CONTROL for the permission."""

    bundle = tmp_path / "bundle"
    (bundle / "files").mkdir(parents=True)
    wheel = _control_wheel(bundle / "files")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (bundle / "digests.json").write_text(json.dumps({wheel.name: digest}))
    control = _entry(wheel, dict(_GOOD_DEPS))
    before_control = dict(control, version="0.1.0a6")
    kernel = _package(KERNEL, "0.1.0a100", source=_INDEX_SOURCE)
    before = _lock([kernel, before_control], "A")
    after = _lock([dict(kernel), control], "B")
    assert drift_problems(before, after, CONTROL_DELTA, bundle) == []


def test_an_unmoved_kernel_with_a_changed_field_is_still_refused(
    tmp_path: Path,
) -> None:
    """NEGATIVE CONTROL: "unmoved" means identical. Same version, different
    files is a movement, and it is checked like one."""

    bundle = tmp_path / "bundle"
    (bundle / "files").mkdir(parents=True)
    wheel = _control_wheel(bundle / "files")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    (bundle / "digests.json").write_text(json.dumps({wheel.name: digest}))
    control = _entry(wheel, dict(_GOOD_DEPS))
    before_control = dict(control, version="0.1.0a6")
    kernel = _package(KERNEL, "0.1.0a100", source=_INDEX_SOURCE)
    repointed = dict(
        kernel,
        source={
            "type": "legacy",
            "url": "https://evil.example/simple",
            "reference": "forgejo",
        },
    )
    before = _lock([kernel, before_control], "A")
    after = _lock([repointed, control], "B")
    problems = drift_problems(before, after, CONTROL_DELTA, bundle)
    assert any("source" in problem for problem in problems), problems


def test_a_control_movement_with_no_delta_is_still_unrelated_drift() -> None:
    """Kernel-only mode is UNCHANGED. Being in `DECLARABLE_DEPENDENCIES` does
    not by itself exempt a package — only a delta supplied to THIS call does.
    """

    problems = drift_problems(_before_with_control(), _after_with_control())
    assert any(CONTROL in problem for problem in problems), problems


def test_all_three_blank_is_kernel_only_mode() -> None:
    """EMPTY is kernel-only. Whitespace is NOT blank — it is a caller who meant
    to supply something, and reading it as absent would silently downgrade a
    declared movement to a kernel-only run. See
    `test_whitespace_only_inputs_are_refused_rather_than_read_as_absent`.
    """

    assert parse_dependency_delta("", "", "") is None
    with pytest.raises(Refusal, match="whitespace-only"):
        parse_dependency_delta("   ", "\t", "")


def test_a_well_formed_delta_parses() -> None:
    delta = parse_dependency_delta(CONTROL, "0.1.0a6", "0.1.0a13")
    assert delta == DependencyDelta(CONTROL, "0.1.0a6", "0.1.0a13")


@pytest.mark.parametrize(
    ("name", "before", "after"),
    [
        (CONTROL, "", ""),
        ("", "0.1.0a6", ""),
        ("", "", "0.1.0a13"),
        (CONTROL, "0.1.0a6", ""),
        (CONTROL, "", "0.1.0a13"),
        ("", "0.1.0a6", "0.1.0a13"),
    ],
)
def test_partial_dependency_inputs_are_refused_naming_whats_missing(
    name: str, before: str, after: str
) -> None:
    """ALL-OR-NONE. Each of the three alone, and each pair, is refused, and
    the refusal names exactly which of the three are missing."""

    fields = {"dependency": name, "dependency_from": before, "dependency_to": after}
    missing = sorted(key for key, value in fields.items() if not value.strip())
    assert missing, "this row is not actually partial"
    with pytest.raises(Refusal) as refusal:
        parse_dependency_delta(name, before, after)
    assert ", ".join(missing) in str(refusal.value), refusal.value


def test_a_name_outside_the_closed_allowlist_is_refused() -> None:
    with pytest.raises(Refusal) as refusal:
        parse_dependency_delta("some-other-package", "1.0.0", "2.0.0")
    message = str(refusal.value)
    assert "some-other-package" in message
    assert "allowlist" in message


def test_a_local_version_segment_in_dependency_from_is_a_distinct_refusal() -> None:
    """THE local-segment message must be DISTINCT from the generic malformed-
    version message, so a reader can tell the two apart."""

    with pytest.raises(Refusal) as refusal:
        parse_dependency_delta(CONTROL, "0.1.0a6+local", "0.1.0a13")
    message = str(refusal.value)
    assert "local version segment" in message
    assert "dependency_from" in message
    assert "is not an exact version" not in message


def test_a_local_version_segment_in_dependency_to_is_a_distinct_refusal() -> None:
    with pytest.raises(Refusal) as refusal:
        parse_dependency_delta(CONTROL, "0.1.0a6", "0.1.0a13+local")
    message = str(refusal.value)
    assert "local version segment" in message
    assert "dependency_to" in message
    assert "is not an exact version" not in message


def test_a_malformed_non_local_version_gets_the_generic_message() -> None:
    with pytest.raises(Refusal) as refusal:
        parse_dependency_delta(CONTROL, "not-a-version", "0.1.0a13")
    message = str(refusal.value)
    assert "is not an exact version" in message
    assert "local version segment" not in message


def test_before_equal_after_is_refused() -> None:
    with pytest.raises(Refusal) as refusal:
        parse_dependency_delta(CONTROL, "0.1.0a6", "0.1.0a6")
    assert "not a movement" in str(refusal.value)


def test_replace_dependency_version_moves_the_pin() -> None:
    """The fixture is a REAL manifest, table header and all.

    It used to be a bare `name = { ... }` line, which a regex-only rewrite was
    happy with and which parses to a TOP-LEVEL key rather than a declaration in
    any dependency table. A rewrite that is confirmed by reparsing cannot be
    tested against something that was never a manifest.
    """

    text = (
        "[tool.poetry.dependencies]\n"
        f'{CONTROL} = {{ version = "0.1.0a6", source = "forgejo" }}\n'
    )
    edited = replace_dependency_version(text, CONTROL_DELTA)
    assert '"0.1.0a13"' in edited
    assert "0.1.0a6" not in edited


def test_replace_dependency_version_refuses_the_wrong_declared_version() -> None:
    """THE plant. The manifest declares a version other than `dependency_from`
    — caught at the SOURCE, before anything is resolved against it."""

    text = (
        "[tool.poetry.dependencies]\n"
        f'{CONTROL} = {{ version = "0.1.0a5", source = "forgejo" }}\n'
    )
    with pytest.raises(Refusal) as refusal:
        replace_dependency_version(text, CONTROL_DELTA)
    message = str(refusal.value)
    assert "0.1.0a5" in message
    assert "0.1.0a6" in message


def test_replace_dependency_version_refuses_two_declarations() -> None:
    """Two declarations in two REAL tables.

    This previously used the same key twice at top level, which is invalid TOML
    — so it refused on the PARSE and never exercised the duplication rule at
    all. A test that passes for the wrong reason is the thing this file exists
    to prevent.
    """

    text = (
        "[tool.poetry.dependencies]\n"
        f'{CONTROL} = {{ version = "0.1.0a6", source = "forgejo" }}\n'
        "\n[tool.poetry.group.dev.dependencies]\n"
        f'{CONTROL} = {{ version = "0.1.0a6", source = "forgejo" }}\n'
    )
    with pytest.raises(Refusal, match="declared 2 times"):
        replace_dependency_version(text, CONTROL_DELTA)


def test_the_locks_before_side_version_must_match_dependency_from() -> None:
    before = _before_with_control()
    before["package"][-1]["version"] = "0.1.0a5"
    problems = drift_problems(before, _after_with_control(), CONTROL_DELTA)
    assert any(
        "was locked at" in problem and "0.1.0a5" in problem for problem in problems
    ), problems


def test_the_locks_after_side_version_must_match_dependency_to() -> None:
    after = _after_with_control()
    after["package"][-1]["version"] = "0.1.0a14"
    problems = drift_problems(_before_with_control(), after, CONTROL_DELTA)
    assert any(
        "resolved to" in problem and "0.1.0a14" in problem for problem in problems
    ), problems


def test_an_extra_package_appearing_while_a_valid_delta_is_supplied_is_refused() -> (
    None
):
    after = _after_with_control()
    after["package"].append(_package("left-pad", "1.0.0"))
    problems = drift_problems(_before_with_control(), after, CONTROL_DELTA)
    assert any("left-pad" in problem for problem in problems), problems


def test_an_extra_package_disappearing_while_a_valid_delta_is_supplied_is_refused() -> (
    None
):
    before = _before_with_control()
    after = _after_with_control()
    del after["package"][0]  # "attrs" is gone from the resolved side
    problems = drift_problems(before, after, CONTROL_DELTA)
    assert any("attrs" in problem for problem in problems), problems


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("optional", True),
        ("python-versions", ">=3.13"),
        ("dependencies", {"anything": "*"}),
    ],
)
def test_the_declared_dependency_changing_an_immutable_field_is_refused(
    field: str, value: Any
) -> None:
    after = _after_with_control()
    after["package"][-1][field] = value
    problems = drift_problems(_before_with_control(), after, CONTROL_DELTA)
    named = [problem for problem in problems if CONTROL in problem]
    assert named, f"a changed `{field}` on the declared dependency was not named"
    assert any(field in problem for problem in named), named


def test_the_declared_dependencys_source_repointed_is_refused() -> None:
    after = _after_with_control()
    after["package"][-1]["source"] = _ELSEWHERE
    problems = drift_problems(_before_with_control(), after, CONTROL_DELTA)
    assert any("elsewhere.example" in problem for problem in problems), problems


def _control_artifact_names(version: str) -> list[str]:
    return [
        f"dotmac_deployment_control-{version}-py3-none-any.whl",
        f"dotmac_deployment_control-{version}.tar.gz",
    ]


def _control_lock_entry(version: str, files: dict[str, str]) -> dict[str, Any]:
    return {
        "package": [
            {
                "name": CONTROL,
                "version": version,
                "files": [
                    {"file": name, "hash": f"sha256:{digest}"}
                    for name, digest in files.items()
                ],
            }
        ]
    }


def test_acquired_matches_lock_admits_a_clean_match() -> None:
    version = "0.1.0a13"
    names = _control_artifact_names(version)
    acquired = {names[0]: "aa", names[1]: "bb"}
    lock = _control_lock_entry(version, dict(zip(names, ["aa", "bb"], strict=True)))
    assert acquired_matches_lock(acquired, lock, CONTROL, version) == []


def test_acquired_matches_lock_names_a_lock_entry_with_no_acquired_artifact() -> None:
    """THE MISSING-ACQUISITION direction. The lock names bytes this run never
    downloaded — a different defect from an unrecorded artifact, and it must
    read differently."""

    version = "0.1.0a13"
    names = _control_artifact_names(version)
    acquired = {names[0]: "aa"}
    lock = _control_lock_entry(version, dict(zip(names, ["aa", "bb"], strict=True)))
    problems = acquired_matches_lock(acquired, lock, CONTROL, version)
    assert any(
        names[1] in problem and "not an artifact this run acquired" in problem
        for problem in problems
    ), problems


def test_acquired_matches_lock_names_an_acquired_artifact_absent_from_files() -> None:
    """THE UNRECORDED-ARTIFACT direction, the other way round."""

    version = "0.1.0a13"
    names = _control_artifact_names(version)
    acquired = {names[0]: "aa", names[1]: "bb"}
    lock = _control_lock_entry(version, {names[0]: "aa"})
    problems = acquired_matches_lock(acquired, lock, CONTROL, version)
    assert any(
        names[1] in problem and "does not name it" in problem for problem in problems
    ), problems


def test_acquired_matches_lock_names_a_hash_mismatch() -> None:
    version = "0.1.0a13"
    names = _control_artifact_names(version)
    acquired = {names[0]: "aa", names[1]: "bb"}
    lock = _control_lock_entry(version, {names[0]: "aa", names[1]: "different"})
    problems = acquired_matches_lock(acquired, lock, CONTROL, version)
    assert any(
        "the acquired bytes hash to" in problem for problem in problems
    ), problems


def test_declared_version_problems_admits_a_correct_declaration() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"][CONTROL] = {
        "version": "0.1.0a13",
        "source": INDEX_SOURCE_NAME,
    }
    assert declared_version_problems(manifest, CONTROL, "0.1.0a13") == []


def test_declared_version_problems_names_a_mismatched_version() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"][CONTROL] = {
        "version": "0.1.0a6",
        "source": INDEX_SOURCE_NAME,
    }
    problems = declared_version_problems(manifest, CONTROL, "0.1.0a13")
    assert any("0.1.0a6" in problem and "0.1.0a13" in problem for problem in problems)


def test_manifest_problems_with_a_delta_requires_the_dependency_declared_at_after() -> (
    None
):
    manifest = _manifest()
    problems = manifest_problems(manifest, "0.1.0a99", CONTROL_DELTA)
    assert any(CONTROL in problem for problem in problems), problems


def test_manifest_problems_with_a_delta_is_clean_when_declared_correctly() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"][CONTROL] = {
        "version": "0.1.0a13",
        "source": INDEX_SOURCE_NAME,
    }
    assert manifest_problems(manifest, "0.1.0a99", CONTROL_DELTA) == []


def test_the_closed_allowlist_is_exactly_its_reviewed_members() -> None:
    """Each member declares a kernel floor that the composed maximum makes the
    kernel pin equal, so each can only move together with the kernel. The set
    is compared by equality: a fourth name arriving here without review fails."""
    assert DECLARABLE_DEPENDENCIES == frozenset(
        {CONTROL, "dotmac-approvals", "dotmac-commercial-agreements"}
    )


def test_a_commercial_agreements_movement_is_declarable() -> None:
    delta = parse_dependency_delta("dotmac-commercial-agreements", "0.1.0a2", "0.1.0a4")
    assert delta == DependencyDelta(
        name="dotmac-commercial-agreements", before="0.1.0a2", after="0.1.0a4"
    )


def test_an_approvals_movement_is_declarable() -> None:
    delta = parse_dependency_delta("dotmac-approvals", "0.1.0a5", "0.1.0a7")
    assert delta == DependencyDelta(
        name="dotmac-approvals", before="0.1.0a5", after="0.1.0a7"
    )


def test_a_name_outside_the_allowlist_is_still_refused() -> None:
    """NEGATIVE CONTROL for the widening above: the allowlist stays closed."""
    with pytest.raises(Refusal, match="closed allowlist"):
        parse_dependency_delta("dotmac-licensing", "0.1.0a1", "0.1.0a2")


# ── the manifest may not misdirect the credential ───────────────────────────


def _manifest(**overrides: Any) -> dict[str, Any]:
    poetry: dict[str, Any] = {
        "dependencies": {
            "python": ">=3.12,<3.14",
            KERNEL: {"version": "0.1.0a99", "source": INDEX_SOURCE_NAME},
            "fastapi": ">=0.111",
        },
        "group": {"dev": {"dependencies": {"pytest": "^8.3"}}},
        "source": [
            {"name": INDEX_SOURCE_NAME, "url": INDEX_URL, "priority": "explicit"}
        ],
    }
    poetry.update(overrides)
    return {"tool": {"poetry": poetry}}


def test_the_repositorys_own_manifest_passes_the_guard() -> None:
    """NON-VACUITY. A guard nothing real can satisfy is a guard that has never
    been asked the question."""

    with (ROOT / "pyproject.toml").open("rb") as handle:
        manifest = tomllib.load(handle)
    declared = manifest["tool"]["poetry"]["dependencies"][KERNEL]["version"]
    assert manifest_problems(manifest, declared) == []


def test_a_synthetic_clean_manifest_passes() -> None:
    assert manifest_problems(_manifest(), "0.1.0a99") == []


def test_a_moved_index_url_under_the_same_source_name_is_refused() -> None:
    """The credential is keyed by source NAME. Moving the URL and keeping the
    name has Poetry post it to another host, with nothing untrusted executing
    anywhere — no amount of trusted tooling closes this one."""

    manifest = _manifest(
        source=[
            {
                "name": INDEX_SOURCE_NAME,
                "url": "https://attacker.example/simple",
                "priority": "explicit",
            }
        ]
    )
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("attacker.example" in problem for problem in problems), problems


def test_a_second_source_is_refused() -> None:
    manifest = _manifest(
        source=[
            {"name": INDEX_SOURCE_NAME, "url": INDEX_URL, "priority": "explicit"},
            {"name": "other", "url": "https://other.example/simple"},
        ]
    )
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("'other'" in problem for problem in problems), problems


def test_no_source_at_all_is_refused() -> None:
    assert manifest_problems(_manifest(source=[]), "0.1.0a99")


def test_requires_plugins_is_refused() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["requires-plugins"] = {"anything": "*"}
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("plugin" in problem for problem in problems), problems


def test_a_kernel_version_that_is_not_the_one_asked_for_is_refused() -> None:
    assert manifest_problems(_manifest(), "0.1.0a100")


def test_a_kernel_dependency_not_bound_to_the_index_is_refused() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"][KERNEL] = "0.1.0a99"
    assert any("bare constraint" in p for p in manifest_problems(manifest, "0.1.0a99"))


# ── AMENDMENT 1: every Poetry dependency form, one plant each ───────────────


@pytest.mark.parametrize("key", sorted(OFF_INDEX_DEPENDENCY_KEYS))
def test_an_off_index_dependency_is_refused(key: str) -> None:
    """`file` is the one this list was missing. It is a DISTINCT key from
    `path` — `Factory.create_dependency` dispatches it three branches earlier —
    so a guard that enumerated `path`, `git`, `url` walked past it."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["sneaky"] = {key: "../elsewhere"}
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any(f"`{key}`" in problem for problem in problems), (key, problems)


@pytest.mark.parametrize("key", sorted(OFF_INDEX_DEPENDENCY_KEYS))
def test_an_off_index_dependency_inside_a_LIST_of_constraints_is_refused(
    key: str,
) -> None:
    """A multiple-constraints dependency is a LIST of tables, and Poetry
    resolves every entry in it. A traversal that only ever looked at a `dict`
    hit `isinstance(spec, dict)` and `continue`d straight past this."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["sneaky"] = [
        {"version": "^1.0", "python": ">=3.12"},
        {key: "https://elsewhere.example/x.tar.gz", "python": "<3.12"},
    ]
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("sneaky[1]" in problem and f"`{key}`" in problem for problem in problems)


def test_a_list_of_ordinary_constraints_is_accepted() -> None:
    """SENSITIVITY. Multiple constraints are a legitimate, documented form."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["fine"] = [
        {"version": "<=1.9", "python": ">=3.12,<3.13"},
        {"version": "^2.0", "python": ">=3.13"},
    ]
    assert manifest_problems(manifest, "0.1.0a99") == []


def test_an_off_index_dependency_in_a_GROUP_is_also_refused() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["group"]["dev"]["dependencies"]["sneaky"] = {
        "path": "../elsewhere"
    }
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("group.dev" in problem for problem in problems), problems


def test_an_off_index_dependency_in_LEGACY_dev_dependencies_is_refused() -> None:
    """`[tool.poetry.dev-dependencies]` is the pre-1.2 spelling. Poetry still
    reads it — `Factory` adds it to the `dev` group explicitly — and it is one
    of the keys the lock's own content-hash covers. The traversal read
    `dependencies` and `group.*.dependencies` and nothing else."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["dev-dependencies"] = {
        "sneaky": {"git": "https://elsewhere.example/x.git"}
    }
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("dev-dependencies.sneaky" in problem for problem in problems), problems


@pytest.mark.parametrize(
    "requirement",
    [
        "sneaky @ https://elsewhere.example/x-1.0.tar.gz",
        "sneaky @ file:///tmp/x-1.0.tar.gz",
        "sneaky @ git+https://elsewhere.example/x.git",
    ],
)
def test_a_pep_621_direct_reference_is_refused(requirement: str) -> None:
    """PEP 621 dependencies are STRINGS, so every off-index form arrives as a
    direct reference instead of as a table. And `[project]` may sit beside
    `[tool.poetry.dependencies]` — the documented enrichment shape — so the
    kernel pin can look untouched while `[project]` supplies anything it likes.
    """

    manifest = _manifest()
    manifest["project"] = {"name": "x", "dependencies": [requirement]}
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("project.dependencies[0]" in problem for problem in problems), problems


def test_a_pep_621_optional_dependency_direct_reference_is_refused() -> None:
    manifest = _manifest()
    manifest["project"] = {
        "name": "x",
        "optional-dependencies": {
            "extra": ["sneaky @ https://elsewhere.example/x-1.0.tar.gz"]
        },
    }
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any(
        "project.optional-dependencies.extra[0]" in problem for problem in problems
    ), problems


def test_an_ordinary_pep_621_requirement_is_accepted() -> None:
    """SENSITIVITY. A PEP 508 requirement with a marker is not a direct
    reference, and a guard that refused one would refuse the modern layout."""

    manifest = _manifest()
    manifest["project"] = {
        "name": "x",
        "dependencies": ["requests (>=2.23.0,<3.0.0) ; python_version >= '3.12'"],
        "optional-dependencies": {"extra": ["rich>=13"]},
    }
    assert manifest_problems(manifest, "0.1.0a99") == []


def test_a_pep_735_dependency_group_direct_reference_is_refused() -> None:
    """`[dependency-groups]` is a top-level table Poetry 2 reads, and it is one
    of the inputs to the lock's content-hash. It is neither under `tool.poetry`
    nor under `project`, so a traversal of those two never saw it."""

    manifest = _manifest()
    manifest["dependency-groups"] = {
        "typing": ["sneaky @ https://elsewhere.example/x-1.0.tar.gz"]
    }
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("dependency-groups.typing[0]" in problem for problem in problems)


def test_an_ordinary_pep_735_group_is_accepted() -> None:
    manifest = _manifest()
    manifest["dependency-groups"] = {
        "typing": ["mypy>=1.11", {"include-group": "test"}],
        "test": ["pytest>=8"],
    }
    assert manifest_problems(manifest, "0.1.0a99") == []


def test_an_unrecognised_constraint_key_is_refused() -> None:
    """The point is the NEXT form. Enumerate what is understood and refuse
    what is not, rather than allowing anything that fails to match a known-bad
    pattern — the latter is how `file` got through."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["sneaky"] = {
        "version": "^1.0",
        "hg": "https://elsewhere.example/x",
    }
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("unrecognised key `hg`" in problem for problem in problems), problems


def test_a_dependencies_table_at_an_unknown_PATH_is_refused() -> None:
    """A form that does not exist yet. The guard refuses a `dependenc`-named
    table it does not traverse instead of walking past it."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["future-dependencies"] = {"sneaky": {"path": "../x"}}
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any(
        "tool.poetry.future-dependencies" in problem and "traverse" in problem
        for problem in problems
    ), problems


def test_every_table_the_guard_traverses_is_accepted_when_ordinary() -> None:
    """SENSITIVITY for the refuse-what-you-do-not-recognise rule: each path it
    DOES traverse must not itself be reported as unrecognised."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["dev-dependencies"] = {"black": "^24"}
    manifest["tool"]["poetry"]["group"]["typing"] = {
        "optional": True,
        "include-groups": ["dev"],
        "dependencies": {"mypy": "^1.11"},
    }
    manifest["project"] = {"name": "x", "dependencies": ["requests>=2"]}
    manifest["dependency-groups"] = {"docs": ["mkdocs>=1"]}
    assert manifest_problems(manifest, "0.1.0a99") == []


def test_an_unrecognised_group_key_is_refused() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["group"]["dev"]["surprise"] = True
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("unrecognised key `surprise`" in problem for problem in problems)


def test_a_bare_constraint_that_is_not_a_version_is_refused() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["sneaky"] = (
        "https://elsewhere.example/x-1.0.tar.gz"
    )
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("not a plain version constraint" in p for p in problems), problems


def test_a_dependency_bound_to_an_unknown_source_is_refused() -> None:
    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["sneaky"] = {
        "version": "^1.0",
        "source": "other",
    }
    problems = manifest_problems(manifest, "0.1.0a99")
    assert any("does not hold a credential" in problem for problem in problems)


# ── AMENDMENT 2: a candidate may supply the manifest, not the config ────────


def test_a_candidate_poetry_toml_is_refused(tmp_path: Path) -> None:
    """THE plant. `poetry.toml` is Poetry's LOCAL configuration file, read from
    the project directory by the resolver that is about to run against that
    tree: `certificates.<repository>.cert = false` turns off TLS verification,
    `installer.no-binary` forces source distributions and so build-backend
    execution, `keyring.enabled` changes where credentials come from.

    The chosen resolution is REFUSAL, not an allowlist of settings — an
    allowlist is a second thing to keep in sync with Poetry, and the tree under
    resolution has no legitimate need to configure the tool that judges it. The
    resolver job additionally runs with a `POETRY_CONFIG_DIR` it created
    itself; that is belt, and this is brace.
    """

    (tmp_path / "poetry.toml").write_text("[certificates]\n")
    problems = checkout_problems(tmp_path)
    assert any("poetry.toml" in problem for problem in problems), problems


def test_a_checkout_without_one_is_clean(tmp_path: Path) -> None:
    """SENSITIVITY. This repository's own checkout has no `poetry.toml`."""

    (tmp_path / "pyproject.toml").write_text('[tool.poetry]\nname = "x"\n')
    assert checkout_problems(tmp_path) == []
    assert checkout_problems(ROOT) == []


# ── AMENDMENT 6: the index is data, and its links are validated ─────────────

_PAGE = f"{INDEX_URL}/dotmac-kernel/"


def test_an_ordinary_relative_index_link_is_accepted() -> None:
    """SENSITIVITY first: a simple index normally carries relative hrefs, and a
    validator that refused them would refuse every real page."""

    url = approved_artifact_url("../../files/dotmac_kernel-1.whl#sha256=ab", _PAGE)
    assert url.startswith(f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/files/")


def test_an_absolute_link_on_the_approved_origin_is_accepted() -> None:
    href = f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/files/x.whl"
    assert approved_artifact_url(href, _PAGE) == href


@pytest.mark.parametrize(
    ("href", "why"),
    [
        ("https://elsewhere.example/x.whl", "off-origin"),
        ("http://registry.dotmac.io/api/packages/dotmac/pypi/files/x.whl", "http"),
        ("../../../../../../etc/passwd", "path traversal"),
        (
            "https://ci-reader:leaked@registry.dotmac.io/api/packages/"
            "dotmac/pypi/files/x.whl",
            "userinfo",
        ),
        ("https://registry.dotmac.io/other/x.whl", "outside the path prefix"),
        ("", "empty"),
    ],
)
def test_an_index_controlled_link_that_is_not_approved_refuses(
    href: str, why: str
) -> None:
    """THE plants. Every href on a simple index page is chosen by the index, and
    `curl --netrc` offers the credential to whatever host it is pointed at whose
    name is in the netrc file. So the destination is validated BEFORE the
    transfer."""

    with pytest.raises(Refusal):
        approved_artifact_url(href, _PAGE)


def test_a_redirect_is_refused_rather_than_followed() -> None:
    """THE redirect policy, stated as a check.

    `curl` following a redirect while `--netrc` is in play is a credential-
    disclosure path: the second destination is chosen by whatever answered the
    first. The policy here is that redirects are NOT followed at all, so there
    is no hop to re-validate — `curl_argv` carries no `--location`, and any
    status but 200 refuses.
    """

    argv = curl_argv("https://registry.dotmac.io/x", Path("artifact.whl"))
    assert "-L" not in argv and "--location" not in argv, argv
    assert "--max-redirs" in argv and argv[argv.index("--max-redirs") + 1] == "0"
    assert argv[argv.index("--proto") + 1] == "=https"

    problems = transfer_problems("https://registry.dotmac.io/x", "302")
    assert any("redirect" in problem.lower() for problem in problems), problems
    assert transfer_problems("https://registry.dotmac.io/x", "200") == []
    assert transfer_problems("https://registry.dotmac.io/x", "404") != []

    # And were a hop ever followed, this is the validator it would have to
    # pass. A redirect to an unapproved host does not survive it.
    with pytest.raises(Refusal):
        approved_artifact_url("https://evil.example/dotmac_kernel-1.whl", _PAGE)


def test_the_link_parser_finds_what_a_simple_index_carries() -> None:
    """SENSITIVITY for the parser: one that returned nothing would make every
    validation above vacuous, and would also make a package look unpublished."""

    page = (
        '<html><body><a href="../../files/a.whl#sha256=1">a</a>'
        '<a href="https://elsewhere.example/b.whl">b</a></body></html>'
    )
    assert index_links(page) == [
        "../../files/a.whl#sha256=1",
        "https://elsewhere.example/b.whl",
    ]


# ── AMENDMENT 7: the bundle is closed, and a gap refuses ────────────────────


def _plan_manifest() -> dict[str, Any]:
    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["dotmac-release-catalog"] = {
        "version": "0.1.0a4",
        "source": INDEX_SOURCE_NAME,
    }
    return manifest


def test_the_bundle_closes_over_every_private_package() -> None:
    plan = acquisition_plan(_plan_manifest(), _before(), "0.1.0a99")
    assert plan == {KERNEL: "0.1.0a99", "dotmac-release-catalog": "0.1.0a4"}


def test_a_private_package_the_manifest_never_names_is_still_bundled() -> None:
    """A transitive private dependency appears only in the lock. Leaving it out
    of the bundle would make the resolver reach for the index it has no
    credential for — which fails, correctly, but for a reason nobody could read.
    """

    lock = _before()
    lock["package"].append(
        _package("dotmac-approvals", "0.1.0a5", source=_INDEX_SOURCE)
    )
    plan = acquisition_plan(_manifest(), lock, "0.1.0a99")
    assert plan["dotmac-approvals"] == "0.1.0a5"


def test_a_private_dependency_that_is_not_an_exact_pin_refuses() -> None:
    """The bundle can only be CLOSED around versions known before resolution
    starts. Deciding what a range resolves to would be this module inventing
    the answer the resolver exists to produce."""

    manifest = _manifest()
    manifest["tool"]["poetry"]["dependencies"]["dotmac-approvals"] = {
        "version": "^0.1",
        "source": INDEX_SOURCE_NAME,
    }
    with pytest.raises(Refusal):
        acquisition_plan(manifest, _before(), "0.1.0a99")


def test_the_repositorys_real_manifest_and_lock_produce_a_closed_plan() -> None:
    """NON-VACUITY, against the two real files."""

    with (ROOT / "pyproject.toml").open("rb") as handle:
        manifest = tomllib.load(handle)
    with (ROOT / "poetry.lock").open("rb") as handle:
        lock = tomllib.load(handle)
    plan = acquisition_plan(manifest, lock, "0.1.0a999")
    assert plan[KERNEL] == "0.1.0a999"
    locked_private = {
        entry["name"]
        for entry in lock["package"]
        if entry.get("source", {}).get("reference") == INDEX_SOURCE_NAME
    }
    assert locked_private <= set(plan), locked_private - set(plan)


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("dotmac_kernel-0.1.0a99-py3-none-any.whl", True),
        ("dotmac_kernel-0.1.0a99.tar.gz", True),
        ("dotmac_kernel-0.1.0a990.tar.gz", False),
        ("dotmac_kernel_extra-0.1.0a99.tar.gz", False),
        ("dotmac_kernel-0.1.0a98.tar.gz", False),
    ],
)
def test_an_artifact_is_matched_to_its_exact_version(
    filename: str, expected: bool
) -> None:
    assert artifact_belongs_to(filename, KERNEL, "0.1.0a99") is expected


def test_the_lock_must_name_the_bytes_that_were_downloaded() -> None:
    version = "0.1.0a99"
    names = sorted(kernel_artifact_names(version))
    digests = {names[0]: "aa", names[1]: "bb"}
    lock = {
        "package": [
            {
                "name": KERNEL,
                "version": version,
                "source": _INDEX_SOURCE,
                "files": [
                    {"file": names[0], "hash": "sha256:aa"},
                    {"file": names[1], "hash": "sha256:bb"},
                ],
            }
        ]
    }
    assert hash_problems(lock, digests, version) == []

    swapped = json.loads(json.dumps(lock))
    swapped["package"][0]["files"][0]["hash"] = "sha256:not-the-bytes"
    problems = hash_problems(swapped, digests, version)
    assert any("the published bytes hash to" in problem for problem in problems)

    wrong_version = json.loads(json.dumps(lock))
    wrong_version["package"][0]["version"] = "0.1.0a98"
    assert hash_problems(wrong_version, digests, version)

    invented = json.loads(json.dumps(lock))
    invented["package"][0]["files"].append(
        {"file": "dotmac_kernel-0.1.0a99-py2-none-any.whl", "hash": "sha256:zz"}
    )
    assert hash_problems(invented, digests, version)


def test_the_mirror_swap_is_reversible_and_refuses_an_ambiguous_manifest() -> None:
    """The manifest that LEAVES must be the manifest a consumer applies, so the
    loopback URL must not survive into the artifact."""

    mirror = "http://127.0.0.1:8899/simple"
    text = f'[[tool.poetry.source]]\nname = "forgejo"\nurl = "{INDEX_URL}"\n'
    aimed = point_at_mirror(text, mirror)
    assert mirror in aimed and INDEX_URL not in aimed
    assert restore_index_url(aimed, mirror) == text

    with pytest.raises(Refusal):
        point_at_mirror(text + text, mirror)
    with pytest.raises(Refusal):
        point_at_mirror("nothing here names the index", mirror)
    with pytest.raises(Refusal):
        restore_index_url(text, mirror)


def test_the_content_hash_line_is_replaced_exactly_once() -> None:
    """Restoring the source URL changes the manifest, and `source` is one of
    the keys Poetry's content-hash covers — so the hash the offline resolution
    wrote describes the MIRROR manifest. `poetry check --lock` in the workflow
    is what proves the replacement; this proves the replacement is unambiguous.
    """

    lock = '[metadata]\nlock-version = "2.1"\ncontent-hash = "old"\n'
    assert 'content-hash = "new"' in set_content_hash(lock, "new")
    with pytest.raises(Refusal):
        set_content_hash(lock + 'content-hash = "second"\n', "new")
    with pytest.raises(Refusal):
        set_content_hash("[metadata]\n", "new")


# ── AMENDMENT 8: the resolver is never handed something it must build ──────
#
# Defect 12. Splitting the credential out of the resolver removed the
# credential from the build backend's reach; it did not remove the backend.
# `resolve` still reaches public PyPI, so a release with no usable wheel could
# still have its PEP 517 backend executed there, and what stood against that
# was a scan for the CONSEQUENCES of an execution that had already happened.
#
# The gates below are the prevention. Each of them plants the defect it exists
# to name, and each of them is paired with an ADMIT case, because a rule
# observed only refusing is indistinguishable from one that refuses
# everything.


def _release(name: str, version: str, *files: str) -> dict[str, Any]:
    return {
        "name": name,
        "version": version,
        "files": [{"file": f, "hash": f"sha256:{f}"} for f in files],
    }


def _wheel(name: str, version: str) -> str:
    return f"{name.replace('-', '_')}-{version}-py3-none-any.whl"


def _sdist(name: str, version: str) -> str:
    return f"{name.replace('-', '_')}-{version}.tar.gz"


def test_a_dependency_available_only_as_an_sdist_is_refused_by_name() -> None:
    """THE PLANT. `waitress` publishes no wheel in this lock.

    Poetry would take its metadata from the sdist, and `PackageInfo.from_sdist`
    runs the project's own build backend when PKG-INFO carries no
    `Requires-Dist`. The refusal has to say WHICH package and that it would
    have required a build — a bare resolver error leaves the reader to work
    that out from a traceback in a job that has already run the code.
    """

    lock = {
        "package": [
            _release("anyio", "4.14.2", _wheel("anyio", "4.14.2")),
            _release("waitress", "3.0.2", _sdist("waitress", "3.0.2")),
        ]
    }
    problems = lock_wheel_problems(lock)
    assert len(problems) == 1, problems
    named = problems[0]
    assert named.startswith("waitress 3.0.2 "), named
    assert "waitress-3.0.2.tar.gz" in named
    assert "no usable wheel" in named
    assert "PEP 517 build backend" in named
    # And it names the package RATHER THAN the whole resolution: the clean
    # dependency beside it is not implicated.
    assert "anyio" not in named


def test_a_fully_wheel_available_resolution_is_admitted() -> None:
    """THE ADMIT CASE. Every release offers a wheel, so nothing is refused."""

    lock = {
        "package": [
            _release("anyio", "4.14.2", _wheel("anyio", "4.14.2")),
            _release(
                "waitress",
                "3.0.2",
                _wheel("waitress", "3.0.2"),
                _sdist("waitress", "3.0.2"),
            ),
            _release(
                KERNEL,
                "0.1.0a99",
                "dotmac_kernel-0.1.0a99-py3-none-any.whl",
                "dotmac_kernel-0.1.0a99.tar.gz",
            ),
        ]
    }
    assert lock_wheel_problems(lock) == []


def test_a_platform_specific_wheel_is_a_wheel() -> None:
    """The admit case must not be narrower than Poetry's own reading.

    `_get_info_from_links` falls back to `platform_specific_wheels[0]` when
    there is no universal wheel, so a manylinux-only release is still read from
    a wheel and still runs no backend. A gate that refused it would refuse a
    correct resolution.
    """

    lock = {
        "package": [
            _release(
                "greenlet",
                "3.1.1",
                "greenlet-3.1.1-cp312-cp312-manylinux_2_24_x86_64.whl",
                "greenlet-3.1.1.tar.gz",
            )
        ]
    }
    assert lock_wheel_problems(lock) == []


def test_a_whl_poetry_cannot_parse_is_not_a_wheel_here_either() -> None:
    """THE NEAR-MISS, and it is the one a `.whl` suffix check would admit.

    `_get_info_from_links` sorts links by extension but then reads each wheel
    with `wheel_file_re` and `continue`s past any filename that does not match.
    A release offering only unparseable `.whl` files leaves every wheel slot
    empty and falls through to the sdist branch — so it builds, while looking
    from a distance exactly like a wheel-available release.
    """

    assert parseable_wheels(["thing-1.0.whl"]) == []
    assert parseable_wheels(["thing-1.0-py3-none-any.whl"]) == [
        "thing-1.0-py3-none-any.whl"
    ]

    lock = {"package": [_release("thing", "1.0", "thing-1.0.whl", "thing-1.0.tar.gz")]}
    problems = lock_wheel_problems(lock)
    assert len(problems) == 1, problems
    assert problems[0].startswith("thing 1.0 ")


def test_a_release_with_no_files_at_all_is_refused() -> None:
    """A lock entry with no published files is not an index release — it is a
    directory, a git clone or a URL, and every one of those resolves by running
    a build backend. Nothing here can say otherwise, so it refuses."""

    problems = lock_wheel_problems({"package": [_release("local-thing", "0.1")]})
    assert len(problems) == 1, problems
    assert "local-thing 0.1 offers no published files at all" in problems[0]


def test_the_sdists_presence_in_the_lock_is_not_its_availability_to_the_resolver() -> (
    None
):
    """The distinction this whole amendment turns on, stated as a test.

    CHECKED HERE: that a release carrying BOTH a wheel and an sdist is
    ADMITTED, and that the sdist's hash is untouched by the gate. The sdist is
    downloaded, hashed, recorded in the evidence and written into the lock —
    it is PRESENT. What it is not is AVAILABLE as a metadata source, because
    `_get_info_from_links` returns from a wheel branch whenever a parseable
    wheel exists and never reaches `_get_info_from_sdist`.

    NOT CHECKED HERE: that Poetry behaves that way. That is a property of
    Poetry 2.4.1, read from its source and recorded in `wheel_only_problems`'s
    docstring, and it is why the gate's predicate is "a wheel is offered"
    rather than "an sdist is absent".
    """

    both = _release(
        "waitress", "3.0.2", _wheel("waitress", "3.0.2"), _sdist("waitress", "3.0.2")
    )
    assert lock_wheel_problems({"package": [both]}) == []
    assert [item["file"] for item in both["files"]] == [
        "waitress-3.0.2-py3-none-any.whl",
        "waitress-3.0.2.tar.gz",
    ]

    # Remove the wheel and the same entry refuses. The sdist did not change;
    # what changed is whether anything else could answer for the metadata.
    sdist_only = _release("waitress", "3.0.2", _sdist("waitress", "3.0.2"))
    assert len(lock_wheel_problems({"package": [sdist_only]})) == 1


def test_the_predicate_is_the_same_one_the_bundle_uses() -> None:
    """`acquire` judges a mirror page's filenames with the very function a lock
    is judged with, so the private half and the public half cannot drift into
    two different definitions of "wheel-available"."""

    offer = ("dotmac-approvals", "0.1.0a5", ["dotmac_approvals-0.1.0a5.tar.gz"])
    assert len(wheel_only_problems([offer])) == 1
    with_wheel = (
        offer[0],
        offer[1],
        [*offer[2], "dotmac_approvals-0.1.0a5-py3-none-any.whl"],
    )
    assert wheel_only_problems([with_wheel]) == []


def test_this_repositorys_own_lock_is_already_wheel_only() -> None:
    """THE MEASUREMENT, not an assertion.

    The public-PyPI residual used to be "could a backend run", which nothing
    could establish. Under wheel-only it becomes "is every dependency
    wheel-available", which is a question about these files. This answers it
    for the real lock: if a dependency ever stops publishing a wheel, the
    workflow stops, and this test says so at review time rather than at
    dispatch time.
    """

    with (ROOT / "poetry.lock").open("rb") as handle:
        lock = tomllib.load(handle)
    assert len(lock["package"]) > 20, len(lock["package"])
    assert lock_wheel_problems(lock) == []


# ── the same gate, on the bundle: an sdist may be acquired, not resolved ────


def _fake_index(monkeypatch: pytest.MonkeyPatch, offered: dict[str, list[str]]) -> None:
    """Stand in for the private index. No network, no credential.

    `acquire` is driven for real — its link validation, its `artifact_belongs_
    to` matching, its page writing and its hashing all run — with only the
    transfer replaced.
    """

    def _fetch(url: str, target: Path, *, expected_sha256: str | None = None) -> str:
        """Honours the REAL contract: it RETURNS the digest it verified.

        It used to return `None`, which meant `acquire` recorded `None` as every
        artifact's digest and no test noticed — the fake was proving the call
        happened, not that the evidence was right.
        """

        target.parent.mkdir(parents=True, exist_ok=True)
        package = url.rstrip("/").rsplit("/", 1)[-1]
        if url.endswith("/"):
            rows = "\n".join(
                f'<a href="{name}">{name}</a><br>' for name in offered[package]
            )
            target.write_text(f"<html><body>{rows}</body></html>", encoding="utf-8")
        else:
            target.write_bytes(f"bytes of {target.name}".encode())
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise Refusal(f"{url} hashes to sha256:{digest}")
        return digest

    monkeypatch.setattr(kernel_lock, "fetch", _fetch)


def test_the_bundle_refuses_a_private_release_that_offers_only_an_sdist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE PLANT, on the half of the index this workflow writes itself.

    The mirror page `acquire` writes IS the resolver's whole view of a private
    package. A page with no wheel on it is a build, in a job with no credential
    but with public network access — so it is refused while the credential is
    still in hand and the failure can name the package.
    """

    _fake_index(monkeypatch, {"dotmac-approvals": ["dotmac_approvals-0.1.0a5.tar.gz"]})
    with pytest.raises(Refusal) as refusal:
        acquire({"dotmac-approvals": "0.1.0a5"}, tmp_path / "bundle")
    message = str(refusal.value)
    assert message.startswith("dotmac-approvals 0.1.0a5 ")
    assert "no usable wheel" in message
    assert "PEP 517 build backend" in message


def test_the_bundle_still_acquires_and_hashes_the_sdist_beside_the_wheel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """THE ADMIT CASE, and the property the plant above must not have broken.

    Wheel-only is about what the RESOLVER may use, not about what acquisition
    may hold. The sdist is still downloaded, still hashed into `digests.json`
    and still linked from the mirror page — which is what keeps both file
    hashes in the lock `verify` then checks. Its presence there is not its
    availability as a metadata source; the wheel beside it is what makes it
    unreachable.
    """

    _fake_index(
        monkeypatch,
        {
            KERNEL: [
                "dotmac_kernel-0.1.0a99-py3-none-any.whl",
                "dotmac_kernel-0.1.0a99.tar.gz",
            ]
        },
    )
    out = tmp_path / "bundle"
    digests = acquire({KERNEL: "0.1.0a99"}, out)

    assert set(digests) == kernel_artifact_names("0.1.0a99")
    assert (out / "files" / "dotmac_kernel-0.1.0a99.tar.gz").exists()

    page = (out / "simple" / KERNEL / "index.html").read_text()
    for name in sorted(kernel_artifact_names("0.1.0a99")):
        assert f"#sha256={digests[name]}" in page
        assert name in page

    recorded = json.loads((out / "digests.json").read_text())
    assert recorded == digests


# ── the manifest edit ───────────────────────────────────────────────────────


def test_the_edit_moves_exactly_the_pin_in_the_real_manifest() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    edited = replace_kernel_version(text, "0.1.0a999")
    manifest = tomllib.loads(edited)
    assert manifest["tool"]["poetry"]["dependencies"][KERNEL]["version"] == "0.1.0a999"
    assert manifest["tool"]["poetry"]["dependencies"][KERNEL]["extras"] == [
        "testing",
        "licensing",
    ], "the edit changed more than the version"
    assert manifest_problems(manifest, "0.1.0a999") == []


@pytest.mark.parametrize(
    "text",
    [
        'dotmac-kernel = { version = "1" }\ndotmac-kernel = { version = "2" }\n',
        "nothing here declares it\n",
    ],
)
def test_the_edit_refuses_anything_but_one_declaration(text: str) -> None:
    with pytest.raises(Refusal):
        replace_kernel_version(text, "0.1.0a999")


# ── defect 3: the credential scan can refuse ────────────────────────────────

CREDENTIAL = "gho_A/b+c=d e9"


def test_an_absent_credential_is_a_refusal_in_its_own_right() -> None:
    """THE defect. `grep -q -- "${TOKEN}"` with an unset secret searches for
    the empty pattern: it matches every file and fails for the wrong reason, or
    matches nothing and reports the evidence clean. Neither answer is about the
    credential."""

    with pytest.raises(Refusal):
        credential_encodings("")


@pytest.mark.parametrize(
    "render",
    [
        lambda credential: credential,
        lambda credential: urllib.parse.quote(credential, safe=""),
        lambda credential: urllib.parse.quote_plus(credential),
        lambda credential: base64.b64encode(credential.encode()).decode(),
        lambda credential: base64.b64encode(
            f"{INDEX_USERNAME}:{credential}".encode()
        ).decode(),
    ],
)
def test_each_covered_encoding_is_found(tmp_path: Path, render: Any) -> None:
    subject = tmp_path / "pyproject.toml"
    subject.write_text(f'[tool.poetry]\nname = "{render(CREDENTIAL)}"\n')
    assert credential_sightings([subject], CREDENTIAL)


def test_a_near_miss_is_not_reported(tmp_path: Path) -> None:
    """SENSITIVITY the other way. A scan that fires on anything resembling the
    credential would make every run fail and teach the lane to ignore it."""

    subject = tmp_path / "pyproject.toml"
    subject.write_text(f"{CREDENTIAL[:-1]}\n{CREDENTIAL[1:]}\nghp_unrelated\n")
    assert credential_sightings([subject], CREDENTIAL) == []


# ── defect 4: the pair leaves together, bound ───────────────────────────────

_LOCK_TOML = """\
[[package]]
name = "dotmac-kernel"
version = "0.1.0a99"
files = [{file = "dotmac_kernel-0.1.0a99-py3-none-any.whl", hash = "sha256:a"}]

[metadata]
lock-version = "2.1"
python-versions = ">=3.12,<3.14"
content-hash = "the-content-hash"
"""


def _generated(tmp_path: Path) -> Path:
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text('[tool.poetry]\nname = "x"\n')
    lock = tmp_path / "poetry.lock"
    lock.write_text(_LOCK_TOML)
    out = tmp_path / "evidence"
    sightings = build_evidence(
        out,
        manifest,
        lock,
        {"ref": "a" * 40, "kernel_version": "0.1.0a99", "workflow_run": "123"},
        CREDENTIAL,
    )
    assert sightings == []
    return out


def test_the_manifest_travels_with_the_lock(tmp_path: Path) -> None:
    """Defect 4. The lock's content-hash is derived from the manifest, so the
    lock alone describes a tree that does not exist."""

    out = _generated(tmp_path)
    names = {path.name for path in out.iterdir()}
    assert names == {"pyproject.toml", "poetry.lock", "coordinates.txt", "SHA256SUMS"}


def test_no_scanned_only_file_is_uploaded(tmp_path: Path) -> None:
    """AMENDMENT 4, and it is a property of the artifact rather than of a step.

    The resolver log was uploaded scrubbed of the credential's known encodings,
    and `credential_encodings`' own docstring conceded what it could not see: a
    credential split across lines, compressed or archived bytes, a hex
    rendering, non-UTF-8 bytes, base64 at a non-zero offset inside a larger
    blob. A file whose scan is known-incomplete does not become safe by being
    scanned. Nothing here is uploaded on the strength of a scan: the two files
    present are ones whose answer to a sighting is REFUSAL.
    """

    out = _generated(tmp_path)
    assert not list(out.glob("*.log"))
    assert "resolver" not in {path.stem for path in out.iterdir()}
    prose = (out / "coordinates.txt").read_text()
    assert "resolver log is deliberately NOT here" in prose


def test_the_pair_is_verifiable_from_the_artifact_alone(tmp_path: Path) -> None:
    out = _generated(tmp_path)
    sums = (out / "SHA256SUMS").read_text()
    for line in sums.splitlines():
        digest, name = line.split("  ", 1)
        if name in {"SHA256SUMS"}:
            continue
        assert sha256_hex((out / name).read_bytes()) == digest, name

    coordinates = (out / "coordinates.txt").read_text()
    digests = {
        name: sha256_hex((out / name).read_bytes())
        for name in ("pyproject.toml", "poetry.lock")
    }
    assert pair_binding(digests) in coordinates
    for name, digest in digests.items():
        assert digest in coordinates, name
    assert "the-content-hash" in coordinates
    assert "123" in coordinates, "the artifact does not name the run that made it"


def test_applying_one_half_of_the_pair_changes_the_binding(tmp_path: Path) -> None:
    """SENSITIVITY for the binding. Swapping either half must change it, or the
    value proves nothing about which two files belong together."""

    out = _generated(tmp_path)
    digests = {
        name: sha256_hex((out / name).read_bytes())
        for name in ("pyproject.toml", "poetry.lock")
    }
    baseline = pair_binding(digests)
    for name in digests:
        other = dict(digests)
        other[name] = sha256_hex(b"a different file")
        assert pair_binding(other) != baseline


def test_a_credential_in_the_pair_is_a_refusal_not_a_scrub(tmp_path: Path) -> None:
    """Nothing in the artifact is redacted any more. The manifest and the lock
    are SCANNED, and a sighting in either means something is wrong that
    redaction would hide."""

    manifest = tmp_path / "pyproject.toml"
    manifest.write_text(f'[tool.poetry]\nname = "{CREDENTIAL}"\n')
    lock = tmp_path / "poetry.lock"
    lock.write_text(_LOCK_TOML)
    sightings = build_evidence(
        tmp_path / "evidence", manifest, lock, {"ref": "a" * 40}, CREDENTIAL
    )
    assert any("pyproject.toml" in sighting for sighting in sightings), sightings


def test_the_evidence_scan_finds_the_bundle_readers_basic_auth(tmp_path: Path) -> None:
    """The scan's identity is the one the download authenticates as."""

    encoded = base64.b64encode(f"cp-bundle-reader:{CREDENTIAL}".encode()).decode()
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text(f'[tool.poetry]\nname = "{encoded}"\n')
    lock = tmp_path / "poetry.lock"
    lock.write_text(_LOCK_TOML)
    sightings = build_evidence(
        tmp_path / "evidence", manifest, lock, {"ref": "a" * 40}, CREDENTIAL
    )
    assert any("pyproject.toml" in sighting for sighting in sightings), sightings


def test_sha256sums_is_the_format_sha256sum_c_reads() -> None:
    body = sha256sums({"b.txt": "beef", "a.txt": "cafe"})
    assert body == "cafe  a.txt\nbeef  b.txt\n"


# ── the workflow's own shape ────────────────────────────────────────────────


def _jobs() -> dict[str, list[str]]:
    """job name -> its step blocks, in order. A hand-rolled parser, so
    `test_the_workflow_parser_found_the_jobs` keeps it honest."""

    lines = WORKFLOW.read_text().splitlines()
    start = lines.index("jobs:")
    jobs: dict[str, list[list[str]]] = {}
    current: str | None = None
    in_steps = False
    for line in lines[start + 1 :]:
        header = re.match(r"^  ([A-Za-z][\w-]*):\s*$", line)
        if header:
            current = header.group(1)
            jobs[current] = []
            in_steps = False
            continue
        if current is None:
            continue
        if line == "    steps:":
            in_steps = True
            continue
        if not in_steps:
            continue
        if line.startswith("      - "):
            jobs[current].append([line])
        elif jobs[current]:
            jobs[current][-1].append(line)
    return {
        name: ["\n".join(block) for block in blocks] for name, blocks in jobs.items()
    }


def _needs(job: str) -> set[str]:
    """The transitive `needs:` closure of a job."""

    text = WORKFLOW.read_text()
    direct: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        header = re.match(r"^  ([A-Za-z][\w-]*):\s*$", line)
        if header:
            current = header.group(1)
        elif current and line.startswith("    needs: "):
            direct[current] = line.split("needs: ", 1)[1].strip()
    closure: set[str] = set()
    frontier = [job]
    while frontier:
        name = frontier.pop()
        parent = direct.get(name)
        if parent and parent not in closure:
            closure.add(parent)
            frontier.append(parent)
    return closure


def _steps() -> list[str]:
    return [step for steps in _jobs().values() for step in steps]


def _commands(step: str) -> str:
    """A step with its comment lines removed.

    Every check below is about what the runner EXECUTES. Matching prose would
    make a comment mentioning `poetry lock` indistinguishable from running it,
    and a guard that cannot tell those apart is a guard about wording.
    """

    return "\n".join(
        line for line in step.splitlines() if not line.strip().startswith("#")
    )


def _run_scripts() -> list[str]:
    """Every `run:` block body, dedented — what bash actually receives."""

    lines = WORKFLOW.read_text().splitlines()
    bodies: list[list[str]] = []
    inside: int | None = None
    for line in lines:
        match = re.match(r"^(\s*)-?\s*run: \|", line)
        if match:
            inside = len(match.group(1)) + 2
            bodies.append([])
            continue
        if inside is None:
            continue
        if line.strip() and not line.startswith(" " * inside):
            inside = None
            continue
        bodies.append(bodies.pop() + [line])
    return ["\n".join(body) for body in bodies]


def test_the_workflow_parser_found_the_jobs() -> None:
    """SENSITIVITY for the parser itself: one that returned nothing would make
    every assertion below pass over an empty set."""

    jobs = _jobs()
    assert set(jobs) == {"acquire", "resolve", "attest"}, sorted(jobs)
    for name, steps in jobs.items():
        assert len(steps) >= 4, (name, len(steps))
    assert _needs("attest") == {"resolve", "acquire"}
    assert _needs("acquire") == set()


# ── AMENDMENT 7: the credential and the resolver never share a job ──────────


def test_the_job_that_runs_poetry_references_no_secret() -> None:
    """THE structural repair. Poetry can execute an sdist build backend during
    resolution (GHSA-73h3-mf4w-8647), and while that ran in the credential's
    job the credential was in that code's reach — environment, `.netrc`,
    process tree. No manifest guard closes it, because the executing code is a
    published package's."""

    jobs = _jobs()
    resolver = [
        name
        for name, steps in jobs.items()
        if any("poetry lock" in _commands(step) for step in steps)
    ]
    assert resolver == ["resolve"], resolver
    for step in jobs["resolve"]:
        assert "secrets." not in step, step
    assert "FORGEJO_BUNDLE_READ_TOKEN" not in "\n".join(jobs["resolve"])


def test_the_resolver_job_asserts_its_own_emptiness_before_resolving() -> None:
    """A comment is not a property. The job checks that no credential-shaped
    variable and no `.netrc` is present, and it does so before Poetry starts."""

    steps = _jobs()["resolve"]
    assertion = next(
        index for index, step in enumerate(steps) if "no credential is present" in step
    )
    resolution = next(
        index for index, step in enumerate(steps) if "poetry lock" in _commands(step)
    )
    assert assertion < resolution, (assertion, resolution)
    body = steps[assertion]
    assert "POETRY_HTTP_BASIC" in body and ".netrc" in body


def test_the_acquiring_job_runs_no_poetry_and_no_package_code() -> None:
    jobs = _jobs()
    for name in ("acquire", "attest"):
        commands = "\n".join(_commands(step) for step in jobs[name])
        assert "setup-poetry" not in commands, name
        assert not re.search(r"(^|\s)poetry\s", commands), name
        assert "pip install" not in commands, name


def test_there_is_no_authenticated_online_fallback() -> None:
    """The load-bearing clause. A fallback that reaches the index with the
    credential re-creates the exposure the split exists to remove, so there is
    none: the resolver has no credential, the private source points at a local
    bundle, and a package missing from that bundle fails the resolution."""

    commands = "\n".join(_commands(step) for step in _jobs()["resolve"])
    assert "mirror-manifest" in commands
    # No netrc is WRITTEN here — the only mentions are the assertions that one
    # is absent. `machine ... login ... password` is how the acquiring job
    # writes one, and it appears nowhere in this job.
    assert "machine %s login %s password %s" not in commands


# ── AMENDMENT 8: the gate's POSITION is the mechanism ───────────────────────


def _wheel_only_gate_problems(steps: list[str]) -> list[str]:
    """Judge a resolver job's steps for where its wheel-only gate sits.

    Written over an arbitrary step list rather than over the file, so the tests
    below can plant the gate's REMOVAL and its DEMOTION and watch this fire. A
    check that only ever reads the real workflow proves nothing about itself.

    Position is the whole mechanism here. A wheel-only check after `poetry
    lock` reports a build backend that has already executed; only one before it
    prevents anything. Both are wanted — the second answers for the artifact
    that leaves — but the first is the one that is load-bearing.
    """

    commands = [_commands(step) for step in steps]
    gates = [i for i, c in enumerate(commands) if "kernel_lock.py wheel-only" in c]
    resolutions = [
        i for i, c in enumerate(commands) if re.search(r"^\s*poetry lock\b", c, re.M)
    ]
    problems: list[str] = []
    if not gates:
        problems.append("no step runs the wheel-only gate at all")
    if not resolutions:
        problems.append("no step runs `poetry lock`")
    if not gates or not resolutions:
        return problems
    if not any(gate < min(resolutions) for gate in gates):
        problems.append(
            "every wheel-only check runs AFTER `poetry lock`, so none of them "
            "prevents a build backend running — they only report one that did"
        )
    if not any(gate > max(resolutions) for gate in gates):
        problems.append(
            "nothing re-checks the lock that leaves, so the artifact cannot "
            "say on its own that no entry in it needs a build"
        )
    return problems


def test_the_wheel_only_gate_runs_before_poetry_lock() -> None:
    """The real workflow, judged."""

    assert _wheel_only_gate_problems(_jobs()["resolve"]) == []


def test_removing_the_wheel_only_gate_entirely_is_named() -> None:
    """SENSITIVITY 1 — plant the mechanism's removal."""

    steps = [
        step
        for step in _jobs()["resolve"]
        if "kernel_lock.py wheel-only" not in _commands(step)
    ]
    assert len(steps) == len(_jobs()["resolve"]) - 2, "the plant removed nothing"
    assert _wheel_only_gate_problems(steps) == [
        "no step runs the wheel-only gate at all"
    ]


def test_demoting_the_gate_to_an_after_the_fact_report_is_named() -> None:
    """SENSITIVITY 2 — the subtler plant, and the one a presence check misses.

    Keep the wheel-only step; move it after `poetry lock`. Every assertion of
    the form "the workflow mentions wheel-only" still passes, and the build
    backend has already run by the time it speaks.
    """

    steps = _jobs()["resolve"]
    pre = next(
        i
        for i, step in enumerate(steps)
        if "kernel_lock.py wheel-only" in _commands(step)
    )
    demoted = steps[:pre] + steps[pre + 1 :]
    problems = _wheel_only_gate_problems(demoted)
    assert problems == [
        "every wheel-only check runs AFTER `poetry lock`, so none of them "
        "prevents a build backend running — they only report one that did"
    ], problems


def test_dropping_the_closing_check_on_the_lock_that_leaves_is_named() -> None:
    """SENSITIVITY 3 — the other end."""

    steps = _jobs()["resolve"]
    last = max(
        i
        for i, step in enumerate(steps)
        if "kernel_lock.py wheel-only" in _commands(step)
    )
    problems = _wheel_only_gate_problems(steps[:last] + steps[last + 1 :])
    assert problems == [
        "nothing re-checks the lock that leaves, so the artifact cannot "
        "say on its own that no entry in it needs a build"
    ], problems


def test_no_poetry_binary_setting_is_relied_on_for_this() -> None:
    """`installer.no-binary` and `installer.only-binary` do NOT do this.

    They are read in exactly one place in the pinned Poetry (2.4.1) —
    `poetry/installation/chooser.py`, the INSTALLER's link chooser — and
    `poetry lock` never constructs one. A workflow that set either of them and
    called itself wheel-only would be configured, not checked. Nothing here
    sets one, and this says so rather than leaving the absence to chance.
    """

    executed = "\n".join(_commands(step) for step in _steps())
    for setting in ("no-binary", "only-binary", "no_binary", "only_binary"):
        assert setting not in executed, setting


# ── AMENDMENT 3: no checkout persists the workflow token ───────────────────


def test_every_checkout_refuses_to_persist_the_token() -> None:
    """`actions/checkout` writes the workflow token into `.git/config` by
    default. On the UNTRUSTED checkout at `work/` that token sits inside a tree
    a resolution may reach, and a git-sourced dependency would use it. It is off
    on the trusted checkout too: nothing here pushes."""

    checkouts = [step for step in _steps() if "actions/checkout@" in step]
    assert len(checkouts) == 5, len(checkouts)
    for step in checkouts:
        assert "persist-credentials: false" in step, step


def test_the_trusted_checkout_comes_first_and_owns_the_workspace_root() -> None:
    """Defect 1. Local actions and scripts resolve from `$GITHUB_WORKSPACE`, so
    whatever is checked out at the root is the code that runs. It must be the
    commit that defines this workflow, never the ref under resolution."""

    for name, steps in _jobs().items():
        checkouts = [step for step in steps if "actions/checkout@" in step]
        assert checkouts, name
        assert "ref: ${{ github.sha }}" in checkouts[0], name
        assert "path:" not in checkouts[0], f"{name}: the trusted checkout owns /"
        for step in checkouts[1:]:
            assert "ref: ${{ inputs.ref }}" in step and "path: work" in step, name


def test_no_local_action_runs_before_the_trusted_checkout() -> None:
    """A `uses: ./...` before the root is populated, or after the untrusted ref
    has been checked out over it, is the original defect returning."""

    steps = _jobs()["resolve"]
    trusted = next(
        index
        for index, step in enumerate(steps)
        if "actions/checkout@" in step and "github.sha" in step
    )
    untrusted = next(
        index
        for index, step in enumerate(steps)
        if "actions/checkout@" in step and "inputs.ref" in step
    )
    local = [index for index, step in enumerate(steps) if "uses: ./" in step]
    assert local, "the pinned Poetry bootstrap is a local action; it should be here"
    assert all(index > trusted for index in local)
    assert untrusted > trusted, "the untrusted checkout preceded the trusted one"


def test_no_job_holds_the_credential_before_the_tree_is_judged() -> None:
    """The other half of defect 1, now a property of jobs as well as of steps.

    Trusted tooling is necessary and not sufficient: Poetry keys HTTP
    credentials by source NAME, and the ref owns the URL that name points at.
    Nothing may hold the credential until `manifest-guard` has ruled on the
    tree — within a job by step order, across jobs by `needs:`.
    """

    jobs = _jobs()
    guarded = {
        name
        for name, steps in jobs.items()
        if any("manifest-guard" in _commands(step) for step in steps)
    }
    assert guarded, "no job judges the tree at all"
    holders = {
        name
        for name, steps in jobs.items()
        if any("secrets.FORGEJO_BUNDLE_READ_TOKEN" in step for step in steps)
    }
    assert holders, "no job holds the credential; this workflow cannot resolve"
    for name in holders:
        steps = jobs[name]
        if name in guarded:
            guard = max(
                index
                for index, step in enumerate(steps)
                if "manifest-guard" in _commands(step)
            )
            held = [
                index
                for index, step in enumerate(steps)
                if "secrets.FORGEJO_BUNDLE_READ_TOKEN" in step
            ]
            assert all(index > guard for index in held), (name, guard, held)
        else:
            assert _needs(name) & guarded, name


def test_the_ref_under_resolution_is_only_ever_read_from_work() -> None:
    """Anything the untrusted tree supplies is addressed through `work/`, and
    the scripts that judge it are addressed WITHOUT it."""

    scripts = "\n".join(_run_scripts())
    assert "python scripts/kernel_lock.py" in scripts
    assert "python work/scripts/kernel_lock.py" not in scripts
    for addressed in ("work/pyproject.toml", "work/poetry.lock"):
        assert addressed in scripts


def _interpolated_inputs(bodies: list[str]) -> list[str]:
    return [
        line
        for body in bodies
        for line in body.splitlines()
        if "${{" in line and "inputs." in line
    ]


def test_no_workflow_input_is_interpolated_into_a_shell_script() -> None:
    """Defect 3's third part. Both inputs are regex-validated in the first job,
    so a direct interpolation was not exploitable — but a sink whose safety
    rests on a check somewhere else is one deleted check away from being a
    sink. They cross as `env:` instead."""

    offenders = _interpolated_inputs(_run_scripts())
    assert offenders == [], offenders


def test_the_interpolation_check_would_catch_one() -> None:
    """SENSITIVITY. The assertion above passes over a clean file, which proves
    nothing about the assertion, and `_run_scripts` is a hand-rolled parser."""

    planted = 'echo "ref ${{ inputs.ref }}"\necho safe\n'
    assert _interpolated_inputs([planted]) == ['echo "ref ${{ inputs.ref }}"']
    assert _interpolated_inputs(["echo safe\n"]) == []


def test_the_run_block_parser_actually_found_the_scripts() -> None:
    """SENSITIVITY for the parser itself: a parser that returns nothing makes
    every check above pass."""

    bodies = _run_scripts()
    assert len(bodies) >= 10, len(bodies)
    assert any("poetry lock" in body for body in bodies)


def test_no_curl_in_the_workflow_follows_a_redirect() -> None:
    """The redirect policy again, at the other end. `curl_argv` owns the
    transfers that carry the credential; these are the loopback probes, and a
    `-L` here would be a second policy nobody declared."""

    for body in _run_scripts():
        for line in body.splitlines():
            if "curl" not in line:
                continue
            assert " -L" not in line and "--location" not in line, line


def test_no_resolver_log_is_collected_anywhere() -> None:
    """AMENDMENT 4, as a workflow property. The `tee /tmp/resolver.log` and the
    `--resolver-log` argument are both gone; nothing reinstates them quietly."""

    text = WORKFLOW.read_text()
    assert "resolver.log" not in text
    assert "--resolver-log" not in text


def test_the_credential_is_wired_the_way_the_precedent_wires_it() -> None:
    """The identity and the secret are unchanged; the TRANSPORT is not.

    Poetry no longer receives the credential at all — that is the point of the
    split — so `POETRY_HTTP_BASIC_FORGEJO_*` appears exactly once, in the
    resolver job's assertion that it is ABSENT. `cp-bundle-reader` now authenticates
    curl in the acquisition job instead.
    """

    text = WORKFLOW.read_text()
    assert '"cp-bundle-reader"' in text
    assert '"ci-reader"' not in text
    assert kernel_lock.BUNDLE_READER_USERNAME == "cp-bundle-reader"
    assert "secrets.FORGEJO_BUNDLE_READ_TOKEN" in text
    assert "POETRY_HTTP_BASIC_FORGEJO_USERNAME:" not in text
    assert "POETRY_HTTP_BASIC_FORGEJO_PASSWORD:" not in text
    # No run-time secret fetch: this workflow consumes the environment secret
    # that already exists, and creates nothing.
    assert "bao read" not in text
    assert "vault read" not in text


def test_the_workflow_never_commits_or_opens_a_pull_request() -> None:
    text = WORKFLOW.read_text()
    assert "permissions:\n  contents: read\n" in text
    for forbidden in ("git commit", "git push", "gh pr", "peter-evans"):
        assert forbidden not in text, forbidden


def test_the_index_url_has_exactly_one_owner() -> None:
    """It moved. The download used to be a `curl` in a `run:` block, which
    meant the URL was declared twice and could drift; it is now
    `kernel_lock.INDEX_URL` and the workflow does not name it at all."""

    assert INDEX_URL not in WORKFLOW.read_text()
    assert INDEX_URL.startswith(ARTIFACT_ORIGIN + "/")


def test_every_action_is_pinned_by_commit() -> None:
    for step in _steps():
        for line in step.splitlines():
            match = re.search(r"uses: (?!\./)(\S+)", line)
            if match:
                assert re.search(r"@[0-9a-f]{40}$", match.group(1)), line


def test_it_is_dispatch_only() -> None:
    text = WORKFLOW.read_text()
    assert "workflow_dispatch:" in text
    for trigger in ("\n  push:", "\n  pull_request:", "\n  schedule:"):
        assert trigger not in text, trigger


# ── one declaration, or none of this is safe ────────────────────────────────


def _toml(body: str) -> dict[str, Any]:
    return tomllib.loads(body)


_MAIN = (
    "[tool.poetry.dependencies]\n"
    f'{CONTROL} = {{ version = "0.1.0a6", source = "forgejo" }}\n'
)


def test_a_duplicate_main_and_group_declaration_is_refused() -> None:
    """The defect this enumeration exists for.

    With only the FIRST declaration read, the version check passed on the main
    pin while the textual rewrite moved that same pin and left the group's at
    the old version — a tree declaring two versions of one package, resolved
    against without complaint.
    """

    text = _MAIN + f'\n[tool.poetry.group.dev.dependencies]\n{CONTROL} = ">=0.1.0a6"\n'
    where = [place for place, _ in dependency_declarations(_toml(text), CONTROL)]
    assert where == [
        "tool.poetry.dependencies.dotmac-deployment-control",
        "tool.poetry.group.dev.dependencies.dotmac-deployment-control",
    ], where

    problems = declared_version_problems(_toml(text), CONTROL, "0.1.0a6")
    assert len(problems) == 1 and "declared 2 times" in problems[0], problems
    assert "tool.poetry.group.dev.dependencies" in problems[0], problems

    with pytest.raises(Refusal, match="declared 2 times"):
        replace_dependency_version(text, CONTROL_DELTA)


def test_a_legacy_dev_dependencies_declaration_is_refused() -> None:
    """`tool.poetry.dev-dependencies` is the pre-groups spelling and is still a
    real declaration; a surface this file lists in TRAVERSED_DEPENDENCY_TABLES
    may not be invisible to the thing that rewrites pins."""

    text = _MAIN + f'\n[tool.poetry.dev-dependencies]\n{CONTROL} = ">=0.1.0a6"\n'
    problems = declared_version_problems(_toml(text), CONTROL, "0.1.0a6")
    assert len(problems) == 1, problems
    assert "tool.poetry.dev-dependencies" in problems[0], problems
    with pytest.raises(Refusal, match="declared 2 times"):
        replace_dependency_version(text, CONTROL_DELTA)


def test_a_pep_621_project_declaration_is_refused() -> None:
    """PEP 621 `project.dependencies` is a LIST of requirement strings, so a
    reader that only walks Poetry's mapping tables cannot see it at all."""

    text = f'[project]\ndependencies = ["{CONTROL}>=0.1.0a6"]\n\n' + _MAIN
    where = [place for place, _ in dependency_declarations(_toml(text), CONTROL)]
    assert "project.dependencies[0]" in where, where
    problems = declared_version_problems(_toml(text), CONTROL, "0.1.0a6")
    assert len(problems) == 1 and "project.dependencies[0]" in problems[0], problems
    with pytest.raises(Refusal, match="declared 2 times"):
        replace_dependency_version(text, CONTROL_DELTA)


def test_an_underscore_spelling_is_the_same_declaration() -> None:
    """`dotmac_deployment_control` and `dotmac-deployment-control` are one
    project. A rewrite that missed the other spelling would be the duplicate
    defect wearing different punctuation."""

    text = (
        _MAIN
        + "\n[tool.poetry.group.dev.dependencies]\n"
        + 'dotmac_deployment_control = ">=0.1.0a6"\n'
    )
    problems = declared_version_problems(_toml(text), CONTROL, "0.1.0a6")
    assert len(problems) == 1 and "declared 2 times" in problems[0], problems


def test_one_declaration_is_rewritten_and_the_result_is_reparsed() -> None:
    """POSITIVE CONTROL for every refusal above, plus the reparse.

    A textual edit that produced something only a regex believed in would
    otherwise reach the resolver, so the edited bytes are parsed again and the
    single declaration must read as the NEW version.
    """

    edited = replace_dependency_version(_MAIN, CONTROL_DELTA)
    declarations = dependency_declarations(_toml(edited), CONTROL)
    assert len(declarations) == 1, declarations
    assert declarations[0][1]["version"] == "0.1.0a13", declarations
    assert declarations[0][1]["source"] == INDEX_SOURCE_NAME, declarations
    assert declared_version_problems(_toml(edited), CONTROL, "0.1.0a13") == []


@pytest.mark.parametrize(
    ("name", "before", "after"),
    (
        (" ", "", ""),
        ("", " ", ""),
        ("", "", "\t"),
        (CONTROL, " ", "0.1.0a13"),
        (CONTROL, "0.1.0a6", "  "),
    ),
)
def test_whitespace_only_inputs_are_refused_rather_than_read_as_absent(
    name: str, before: str, after: str
) -> None:
    """Stripping a whitespace-only input to nothing would silently downgrade a
    declared movement to a kernel-only run: the dispatch would look honoured
    and would not have been. EMPTY is the only "not supplied"."""

    with pytest.raises(Refusal, match="whitespace-only"):
        parse_dependency_delta(name, before, after)


def test_three_empty_strings_are_still_kernel_only() -> None:
    """Non-vacuity for the test above: the refusal must be about whitespace,
    not about supplying nothing."""

    assert parse_dependency_delta("", "", "") is None


# ── the real workflow, structurally ─────────────────────────────────────────


def test_the_workflow_declares_all_three_inputs_with_empty_defaults() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    for name in ("dependency", "dependency_from", "dependency_to"):
        assert f"\n      {name}:\n" in text, name
    # Each input's block must carry `required: false` and an EMPTY default --
    # a non-empty default would make every kernel-only dispatch declare a
    # movement nobody asked for.
    block = text.split("\n      dependency:\n", 1)[1].split("\njobs:", 1)[0]
    assert block.count('default: ""') == 3, block
    assert block.count("required: false") == 3, block


def test_the_declared_inputs_are_judged_before_the_credential() -> None:
    """A dispatch mistake must cost nothing and touch no secret."""

    text = WORKFLOW.read_text(encoding="utf-8")
    judged = text.index("kernel_lock.py delta")
    credential = text.index("FORGEJO_BUNDLE_READ_TOKEN }}")
    assert judged < credential, (judged, credential)


def test_the_delta_reaches_drift_verify_and_the_rewrite() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert text.count("kernel_lock.py set-dependency-version") >= 1, text.count(
        "kernel_lock.py set-dependency-version"
    )
    assert text.count("kernel_lock.py declared") >= 2, "before and after the rewrite"
    for command in ("drift", "verify"):
        segment = text.split(f"kernel_lock.py {command}", 1)[1][:400]
        assert "--dependency " in segment, command
        assert "--dependency-from " in segment, command
        assert "--dependency-to " in segment, command


def test_the_extra_coordinates_are_inside_the_delta_guard() -> None:
    """A kernel-only artifact must carry exactly the six coordinates it always
    did, so the three delta lines may only be appended under the guard."""

    text = WORKFLOW.read_text(encoding="utf-8")
    args = text.split("COORDINATE_ARGS=(", 1)[1].split('"${COORDINATE_ARGS[@]}"', 1)[0]
    unconditional, _, guarded = args.partition("if [ -n ")
    assert unconditional.count("--coordinate") == 6, unconditional
    for key in ("dependency=", "dependency_from=", "dependency_to="):
        assert key in guarded, key
        assert key not in unconditional, key


def test_no_declared_dependency_input_is_interpolated_into_a_shell_script() -> None:
    """The repository forbids a GitHub expression anywhere in a `run:` body.
    Every new value must cross through step-level `env:`."""

    text = WORKFLOW.read_text(encoding="utf-8")
    # Only the display-only `run-name` block is excluded; every other line,
    # in any shell step, is still held to the rule.
    before, rest = text.split("\nrun-name: >-\n", 1)
    shown, after = rest.split("\n\non:\n", 1)
    assert all(line.startswith("  ") for line in shown.splitlines()), shown
    text = before + "\n\non:\n" + after
    for name in ("inputs.dependency", "inputs.dependency_from", "inputs.dependency_to"):
        for line in text.splitlines():
            if name in line:
                assert line.strip().startswith(("DEPENDENCY", "#")), line


# ── the binding, and the four ways it could have been fooled ────────────────
#
# Every case builds its wheel in its OWN directory. An earlier version of this
# suite reused one filename across cases, so a later wheel overwrote an earlier
# one and four plants refused for the WRONG reason while reading as green — the
# exact failure this file exists to prevent, reproduced inside it.


_GOOD_DEPS = {"dotmac-kernel": ">=0.1.0a100", "sqlalchemy": ">=2.0,<3.0"}
_A13 = "0.1.0a13"


def _control_wheel(
    directory: Path,
    *,
    filename: str | None = None,
    dist_info: str | None = None,
    name: str = CONTROL,
    version: str = _A13,
    requires: tuple[str, ...] = (
        "dotmac-kernel (>=0.1.0a100)",
        "sqlalchemy (>=2.0,<3.0)",
    ),
    body: str = "prose after the blank line\n",
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    wheel = directory / (
        filename or f"dotmac_deployment_control-{_A13}-py3-none-any.whl"
    )
    member = (dist_info or f"dotmac_deployment_control-{_A13}.dist-info") + "/METADATA"
    text = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        + "".join(f"Requires-Dist: {r}\n" for r in requires)
        + "\n"
        + body
    )
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(member, text)
    return wheel


def _entry(
    wheel: Path, dependencies: Any, *, lock_hash: str | None = None
) -> dict[str, Any]:
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    return {
        "name": CONTROL,
        "version": _A13,
        "source": dict(_INDEX_SOURCE),
        "files": [{"file": wheel.name, "hash": lock_hash or f"sha256:{digest}"}],
        "dependencies": dependencies,
    }


def _bind(wheel: Path, entry: dict[str, Any], digests: dict[str, str] | None = None):
    if digests is None:
        digests = {wheel.name: hashlib.sha256(wheel.read_bytes()).hexdigest()}
    return metadata_binding_problems(entry, wheel, digests)


def test_the_binding_admits_a_wheel_whose_metadata_matches(tmp_path: Path) -> None:
    """POSITIVE CONTROL. Without it every plant below would pass against a
    binding that refused everything."""

    wheel = _control_wheel(tmp_path / "ok")
    assert _bind(wheel, _entry(wheel, dict(_GOOD_DEPS))) == []


def test_a_version_only_constraint_table_is_still_modelled(tmp_path: Path) -> None:
    """Second positive control: the unmodelled-key refusal must not be so broad
    that the ordinary `{version = ...}` table trips it."""

    wheel = _control_wheel(tmp_path / "table")
    entry = _entry(
        wheel,
        {"dotmac-kernel": {"version": ">=0.1.0a100"}, "sqlalchemy": ">=2.0,<3.0"},
    )
    assert _bind(wheel, entry) == []


def test_bytes_changed_after_acquisition_are_refused(tmp_path: Path) -> None:
    """The bytes are REHASHED immediately before being read. `digests.json` is a
    claim about what was downloaded, not about the file about to be opened."""

    wheel = _control_wheel(tmp_path / "tamper")
    entry = _entry(wheel, dict(_GOOD_DEPS))
    stale = {wheel.name: hashlib.sha256(wheel.read_bytes()).hexdigest()}
    wheel.write_bytes(wheel.read_bytes() + b"\x00appended")
    problems = _bind(wheel, entry, stale)
    assert len(problems) == 1, problems
    assert "changed after they were acquired" in problems[0], problems


def test_metadata_is_not_read_out_of_bytes_the_lock_does_not_claim(
    tmp_path: Path,
) -> None:
    wheel = _control_wheel(tmp_path / "lockhash")
    entry = _entry(wheel, dict(_GOOD_DEPS), lock_hash="sha256:" + "0" * 64)
    problems = _bind(wheel, entry)
    assert len(problems) == 1, problems
    assert "the lock does not claim" in problems[0], problems


def test_a_wheel_filename_naming_another_version_is_refused(tmp_path: Path) -> None:
    wheel = _control_wheel(
        tmp_path / "fname",
        filename="dotmac_deployment_control-0.1.0a6-py3-none-any.whl",
    )
    problems = _bind(wheel, _entry(wheel, dict(_GOOD_DEPS)))
    assert len(problems) == 1 and "0.1.0a6" in problems[0], problems


def test_a_dist_info_directory_naming_another_version_is_refused(
    tmp_path: Path,
) -> None:
    """Filename and dist-info disagreeing is an archive asserting two
    identities, not a naming inconsistency to tidy up."""

    wheel = _control_wheel(
        tmp_path / "distinfo",
        dist_info="dotmac_deployment_control-0.1.0a6.dist-info",
    )
    with pytest.raises(Refusal, match="names two identities"):
        _bind(wheel, _entry(wheel, dict(_GOOD_DEPS)))


def test_metadata_name_and_version_must_agree_with_the_filename(
    tmp_path: Path,
) -> None:
    wrong_name = _control_wheel(tmp_path / "mname", name="something-else")
    with pytest.raises(Refusal, match="METADATA declares Name"):
        _bind(wrong_name, _entry(wrong_name, dict(_GOOD_DEPS)))
    wrong_version = _control_wheel(tmp_path / "mver", version="0.1.0a6")
    with pytest.raises(Refusal, match="METADATA declares Version"):
        _bind(wrong_version, _entry(wrong_version, dict(_GOOD_DEPS)))


@pytest.mark.parametrize(
    ("dependencies", "expected"),
    (
        (
            {
                "dotmac-kernel": ">=0.1.0a100",
                "dotmac_kernel": ">=0.1.0a100",
                "sqlalchemy": ">=2.0,<3.0",
            },
            "another spelling of the same project",
        ),
        (
            {
                "dotmac-kernel": {
                    "version": ">=0.1.0a100",
                    "markers": "sys_platform=='linux'",
                },
                "sqlalchemy": ">=2.0,<3.0",
            },
            "carries markers",
        ),
        (
            {
                "dotmac-kernel": {"version": ">=0.1.0a100", "optional": True},
                "sqlalchemy": ">=2.0,<3.0",
            },
            "carries optional",
        ),
        (
            {
                "dotmac-kernel": {"version": ">=0.1.0a100", "extras": ["testing"]},
                "sqlalchemy": ">=2.0,<3.0",
            },
            "carries extras",
        ),
        (
            {
                "dotmac-kernel": [{"version": ">=0.1.0a100"}],
                "sqlalchemy": ">=2.0,<3.0",
            },
            "is a LIST",
        ),
    ),
)
def test_an_unmodelled_lock_constraint_is_refused(
    tmp_path: Path, dependencies: Any, expected: str
) -> None:
    """A duplicate spelling would let one entry overwrite another, making the
    comparison an accident of table ordering. A `markers`, `optional`, `extras`
    or list constraint means something this gate does not model, and comparing
    only its version would ignore the real condition."""

    wheel = _control_wheel(tmp_path / "deps")
    with pytest.raises(Refusal, match=expected):
        _bind(wheel, _entry(wheel, dependencies))


def test_an_oversized_metadata_member_is_refused_before_decompression(
    tmp_path: Path,
) -> None:
    directory = tmp_path / "big"
    directory.mkdir()
    wheel = directory / f"dotmac_deployment_control-{_A13}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            f"dotmac_deployment_control-{_A13}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: {CONTROL}\nVersion: {_A13}\n"
            + "A" * (3 << 20),
        )
    with pytest.raises(Refusal, match="refusing to decompress"):
        _bind(wheel, _entry(wheel, dict(_GOOD_DEPS)))


def test_a_highly_compressed_metadata_member_is_refused(tmp_path: Path) -> None:
    """Bounded by RATIO as well as size: a member that stays under the byte
    limit while compressing absurdly is still an archive built to be expensive
    to read."""

    directory = tmp_path / "ratio"
    directory.mkdir()
    wheel = directory / f"dotmac_deployment_control-{_A13}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        archive.writestr(
            f"dotmac_deployment_control-{_A13}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: {CONTROL}\nVersion: {_A13}\n\n"
            + "A" * 900_000,
        )
    member = zipfile.ZipFile(wheel).infolist()[0]
    assert (
        member.file_size / member.compress_size > METADATA_MAX_COMPRESSION_RATIO
    ), "the fixture must actually exceed the ratio it is testing"
    with pytest.raises(Refusal, match="refusing to decompress"):
        _bind(wheel, _entry(wheel, dict(_GOOD_DEPS)))


@pytest.mark.parametrize(
    ("requirement", "expected"),
    (
        ('pytest (>=8) ; extra == "testing"', "conditional requirement"),
        ("dotmac-kernel[extra] (>=0.1.0a100)", "extras requirement"),
    ),
)
def test_a_requirement_this_gate_cannot_model_is_refused(
    requirement: str, expected: str
) -> None:
    with pytest.raises(Refusal, match=expected):
        metadata_dependencies(("dotmac-kernel (>=0.1.0a100)", requirement))


def test_a_wheel_declaring_one_project_twice_is_refused() -> None:
    with pytest.raises(Refusal, match="twice in `Requires-Dist`"):
        metadata_dependencies(
            ("dotmac-kernel (>=0.1.0a100)", "dotmac_kernel (>=0.1.0a100)")
        )


# ── malformed Core Metadata used to PASS ────────────────────────────────────
#
# The permissive read lowercased keys, kept the first value, stopped at the
# first blank line and IGNORED any line it did not understand. So a file with
# no `Metadata-Version`, a second `Name`, or a line with no colon read as
# acceptable, and requirements were compared that had been extracted from
# something never actually parsed.


_HEADERS = f"Metadata-Version: 2.1\nName: {CONTROL}\nVersion: 0.1.0a13\n"
_REQUIRES = (
    "Requires-Dist: dotmac-kernel (>=0.1.0a100)\n"
    "Requires-Dist: sqlalchemy (>=2.0,<3.0)\n"
)
_DIST_INFO = "dotmac_deployment_control-0.1.0a13.dist-info/METADATA"


def _archive(tmp_path: Path, members: tuple[tuple[str, str], ...]) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in members:
            archive.writestr(name, body)
    return wheel


def test_well_formed_core_metadata_is_admitted() -> None:
    """POSITIVE CONTROL for every refusal below."""

    headers = parse_core_metadata(_HEADERS + _REQUIRES + "\nprose\n")
    assert headers["name"] == [CONTROL]
    assert headers["version"] == ["0.1.0a13"]
    assert headers["requires-dist"] == [
        "dotmac-kernel (>=0.1.0a100)",
        "sqlalchemy (>=2.0,<3.0)",
    ]


def test_a_folded_header_continuation_is_joined() -> None:
    """Second positive control: RFC 822 continuations are real metadata, so
    refusing them outright would make this parser reject valid wheels."""

    headers = parse_core_metadata(
        _HEADERS + "Summary: one line\n  and its continuation\n"
    )
    assert headers["summary"] == ["one line and its continuation"]


@pytest.mark.parametrize(
    ("metadata", "expected"),
    (
        (f"Name: {CONTROL}\nVersion: 0.1.0a13\n", "`metadata-version` 0 times"),
        (_HEADERS + f"Name: {CONTROL}\n", "`name` 2 times"),
        (_HEADERS + "Version: 0.1.0a13\n", "`version` 2 times"),
        (_HEADERS + "this is not a header\n", "neither a header nor a continuation"),
        ("  folded with nothing before it\n" + _HEADERS, "continuation with no header"),
        (
            f"Metadata-Version: twenty-one\nName: {CONTROL}\nVersion: 0.1.0a13\n",
            "not a shape this gate can check",
        ),
        ("", "carries no headers at all"),
        ("\n" + _HEADERS, "carries no headers at all"),
    ),
)
def test_malformed_core_metadata_is_refused(metadata: str, expected: str) -> None:
    with pytest.raises(Refusal, match=expected):
        parse_core_metadata(metadata)


def test_a_requirement_after_the_body_is_not_read_as_a_requirement() -> None:
    """Headers end at the first blank line, and the parser must STOP there.

    A `Requires-Dist` sitting in the body is prose — pip does not read it
    either, so ignoring it keeps this gate and the installer agreeing. The
    property worth asserting is that it is not silently adopted as a
    constraint, which is what a reader scanning the whole file would do.
    """

    headers = parse_core_metadata(
        _HEADERS + _REQUIRES + "\nprose\nRequires-Dist: smuggled (>=1)\n"
    )
    assert "smuggled (>=1)" not in headers["requires-dist"]
    assert len(headers["requires-dist"]) == 2


def test_metadata_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    """It was previously decoded with `errors="replace"`, which turned
    undecodable bytes into characters the parser then accepted."""

    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(_DIST_INFO, _HEADERS.encode() + b"Summary: \xff\xfe\n")
    with pytest.raises(Refusal, match="not valid UTF-8"):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_an_archive_with_no_metadata_member_is_refused(tmp_path: Path) -> None:
    wheel = _archive(
        tmp_path / "none",
        (("dotmac_deployment_control-0.1.0a13.dist-info/RECORD", "x\n"),),
    )
    with pytest.raises(Refusal, match="carries NO top-level"):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_an_archive_with_two_metadata_members_is_refused(tmp_path: Path) -> None:
    """Which one describes the wheel would otherwise be a question about zip
    ordering."""

    wheel = _archive(
        tmp_path / "two",
        (
            (_DIST_INFO, _HEADERS + _REQUIRES + "\n"),
            ("other-0.1.0a13.dist-info/METADATA", _HEADERS + _REQUIRES + "\n"),
        ),
    )
    with pytest.raises(Refusal, match="2 top-level"):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_an_archive_with_too_many_members_is_refused_before_any_is_read(
    tmp_path: Path,
) -> None:
    """`zipfile` reads the whole central directory when it opens a file, so a
    per-member bound arrives too late. The member count is checked before any
    member is read, and the file's size on disk is checked before the archive
    is opened at all."""

    members = ((_DIST_INFO, _HEADERS + _REQUIRES + "\n"),) + tuple(
        (f"pad/{index}.txt", "x") for index in range(ARCHIVE_MAX_MEMBERS + 50)
    )
    wheel = _archive(tmp_path / "many", members)
    assert len(zipfile.ZipFile(wheel).infolist()) > ARCHIVE_MAX_MEMBERS
    with pytest.raises(Refusal, match="refusing to open it"):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_the_wheel_size_is_bounded_before_the_archive_is_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Proven by lowering the bound rather than by writing 64 MiB: the point is
    the ORDER, and a test that needs a huge fixture to assert an order tends to
    get deleted."""

    wheel = _archive(tmp_path / "size", ((_DIST_INFO, _HEADERS + _REQUIRES + "\n"),))
    monkeypatch.setattr(kernel_lock, "WHEEL_MAX_BYTES", 10)
    with pytest.raises(Refusal, match="refusing to open it"):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


# ── one reader of the bytes, and a bounded transfer ─────────────────────────


def test_a_folded_requirement_keeps_its_constraint() -> None:
    """THE defect: two readers of the same bytes, and the wrong one won.

    `requires_dist` rescanned the raw text, so an RFC 822 continuation was
    dropped and a folded requirement arrived truncated — `dotmac-kernel` with
    its `(>=0.1.0a100)` gone, which `metadata_dependencies` then read as an
    EMPTY constraint from a wheel that plainly declared one. The strict
    parser's correct result was computed and discarded.
    """

    metadata = (
        f"Metadata-Version: 2.1\nName: {CONTROL}\nVersion: 0.1.0a13\n"
        "Requires-Dist: dotmac-kernel\n  (>=0.1.0a100)\n"
        "Requires-Dist: sqlalchemy (>=2.0,<3.0)\n\nprose\n"
    )
    headers = parse_core_metadata(metadata)
    assert requires_dist(headers) == [
        "dotmac-kernel (>=0.1.0a100)",
        "sqlalchemy (>=2.0,<3.0)",
    ]
    assert metadata_dependencies(requires_dist(headers)) == {
        "dotmac_kernel": ">=0.1.0a100",
        "sqlalchemy": ">=2.0,<3.0",
    }


def test_requires_dist_reads_the_parsed_headers_not_raw_text() -> None:
    """Non-vacuity for the test above: `requires_dist` must be INCAPABLE of
    rescanning, so the defect cannot return by someone passing text again."""

    with pytest.raises(Refusal, match="not a mapping"):
        requires_dist(  # type: ignore[arg-type]
            "Requires-Dist: dotmac-kernel (>=0.1.0a100)\n"
        )


def test_a_folded_requirement_binds_end_to_end(tmp_path: Path) -> None:
    """The folded value must survive all the way to the lock comparison, not
    merely to the parser."""

    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            _DIST_INFO,
            f"Metadata-Version: 2.1\nName: {CONTROL}\nVersion: 0.1.0a13\n"
            "Requires-Dist: dotmac-kernel\n  (>=0.1.0a100)\n"
            "Requires-Dist: sqlalchemy (>=2.0,<3.0)\n\nprose\n",
        )
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    entry = {
        "name": CONTROL,
        "version": "0.1.0a13",
        "source": dict(_INDEX_SOURCE),
        "files": [{"file": wheel.name, "hash": f"sha256:{digest}"}],
        "dependencies": dict(_GOOD_DEPS),
    }
    assert metadata_binding_problems(entry, wheel, {wheel.name: digest}) == []


def test_the_transfer_is_bounded_in_the_argument_vector(tmp_path: Path) -> None:
    """An unbounded download is unbounded regardless of the per-file limits
    that run after the disk has already been filled."""

    argv = curl_argv(
        f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/x.whl", tmp_path / "x.whl"
    )
    assert "--max-filesize" in argv, argv
    assert argv[argv.index("--max-filesize") + 1] == str(ARTIFACT_MAX_BYTES), argv
    assert "--max-time" in argv, argv
    assert "--location" not in argv, argv


def test_bytes_over_the_limit_are_measured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--max-filesize` believes `Content-Length`, so a chunked response that
    declares nothing slips past it. The landed bytes are measured."""

    target = tmp_path / "artifact.whl"
    monkeypatch.setattr(kernel_lock.subprocess, "run", _staging_writer(b"x" * 4096))
    monkeypatch.setattr(kernel_lock, "ARTIFACT_MAX_BYTES", 1024)
    with pytest.raises(Refusal, match="the bytes were measured"):
        kernel_lock.fetch(f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/x.whl", target)
    assert not target.exists(), "a refusal must not create the target"


# ── partial artifacts, uncontrolled exceptions, and member names ────────────


def _wheel_with(tmp_path: Path, extra: tuple[str, ...] = ()) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(_DIST_INFO, _HEADERS + _REQUIRES + "\nprose\n")
        for member in extra:
            archive.writestr(member, "x")
    return wheel


def _staging_writer(payload: bytes, *, returncode: int = 0, status: str = "200") -> Any:
    """A `subprocess.run` fake that writes where curl was TOLD to write.

    Deriving the path from the argument vector's `-o` keeps every test free of
    the staging layout. An earlier version hard-coded `target.name + ".part"`,
    which stopped being the staged path the moment staging moved into a private
    directory -- and those tests then exercised the "left no regular file"
    refusal while appearing to test something else.
    """

    def fake_run(*args: Any, **_kwargs: Any) -> Any:
        argv = args[0]
        staged = Path(argv[argv.index("-o") + 1])
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(payload)

        class _Completed:
            pass

        _Completed.returncode = returncode  # type: ignore[attr-defined]
        _Completed.stdout = status  # type: ignore[attr-defined]
        _Completed.stderr = "aborted"  # type: ignore[attr-defined]
        return _Completed()

    return fake_run


@pytest.mark.parametrize(
    ("label", "exit_code", "status", "expected"),
    (
        ("max-filesize abort", 63, "200", None),
        ("max-time abort", 28, "200", None),
        ("not found", 0, "404", None),
        ("digest mismatch", 0, "200", "0" * 64),
    ),
)
def test_a_refused_transfer_creates_no_target_and_leaves_no_staging(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    label: str,
    exit_code: int,
    status: str,
    expected: str | None,
) -> None:
    """`target` is created only by publication, and staging never survives."""

    target = tmp_path / "artifact.whl"
    monkeypatch.setattr(
        kernel_lock.subprocess,
        "run",
        _staging_writer(b"partial bytes", returncode=exit_code, status=status),
    )
    with pytest.raises(Refusal):
        kernel_lock.fetch(
            f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/x.whl",
            target,
            expected_sha256=expected,
        )
    assert not target.exists(), f"{label}: a refusal must not create the target"
    leftovers = [c for c in tmp_path.iterdir() if c.name != "artifact.whl"]
    assert leftovers == [], f"{label}: staging must not survive, found {leftovers}"


def test_a_successful_transfer_publishes_and_returns_the_verified_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSITIVE CONTROL for the transfer family."""

    payload = b"a real artifact"
    target = tmp_path / "artifact.whl"
    monkeypatch.setattr(kernel_lock.subprocess, "run", _staging_writer(payload))
    digest = kernel_lock.fetch(
        f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/x.whl",
        target,
        expected_sha256=hashlib.sha256(payload).hexdigest(),
    )
    assert digest == hashlib.sha256(payload).hexdigest()
    assert target.read_bytes() == payload
    leftovers = [c for c in tmp_path.iterdir() if c.name != "artifact.whl"]
    assert leftovers == [], leftovers


# ── one reader of the bytes, and a bounded transfer ─────────────────────────


# ── partial artifacts, uncontrolled exceptions, and member names ────────────


@pytest.mark.parametrize(
    ("payload", "expected"),
    (
        # These never reach `zipfile` at all: the EOCD bound reads the tail
        # FIRST, because opening an archive is what reads its central directory.
        # Each refuses at the FIRST bound that applies, which is the ordering's
        # whole point: the tail is read before anything opens the archive.
        (b"this is not a zip file", "End Of Central Directory"),
        (b"PK\x03\x04 truncated", "too short to hold an EOCD"),
        (b"", "too short to hold an EOCD"),
    ),
)
def test_an_unreadable_archive_is_a_refusal_not_a_traceback(
    tmp_path: Path, payload: bytes, expected: str
) -> None:
    """`main` catches `Refusal` and nothing else, so an uncontrolled exception
    surfaces as a stack trace with no `::error::` line — the operator sees a
    CRASHED gate rather than a REFUSED input and cannot tell which happened."""

    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    wheel.write_bytes(payload)
    with pytest.raises(Refusal, match=expected):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_an_archive_with_a_valid_eocd_but_corrupt_body_is_a_refusal(
    tmp_path: Path,
) -> None:
    """The EOCD bound cannot be the only archive check: a file can carry a
    well-formed tail and still be unopenable, and that path must refuse too
    rather than raising `BadZipFile` through `main`."""

    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(_DIST_INFO, _HEADERS + _REQUIRES + "\n")
    raw = bytearray(wheel.read_bytes())
    # Corrupt the local file header, leaving the central directory and EOCD
    # intact, so the tail still parses and the open or read does not.
    raw[0:4] = b"XXXX"
    wheel.write_bytes(bytes(raw))
    with pytest.raises(Refusal):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_a_missing_wheel_is_a_refusal(tmp_path: Path) -> None:
    with pytest.raises(Refusal, match="cannot be read"):
        wheel_metadata(
            tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl",
            CONTROL,
            "0.1.0a13",
        )


def test_a_non_string_requirement_is_a_refusal() -> None:
    with pytest.raises(Refusal, match="not a string"):
        metadata_dependencies([None])  # type: ignore[list-item]


@pytest.mark.parametrize(
    ("member", "expected"),
    (
        ("/etc/passwd", "absolute or non-POSIX"),
        ("a/../../../etc/passwd", "traversing member name"),
        ("a\\b", "absolute or non-POSIX"),
        ("z" * (ARCHIVE_MAX_NAME_BYTES + 1), "over the"),
    ),
)
def test_a_hostile_member_name_is_refused(
    tmp_path: Path, member: str, expected: str
) -> None:
    """A member NAME is attacker-controlled and is read before any content is."""

    wheel = _wheel_with(tmp_path / "names", (member,))
    with pytest.raises(Refusal, match=expected):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_a_clean_archive_is_still_accepted_after_the_name_bounds(
    tmp_path: Path,
) -> None:
    """POSITIVE CONTROL — and it earned its place.

    The first draft of the name loop bound `name = member.filename`, SHADOWING
    this function's own `name` parameter, so the identity check below compared
    the project name against a member path and every archive was refused. The
    refusals above all still passed; only this control caught it.
    """

    wheel = _wheel_with(tmp_path / "clean", ("dotmac_files/__init__.py",))
    headers = wheel_metadata(wheel, CONTROL, "0.1.0a13")
    assert headers["requires-dist"] == [
        "dotmac-kernel (>=0.1.0a100)",
        "sqlalchemy (>=2.0,<3.0)",
    ]


# ── the central directory the ARCHIVE declares ──────────────────────────────


def test_the_declared_central_directory_exceeds_summed_filenames(
    tmp_path: Path,
) -> None:
    """Why summing filenames was never the bound.

    A central directory carries a 46-byte header per member plus per-member
    extra fields and file comments, none of which appear in a filename. On even
    a one-member archive the declared size is several times the summed names, so
    an archive can declare a vast directory while its names total almost
    nothing.
    """

    wheel = tmp_path / "a.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("a.txt", "x")
    declared = zip_central_directory_bytes(wheel)
    assert declared > len(b"a.txt") * 5, declared


def test_a_declared_central_directory_over_the_bound_is_refused(
    tmp_path: Path,
) -> None:
    """Tampering with the EOCD's own declared size must be refused BEFORE the
    archive is opened, because opening it is what reads that directory."""

    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(_DIST_INFO, _HEADERS + _REQUIRES + "\n")
    raw = bytearray(wheel.read_bytes())
    end = raw.rfind(b"PK\x05\x06")
    raw[end + 12 : end + 16] = (ARCHIVE_MAX_CENTRAL_DIRECTORY_BYTES + 1).to_bytes(
        4, "little"
    )
    wheel.write_bytes(bytes(raw))
    with pytest.raises(Refusal, match="central directory"):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_an_archive_with_no_eocd_is_refused(tmp_path: Path) -> None:
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    wheel.write_bytes(b"no end of central directory record anywhere in here")
    with pytest.raises(Refusal, match="End Of Central Directory"):
        zip_central_directory_bytes(wheel)


def test_a_valid_wheel_passes_the_central_directory_bound(tmp_path: Path) -> None:
    """POSITIVE CONTROL for the archive-bounds family."""

    wheel = _wheel_with(tmp_path / "ok", ("dotmac_files/__init__.py",))
    assert zip_central_directory_bytes(wheel) <= ARCHIVE_MAX_CENTRAL_DIRECTORY_BYTES
    assert wheel_metadata(wheel, CONTROL, "0.1.0a13")["requires-dist"]


def test_acquire_records_the_digest_fetch_RETURNED(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The recorded evidence is the VERIFIED value, not a second read.

    `fetch` hashes the staged bytes before publishing them and returns that
    digest; `acquire` records what it returned. Proven with a fake that returns
    a digest DELIBERATELY different from the file's own hash: if `acquire` were
    re-reading the file, the recorded value would be the file's hash and this
    test would fail. A fake that merely returned the correct digest could not
    tell the two implementations apart.
    """

    sentinel = "5" * 64
    written: dict[str, bytes] = {}

    def _fetch(url: str, target: Path, *, expected_sha256: str | None = None) -> str:
        target.parent.mkdir(parents=True, exist_ok=True)
        if url.endswith("/"):
            name = "dotmac_kernel-0.1.0a100-py3-none-any.whl"
            sdist = "dotmac_kernel-0.1.0a100.tar.gz"
            rows = "".join(f'<a href="{each}">{each}</a><br>' for each in (name, sdist))
            target.write_text(f"<html><body>{rows}</body></html>", encoding="utf-8")
            return sentinel
        target.write_bytes(b"these bytes hash to something else entirely")
        written[target.name] = target.read_bytes()
        return sentinel

    monkeypatch.setattr(kernel_lock, "fetch", _fetch)
    out = tmp_path / "bundle"
    digests = acquire({KERNEL: "0.1.0a100"}, out)

    assert digests, "the fake must have been driven at all"
    for name, digest in digests.items():
        assert digest == sentinel, (name, digest)
        actual = hashlib.sha256(written[name]).hexdigest()
        assert digest != actual, (
            "the fixture must differ from the file's own hash, or this test "
            "cannot tell a returned digest from a re-read one"
        )

    page = (out / "simple" / KERNEL / "index.html").read_text(encoding="utf-8")
    assert f"#sha256={sentinel}" in page, page


# ── staging, publication, and the end records' own framing ──────────────────


def test_publication_refuses_an_existing_destination(tmp_path: Path) -> None:
    """`Path.replace` silently overwrites. A second transfer for one filename, a
    stale file from an earlier run, or a planted symlink would all be replaced
    without a word, and the bundle would hold bytes nobody verified under a name
    something else had claimed."""

    staged = tmp_path / "stage" / "a.whl"
    staged.parent.mkdir(parents=True)
    staged.write_bytes(b"new")
    target = tmp_path / "dest" / "a.whl"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"pre-existing")
    with pytest.raises(Refusal, match="refusing to overwrite"):
        publish_atomically(staged, target)
    assert target.read_bytes() == b"pre-existing", "the existing file must survive"


def test_publication_refuses_a_symlinked_destination(tmp_path: Path) -> None:
    staged = tmp_path / "stage" / "a.whl"
    staged.parent.mkdir(parents=True)
    staged.write_bytes(b"new")
    target = tmp_path / "dest" / "a.whl"
    target.parent.mkdir(parents=True)
    target.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(Refusal, match="refusing to overwrite"):
        publish_atomically(staged, target)


def test_publication_places_the_bytes_when_nothing_is_there(tmp_path: Path) -> None:
    """POSITIVE CONTROL for the publication family."""

    staged = tmp_path / "stage" / "a.whl"
    staged.parent.mkdir(parents=True)
    staged.write_bytes(b"new")
    target = tmp_path / "dest" / "a.whl"
    target.parent.mkdir(parents=True)
    publish_atomically(staged, target)
    assert target.read_bytes() == b"new"


def test_staging_is_private_and_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A predictable `target.part` could be stale or symlinked and would be
    written through. Each call stages in its own randomly named directory,
    created 0700, and removes it on every exit."""

    observed: list[Path] = []

    def fake_run(*args: Any, **_kwargs: Any) -> Any:
        staged = Path(args[0][args[0].index("-o") + 1])
        observed.append(staged.parent)
        staged.write_bytes(b"payload")

        class _Completed:
            returncode = 0
            stdout = "200"
            stderr = ""

        return _Completed()

    monkeypatch.setattr(kernel_lock.subprocess, "run", fake_run)
    target = tmp_path / "artifact.whl"
    kernel_lock.fetch(f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/x.whl", target)
    assert len(observed) == 1
    staging = observed[0]
    assert staging != target.parent, "staging must not be the destination itself"
    assert staging.name.startswith(".staging-"), staging.name
    assert not staging.exists(), "staging must be removed"
    assert target.read_bytes() == b"payload"


def _tampered_eocd(tmp_path: Path, offset: int, value: int, width: int) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(_DIST_INFO, _HEADERS + _REQUIRES + "\n")
    raw = bytearray(wheel.read_bytes())
    end = raw.rfind(b"PK\x05\x06")
    raw[end + offset : end + offset + width] = value.to_bytes(width, "little")
    wheel.write_bytes(bytes(raw))
    return wheel


@pytest.mark.parametrize(
    ("label", "offset", "value", "width", "expected"),
    (
        ("comment length", 20, 99, 2, "framing does not close"),
        ("this disk", 4, 3, 2, "single-disk archives only"),
        ("entries on this disk", 8, 7, 2, "must agree with itself"),
        ("directory offset", 16, 10**9, 4, "runs past"),
    ),
)
def test_the_end_records_framing_is_validated(
    tmp_path: Path, label: str, offset: int, value: int, width: int, expected: str
) -> None:
    """Reading only the directory SIZE was not enough: these records are the
    archive's self-description and every bound is computed from them."""

    wheel = _tampered_eocd(tmp_path / label.replace(" ", "_"), offset, value, width)
    with pytest.raises(Refusal, match=expected):
        zip_central_directory(wheel)


def test_a_declared_entry_count_must_match_what_is_enumerated(
    tmp_path: Path,
) -> None:
    """Both count fields are set consistently, so the end record agrees with
    ITSELF and only `ZipFile`'s own enumeration can disagree. Without setting
    both, the self-consistency check fires first and this path is never
    reached — which is how the earlier version of this test passed without
    exercising the comparison at all.
    """

    tmp_path.mkdir(parents=True, exist_ok=True)
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(_DIST_INFO, _HEADERS + _REQUIRES + "\n")
    raw = bytearray(wheel.read_bytes())
    end = raw.rfind(b"PK\x05\x06")
    raw[end + 8 : end + 10] = (5).to_bytes(2, "little")
    raw[end + 10 : end + 12] = (5).to_bytes(2, "little")
    wheel.write_bytes(bytes(raw))
    assert zip_central_directory(wheel).entries == 5
    assert len(zipfile.ZipFile(wheel).infolist()) == 1
    with pytest.raises(Refusal, match="describe a different archive"):
        wheel_metadata(wheel, CONTROL, "0.1.0a13")


def test_zip64_is_believed_only_through_its_locator(tmp_path: Path) -> None:
    """A ZIP64 record found by scanning the tail is not a LINKED record."""

    wheel = _tampered_eocd(tmp_path / "zip64", 12, 0xFFFFFFFF, 4)
    with pytest.raises(Refusal, match="no ZIP64 EOCD locator"):
        zip_central_directory(wheel)


def test_a_valid_archives_end_records_are_accepted(tmp_path: Path) -> None:
    """POSITIVE CONTROL for the end-records family."""

    wheel = _wheel_with(tmp_path / "ok", ("dotmac_files/__init__.py",))
    directory = zip_central_directory(wheel)
    assert directory.entries == len(zipfile.ZipFile(wheel).infolist())
    assert not directory.zip64
    assert directory.offset + directory.size <= wheel.stat().st_size


@pytest.mark.parametrize(
    ("headers", "expected"),
    (
        ("Requires-Dist: x", "not a mapping"),
        ({"requires-dist": 7}, "not a list"),
        ({"requires-dist": [None]}, "not a string"),
    ),
)
def test_requires_dist_refuses_an_invalid_header_shape(
    headers: Any, expected: str
) -> None:
    """It crashed on these instead of refusing, so `main` would have shown a
    traceback with no `::error::` line."""

    with pytest.raises(Refusal, match=expected):
        requires_dist(headers)


# ── ZIP64 is believed only through a complete, adjacent, linked locator ──────


def _zip64_archive(
    tmp_path: Path,
    *,
    gap: int = 0,
    locator_disks: int = 1,
    record_size: int = 44,
    overlap: bool = False,
    record_gap: int = 0,
) -> Path:
    """A GENUINE, well-formed ZIP64 tail appended to a real archive.

    Built by hand because `zipfile` only emits ZIP64 end records when an archive
    actually needs them -- over 65535 entries or past 4 GiB -- and `force_zip64`
    on a small member does not produce them. A fixture that merely *claims* to
    be ZIP64 would leave the positive path through this branch untested, so the
    records here are constructed correctly and the keyword arguments break
    exactly one property each.
    """

    tmp_path.mkdir(parents=True, exist_ok=True)
    base = tmp_path / "base.whl"
    with zipfile.ZipFile(base, "w") as archive:
        archive.writestr(_DIST_INFO, _HEADERS + _REQUIRES + "\n")
    raw = bytearray(base.read_bytes())
    end = raw.rfind(b"PK\x05\x06")
    here = int.from_bytes(raw[end + 8 : end + 10], "little")
    total = int.from_bytes(raw[end + 10 : end + 12], "little")
    cd_size = int.from_bytes(raw[end + 12 : end + 16], "little")
    cd_offset = int.from_bytes(raw[end + 16 : end + 20], "little")
    body = bytes(raw[:end])
    record_at = len(body)
    record = (
        b"PK\x06\x06"
        + struct.pack("<Q", record_size)
        + struct.pack("<HH", 45, 45)
        + struct.pack("<II", 0, 0)
        + struct.pack(
            "<QQQQ",
            here,
            total,
            cd_size,
            record_at + 8 if overlap else cd_offset,
        )
    )
    locator = (
        b"PK\x06\x07"
        + struct.pack("<I", 0)
        + struct.pack("<Q", record_at)
        + struct.pack("<I", locator_disks)
    )
    eocd = (
        b"PK\x05\x06"
        + struct.pack("<HHHH", 0, 0, here, total)
        + struct.pack("<I", 0xFFFFFFFF)
        + struct.pack("<I", cd_offset)
        + struct.pack("<H", 0)
    )
    wheel = tmp_path / "dotmac_deployment_control-0.1.0a13-py3-none-any.whl"
    wheel.write_bytes(
        body + record + (b"\x00" * record_gap) + locator + (b"\x00" * gap) + eocd
    )
    return wheel


def test_a_well_formed_zip64_archive_is_accepted(tmp_path: Path) -> None:
    """POSITIVE CONTROL for the ZIP64 branch. Without it every refusal below
    could pass against a branch that rejected all ZIP64 archives."""

    directory = zip_central_directory(_zip64_archive(tmp_path / "ok"))
    assert directory.zip64 is True
    assert directory.entries == 1
    assert directory.size > 0


@pytest.mark.parametrize(
    ("label", "kwargs", "expected"),
    (
        ("locator not adjacent", {"gap": 4}, "immediately before its EOCD"),
        ("locator names two disks", {"locator_disks": 2}, "single-disk archives only"),
        (
            "record shorter than its own remainder",
            {"record_size": 10},
            "short of its own",
        ),
        ("directory overlaps the record", {"overlap": True}, "runs past"),
        ("bytes between record and locator", {"record_gap": 8}, "must be adjacent"),
    ),
)
def test_zip64_linkage_is_validated(
    tmp_path: Path, label: str, kwargs: dict[str, Any], expected: str
) -> None:
    """A `PK\x06\x06` found by scanning the tail is not a LINKED record.

    The locator must sit immediately before the EOCD, because `rfind` over the
    whole tail would accept one buried in member data or in the archive comment
    -- both attacker-supplied regions. It must name a single disk, the record it
    points at must declare at least its own fixed remainder and must not run
    past the locator, and the central directory must not overlap either record.
    """

    wheel = _zip64_archive(tmp_path / label.replace(" ", "_"), **kwargs)
    with pytest.raises(Refusal, match=expected):
        zip_central_directory(wheel)


def test_staging_is_0700_while_it_exists_and_is_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mode is observed WHILE staging exists, not inferred afterwards.

    A test that only checked the directory was gone could not tell 0700 from
    0777. And cleanup uses `ignore_errors=False`: swallowing the error would let
    `fetch` claim staging is always removed while leaving a directory behind,
    and that claim is the whole point — a later step globbing the bundle must
    not find a fragment.
    """

    observed: dict[str, Any] = {}

    def fake_run(*args: Any, **_kwargs: Any) -> Any:
        argv = args[0]
        staged = Path(argv[argv.index("-o") + 1])
        observed["dir"] = staged.parent
        observed["mode"] = staged.parent.stat().st_mode & 0o777
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(b"payload")

        class _Completed:
            returncode = 0
            stdout = "200"
            stderr = ""

        return _Completed()

    monkeypatch.setattr(kernel_lock.subprocess, "run", fake_run)
    kernel_lock.fetch(
        f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/a.whl", tmp_path / "a.whl"
    )
    assert observed["mode"] == 0o700, oct(observed["mode"])
    assert not observed["dir"].exists(), "staging must not survive"
    # Deliberately NOT `assert "ignore_errors=False" in getsource(...)`. That
    # restated an implementation literal and went stale the moment the success
    # path stopped passing the keyword at all — the same defect class as a test
    # asserting a version string it could derive. That cleanup is not silenced
    # is proven BEHAVIOURALLY by the transaction plants, which break cleanup
    # after publication and require a typed failure.


# ── the cleanup transaction, after the artifact is already published ─────────


def _published_then(
    monkeypatch: pytest.MonkeyPatch,
    *,
    cleanup_fails: bool,
    rollback_fails: bool,
    target: Path,
) -> None:
    """Publish successfully, then break cleanup (and optionally rollback)."""

    def fake_run(*args: Any, **_kwargs: Any) -> Any:
        argv = args[0]
        staged = Path(argv[argv.index("-o") + 1])
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(b"payload")

        class _Completed:
            returncode = 0
            stdout = "200"
            stderr = ""

        return _Completed()

    monkeypatch.setattr(kernel_lock.subprocess, "run", fake_run)
    if cleanup_fails:

        def boom(path: Any, *_args: Any, **kwargs: Any) -> None:
            if kwargs.get("ignore_errors"):
                return
            raise PermissionError(f"cannot remove {path}")

        monkeypatch.setattr(kernel_lock.shutil, "rmtree", boom)
    if rollback_fails:
        original = Path.unlink

        def refuse_unlink(self: Path, *args: Any, **kwargs: Any) -> None:
            if self == target:
                raise PermissionError("cannot unlink published artifact")
            original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", refuse_unlink)


def test_a_cleanup_failure_after_publication_rolls_the_publication_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cleanup is part of the TRANSACTION, not a `finally`.

    A cleanup failure after `os.link` used to let an untyped `PermissionError`
    escape while the artifact sat at its final path and no digest was ever
    returned — and because publication is no-overwrite, the retry then wedged on
    a destination that already existed. The publication is now rolled back so
    the transfer CAN be retried.
    """

    target = tmp_path / "dest" / "artifact.whl"
    _published_then(
        monkeypatch, cleanup_fails=True, rollback_fails=False, target=target
    )
    with pytest.raises(Refusal, match="rolled back so this transfer can be retried"):
        kernel_lock.fetch(
            f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/artifact.whl", target
        )
    assert not target.exists(), "the publication must be rolled back"


def test_a_failed_rollback_raises_a_distinct_fatal_not_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A `Refusal` says nothing happened. This says the opposite.

    The artifact IS at its final path, no digest was returned for it, and the
    rollback failed too. It must NOT be a `Refusal`, because a caller that
    treats every refusal as "nothing happened, retry" would be wrong here: the
    destination is occupied and publication is no-overwrite.
    """

    target = tmp_path / "dest" / "artifact.whl"
    _published_then(monkeypatch, cleanup_fails=True, rollback_fails=True, target=target)
    with pytest.raises(PublishedArtifactUnrecorded) as raised:
        kernel_lock.fetch(
            f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/artifact.whl", target
        )
    assert not isinstance(
        raised.value, Refusal
    ), "it must not be catchable as an ordinary refusal"
    assert "NOT usable" in str(raised.value), str(raised.value)
    assert target.exists(), "the artifact really is published; the message says so"


def test_a_clean_transfer_still_returns_its_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSITIVE CONTROL for the transaction: with cleanup working, the digest
    comes back and nothing is left behind."""

    target = tmp_path / "dest" / "artifact.whl"
    _published_then(
        monkeypatch, cleanup_fails=False, rollback_fails=False, target=target
    )
    digest = kernel_lock.fetch(
        f"{ARTIFACT_ORIGIN}/api/packages/dotmac/pypi/artifact.whl", target
    )
    assert digest == hashlib.sha256(b"payload").hexdigest()
    assert target.read_bytes() == b"payload"
    assert [c.name for c in (tmp_path / "dest").iterdir()] == ["artifact.whl"]


# ── the credential sits behind the protected environment ────────────────────

PROTECTED_ENVIRONMENT = "dependency-bundle"
ENVIRONMENT_SECRET = "FORGEJO_BUNDLE_READ_TOKEN"


def _job_header(job: str) -> str:
    """The job's own keys: everything between its header and `steps:`."""

    lines = WORKFLOW.read_text().splitlines()
    start = lines.index(f"  {job}:")
    end = lines.index("    steps:", start)
    return "\n".join(
        line for line in lines[start:end] if not line.strip().startswith("#")
    )


def _secret_references(text: str) -> set[str]:
    return set(re.findall(r"secrets\.([A-Za-z0-9_]+)", text))


def test_every_secret_reference_is_the_one_environment_secret() -> None:
    """No repository-wide secret, no second credential, no `github.token`
    hand-off: the only secret the workflow names is the environment's own."""

    text = "\n".join(_commands(step) for step in _steps())
    assert _secret_references(text) == {ENVIRONMENT_SECRET}, _secret_references(text)
    assert "secrets.GITHUB_TOKEN" not in text and "github.token" not in text
    assert "secrets: inherit" not in text
    assert "${{ secrets }}" not in text and "toJSON(secrets)" not in text


def test_each_job_that_holds_the_secret_is_behind_the_protected_environment() -> None:
    for name, steps in _jobs().items():
        holds = any(ENVIRONMENT_SECRET in step for step in steps)
        header = _job_header(name)
        if holds:
            assert f"environment: {PROTECTED_ENVIRONMENT}" in header, name
        else:
            # The resolver is outside the environment on purpose: a job in it
            # would be a job that can be handed the secret.
            assert "environment:" not in header, name
    assert "environment:" not in "\n".join(_commands(s) for s in _jobs()["resolve"])


def test_every_job_is_main_only_and_has_least_permissions() -> None:
    for name in _jobs():
        header = _job_header(name)
        assert "if: github.ref == 'refs/heads/main'" in header, name
        assert "permissions:\n      contents: read" in header, name
        for write in ("write", "id-token", "pull-requests", "actions: "):
            assert write not in header, (name, write)
    # And the first step of the first job refuses a non-main ref outright.
    first = _jobs()["acquire"][0]
    assert 'test "${GITHUB_REF}" = "refs/heads/main"' in first


def test_only_manual_dispatch_can_start_the_workflow() -> None:
    text = WORKFLOW.read_text()
    on_block = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    triggers = re.findall(r"^  ([a-z_]+):", on_block, re.MULTILINE)
    assert triggers == ["workflow_dispatch"], triggers
    for forbidden in (
        "pull_request",
        "pull_request_target",
        "workflow_run",
        "schedule",
    ):
        assert forbidden not in on_block, forbidden


def test_the_secret_is_only_in_step_env_never_job_or_workflow_env() -> None:
    text = WORKFLOW.read_text()
    top = text.split("\njobs:", 1)[0]
    assert "secrets." not in "\n".join(
        line for line in top.splitlines() if not line.strip().startswith("#")
    )
    for name in _jobs():
        assert "secrets." not in _job_header(name), name
    holders = 0
    for name, steps in _jobs().items():
        for step in steps:
            if "secrets." not in _commands(step):
                continue
            holders += 1
            assert "uses:" not in _commands(step), f"{name}: an action holds it"
            assert "\n        env:\n" in step, step
    assert holders >= 3, holders


def test_the_workflow_resolves_the_approvals_and_kernel_pair_it_is_needed_for() -> None:
    """The pair is expressible with the existing reviewed inputs: the kernel
    pin is the manifest's own, and approvals is in the closed allowlist."""

    assert "dotmac-approvals" in kernel_lock.DECLARABLE_DEPENDENCIES
    delta = parse_dependency_delta("dotmac-approvals", "0.1.0a8", "0.1.0a10")
    assert delta is not None and delta.after == "0.1.0a10"
    # No new input was needed.
    text = WORKFLOW.read_text()
    assert text.count("\n      dependency:\n") == 1


def test_the_output_is_an_artifact_with_digests_and_not_a_push() -> None:
    text = WORKFLOW.read_text()
    assert "kernel-lock-${{ inputs.kernel_version }}-${{ github.run_id }}" in text
    assert (
        "sha256sums"
        in "\n".join(
            (ROOT / "scripts" / "kernel_lock.py").read_text().splitlines()
        ).lower()
    )


def test_the_run_name_is_display_text_and_never_reaches_a_shell() -> None:
    text = WORKFLOW.read_text()
    head = text.split("\non:\n", 1)[0]
    assert "\nrun-name: >-\n" in head
    shown = head.split("\nrun-name: >-\n", 1)[1]
    for name in ("ref", "kernel_version", "dependency_from", "dependency_to"):
        assert f"inputs.{name}" in shown, name
    # No run block interpolates an input, so the display text is the only use.
    assert _interpolated_inputs(_run_scripts()) == []


def test_the_evidence_scan_looks_for_the_identity_the_download_used() -> None:
    steps = _jobs()["acquire"]
    download = next(step for step in steps if "machine %s login" in step)
    assert f'"{kernel_lock.BUNDLE_READER_USERNAME}"' in download
