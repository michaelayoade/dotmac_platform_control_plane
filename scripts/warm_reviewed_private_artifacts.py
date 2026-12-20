#!/usr/bin/env python3
"""CP adapter for an unchanged private baseline and finite public CI bootstrap.

The public Workspace binder is imported only after checking its immutable source
hash. The normal bind/acquire path treats candidate bytes only as data. Separate
bootstrap commands admit one public operator input and install its locked wheels;
they never supply normal protected-producer admission.
"""

from __future__ import annotations

import argparse
import copy
import functools
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import kernel_lock as owner

REPOSITORY = "michaelayoade/dotmac_platform_control_plane"
PRODUCER_PATH = ".github/workflows/private-artifact-produce.yml"
TOOLING_REVISION = "baa69b8291d77897553694c359bd8bb9906915ea"
BINDER_SHA256 = "7109c375cc6a4b2595d32319470744326f4ec9015c285548168811e4d2ae9bba"
MANIFEST_SHA256S = frozenset(
    {
        "57eb78949f1b652614ba0670a09a9d6814d4149d2f61c4e403d1a6b50d3d9e78",
        "22311a7d1927cac7c4ebdef1490a977063c1fed616dedc6672a500c2b61c280c",
    }
)
LOCK_SHA256 = "92a147efe3c1cd5c7997d2eb5e982342b40ac3e0e604e1d4837829f8fc0a9301"
READER_USERNAME = "cp-bundle-reader"
PRIVATE = {
    "dotmac-approvals": "0.1.0a8",
    "dotmac-commercial-agreements": "0.1.0a4",
    "dotmac-deployment-control": "0.1.0a17",
    "dotmac-entitlement-allocation": "0.1.0a6",
    "dotmac-kernel": "0.1.0a100",
    "dotmac-licensing": "0.1.0a1",
    "dotmac-release-catalog": "0.1.0a4",
}


# Finite public operator input, never a normal protected-producer receipt.
BOOTSTRAP_URL = "https://github.com/michaelayoade/dotmac_platform_control_plane/releases/download/ci-bootstrap-inputs-20261129/proposed-bootstrap-inputs.zip"
BOOTSTRAP_SHA = "ec07a9282799ea2a476905536a0dae8097d9ebc0cfc0391e55b922f8c1227329"
BOOTSTRAP_SIZE = 3857134
BOOTSTRAP_MAX_UNPACKED = 5000000
BOOTSTRAP_EXPIRES = "2026-12-06T00:00:00Z"
BOOTSTRAP_REPOSITORY_ID = 1317527604
IMAGE_ROUTE_WORKFLOW_REF = (
    f"{REPOSITORY}/.github/workflows/production-image.yml@refs/heads/main"
)
BOOTSTRAP_PAIR_HASHES = {
    "bootstrap-main": (
        "57eb78949f1b652614ba0670a09a9d6814d4149d2f61c4e403d1a6b50d3d9e78"
    ),
    "historical": "06f21ab12967c387af5f9792530cfc66c7b590cfeedd75ff6e1450dcfd7f75db",
}
BOOTSTRAP_MIRROR = "http://127.0.0.1:8899/baseline/simple"
BOOTSTRAP_MEMBERS = {
    "bootstrap-inputs.json": (
        "ebc0d405cc27f611323bf4f0aa4d6dbc30544d4bea63023ad969048143b428b3",
        5747,
    ),
    "files/dotmac_approvals-0.1.0a8-py3-none-any.whl": (
        "f37f02ac98734b6a65690f2f39c839fde9c0cb6545a71e70e090666deb8f01d7",
        47224,
    ),
    "files/dotmac_approvals-0.1.0a8.tar.gz": (
        "61fee66eded417b43e4eb752a7ce206d08c59238c794b38e8710c7d250f986de",
        41696,
    ),
    "files/dotmac_commercial_agreements-0.1.0a4-py3-none-any.whl": (
        "4f71041baa02b9959360f091b83d9e4d420ad5f77749fc625a843b04499c29bc",
        52869,
    ),
    "files/dotmac_commercial_agreements-0.1.0a4.tar.gz": (
        "efd37f8471c6e46a976471faf1ca09ccb7b10b31f8d7313738da4776c5d9760c",
        46284,
    ),
    "files/dotmac_deployment_control-0.1.0a17-py3-none-any.whl": (
        "ecd3478a5398ce7c93d1c7195edf76ca4b4630f9c8474527e914d1561a3f39f9",
        350656,
    ),
    "files/dotmac_deployment_control-0.1.0a17.tar.gz": (
        "52f2d1f07f6a8aea59fd59eb0c03c6f11973921b9dd5055d9aa84a8c1dd2196a",
        316432,
    ),
    "files/dotmac_entitlement_allocation-0.1.0a6-py3-none-any.whl": (
        "bf2db1e9776f494e7d831fd3bc67212dff885c24b4d79a7fa401f4aa909590e7",
        29185,
    ),
    "files/dotmac_entitlement_allocation-0.1.0a6.tar.gz": (
        "c63be1e05ffb3827765ad096c682e58a09a557f1aea2267ae46bf487990fdd61",
        23108,
    ),
    "files/dotmac_kernel-0.1.0a100-py3-none-any.whl": (
        "60a9ba68e4f659ada1d38583e2e5a8d6c803f387a692496cb49e60019772b88c",
        764512,
    ),
    "files/dotmac_kernel-0.1.0a100.tar.gz": (
        "d7d6bd6e4ae9bddf90e1b473fdefd02277a20645561f57929d461ce4da0840ae",
        638492,
    ),
    "files/dotmac_kernel-0.1.0a99-py3-none-any.whl": (
        "ab7e3bf4cb2864187102e1f6695471dffdf7913cf9aa6c4260ab50e8f5bf0342",
        735047,
    ),
    "files/dotmac_kernel-0.1.0a99.tar.gz": (
        "32fcd177838c2666ff8c027b18df9ea28f3804779e8c969e3d948b89db2471f0",
        612520,
    ),
    "files/dotmac_licensing-0.1.0a1-py3-none-any.whl": (
        "a1e9a7c4cb0a576229a1cddcc9fcbf1e4cf7fbe5255da65c98215d8f04fd3ceb",
        40332,
    ),
    "files/dotmac_licensing-0.1.0a1.tar.gz": (
        "691ce3c6d481a6b1b569c1a745de3845ea71b981b29ddf349c770928e33b947f",
        35216,
    ),
    "files/dotmac_release_catalog-0.1.0a4-py3-none-any.whl": (
        "401cf95ae4d031846182b61cf922f6550d00dd0d217c1b6f85a4c472d5e00dd8",
        22948,
    ),
    "files/dotmac_release_catalog-0.1.0a4.tar.gz": (
        "fc95084d1b8a14a140487cfde54eb73a449bb0a58b97b45164b691684c55e44b",
        18663,
    ),
    "pairs/bootstrap-main/poetry.lock": (
        "92a147efe3c1cd5c7997d2eb5e982342b40ac3e0e604e1d4837829f8fc0a9301",
        155781,
    ),
    "pairs/bootstrap-main/pyproject.toml": (
        "57eb78949f1b652614ba0670a09a9d6814d4149d2f61c4e403d1a6b50d3d9e78",
        18227,
    ),
    "pairs/historical/poetry.lock": (
        "92a147efe3c1cd5c7997d2eb5e982342b40ac3e0e604e1d4837829f8fc0a9301",
        155781,
    ),
    "pairs/historical/pyproject.toml": (
        "06f21ab12967c387af5f9792530cfc66c7b590cfeedd75ff6e1450dcfd7f75db",
        17671,
    ),
    "upstream-pages/dotmac-approvals.html": (
        "68a6db2266a48a8a00929d507106ebd778765fafe04bddeb7872b9515b8e989f",
        5595,
    ),
    "upstream-pages/dotmac-commercial-agreements.html": (
        "324957e93c966f01ee6f9d080128a0bfea3b52d7ba66ef70dcfbf14d114ace2f",
        2882,
    ),
    "upstream-pages/dotmac-deployment-control.html": (
        "9780890ea3a788386effe030252a104835a01df4c3a1e530389a984669238315",
        12084,
    ),
    "upstream-pages/dotmac-entitlement-allocation.html": (
        "5e5aa8475c167aea7dae96a13b5aa6fa0007a154fd99041cf62c4ccb4bb55bd6",
        4274,
    ),
    "upstream-pages/dotmac-kernel.html": (
        "30925d499cc9b4e9bc0e38a59219df5a708ace43133383f79e9ace01dd8a2edb",
        42259,
    ),
    "upstream-pages/dotmac-licensing.html": (
        "609f9c44f91fc42eb83609cdb230f9b170e6e5a429567d7cadfc1cd78457b796",
        1360,
    ),
    "upstream-pages/dotmac-release-catalog.html": (
        "94ed1cab8a1bf14c7197a6c081ab65a9899177d8fcb406626a79416ffd550246",
        4008,
    ),
}


# ── reviewed baselines ──────────────────────────────────────────────────────
#
# A baseline is one immutable, exactly-identified dependency tuple: the private
# package versions, the manifest/lock pair that names them, and the fixed
# archives and pairs a normal producer bundle carries. A baseline is selected
# ONLY from the exact (manifest sha256, lock sha256) pair. There is no input,
# variable or workflow option that chooses one, and none changes another: the
# approvals-a8 baseline below is built from the unchanged constants above.
#
# Values marked PLACEHOLDER are filled from the protected lock job's output.
# A baseline still holding a placeholder hash (all zeros) or a placeholder size
# (1 or less) is `pending` and is never selected, so it admits nothing.

PENDING_SHA256 = "0" * 64
APPROVALS = "dotmac-approvals"
A8_NAME = "approvals-a8-kernel-a100"
A10_NAME = "approvals-a10-kernel-a100"
A10_VERSION = "0.1.0a10"
# The manifest the protected lock resolution produced from the reviewed ref.
A10_MANIFEST_SHA256 = "cc8b3233d722f89fbf9096ad8d11054b5c78e0012aaddb4ab7120c9a7b2a6c50"
A10_MANIFEST_SIZE = 18778
# sha256 and size of the lock produced by the protected lock resolution.
A10_LOCK_SHA256 = "3310ab37b5a9cb58961f49733e609018597bdc4cda764ba24a54feeb2494fe94"
A10_LOCK_SIZE = 155784
# Release run 50567476974 artifact hashes, to be matched by the lock's files.
A10_ARCHIVES = {
    "files/dotmac_approvals-0.1.0a10-py3-none-any.whl": (
        "43f5c2f55e35ed78f88af34583b9d6246e6a4273c1c1c0787eb035b63a26f835",
        50519,
    ),
    "files/dotmac_approvals-0.1.0a10.tar.gz": (
        "0ee90c827f6e8cd9100a658637f3a954010a2b60cfb79f5fe366682d1e86ed05",
        44135,
    ),
}


@dataclass(frozen=True)
class Baseline:
    name: str
    private: Mapping[str, str]
    closed_manifests: frozenset[str]
    lock_sha256: str
    current_manifest: str
    current_lane: str
    fixed: Mapping[str, tuple[str, int]]
    allowed_pairs: frozenset[tuple[str, str]]
    supplementary: Mapping[str, str]
    index_versions: Mapping[str, tuple[str, ...]]

    @property
    def pending(self) -> bool:
        """True while any identity still holds a PLACEHOLDER hash or size. A
        pending baseline is never selected, so it admits nothing."""
        return PENDING_SHA256 in {
            self.lock_sha256,
            self.current_manifest,
            *(record[0] for record in self.fixed.values()),
        } or any(record[1] <= 1 for record in self.fixed.values())

    def archives(self) -> dict[str, str]:
        return {
            Path(name).name: record[0]
            for name, record in self.fixed.items()
            if name.startswith("files/")
        }

    def data_names(self) -> set[str]:
        return set(self.fixed) | {
            f"upstream-pages/{name}.html" for name in self.private
        }


def a8_baseline() -> Baseline:
    """The existing normal baseline, rebuilt from the unchanged constants."""
    versions = {
        name: (version,) + (("0.1.0a99",) if name == owner.KERNEL else ())
        for name, version in PRIVATE.items()
    }
    return Baseline(
        name=A8_NAME,
        private=dict(PRIVATE),
        closed_manifests=frozenset(MANIFEST_SHA256S),
        lock_sha256=LOCK_SHA256,
        current_manifest=BOOTSTRAP_PAIR_HASHES["bootstrap-main"],
        current_lane="bootstrap-main",
        fixed={
            name: record
            for name, record in BOOTSTRAP_MEMBERS.items()
            if name.startswith(("files/", "pairs/"))
        },
        allowed_pairs=frozenset(
            (manifest, LOCK_SHA256) for manifest in BOOTSTRAP_PAIR_HASHES.values()
        ),
        supplementary={owner.KERNEL: "0.1.0a99"},
        index_versions=versions,
    )


def a10_baseline() -> Baseline:
    """Approvals a10 on kernel a100. Installable pairs: its own and the fixed
    historical pair; the former main pair is not carried or installable."""
    old = a8_baseline()
    private = {**PRIVATE, APPROVALS: A10_VERSION}
    fixed = {
        name: record
        for name, record in old.fixed.items()
        if not name.startswith("pairs/bootstrap-main/")
    }
    fixed.update(A10_ARCHIVES)
    fixed["pairs/approvals-a10/pyproject.toml"] = (
        A10_MANIFEST_SHA256,
        A10_MANIFEST_SIZE,
    )
    fixed["pairs/approvals-a10/poetry.lock"] = (A10_LOCK_SHA256, A10_LOCK_SIZE)
    versions = dict(old.index_versions)
    versions[APPROVALS] = (A10_VERSION, PRIVATE[APPROVALS])
    return Baseline(
        name=A10_NAME,
        private=private,
        closed_manifests=frozenset({A10_MANIFEST_SHA256}),
        lock_sha256=A10_LOCK_SHA256,
        current_manifest=A10_MANIFEST_SHA256,
        current_lane="approvals-a10",
        fixed=fixed,
        allowed_pairs=frozenset(
            {
                (A10_MANIFEST_SHA256, A10_LOCK_SHA256),
                (BOOTSTRAP_PAIR_HASHES["historical"], LOCK_SHA256),
            }
        ),
        supplementary={owner.KERNEL: "0.1.0a99", APPROVALS: PRIVATE[APPROVALS]},
        index_versions=versions,
    )


def baselines() -> tuple[Baseline, ...]:
    return (a8_baseline(), a10_baseline())


def select_baseline(manifest_sha256: str, lock_sha256: str) -> Baseline:
    """The one baseline whose admitted pair is exactly this (manifest, lock)."""
    matches = [
        item
        for item in baselines()
        if not item.pending
        and manifest_sha256 in item.closed_manifests
        and lock_sha256 == item.lock_sha256
    ]
    if len(matches) != 1:
        raise owner.Refusal("pair is outside the reviewed baseline")
    return matches[0]


def select_current(manifest_sha256: str, lock_sha256: str) -> Baseline:
    """Baseline whose CURRENT pair (what a normal producer receipt names) it is."""
    matches = [
        item
        for item in baselines()
        if not item.pending
        and manifest_sha256 == item.current_manifest
        and lock_sha256 == item.lock_sha256
    ]
    if len(matches) != 1:
        raise owner.Refusal("pair is outside the reviewed baseline")
    return matches[0]


def load_binder(tooling: Path) -> Any:
    """Hash before import: never load a sibling or a candidate's helper."""
    path = tooling / "scripts" / "warm_reviewed_wheelhouse.py"
    payload = path.read_bytes()
    if path.is_symlink() or owner.sha256_hex(payload) != BINDER_SHA256:
        raise owner.Refusal("pinned Workspace binder source mismatch")
    spec = importlib.util.spec_from_file_location("pinned_workspace_binder", path)
    if spec is None or spec.loader is None:
        raise owner.Refusal("pinned Workspace binder unavailable")
    module = importlib.util.module_from_spec(spec)
    # Compile the verified bytes themselves; import loaders may reuse cached pyc.
    exec(compile(payload, str(path), "exec"), module.__dict__)  # noqa: S102
    return module


def closed_plan(manifest: bytes, lock: bytes) -> tuple[dict[str, str], dict[str, str]]:
    """Validate RAW identities before the owner's dictionary-based comparison.

    Only exactly reviewed (manifest, lock) pairs are admitted, each selected to
    its own immutable baseline. No dependency movement or unpublished version is
    admitted.
    """
    selected = select_baseline(owner.sha256_hex(manifest), owner.sha256_hex(lock))
    private = selected.private
    try:
        manifest_doc = tomllib.loads(manifest.decode("utf-8"))
        lock_doc = tomllib.loads(lock.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError):
        raise owner.Refusal("unreadable dependency pair") from None
    poetry = manifest_doc.get("tool", {}).get("poetry", {})
    sources = poetry.get("source")
    if sources != [
        {
            "name": owner.INDEX_SOURCE_NAME,
            "url": owner.INDEX_URL,
            "priority": "explicit",
        }
    ]:
        raise owner.Refusal("manifest source is not the exact private index")
    declared: dict[str, str] = {}
    for _, dependencies in owner._poetry_constraint_tables(manifest_doc):
        for name, value in dependencies.items():
            if isinstance(value, dict) and "source" in value:
                if (
                    name not in private
                    or name in declared
                    or value.get("source") != owner.INDEX_SOURCE_NAME
                    or value.get("version") != private[name]
                ):
                    raise owner.Refusal("private manifest identity mismatch")
                declared[name] = value["version"]
    if declared != private:
        raise owner.Refusal("manifest private package set mismatch")

    locked: dict[str, str] = {}
    artifacts: dict[str, str] = {}
    seen_names: set[str] = set()
    seen_hashes: set[str] = set()
    for entry in lock_doc.get("package", []):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise owner.Refusal("unreadable raw lock identity")
        name = entry["name"]
        normal = re.sub(r"[-_.]+", "-", name).lower()
        if name != normal or normal in seen_names:
            raise owner.Refusal("duplicate or aliased raw lock identity")
        seen_names.add(normal)
        source = entry.get("source")
        if name not in private:
            if source is not None:
                raise owner.Refusal("unexpected sourced lock package")
            continue
        if entry.get("version") != private[name] or source != {
            "type": "legacy",
            "url": owner.INDEX_URL,
            "reference": owner.INDEX_SOURCE_NAME,
        }:
            raise owner.Refusal("private lock identity or source mismatch")
        locked[name] = entry["version"]
        files = entry.get("files")
        expected_names = {
            f"{name.replace('-', '_')}-{private[name]}-py3-none-any.whl",
            f"{name.replace('-', '_')}-{private[name]}.tar.gz",
        }
        if not isinstance(files, list) or len(files) != 2:
            raise owner.Refusal("private lock must retain wheel and sdist")
        raw_names: set[str] = set()
        for item in files:
            if not isinstance(item, dict) or set(item) != {"file", "hash"}:
                raise owner.Refusal("malformed private file record")
            filename, digest = item["file"], item["hash"]
            if (
                not isinstance(filename, str)
                or filename not in expected_names
                or filename in raw_names
                or filename in artifacts
                or not isinstance(digest, str)
                or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None
                or digest in seen_hashes
            ):
                raise owner.Refusal("duplicate or malformed private artifact identity")
            raw_names.add(filename)
            seen_hashes.add(digest)
            artifacts[filename] = digest.removeprefix("sha256:")
        if raw_names != expected_names:
            raise owner.Refusal("private wheel/sdist pair mismatch")
    if locked != private or len(artifacts) != 2 * len(private):
        raise owner.Refusal("private lock package set mismatch")
    plan = owner.acquisition_plan(manifest_doc, lock_doc, private[owner.KERNEL])
    if plan != private:
        raise owner.Refusal("owner acquisition plan disagrees with baseline")
    for name, version in plan.items():
        if owner.acquired_matches_lock(artifacts, lock_doc, name, version):
            raise owner.Refusal("raw artifact set disagrees with lock")
    return plan, artifacts


def run_binding(pr: str, head: str) -> dict[str, str]:
    """Only nonsecret, bounded coordinates can enter the receipt."""
    result = {
        "repository": REPOSITORY,
        "reviewed-pr": pr,
        "reviewed-head": head,
        "tooling-revision": TOOLING_REVISION,
        "tooling-sha256": BINDER_SHA256,
    }
    if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY:
        raise owner.Refusal("workflow repository mismatch")
    if os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise owner.Refusal("workflow ref is not main")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        value = os.environ.get(key, "")
        if re.fullmatch(r"[1-9][0-9]*", value) is None:
            raise owner.Refusal("workflow run coordinate unavailable")
        result[key.lower()] = value
    sha = os.environ.get("GITHUB_SHA", "")
    if re.fullmatch(r"[0-9a-f]{40}", sha) is None:
        raise owner.Refusal("trusted main revision unavailable")
    result["trusted-main-sha"] = sha
    workflow_ref = os.environ.get("GITHUB_WORKFLOW_REF", "")
    workflow_sha = os.environ.get("GITHUB_WORKFLOW_SHA", "")
    if workflow_ref != f"{REPOSITORY}/{PRODUCER_PATH}@refs/heads/main":
        raise owner.Refusal("producer workflow path or ref mismatch")
    if workflow_sha != sha:
        raise owner.Refusal("producer workflow revision differs from trusted main")
    workflow = Path(__file__).resolve().parents[1] / PRODUCER_PATH
    if workflow.is_symlink() or not workflow.is_file():
        raise owner.Refusal("trusted producer workflow file unavailable")
    result.update(
        {
            "workflow-ref": workflow_ref,
            "workflow-sha": workflow_sha,
            "workflow-file-sha256": owner.sha256_hex(workflow.read_bytes()),
        }
    )
    return result


def bind(tooling: Path, snapshot: Path, pr: str, head: str) -> None:
    helper = load_binder(tooling)
    number, exact_head = helper.admit_dispatch(
        os.environ.get("GITHUB_REF", ""), pr, head
    )
    receipt = run_binding(str(number), exact_head)
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        raise owner.Refusal("read API token unavailable")
    manifest, lock = helper.bind_snapshot(
        helper._live_fetch(token), REPOSITORY, number, exact_head
    )
    closed_plan(manifest, lock)
    receipt.update(
        {
            "manifest-sha256": owner.sha256_hex(manifest),
            "lock-sha256": owner.sha256_hex(lock),
        }
    )
    snapshot.mkdir(parents=True, exist_ok=False)
    (snapshot / "pyproject.toml").write_bytes(manifest)
    (snapshot / "poetry.lock").write_bytes(lock)
    (snapshot / "binding.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")


@contextmanager
def private_reader(credential: str):
    """One temporary cp-bundle-reader netrc; callers pop the token before curl."""
    if not credential or any(
        char.isspace() or char in '\\"' or ord(char) < 32 for char in credential
    ):
        raise owner.Refusal("credential cannot be represented safely in netrc")
    original_home = os.environ.get("HOME")
    try:
        with tempfile.TemporaryDirectory(prefix="cp-private-home-") as private_home:
            os.chmod(private_home, 0o700)
            netrc = Path(private_home) / ".netrc"
            with netrc.open("x", encoding="utf-8") as stream:
                os.chmod(netrc, 0o600)
                stream.write(
                    f"machine registry.dotmac.io login {READER_USERNAME} "
                    f"password {credential}\n"
                )
            os.environ["HOME"] = private_home
            yield
    finally:
        if original_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = original_home


def acquire(snapshot: Path, out: Path, pr: str, head: str) -> None:
    if (
        re.fullmatch(r"[1-9][0-9]{0,6}", pr) is None
        or re.fullmatch(r"[0-9a-f]{40}", head) is None
    ):
        raise owner.Refusal("reviewed coordinates unavailable")
    if {path.name for path in snapshot.iterdir()} != {
        "pyproject.toml",
        "poetry.lock",
        "binding.json",
    } or any(path.is_symlink() or not path.is_file() for path in snapshot.iterdir()):
        raise owner.Refusal("snapshot is not the bound data-only directory")
    manifest = (snapshot / "pyproject.toml").read_bytes()
    lock = (snapshot / "poetry.lock").read_bytes()
    plan, artifacts = closed_plan(manifest, lock)
    expected = run_binding(pr, head)
    expected.update(
        {
            "manifest-sha256": owner.sha256_hex(manifest),
            "lock-sha256": owner.sha256_hex(lock),
        }
    )
    receipt = json.loads((snapshot / "binding.json").read_text())
    if receipt != expected:
        raise owner.Refusal("snapshot binding changed")
    credential = os.environ.pop("FORGEJO_BUNDLE_READ_TOKEN", "")
    with private_reader(credential):
        owner.acquire(plan, out, expected_artifacts=artifacts)
        (out / "binding.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")
        paths = [path for path in out.rglob("*") if path.is_file()]
        if any(path.is_symlink() for path in out.rglob("*")):
            raise owner.Refusal("bundle contains a symlink")
        if owner.credential_sightings(paths, credential, username=READER_USERNAME):
            raise owner.Refusal("credential encoding found in bundle; upload refused")


def _bootstrap_require(condition: bool, message: str) -> None:
    if not condition:
        raise owner.Refusal(message)


def bootstrap_window(now: datetime | None = None) -> None:
    current = now or datetime.now(UTC)
    _bootstrap_require(
        current < datetime.fromisoformat(BOOTSTRAP_EXPIRES.replace("Z", "+00:00")),
        "finite bootstrap window expired",
    )


def bootstrap_identity(
    env: Any, event: Any, head: str, parents: list[str]
) -> dict[str, str]:
    """Only the wrapper supplies actual Git state and GitHub's event file."""
    approved = env.get("CI_BOOTSTRAP_APPROVED_HEAD", "")
    _bootstrap_require(
        re.fullmatch(r"[0-9a-f]{40}", approved), "bootstrap head is not approved"
    )
    _bootstrap_require(
        env.get("GITHUB_ACTIONS") == "true"
        and env.get("GITHUB_REPOSITORY") == REPOSITORY
        and env.get("GITHUB_REPOSITORY_ID") == str(BOOTSTRAP_REPOSITORY_ID)
        and event.get("repository", {}).get("id") == BOOTSTRAP_REPOSITORY_ID
        and event.get("repository", {}).get("full_name") == REPOSITORY,
        "bootstrap is restricted to the actual same-repository hosted run",
    )
    _bootstrap_require(
        head == env.get("GITHUB_SHA") and re.fullmatch(r"[0-9a-f]{40}", head),
        "actual checkout does not match hosted event SHA",
    )
    name, ref = env.get("GITHUB_EVENT_NAME"), env.get("GITHUB_REF", "")
    if name == "pull_request":
        pr = event.get("pull_request", {})
        _bootstrap_require(
            pr.get("head", {}).get("sha") == approved
            and pr.get("head", {}).get("repo", {}).get("id") == BOOTSTRAP_REPOSITORY_ID
            and pr.get("base", {}).get("repo", {}).get("id") == BOOTSTRAP_REPOSITORY_ID
            and pr.get("base", {}).get("ref") == "main"
            and type(event.get("number")) is int
            and event["number"] > 0
            and ref == f"refs/pull/{event['number']}/merge"
            and re.fullmatch(r"refs/pull/[1-9][0-9]*/merge", ref)
            and len(parents) == 2
            and parents[1] == approved,
            "PR merge checkout/head is not the approved same-repository revision",
        )
    elif name == "workflow_dispatch" and ref == "refs/heads/main":
        # The one admitted manual run on main: the image workflow's own file,
        # on the merge commit whose second parent is the approved head. Any
        # other workflow, or any other shape of commit, is refused.
        _bootstrap_require(
            env.get("GITHUB_WORKFLOW_REF") == IMAGE_ROUTE_WORKFLOW_REF
            and event.get("ref") == ref
            and len(parents) == 2
            and parents[1] == approved,
            "main dispatch is admitted only for the image workflow at the "
            "approved merge",
        )
    elif name == "workflow_dispatch":
        _bootstrap_require(
            ref.startswith("refs/heads/") and head == approved,
            "dispatch checkout is not the approved branch head",
        )
    elif name == "push":
        _bootstrap_require(
            ref == "refs/heads/main"
            and event.get("ref") == ref
            and event.get("after") == head
            and len(parents) == 2
            and parents[1] == approved,
            "main bootstrap requires the approved head as second merge parent",
        )
    else:
        raise owner.Refusal("bootstrap event is not admitted")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        _bootstrap_require(
            re.fullmatch(r"[1-9][0-9]*", env.get(key, "")), "hosted run unavailable"
        )
    return {
        "event": name,
        "checkout_head": head,
        "approved_head": approved,
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
    }


class _BootstrapRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, request: Any, fp: Any, code: int, message: str, headers: Any, newurl: str
    ) -> Any:
        parsed = urllib.parse.urlsplit(newurl)
        _bootstrap_require(
            parsed.scheme == "https"
            and parsed.port in (None, 443)
            and parsed.hostname
            in {
                "github.com",
                "release-assets.githubusercontent.com",
                "objects.githubusercontent.com",
            }
            and parsed.username is None
            and parsed.password is None,
            "unapproved public download redirect",
        )
        return super().redirect_request(request, fp, code, message, headers, newurl)


def bootstrap_download() -> bytes:
    """Fixed public HTTPS only: no proxy, netrc, auth handler or fallback."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _BootstrapRedirect()
    )
    request = urllib.request.Request(  # noqa: S310 - fixed HTTPS release asset
        BOOTSTRAP_URL, headers={"Accept": "application/octet-stream"}
    )
    with opener.open(request, timeout=60) as response:  # noqa: S310 - fixed HTTPS URL
        data = response.read(BOOTSTRAP_SIZE + 1)
    _bootstrap_require(
        len(data) == BOOTSTRAP_SIZE and owner.sha256_hex(data) == BOOTSTRAP_SHA,
        "public bootstrap archive size/hash mismatch",
    )
    return data


def bootstrap_archive(data: bytes) -> dict[str, bytes]:
    """Validate the entire fixed archive before any extraction file actions."""
    _bootstrap_require(
        len(data) == BOOTSTRAP_SIZE and owner.sha256_hex(data) == BOOTSTRAP_SHA,
        "bootstrap archive binding mismatch",
    )
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        _bootstrap_require(
            len(members) == len(BOOTSTRAP_MEMBERS)
            and len({item.filename for item in members}) == len(members)
            and {item.filename for item in members} == set(BOOTSTRAP_MEMBERS)
            and sum(item.file_size for item in members) <= BOOTSTRAP_MAX_UNPACKED,
            "bootstrap ZIP closure/size mismatch",
        )
        result = {}
        for item in members:
            expected_hash, expected_size = BOOTSTRAP_MEMBERS[item.filename]
            path = Path(item.filename)
            _bootstrap_require(
                not path.is_absolute()
                and ".." not in path.parts
                and path.as_posix() == item.filename
                and not item.is_dir()
                and re.fullmatch(r"[A-Za-z0-9_./-]+", item.filename)
                and stat.S_ISREG(item.external_attr >> 16)
                and not item.flag_bits & 1
                and item.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                and item.file_size == expected_size,
                "unsafe bootstrap ZIP member",
            )
            with archive.open(item) as stream:
                payload = stream.read(expected_size + 1)
            _bootstrap_require(
                len(payload) == expected_size
                and owner.sha256_hex(payload) == expected_hash,
                "bootstrap member bytes changed",
            )
            result[item.filename] = payload
    return result


def bootstrap_fetch(out: Path) -> None:
    bootstrap_window()
    _bootstrap_require(
        not out.exists() and not out.is_symlink(),
        "bootstrap fetch requires a fresh output",
    )
    event_path = Path(os.environ.get("GITHUB_EVENT_PATH", "/nonexistent"))
    _bootstrap_require(
        not event_path.is_symlink() and event_path.stat().st_size <= 1048576,
        "hosted event file unavailable",
    )
    event = json.loads(event_path.read_text())

    def git(*arguments: str) -> str:
        return subprocess.run(  # noqa: S603 - fixed Git arguments, no shell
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

    head = git("rev-parse", "HEAD")
    state = git("rev-list", "--parents", "-n", "1", "HEAD").split()
    _bootstrap_require(state and state[0] == head, "actual Git checkout unavailable")
    identity = bootstrap_identity(os.environ, event, head, state[1:])
    members = bootstrap_archive(bootstrap_download())
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name, payload in members.items():
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        path.chmod(0o444)
    origin = {
        "kind": "FINITE_PUBLIC_OPERATOR_BOOTSTRAP",
        "archive_sha256": BOOTSTRAP_SHA,
        "expires": BOOTSTRAP_EXPIRES,
        "repository": REPOSITORY,
        "repository_id": BOOTSTRAP_REPOSITORY_ID,
        "normal_producer_admission": False,
        "operator_only_provenance": True,
        "hosted_identity": identity,
    }
    (out / "bootstrap-origin.json").write_text(
        json.dumps(origin, sort_keys=True) + "\n"
    )
    (out / "bootstrap-origin.json").chmod(0o444)
    bootstrap_verify_inputs(out)


def bootstrap_verify_inputs(inputs: Path) -> dict[str, Any]:
    bootstrap_window()
    _bootstrap_require(
        inputs.is_dir() and not inputs.is_symlink(), "invalid bootstrap input root"
    )
    actual = set()
    expected = set(BOOTSTRAP_MEMBERS) | {"bootstrap-origin.json"}
    for path in inputs.rglob("*"):
        name = path.relative_to(inputs).as_posix()
        _bootstrap_require(not path.is_symlink(), "bootstrap symlink refused")
        if path.is_dir():
            _bootstrap_require(
                any(item.startswith(name + "/") for item in expected),
                "extra input directory",
            )
            continue
        _bootstrap_require(
            stat.S_ISREG(path.stat().st_mode), "bootstrap nonregular input"
        )
        actual.add(name)
        if name in BOOTSTRAP_MEMBERS:
            value, size = BOOTSTRAP_MEMBERS[name]
            _bootstrap_require(
                path.stat().st_size == size
                and owner.sha256_hex(path.read_bytes()) == value,
                "bootstrap mounted file binding mismatch",
            )
    _bootstrap_require(actual == expected, "bootstrap mounted file closure mismatch")
    origin_path = inputs / "bootstrap-origin.json"
    _bootstrap_require(origin_path.stat().st_size <= 8192, "oversized bootstrap origin")
    origin = json.loads(origin_path.read_text())
    _bootstrap_require(
        set(origin)
        == {
            "kind",
            "archive_sha256",
            "expires",
            "repository",
            "repository_id",
            "normal_producer_admission",
            "operator_only_provenance",
            "hosted_identity",
        }
        and origin["kind"] == "FINITE_PUBLIC_OPERATOR_BOOTSTRAP"
        and origin["archive_sha256"] == BOOTSTRAP_SHA
        and origin["expires"] == BOOTSTRAP_EXPIRES
        and origin["repository"] == REPOSITORY
        and origin["repository_id"] == BOOTSTRAP_REPOSITORY_ID
        and origin["normal_producer_admission"] is False
        and origin["operator_only_provenance"] is True,
        "bootstrap origin is not the separate operator receipt",
    )
    identity = origin["hosted_identity"]
    _bootstrap_require(
        set(identity)
        == {"event", "checkout_head", "approved_head", "run_id", "run_attempt"}
        and identity["event"] in {"pull_request", "push", "workflow_dispatch"}
        and all(
            re.fullmatch(r"[0-9a-f]{40}", identity[key])
            for key in ("checkout_head", "approved_head")
        )
        and all(
            re.fullmatch(r"[1-9][0-9]*", identity[key])
            for key in ("run_id", "run_attempt")
        ),
        "bootstrap hosted origin malformed",
    )
    return origin


def bootstrap_pair(
    manifest: bytes, lock: bytes, selected: Baseline | None = None
) -> dict[str, Any]:
    """Admit an installable pair of the selected baseline (default: the finite
    bootstrap baseline, which therefore refuses every newer pair)."""
    selected = selected or a8_baseline()
    _bootstrap_require(
        (owner.sha256_hex(manifest), owner.sha256_hex(lock)) in selected.allowed_pairs,
        "application pair is not a finite bootstrap baseline",
    )
    parsed = tomllib.loads(lock.decode())
    doc = tomllib.loads(manifest.decode())
    _bootstrap_require(
        not owner.manifest_problems(doc, "0.1.0a100")
        and not owner.lock_wheel_problems(parsed),
        "bootstrap manifest/wheel guard refused",
    )
    artifacts = {
        name: digest
        for name, digest in selected.archives().items()
        if "-0.1.0a99" not in name
    }
    _bootstrap_require(
        not owner.hash_problems(parsed, artifacts, "0.1.0a100"),
        "baseline artifact hash guard refused",
    )
    # The pair being admitted decides which versions its own lock must match;
    # the selected baseline's other archives are carried, not required.
    locked_versions = {
        entry["name"]: entry["version"]
        for entry in parsed.get("package", [])
        if entry.get("name") in selected.private
    }
    _bootstrap_require(
        set(locked_versions) == set(selected.private)
        and all(
            version in {selected.private[name], PRIVATE[name]}
            for name, version in locked_versions.items()
        ),
        "bootstrap lock/artifact closure refused",
    )
    for name, version in locked_versions.items():
        _bootstrap_require(
            not owner.acquired_matches_lock(artifacts, parsed, name, version),
            "bootstrap lock/artifact closure refused",
        )
    return parsed


def bootstrap_index(
    inputs: Path, index: Path, selected: Baseline | None = None
) -> None:
    """Closed mirror of the baseline's archives; raw pages stay unfiltered."""
    selected = selected or a8_baseline()
    (index / "baseline/files").mkdir(parents=True)
    for name in selected.private:
        page = index / "baseline/simple" / name
        page.mkdir(parents=True)
        versions = list(selected.index_versions[name])
        offers = [
            Path(path).name
            for path in selected.fixed
            if path.startswith("files/")
            and any(
                owner.artifact_belongs_to(Path(path).name, name, version)
                for version in versions
            )
        ]
        _bootstrap_require(
            not owner.wheel_only_problems(
                [
                    (
                        name,
                        version,
                        [
                            f
                            for f in offers
                            if owner.artifact_belongs_to(f, name, version)
                        ],
                    )
                    for version in versions
                ]
            ),
            "bootstrap index must offer wheels",
        )
        links = []
        for filename in offers:
            shutil.copyfile(
                inputs / "files" / filename, index / "baseline/files" / filename
            )
            digest = selected.fixed["files/" + filename][0]
            links.append(
                f'<a href="../../files/{filename}#sha256={digest}">{filename}</a>'
            )
        (page / "index.html").write_text("\n".join(links) + "\n")
    for path in sorted(index.rglob("*"), reverse=True):
        path.chmod(0o555 if path.is_dir() else 0o444)
    index.chmod(0o555)


@contextmanager
def bootstrap_restored_pair(
    manifest: Path, lock: Path, selected: Baseline | None = None
):
    original = manifest.read_bytes(), lock.read_bytes()
    bootstrap_pair(*original, selected)
    try:
        yield original
    finally:
        manifest.write_bytes(original[0])
        lock.write_bytes(original[1])
        _bootstrap_require(
            (manifest.read_bytes(), lock.read_bytes()) == original,
            "bootstrap exact pair restoration failed",
        )


def bootstrap_environment(ambient: Any, private: Path) -> dict[str, str]:
    """Reject named index credential/config channels, not disposable DB fixtures."""
    for key, value in ambient.items():
        _bootstrap_require(
            not value
            or not re.fullmatch(
                r"FORGEJO.*|POETRY_HTTP_BASIC_.*|POETRY_PYPI_TOKEN_.*|POETRY_REPOSITORIES_.*"
                r"|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|UV_EXTRA_INDEX_URL"
                r"|TWINE_USERNAME|TWINE_PASSWORD|REGISTRY_USERNAME|REGISTRY_PASSWORD|REGISTRY_TOKEN"
                r"|GITHUB_TOKEN|GH_TOKEN|NETRC",
                key.upper(),
            ),
            "bootstrap install refuses index credential/config environment",
        )
    home = Path(ambient.get("HOME", "/nonexistent"))
    _bootstrap_require(
        not (home / ".netrc").exists() and not (home / ".netrc").is_symlink(),
        "ambient netrc refused",
    )
    env = {
        key: value
        for key, value in ambient.items()
        if key
        in {
            "PATH",
            "LANG",
            "VIRTUAL_ENV",
            "POETRY_VIRTUALENVS_CREATE",
            "POETRY_VIRTUALENVS_IN_PROJECT",
            "POETRY_VIRTUALENVS_PATH",
        }
    }
    env.update(
        PATH=env.get("PATH", os.defpath),
        LANG="C.UTF-8",
        PYTHONDONTWRITEBYTECODE="1",
        POETRY_KEYRING_ENABLED="false",
        POETRY_INSTALLER_ONLY_BINARY=":all:",
        POETRY_INSTALLER_RE_RESOLVE="false",
        POETRY_NO_INTERACTION="1",
    )
    for key in (
        "HOME",
        "POETRY_CONFIG_DIR",
        "POETRY_DATA_DIR",
        "POETRY_CACHE_DIR",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
    ):
        directory = private / key.lower()
        directory.mkdir(mode=0o700)
        env[key] = str(directory)
    return env


def bootstrap_install(inputs: Path, only_main: bool = False) -> None:
    bootstrap_verify_inputs(inputs)
    bootstrap_window()
    shared_install(
        inputs,
        only_main,
        verify_inputs=bootstrap_verify_inputs,
        origin="FINITE_PUBLIC_OPERATOR_BOOTSTRAP",
    )


def shared_install(
    inputs: Path,
    only_main: bool = False,
    *,
    verify_inputs: Any,
    origin: str,
    selected: Baseline | None = None,
) -> None:
    """Install an already admitted fixed baseline; provenance stays caller-owned."""
    _bootstrap_require(
        origin in {"FINITE_PUBLIC_OPERATOR_BOOTSTRAP", "PROTECTED_MAIN_PRIVATE_INPUTS"},
        "input provenance is not supported",
    )
    verify_inputs(inputs)
    from importlib.metadata import version

    _bootstrap_require(version("poetry") == "2.4.1", "Poetry-own Python 2.4.1 required")
    app = Path.cwd()
    _bootstrap_require(
        not (app / "poetry.toml").exists() and not (app / "poetry.toml").is_symlink(),
        "ambient project Poetry config refused",
    )
    manifest, lock = app / "pyproject.toml", app / "poetry.lock"
    _bootstrap_require(
        not manifest.is_symlink() and not lock.is_symlink(),
        "application pair symlink refused",
    )
    with tempfile.TemporaryDirectory(prefix="cp-bootstrap-install-") as temporary:
        private = Path(temporary)
        env = bootstrap_environment(os.environ, private)
        # Only the child receives the isolated install environment.
        # Locker hashes parsed input directly; the parent environment is unchanged.
        index = private / "index"
        bootstrap_index(inputs, index, selected)

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *unused: Any) -> None:
                pass

        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 8899), functools.partial(Quiet, directory=str(index))
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with bootstrap_restored_pair(manifest, lock, selected) as original:
                before = tomllib.loads(original[1].decode())
                mirrored = owner.point_at_mirror(original[0].decode(), BOOTSTRAP_MIRROR)
                expected_manifest = tomllib.loads(original[0].decode())
                expected_manifest["tool"]["poetry"]["source"][0]["url"] = (
                    BOOTSTRAP_MIRROR
                )
                _bootstrap_require(
                    tomllib.loads(mirrored) == expected_manifest,
                    "manifest mirror escaped plan",
                )
                text = original[1].decode()
                needle = 'url = "' + owner.INDEX_URL + '"'
                _bootstrap_require(
                    text.count(needle) == 7 and text.count(owner.INDEX_URL) == 7,
                    "lock source closure mismatch",
                )
                edited = text.replace(needle, 'url = "' + BOOTSTRAP_MIRROR + '"')
                expected_lock = copy.deepcopy(before)
                for package in expected_lock["package"]:
                    if package.get("source", {}).get("url") == owner.INDEX_URL:
                        package["source"]["url"] = BOOTSTRAP_MIRROR
                _bootstrap_require(
                    tomllib.loads(edited) == expected_lock, "lock mirror escaped plan"
                )
                manifest.write_text(mirrored)
                lock.write_text(edited)
                content_hash = owner.poetry_content_hash(manifest, lock)
                lock.write_text(owner.set_content_hash(edited, content_hash))
                expected_lock["metadata"]["content-hash"] = content_hash
                _bootstrap_require(
                    tomllib.loads(lock.read_text()) == expected_lock,
                    "content hash escaped plan",
                )
                command = [
                    sys.executable,
                    "-I",
                    "-B",
                    "-m",
                    "poetry",
                    "--no-plugins",
                    "install",
                    "--no-interaction",
                    "--no-ansi",
                ]
                if only_main:
                    command.extend(["--only", "main", "--no-root"])
                subprocess.run(  # noqa: S603 - fixed interpreter and Poetry arguments
                    command, cwd=app, env=env, check=True, shell=False, timeout=900
                )
                _bootstrap_require(
                    manifest.read_text() == mirrored
                    and tomllib.loads(lock.read_text()) == expected_lock,
                    "install changed temporary pair",
                )
                verify_inputs(inputs)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    print(
        json.dumps(
            {
                "origin": origin,
                "normal_producer_admission": origin == "PROTECTED_MAIN_PRIVATE_INPUTS",
                "pair_restored": True,
                "published": False,
            },
            sort_keys=True,
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "operation", choices=("bind", "acquire", "bootstrap-fetch", "bootstrap-install")
    )
    parser.add_argument("--tooling", type=Path)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--only-main", action="store_true")
    args = parser.parse_args()
    try:
        pr, head = (
            os.environ.get("REVIEWED_PR", ""),
            os.environ.get("REVIEWED_HEAD", ""),
        )
        if args.operation == "bootstrap-fetch" and args.out is not None:
            _bootstrap_require(
                args.tooling is None
                and args.snapshot is None
                and args.inputs is None
                and not args.only_main,
                "bootstrap fetch arguments differ",
            )
            bootstrap_fetch(args.out)
        elif args.operation == "bootstrap-install" and args.inputs is not None:
            _bootstrap_require(
                args.tooling is None and args.snapshot is None and args.out is None,
                "bootstrap install arguments differ",
            )
            bootstrap_install(args.inputs, args.only_main)
        elif (
            args.operation == "bind"
            and args.tooling is not None
            and args.snapshot is not None
        ):
            bind(args.tooling, args.snapshot, pr, head)
        elif (
            args.operation == "acquire"
            and args.out is not None
            and args.snapshot is not None
        ):
            acquire(args.snapshot, args.out, pr, head)
        else:
            raise owner.Refusal("operation arguments unavailable")
    except Exception:
        # Neither candidate data nor downloader/credential exception text is a log.
        print("private artifact producer refused", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
