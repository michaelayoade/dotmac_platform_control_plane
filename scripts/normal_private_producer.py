#!/usr/bin/env python3
"""Assemble a normal, bound private-input closure using existing transfer owners.

Source preparation does not activate the environment, token or dispatch. Only the
existing baseline binder/acquirer admits a producer run; old operator-bootstrap
bytes and receipts never supply normal producer provenance.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

import kernel_floor
import kernel_lock as owner
import warm_reviewed_private_artifacts as baseline

PROFILE_SCHEMA = "dotmac.cp-private-inputs/1"
EXCLUDED_KERNEL = "0.1.0a99"
CURRENT_MANIFEST = baseline.BOOTSTRAP_PAIR_HASHES["bootstrap-main"]
HISTORICAL_MANIFEST = baseline.BOOTSTRAP_PAIR_HASHES["historical"]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise owner.Refusal(message)


def regular(path: Path) -> None:
    require(
        not path.is_symlink() and stat.S_ISREG(path.stat().st_mode),
        "normal inputs require regular data files",
    )


def pair_bytes(
    path: Path, expected_manifest: str, expected_lock: str | None = None
) -> tuple[bytes, bytes]:
    require(path.is_dir() and not path.is_symlink(), "pair directory unavailable")
    manifest, lock = path / "pyproject.toml", path / "poetry.lock"
    regular(manifest)
    regular(lock)
    data = manifest.read_bytes(), lock.read_bytes()
    require(
        owner.sha256_hex(data[0]) == expected_manifest
        and owner.sha256_hex(data[1]) == (expected_lock or baseline.LOCK_SHA256),
        "normal producer pair is outside the current/historical baseline",
    )
    return data


def reviewed_archives(baseline_id: str | None = None) -> dict[str, str]:
    """Reuse reviewed immutable archive hashes, never bootstrap artifact bytes."""
    members = (
        baseline.normal_definition(baseline_id)["files"]
        if baseline_id is not None
        else baseline.BOOTSTRAP_MEMBERS
    )
    found = {
        Path(name).name: value[0]
        for name, value in members.items()
        if name.startswith("files/")
    }
    require(
        len(found) == (18 if baseline_id is not None else 16),
        "reviewed sixteen-archive closure unavailable",
    )
    return found


def verify_archives(directory: Path, expected: dict[str, str]) -> None:
    require(
        directory.is_dir() and not directory.is_symlink(),
        "archive directory unavailable",
    )
    require(
        {path.name for path in directory.iterdir()} == set(expected),
        "normal archive set differs from reviewed closure",
    )
    for name, value in expected.items():
        require(Path(name).name == name, "unsafe archive name")
        path = directory / name
        regular(path)
        require(
            owner.sha256_hex(path.read_bytes()) == value, "normal archive bytes changed"
        )


def derive_excluded(page: Path) -> str:
    regular(page)
    versions = kernel_floor.index_versions(page.read_text(encoding="utf-8"))
    excluded = kernel_floor.newest_excluded(baseline.PRIVATE[owner.KERNEL], versions)
    require(
        excluded == EXCLUDED_KERNEL,
        "fresh full index derives an unreviewed excluded kernel",
    )
    return excluded


def data_inventory(root: Path, expected: set[str]) -> dict[str, dict[str, Any]]:
    require(root.is_dir() and not root.is_symlink(), "normal output root unavailable")
    inventory = {}
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        require(not path.is_symlink(), "normal input bundle contains a symlink")
        if path.is_dir():
            require(
                any(item.startswith(name + "/") for item in expected),
                "normal input bundle contains an extra directory",
            )
            continue
        regular(path)
        if name == "normal-inputs.json":
            continue
        require(
            name in expected and path.stat().st_size > 0,
            "unexpected or empty normal input",
        )
        inventory[name] = {
            "sha256": owner.sha256_hex(path.read_bytes()),
            "size": path.stat().st_size,
        }
    require(set(inventory) == expected, "normal input file closure mismatch")
    return inventory


def acquire(snapshot: Path, historical: Path, out: Path, pr: str, head: str) -> None:
    """Acquire fresh registry data; scan the entire final data-only output."""
    require(
        not out.exists() and not out.is_symlink(),
        "normal producer output must be fresh",
    )
    regular(snapshot / "pyproject.toml")
    selected = (
        baseline.NORMAL_A18_ID
        if owner.sha256_hex((snapshot / "pyproject.toml").read_bytes())
        == baseline.NORMAL_A18_MANIFEST
        else None
    )
    definition = baseline.normal_definition(selected) if selected is not None else None
    current_manifest = (
        definition["manifest"] if definition is not None else CURRENT_MANIFEST
    )
    current_lock = (
        definition["lock"] if definition is not None else baseline.LOCK_SHA256
    )
    current_pair = pair_bytes(snapshot, current_manifest, current_lock)
    historical_pair = pair_bytes(historical, HISTORICAL_MANIFEST)
    _, locked = (
        baseline.normal_closed_plan(*current_pair)
        if selected is not None
        else baseline.closed_plan(*current_pair)
    )
    all_archives = reviewed_archives(selected)
    extra = {
        name: digest for name, digest in all_archives.items() if name not in locked
    }
    require(
        len(locked) == 14
        and len(extra) == (4 if selected is not None else 2)
        and locked | extra == all_archives,
        "reviewed archive plan differs from bound baseline",
    )
    # baseline.acquire pops this from the environment before any curl. Retain it
    # only in-process for the separate supplementary reader and final raw scan.
    credential = os.environ.get("FORGEJO_BUNDLE_READ_TOKEN", "")
    with tempfile.TemporaryDirectory(
        prefix="cp-normal-inputs-", dir=out.parent
    ) as temporary:
        private = Path(temporary)
        acquired = private / "baseline"
        if selected is None:
            baseline.acquire(snapshot, acquired, pr, head)
        else:
            baseline.acquire(
                snapshot, acquired, pr, head, plan_validator=baseline.normal_closed_plan
            )
        require(
            "FORGEJO_BUNDLE_READ_TOKEN" not in os.environ,
            "baseline acquirer did not remove the credential environment",
        )
        verify_archives(acquired / "files", locked)
        binding = json.loads((acquired / "binding.json").read_text())
        require(
            binding == json.loads((snapshot / "binding.json").read_text()),
            "bound snapshot changed during acquisition",
        )
        require(
            set(path.name for path in (acquired / "pages").iterdir())
            == {name + ".html" for name in baseline.PRIVATE},
            "full private page closure mismatch",
        )
        derive_excluded(acquired / "pages" / (owner.KERNEL + ".html"))
        supplemental = private / "excluded"
        with baseline.private_reader(credential):
            result = owner.acquire(
                {
                    owner.KERNEL: EXCLUDED_KERNEL,
                    **(
                        {
                            "dotmac-deployment-control": baseline.PRIVATE[
                                "dotmac-deployment-control"
                            ]
                        }
                        if selected is not None
                        else {}
                    ),
                },
                supplemental,
                expected_artifacts=extra,
            )
        require(result == extra, "supplemental acquired digest record changed")
        verify_archives(supplemental / "files", extra)
        derive_excluded(supplemental / "pages" / (owner.KERNEL + ".html"))
        require(
            pair_bytes(snapshot, current_manifest, current_lock) == current_pair
            and pair_bytes(historical, HISTORICAL_MANIFEST) == historical_pair,
            "source pair changed during acquisition",
        )
        staged = private / "output"
        staged.mkdir(mode=0o700, parents=False, exist_ok=False)
        files = staged / "files"
        files.mkdir()
        for name in all_archives:
            source = supplemental if name in extra else acquired
            shutil.copyfile(source / "files" / name, files / name)
        pages = staged / "upstream-pages"
        pages.mkdir()
        for name in baseline.PRIVATE:
            source = acquired / "pages" / (name + ".html")
            regular(source)
            # Preserve the full fresh upstream response, never filtered mirror HTML.
            shutil.copyfile(source, pages / source.name)
        for name, pair in (
            ("bootstrap-main", current_pair),
            ("historical", historical_pair),
        ):
            target = staged / "pairs" / name
            target.mkdir(parents=True)
            (target / "pyproject.toml").write_bytes(pair[0])
            (target / "poetry.lock").write_bytes(pair[1])
        expected = {"files/" + name for name in all_archives}
        expected |= {"upstream-pages/" + name + ".html" for name in baseline.PRIVATE}
        expected |= {
            "pairs/" + lane + "/" + name
            for lane in ("bootstrap-main", "historical")
            for name in ("pyproject.toml", "poetry.lock")
        }
        require(
            len(expected) == (29 if selected is not None else 27),
            "normal data closure is not twenty-seven files",
        )
        manifest = {
            "schema": "dotmac.cp-private-inputs/2"
            if selected is not None
            else PROFILE_SCHEMA,
            **({"baseline_id": selected} if selected is not None else {}),
            "binding": binding,
            "excluded_kernel": EXCLUDED_KERNEL,
            "files": data_inventory(staged, expected),
        }
        (staged / "normal-inputs.json").write_text(
            json.dumps(manifest, sort_keys=True, indent=2) + "\n"
        )
        require(
            data_inventory(staged, expected) == manifest["files"],
            "normal output changed during assembly",
        )
        verify_archives(files, all_archives)
        paths = [path for path in staged.rglob("*") if path.is_file()]
        for path in paths:
            regular(path)
        require(
            not owner.credential_sightings(
                paths, credential, username=baseline.READER_USERNAME
            ),
            "credential encoding found in normal inputs; upload refused",
        )
        require(
            not out.exists() and not out.is_symlink(),
            "normal producer output appeared before promotion",
        )
        staged.rename(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("operation", choices=("bind", "acquire"))
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--tooling", type=Path)
    parser.add_argument("--historical", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    try:
        pr, head = (
            os.environ.get("REVIEWED_PR", ""),
            os.environ.get("REVIEWED_HEAD", ""),
        )
        if (
            args.operation == "bind"
            and args.tooling is not None
            and args.historical is None
            and args.out is None
        ):
            baseline.bind(
                args.tooling,
                args.snapshot,
                pr,
                head,
                plan_validator=baseline.normal_closed_plan,
            )
        elif (
            args.operation == "acquire"
            and args.historical is not None
            and args.out is not None
            and args.tooling is None
        ):
            acquire(args.snapshot, args.historical, args.out, pr, head)
        else:
            raise owner.Refusal("normal producer operation arguments unavailable")
    except Exception:
        # Downloader, candidate and credential exception text never becomes a log.
        print("normal private input producer refused", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
