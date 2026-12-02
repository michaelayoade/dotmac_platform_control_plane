#!/usr/bin/env python3
"""The CP bindings wheel: identity record and import-closure proof (AB-13).

The target's agent venv installs the CP distribution so Foundation's discovery
finds exactly one `dotmac_deployment_foundation.execution_bindings` entry
(`dotmac-control-plane`). That wheel is built from the SAME commit as the image
(`production-image.yml`, job `bindings-wheel`) and installed on the target by
sha256 (`pip --no-index --require-hashes`, WP10 E3). This module is what the job
runs, and what the architecture test imports, so the claim "no database is
reachable from the bindings" is measured by one implementation in both places.

Standard library only. It reads a wheel (a zip) or a source tree; it executes
nothing from either.

    bindings_wheel.py record --wheel W --distributions D --source-revision SHA
                             --reference REF --out record.json

Exit 0 and a record, or exit 1 and a reason; the record is written only on success.

What it proves, each a refusal when false:

* the wheel declares exactly ONE `dotmac_deployment_foundation.execution_bindings`
  entry, named `dotmac-control-plane`, pointing at `foundation_bindings:bindings`;
* the static import closure of that module INSIDE the wheel (every `import`,
  including those in function bodies) reaches no database driver, ORM,
  migration tool, Kernel or web framework DIRECTLY. Control and Foundation are
  other distributions and are listed, not walked: importing Control loads
  SQLAlchemy, the Kernel and FastAPI as libraries. That is accepted as "no
  database driver, DSN, engine or connection on the target", and the runtime
  test pins the loaded set. The wheel is installed on the target `--no-deps`
  from an explicit hash list (no psycopg, alembic or uvicorn).

What it records, never proves: the wheel's sha256 against the image's own
`distributions.json` wheel entry (`matches_image_wheel`). A zip is not
guaranteed reproducible, so a mismatch is reported, not fatal; the target installs
the recorded sha, so what is installed is exactly what the record names.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
import zipfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Final

CONTRACT: Final = "dotmac-bindings-wheel/1"
ENTRY_GROUP: Final = "dotmac_deployment_foundation.execution_bindings"
ENTRY_NAME: Final = "dotmac-control-plane"
ENTRY_VALUE: Final = "vendor_cp.deployment.foundation_bindings:bindings"
ENTRY_MODULE: Final = "vendor_cp.deployment.foundation_bindings"
PACKAGE: Final = "vendor_cp"
#: Never reachable, by any import, from the bindings: the target holds no
#: database path, and the Kernel and the web stack are the server's.
FORBIDDEN_EXTERNAL: Final = frozenset(
    {
        "sqlalchemy",
        "psycopg",
        "psycopg2",
        "psycopg_pool",
        "asyncpg",
        "alembic",
        "dotmac_kernel",
        "fastapi",
        "starlette",
        "uvicorn",
    }
)
#: Other distributions the bindings import; their own dependencies are not walked.
#: (Control is imported with the client and loads SQLAlchemy, the Kernel and
#: FastAPI as libraries; Foundation is imported on use.)
OTHER_DISTRIBUTIONS: Final = frozenset(
    {"dotmac_deployment_control", "dotmac_deployment_foundation"}
)
_DIGEST: Final = re.compile(r"sha256:[0-9a-f]{64}")
_STDLIB: Final = frozenset(sys.stdlib_module_names)


class Refusal(Exception):
    """A closed refusal. Names only; never a value from the wheel."""


def sha256_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# ── sources: a wheel or a tree, read as text ────────────────────────────────


def sources_from_wheel(wheel: Path) -> dict[str, str]:
    """`{module name: source}` for every `vendor_cp` module in the wheel."""
    out: dict[str, str] = {}
    try:
        with zipfile.ZipFile(wheel) as archive:
            for info in archive.infolist():
                name = info.filename
                if not name.startswith(f"{PACKAGE}/") or not name.endswith(".py"):
                    continue
                if name.startswith("/") or ".." in name.split("/"):
                    raise Refusal("the wheel carries a path that escapes the package")
                out[_module_name(name)] = archive.read(info).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError, OSError):
        raise Refusal("the wheel cannot be read as a zip of UTF-8 sources") from None
    return out


def sources_from_tree(src: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for path in sorted((src / PACKAGE).rglob("*.py")):
        out[_module_name(path.relative_to(src).as_posix())] = path.read_text(
            encoding="utf-8"
        )
    return out


def _module_name(relative: str) -> str:
    parts = relative[: -len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


# ── the closure ─────────────────────────────────────────────────────────────


def _imports(
    module: str, source: str, *, is_package: bool
) -> Iterable[tuple[str, tuple[str, ...]]]:
    """`(module, names)` for every import statement, lazy ones included."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        raise Refusal(f"module {module} does not parse") from None
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, ()
        elif isinstance(node, ast.ImportFrom):
            target = node.module or ""
            if node.level:
                base = module.split(".")
                if not is_package:
                    base = base[:-1]
                base = base[: len(base) - (node.level - 1)]
                target = ".".join([*base, *([target] if target else [])])
            yield target, tuple(alias.name for alias in node.names)


def import_closure(
    sources: Mapping[str, str], entry: str = ENTRY_MODULE
) -> dict[str, Any]:
    """Every `vendor_cp` module reachable from `entry`, and every external name.

    Importing a submodule imports its parent packages, so those join the closure.
    """
    if entry not in sources:
        raise Refusal("the entry module is not in the wheel")
    packages = {
        name for name in sources if any(o.startswith(name + ".") for o in sources)
    }
    seen: set[str] = set()
    external: dict[str, set[str]] = {}
    pending = [entry]
    while pending:
        module = pending.pop()
        if module in seen:
            continue
        if module not in sources:
            continue
        seen.add(module)
        parts = module.split(".")
        pending.extend(".".join(parts[:i]) for i in range(1, len(parts)))
        for target, names in _imports(
            module, sources[module], is_package=module in packages
        ):
            root = target.split(".")[0]
            if root == PACKAGE:
                pending.append(target)
                pending.extend(f"{target}.{name}" for name in names)
            elif root and root not in _STDLIB:
                external.setdefault(root, set()).add(module)
    return {
        "internal": sorted(seen),
        "external": {name: sorted(users) for name, users in sorted(external.items())},
    }


def forbidden_reached(closure: Mapping[str, Any]) -> dict[str, list[str]]:
    return {
        name: users
        for name, users in closure["external"].items()
        if name in FORBIDDEN_EXTERNAL
    }


# ── the wheel's declared entry points and metadata ──────────────────────────


def _dist_info_text(wheel: Path, filename: str) -> str:
    try:
        with zipfile.ZipFile(wheel) as archive:
            names = [
                n
                for n in archive.namelist()
                if n.count("/") == 1
                and n.split("/")[0].endswith(".dist-info")
                and n.endswith("/" + filename)
            ]
            if len(names) != 1:
                raise Refusal(f"the wheel has no single {filename}")
            return archive.read(names[0]).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError, OSError):
        raise Refusal("the wheel cannot be read") from None


def declared_entries(wheel: Path) -> list[tuple[str, str]]:
    """`(name, value)` of every entry in the bindings group."""
    entries: list[tuple[str, str]] = []
    group = None
    for raw in _dist_info_text(wheel, "entry_points.txt").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            group = line[1:-1]
        elif group == ENTRY_GROUP and "=" in line:
            name, value = (part.strip() for part in line.split("=", 1))
            entries.append((name, value))
    return entries


def requires_dist(wheel: Path) -> list[str]:
    return sorted(
        line.split(":", 1)[1].strip()
        for line in _dist_info_text(wheel, "METADATA").splitlines()
        if line.startswith("Requires-Dist:")
    )


def distribution_name(wheel: Path) -> str:
    for line in _dist_info_text(wheel, "METADATA").splitlines():
        if line.startswith("Name:"):
            return line.split(":", 1)[1].strip()
    raise Refusal("the wheel names no distribution")


# ── the record ──────────────────────────────────────────────────────────────


def image_wheel_digest(distributions: Mapping[str, Any]) -> str:
    """The wheel's sha256 in the image's own `distributions.json`."""
    files = distributions.get("files")
    if distributions.get(
        "contract"
    ) != "dotmac-distribution-digests/1" or not isinstance(files, list):
        raise Refusal("the image's distributions record is not the expected contract")
    wheels = [
        f
        for f in files
        if isinstance(f, dict) and str(f.get("filename", "")).endswith(".whl")
    ]
    if len(wheels) != 1 or not _DIGEST.fullmatch(str(wheels[0].get("sha256", ""))):
        raise Refusal("the image's distributions record names no single wheel digest")
    return str(wheels[0]["sha256"])


def build_record(
    *,
    wheel: Path,
    distributions: Mapping[str, Any],
    source_revision: str,
    reference: str,
) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        raise Refusal("the source revision is not a peeled commit")
    entries = declared_entries(wheel)
    if entries != [(ENTRY_NAME, ENTRY_VALUE)]:
        raise Refusal(
            f"the wheel must declare exactly one {ENTRY_GROUP} entry, "
            f"{ENTRY_NAME} = {ENTRY_VALUE}"
        )
    closure = import_closure(sources_from_wheel(wheel))
    reached = forbidden_reached(closure)
    if reached:
        raise Refusal(
            "the bindings import closure reaches a database or server dependency: "
            + ", ".join(sorted(reached))
        )
    data = wheel.read_bytes()
    digest = sha256_of(data)
    image_digest = image_wheel_digest(distributions)
    return {
        "contract": CONTRACT,
        "distribution": distribution_name(wheel),
        "wheel": {
            "filename": wheel.name,
            "sha256": digest,
            "size_bytes": len(data),
        },
        "source_revision": source_revision,
        "image_reference": reference,
        "entry_point": {"group": ENTRY_GROUP, "name": ENTRY_NAME, "value": ENTRY_VALUE},
        "image_wheel_sha256": image_digest,
        "matches_image_wheel": digest == image_digest,
        "closure": {
            "internal_modules": len(closure["internal"]),
            "external_imports": sorted(closure["external"]),
            "other_distributions": sorted(
                set(closure["external"]) & OTHER_DISTRIBUTIONS
            ),
            "install": (
                "pip install --no-deps --no-index --require-hashes, from an "
                "explicit hash list without psycopg, alembic or uvicorn"
            ),
            "note": (
                "importing dotmac_deployment_control loads SQLAlchemy, the Kernel and "
                "FastAPI as libraries; no module in this wheel opens a database "
                "path, and no driver, DSN, engine or connection exists on the "
                "target (architecture test pins the loaded module set)"
            ),
        },
        "requires_dist": requires_dist(wheel),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--wheel", type=Path, required=True)
    rec.add_argument("--distributions", type=Path, required=True)
    rec.add_argument("--source-revision", required=True)
    rec.add_argument("--reference", required=True)
    rec.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        try:
            distributions = json.loads(args.distributions.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise Refusal("the image's distributions record cannot be read") from None
        record = build_record(
            wheel=args.wheel,
            distributions=distributions,
            source_revision=args.source_revision,
            reference=args.reference,
        )
    except Refusal as refusal:
        print(f"bindings wheel refused: {refusal}", file=sys.stderr)
        return 1
    args.out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(
        f"bindings wheel {record['wheel']['sha256']} "
        f"(matches the image's wheel: {record['matches_image_wheel']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
