"""The bindings wheel record (P-CP1 AB-13): `scripts/bindings_wheel.py`.

Real zips built in a temp directory stand in for the wheel; nothing is built with
Poetry here (the job does that, in CI, on the exact revision).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent.parent


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "bindings_wheel_under_test", REPO / "scripts" / "bindings_wheel.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool = _tool()
SHA = "a" * 40
REFERENCE = "ghcr.io/example/image@sha256:" + "b" * 64
ENTRY = "[dotmac_deployment_foundation.execution_bindings]\n" + (
    "dotmac-control-plane = vendor_cp.deployment.foundation_bindings:bindings\n"
)
SOURCES = {
    "vendor_cp/__init__.py": "",
    "vendor_cp/deployment/__init__.py": "",
    "vendor_cp/deployment/foundation_bindings.py": (
        "from vendor_cp.deployment import helper\n"
        "def bindings():\n    import dotmac_deployment_foundation\n"
    ),
    "vendor_cp/deployment/helper.py": "import cryptography\n",
    "vendor_cp/server_only.py": "import sqlalchemy\n",
}


def _wheel(
    tmp_path: Path,
    *,
    entry: str = ENTRY,
    sources: dict[str, str] | None = None,
    metadata: str = (
        "Name: dotmac-vendor-control-plane\nRequires-Dist: cryptography (>=1)\n"
    ),
) -> Path:
    path = tmp_path / "dotmac_vendor_control_plane-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in (SOURCES if sources is None else sources).items():
            archive.writestr(name, text)
        archive.writestr(
            "dotmac_vendor_control_plane-0.1.0.dist-info/entry_points.txt", entry
        )
        archive.writestr(
            "dotmac_vendor_control_plane-0.1.0.dist-info/METADATA", metadata
        )
    return path


def _distributions(wheel: Path, *, digest: str | None = None) -> dict[str, Any]:
    return {
        "contract": "dotmac-distribution-digests/1",
        "files": [
            {
                "filename": wheel.name,
                "size_bytes": wheel.stat().st_size,
                "sha256": digest
                or "sha256:" + hashlib.sha256(wheel.read_bytes()).hexdigest(),
            }
        ],
    }


def _record(tmp_path: Path, **kwargs: Any) -> dict[str, Any]:
    wheel = _wheel(tmp_path, **kwargs)
    return tool.build_record(
        wheel=wheel,
        distributions=_distributions(wheel),
        source_revision=SHA,
        reference=REFERENCE,
    )


def test_a_good_wheel_is_recorded_by_hash_beside_its_image(tmp_path: Path) -> None:
    record = _record(tmp_path)
    wheel = next(tmp_path.glob("*.whl"))
    assert (
        record["wheel"]["sha256"]
        == "sha256:" + hashlib.sha256(wheel.read_bytes()).hexdigest()
    )
    assert record["matches_image_wheel"] is True
    assert record["source_revision"] == SHA and record["image_reference"] == REFERENCE
    assert record["closure"]["external_imports"] == [
        "cryptography",
        "dotmac_deployment_foundation",
    ]
    assert record["closure"]["internal_modules"] == 4
    assert record["requires_dist"] == ["cryptography (>=1)"]


def test_a_wheel_that_differs_from_the_images_is_reported_not_refused(
    tmp_path: Path,
) -> None:
    wheel = _wheel(tmp_path)
    record = tool.build_record(
        wheel=wheel,
        distributions=_distributions(wheel, digest="sha256:" + "c" * 64),
        source_revision=SHA,
        reference=REFERENCE,
    )
    assert record["matches_image_wheel"] is False
    assert record["wheel"]["sha256"] != record["image_wheel_sha256"]


@pytest.mark.parametrize(
    "entry",
    [
        "",
        ENTRY + "other = vendor_cp.deployment.helper:x\n",
        ENTRY.replace("dotmac-control-plane", "compose-host"),
        ENTRY.replace(":bindings", ":other"),
    ],
)
def test_exactly_one_entry_with_exactly_the_declared_value(
    tmp_path: Path, entry: str
) -> None:
    with pytest.raises(tool.Refusal):
        _record(tmp_path, entry=entry)


@pytest.mark.parametrize(
    "module",
    ["sqlalchemy", "psycopg", "dotmac_kernel", "fastapi", "alembic"],
)
def test_a_reachable_database_or_server_dependency_refuses_even_if_lazy(
    tmp_path: Path, module: str
) -> None:
    sources = {
        **SOURCES,
        "vendor_cp/deployment/helper.py": f"def f():\n    import {module}\n",
    }
    with pytest.raises(tool.Refusal, match="database or server"):
        _record(tmp_path, sources=sources)


def test_a_server_module_outside_the_closure_does_not_refuse(tmp_path: Path) -> None:
    """`server_only` imports sqlalchemy but nothing reachable imports it."""
    assert "vendor_cp.server_only" not in _record_closure(tmp_path)["internal"]


def _record_closure(tmp_path: Path) -> dict[str, Any]:
    return tool.import_closure(tool.sources_from_wheel(_wheel(tmp_path)))


def test_a_from_import_of_a_submodule_and_a_relative_import_are_followed() -> None:
    sources = {
        "vendor_cp": "",
        "vendor_cp.deployment": "",
        "vendor_cp.deployment.foundation_bindings": (
            "from vendor_cp.deployment import a\nfrom . import b\n"
        ),
        "vendor_cp.deployment.a": "",
        "vendor_cp.deployment.b": "import psycopg\n",
    }
    closure = tool.import_closure(sources)
    assert "vendor_cp.deployment.a" in closure["internal"]
    assert tool.forbidden_reached(closure) == {"psycopg": ["vendor_cp.deployment.b"]}


@pytest.mark.parametrize("revision", ["main", "abc", "A" * 40, SHA + "0"])
def test_the_revision_must_be_a_peeled_commit(tmp_path: Path, revision: str) -> None:
    wheel = _wheel(tmp_path)
    with pytest.raises(tool.Refusal):
        tool.build_record(
            wheel=wheel,
            distributions=_distributions(wheel),
            source_revision=revision,
            reference=REFERENCE,
        )


@pytest.mark.parametrize(
    "distributions",
    [
        {},
        {"contract": "other/1", "files": []},
        {"contract": "dotmac-distribution-digests/1", "files": []},
        {
            "contract": "dotmac-distribution-digests/1",
            "files": [{"filename": "x.whl", "sha256": "not-a-digest"}],
        },
    ],
)
def test_an_unusable_image_distributions_record_is_refused(
    distributions: dict[str, Any],
) -> None:
    with pytest.raises(tool.Refusal):
        tool.image_wheel_digest(distributions)


def test_a_path_escaping_the_package_is_refused(tmp_path: Path) -> None:
    sources = {**SOURCES, "vendor_cp/../evil.py": ""}
    with pytest.raises(tool.Refusal):
        tool.sources_from_wheel(_wheel(tmp_path, sources=sources))


def test_the_command_writes_the_record_only_on_success(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wheel = _wheel(tmp_path)
    dist = tmp_path / "d.json"
    dist.write_text(json.dumps(_distributions(wheel)))
    out = tmp_path / "record.json"
    args = [
        "record",
        "--wheel",
        str(wheel),
        "--distributions",
        str(dist),
        "--source-revision",
        SHA,
        "--reference",
        REFERENCE,
        "--out",
        str(out),
    ]
    assert tool.main(args) == 0
    assert json.loads(out.read_text())["contract"] == "dotmac-bindings-wheel/1"
    out.unlink()
    args[args.index(SHA)] = "main"
    assert tool.main(args) == 1
    assert not out.exists()
    assert "refused" in capsys.readouterr().err


def test_the_production_image_workflow_builds_the_wheel_from_the_image_revision() -> (
    None
):
    text = (REPO / ".github" / "workflows" / "production-image.yml").read_text()
    job = text.split("\n  bindings-wheel:\n", 1)[1]
    assert "needs: candidate" in job
    assert "ref: ${{ needs.candidate.outputs.source_sha }}" in job
    assert 'test "$(git rev-parse HEAD)" = "$SOURCE_SHA"' in job
    assert "scripts/bindings_wheel.py record" in job
    assert "release-receipt-${{ needs.candidate.outputs.source_sha }}" in job
    # no credential, no dependency install, no publication
    for forbidden in ("secrets.", "poetry install", "docker push", "packages: write"):
        assert forbidden not in job, forbidden
    # it is a consumer of the image job: nothing in the candidate job waits on it
    assert "bindings-wheel" not in text.split("\n  bindings-wheel:\n", 1)[0]
