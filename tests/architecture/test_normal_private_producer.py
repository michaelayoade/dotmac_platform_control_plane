"""Synthetic normal-input assembly and explicit registry-reader scan coverage."""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import kernel_lock as owner  # noqa: E402
import normal_private_producer as producer  # noqa: E402
import warm_reviewed_private_artifacts as baseline  # noqa: E402


def test_default_ci_reader_scan_and_explicit_cp_reader_scan(tmp_path: Path) -> None:
    token = "synthetic-marker-42"
    default = owner.credential_encodings(token)
    assert "base64 basic-auth (ci-reader:...)" in default
    assert (
        default["base64 basic-auth (ci-reader:...)"]
        == base64.b64encode(("ci-reader:" + token).encode()).decode()
    )
    explicit = owner.credential_encodings(token, username=baseline.READER_USERNAME)
    encoded = base64.b64encode(("cp-bundle-reader:" + token).encode())
    assert explicit["base64 basic-auth (cp-bundle-reader:...)"] == encoded.decode()
    path = tmp_path / "binary"
    path.write_bytes(b"\xff" + encoded + b"\x80")
    assert owner.credential_sightings([path], token, username=baseline.READER_USERNAME)
    assert owner.credential_sightings([path], token) == []
    path.write_bytes(b"\xff" + token.encode() + b"\x80")
    assert owner.credential_sightings([path], token)
    assert owner.credential_sightings([path], token, username=baseline.READER_USERNAME)


@pytest.mark.parametrize("username", ["", "user:other", "white space", "new\nline"])
def test_scan_rejects_an_unusable_explicit_identity(username: str) -> None:
    with pytest.raises(owner.Refusal):
        owner.credential_encodings("synthetic", username=username)
    with pytest.raises(owner.Refusal):
        owner.credential_encodings("", username=baseline.READER_USERNAME)


def test_private_reader_restores_home_and_removes_netrc_on_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    previous = str(tmp_path / "original")
    monkeypatch.setenv("HOME", previous)
    homes = []
    with pytest.raises(RuntimeError, match="synthetic"):
        with baseline.private_reader("synthetic-marker"):
            home = Path(os.environ["HOME"])
            homes.append(home)
            assert home.stat().st_mode & 0o777 == 0o700
            assert (home / ".netrc").stat().st_mode & 0o777 == 0o600
            assert (home / ".netrc").read_text() == (
                "machine registry.dotmac.io login cp-bundle-reader "
                "password synthetic-marker\n"
            )
            raise RuntimeError("synthetic")
    assert os.environ["HOME"] == previous
    assert homes and not homes[0].exists()


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    snapshot, historical = tmp_path / "snapshot", tmp_path / "historical"
    snapshot.mkdir()
    historical.mkdir()
    current, past, lock = (
        b"synthetic current pair",
        b"synthetic historical pair",
        b"synthetic lock",
    )
    for directory, manifest in ((snapshot, current), (historical, past)):
        (directory / "pyproject.toml").write_bytes(manifest)
        (directory / "poetry.lock").write_bytes(lock)
    monkeypatch.setattr(producer, "CURRENT_MANIFEST", owner.sha256_hex(current))
    monkeypatch.setattr(producer, "HISTORICAL_MANIFEST", owner.sha256_hex(past))
    monkeypatch.setattr(baseline, "LOCK_SHA256", owner.sha256_hex(lock))
    hashes = {
        name: owner.sha256_hex(("synthetic archive " + name).encode())
        for name in producer.reviewed_archives()
    }
    monkeypatch.setattr(
        baseline,
        "BOOTSTRAP_MEMBERS",
        {
            "files/" + name: (value, len(("synthetic archive " + name).encode()))
            for name, value in hashes.items()
        },
    )
    fourteen = {
        name: value
        for name, value in hashes.items()
        if not owner.artifact_belongs_to(name, owner.KERNEL, producer.EXCLUDED_KERNEL)
    }
    monkeypatch.setattr(
        baseline, "closed_plan", lambda *args: (baseline.PRIVATE, fourteen)
    )
    binding_base = {
        "repository": baseline.REPOSITORY,
        "reviewed-pr": "273",
        "reviewed-head": "a" * 40,
    }
    binding = dict(
        binding_base,
        **{
            "manifest-sha256": owner.sha256_hex(current),
            "lock-sha256": owner.sha256_hex(lock),
        },
    )
    (snapshot / "binding.json").write_text(json.dumps(binding))
    monkeypatch.setattr(baseline, "run_binding", lambda pr, head: dict(binding_base))
    monkeypatch.setenv("FORGEJO_BUNDLE_READ_TOKEN", "synthetic-marker-42")
    monkeypatch.setenv("HOME", str(tmp_path / "original-home"))
    state: dict[str, Any] = {
        "snapshot": snapshot,
        "historical": historical,
        "out": tmp_path / "out",
        "hashes": hashes,
        "binding": binding,
        "calls": [],
        "homes": [],
        "fault": None,
    }
    kernel_page = (
        b"FULL-UNFILTERED-UPSTREAM <a>dotmac_kernel-0.1.0a98-py3-none-any.whl</a>\n"
        b"<a>dotmac_kernel-0.1.0a99.tar.gz</a>\n"
        b"<a>dotmac_kernel-0.1.0a100-py3-none-any.whl</a>\n"
        b"<a>dotmac_kernel-0.1.0a110.tar.gz</a>"
    )
    state["pages"] = {
        name: kernel_page
        if name == owner.KERNEL
        else ("FULL-UNFILTERED " + name).encode()
        for name in baseline.PRIVATE
    }

    def acquire(
        plan: dict[str, str], out: Path, *, expected_artifacts: dict[str, str]
    ) -> dict[str, str]:
        assert "FORGEJO_BUNDLE_READ_TOKEN" not in os.environ
        home = Path(os.environ["HOME"])
        state["homes"].append(home)
        assert (
            "login cp-bundle-reader password synthetic-marker-42"
            in (home / ".netrc").read_text()
        )
        state["calls"].append((dict(plan), dict(expected_artifacts)))
        supplemental = plan.get(owner.KERNEL) == producer.EXCLUDED_KERNEL
        if supplemental and state["fault"] == "supplement-refused":
            raise owner.Refusal("synthetic supplementary refusal")
        (out / "files").mkdir(parents=True)
        (out / "pages").mkdir()
        for filename in expected_artifacts:
            (out / "files" / filename).write_bytes(
                ("synthetic archive " + filename).encode()
            )
        for name in plan:
            payload = state["pages"][name]
            if supplemental and state["fault"] == "supplement-index":
                payload = b"dotmac_kernel-0.1.0a98.tar.gz"
            if state["fault"] == "basic-token":
                payload += base64.b64encode(b"cp-bundle-reader:synthetic-marker-42")
            (out / "pages" / (name + ".html")).write_bytes(payload)
        (out / "digests.json").write_text(json.dumps(expected_artifacts))
        if supplemental and state["fault"] == "supplement-hash":
            (out / "files" / next(iter(expected_artifacts))).write_bytes(b"changed")
        return dict(expected_artifacts)

    monkeypatch.setattr(owner, "acquire", acquire)
    return state


def produce(world: dict[str, Any]) -> None:
    producer.acquire(
        world["snapshot"], world["historical"], world["out"], "273", "a" * 40
    )


def test_normal_full_closure_retains_fresh_full_pages_and_exact_binding(
    world: dict[str, Any],
) -> None:
    produce(world)
    out = world["out"]
    manifest = json.loads((out / "normal-inputs.json").read_text())
    assert set(manifest) == {"schema", "binding", "excluded_kernel", "files"}
    assert manifest["schema"] == producer.PROFILE_SCHEMA == "dotmac.cp-private-inputs/1"
    assert manifest["binding"] == world["binding"]
    assert manifest["excluded_kernel"] == "0.1.0a99"
    assert len(manifest["files"]) == 27
    assert len([p for p in out.rglob("*") if p.is_file()]) == 28
    assert len(list((out / "files").iterdir())) == 16
    assert len(list((out / "upstream-pages").iterdir())) == 7
    for name, payload in world["pages"].items():
        assert (out / "upstream-pages" / (name + ".html")).read_bytes() == payload
    for name, spec in manifest["files"].items():
        data = (out / name).read_bytes()
        assert spec == {"sha256": owner.sha256_hex(data), "size": len(data)}
        assert spec["size"] > 0
    assert [len(call[1]) for call in world["calls"]] == [14, 2]
    assert world["calls"][1][0] == {owner.KERNEL: "0.1.0a99"}
    assert not (out / "bootstrap-origin.json").exists()
    assert not (out / "bootstrap-inputs.json").exists()
    assert os.environ["HOME"].endswith("original-home")
    assert "FORGEJO_BUNDLE_READ_TOKEN" not in os.environ
    assert all(not home.exists() for home in world["homes"])


@pytest.mark.parametrize("which", ["snapshot", "historical"])
def test_unreviewed_and_combined_candidate_pairs_refuse_before_acquisition(
    world: dict[str, Any], which: str
) -> None:
    (world[which] / "pyproject.toml").write_bytes(b"unreviewed or combined 22311 pair")
    with pytest.raises(owner.Refusal, match="baseline"):
        produce(world)
    assert not world["calls"]
    assert not world["out"].exists()


@pytest.mark.parametrize(
    "fault",
    ["supplement-refused", "supplement-index", "supplement-hash", "basic-token"],
)
def test_supplement_or_reader_encoded_sighting_refuses_without_final_output(
    world: dict[str, Any], fault: str
) -> None:
    world["fault"] = fault
    with pytest.raises(owner.Refusal):
        produce(world)
    assert not world["out"].exists()
    assert os.environ["HOME"].endswith("original-home")
    assert "FORGEJO_BUNDLE_READ_TOKEN" not in os.environ
    assert all(not home.exists() for home in world["homes"])


def test_full_fresh_index_must_derive_reviewed_excluded_version(
    world: dict[str, Any],
) -> None:
    world["pages"][owner.KERNEL] = (
        b"dotmac_kernel-0.1.0a98.tar.gz dotmac_kernel-0.1.0a100.tar.gz"
    )
    with pytest.raises(owner.Refusal, match="unreviewed excluded"):
        produce(world)
    assert len(world["calls"]) == 1
    assert not world["out"].exists()


def test_final_manifest_is_included_in_the_explicit_reader_scan(
    world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = owner.credential_sightings
    seen = []

    def refuse_final(
        paths: Any, credential: str, *, username: str = owner.INDEX_USERNAME
    ) -> list[str]:
        paths = list(paths)
        seen.append((paths, username))
        if any(path.name == "normal-inputs.json" for path in paths):
            return ["synthetic final refusal"]
        return scan(paths, credential, username=username)

    monkeypatch.setattr(owner, "credential_sightings", refuse_final)
    with pytest.raises(owner.Refusal, match="upload refused"):
        produce(world)
    assert not world["out"].exists()
    assert not list(world["out"].parent.glob("cp-normal-inputs-*"))
    assert any(
        any(path.name == "normal-inputs.json" for path in paths)
        and username == "cp-bundle-reader"
        for paths, username in seen
    )


def test_final_inventory_write_failure_leaves_no_output_or_owned_staging(
    world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    original = Path.write_text

    def fail_manifest(path: Path, *args: Any, **kwargs: Any) -> int:
        if path.name == "normal-inputs.json":
            raise OSError("synthetic final inventory write failure")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", fail_manifest)
    with pytest.raises(OSError, match="inventory write failure"):
        produce(world)
    assert not world["out"].exists()
    assert not list(world["out"].parent.glob("cp-normal-inputs-*"))


def test_preexisting_output_is_preserved_without_acquisition(
    world: dict[str, Any],
) -> None:
    out = world["out"]
    out.mkdir()
    sentinel = out / "retained"
    sentinel.write_bytes(b"existing output")
    with pytest.raises(owner.Refusal, match="must be fresh"):
        produce(world)
    assert sentinel.read_bytes() == b"existing output"
    assert {path.name for path in out.iterdir()} == {"retained"}
    assert not world["calls"]
    assert not list(out.parent.glob("cp-normal-inputs-*"))


def test_output_appearing_before_promotion_is_preserved(
    world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = owner.credential_sightings

    def create_destination(
        paths: Any, credential: str, *, username: str = owner.INDEX_USERNAME
    ) -> list[str]:
        paths = list(paths)
        if any(path.name == "normal-inputs.json" for path in paths):
            world["out"].mkdir()
            (world["out"] / "retained").write_bytes(b"another output")
        return scan(paths, credential, username=username)

    monkeypatch.setattr(owner, "credential_sightings", create_destination)
    with pytest.raises(owner.Refusal, match="appeared before promotion"):
        produce(world)
    assert (world["out"] / "retained").read_bytes() == b"another output"
    assert not list(world["out"].parent.glob("cp-normal-inputs-*"))


def test_output_inventory_refuses_extra_files_and_symlinks(tmp_path: Path) -> None:
    (tmp_path / "one").write_bytes(b"one")
    assert producer.data_inventory(tmp_path, {"one"})["one"]["size"] == 3
    (tmp_path / "extra").write_bytes(b"extra")
    with pytest.raises(owner.Refusal):
        producer.data_inventory(tmp_path, {"one"})
    (tmp_path / "extra").unlink()
    (tmp_path / "extra").symlink_to(tmp_path / "one")
    with pytest.raises(owner.Refusal):
        producer.data_inventory(tmp_path, {"one"})


@pytest.fixture
def a18_world(world: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    manifest = b"synthetic current a18 pair"
    lock = b"synthetic a18 lock"
    (world["snapshot"] / "pyproject.toml").write_bytes(manifest)
    (world["snapshot"] / "poetry.lock").write_bytes(lock)
    hashes = world["hashes"]
    for name in (
        "dotmac_deployment_control-0.1.0a18-py3-none-any.whl",
        "dotmac_deployment_control-0.1.0a18.tar.gz",
    ):
        hashes[name] = owner.sha256_hex(("synthetic archive " + name).encode())
    definition = dict(baseline.normal_definition(baseline.NORMAL_A18_ID))
    definition.update(
        manifest=owner.sha256_hex(manifest),
        lock=owner.sha256_hex(lock),
        files={
            "files/" + name: (digest, len(("synthetic archive " + name).encode()))
            for name, digest in hashes.items()
        },
    )
    monkeypatch.setattr(baseline, "NORMAL_A18_MANIFEST", definition["manifest"])
    monkeypatch.setattr(
        baseline, "NORMAL_BASELINES", {baseline.NORMAL_A18_ID: definition}
    )
    locked = {
        name: value
        for name, value in hashes.items()
        if not owner.artifact_belongs_to(name, owner.KERNEL, producer.EXCLUDED_KERNEL)
        and not owner.artifact_belongs_to(name, "dotmac-deployment-control", "0.1.0a17")
    }
    monkeypatch.setattr(
        baseline,
        "normal_closed_plan",
        lambda *args: (baseline.NORMAL_A18_PRIVATE, locked),
    )
    world["binding"].update(
        {"manifest-sha256": definition["manifest"], "lock-sha256": definition["lock"]}
    )
    (world["snapshot"] / "binding.json").write_text(json.dumps(world["binding"]))
    return world


def test_a18_normal_producer_keeps_historical_archives_and_full_fresh_pages(
    a18_world: dict[str, Any],
) -> None:
    produce(a18_world)
    out = a18_world["out"]
    document = json.loads((out / "normal-inputs.json").read_text())
    assert document["schema"] == "dotmac.cp-private-inputs/2"
    assert document["baseline_id"] == baseline.NORMAL_A18_ID
    assert len(document["files"]) == 29
    assert len([p for p in out.rglob("*") if p.is_file()]) == 30
    assert [len(call[1]) for call in a18_world["calls"]] == [14, 4]
    assert a18_world["calls"][1][0] == {
        owner.KERNEL: "0.1.0a99",
        "dotmac-deployment-control": "0.1.0a17",
    }
    for name, payload in a18_world["pages"].items():
        assert (out / "upstream-pages" / (name + ".html")).read_bytes() == payload
    assert (out / "pairs/historical/poetry.lock").read_bytes() == (
        a18_world["historical"] / "poetry.lock"
    ).read_bytes()
    assert "FORGEJO_BUNDLE_READ_TOKEN" not in os.environ
    assert all(not home.exists() for home in a18_world["homes"])


@pytest.mark.parametrize(
    "fault",
    ["supplement-refused", "supplement-index", "supplement-hash", "basic-token"],
)
def test_a18_supplement_refusal_and_scanner_cleanup(
    a18_world: dict[str, Any], fault: str
) -> None:
    a18_world["fault"] = fault
    with pytest.raises(owner.Refusal):
        produce(a18_world)
    assert not a18_world["out"].exists()
    assert "FORGEJO_BUNDLE_READ_TOKEN" not in os.environ
    assert os.environ["HOME"].endswith("original-home")
    assert all(not home.exists() for home in a18_world["homes"])
