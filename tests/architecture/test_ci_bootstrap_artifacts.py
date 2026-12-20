"""Finite public bootstrap guards. Synthetic data only; no live download/install."""

from __future__ import annotations

import ast
import importlib.metadata
import io
import json
import stat
import subprocess
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import kernel_lock as owner  # noqa: E402
import warm_reviewed_private_artifacts as producer  # noqa: E402


def hosted() -> tuple[dict[str, str], dict[str, Any]]:
    env = {
        "CI_BOOTSTRAP_APPROVED_HEAD": "a" * 40,
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": producer.REPOSITORY,
        "GITHUB_REPOSITORY_ID": str(producer.BOOTSTRAP_REPOSITORY_ID),
        "GITHUB_SHA": "b" * 40,
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_REF": "refs/pull/273/merge",
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    event = {
        "number": 273,
        "repository": {
            "id": producer.BOOTSTRAP_REPOSITORY_ID,
            "full_name": producer.REPOSITORY,
        },
        "pull_request": {
            "head": {"sha": "a" * 40, "repo": {"id": producer.BOOTSTRAP_REPOSITORY_ID}},
            "base": {"ref": "main", "repo": {"id": producer.BOOTSTRAP_REPOSITORY_ID}},
        },
    }
    return env, event


def test_real_git_merge_and_event_head_are_both_required() -> None:
    env, event = hosted()
    result = producer.bootstrap_identity(env, event, "b" * 40, ["c" * 40, "a" * 40])
    assert result["approved_head"] == "a" * 40
    for parents in ([], ["a" * 40], ["a" * 40, "c" * 40]):
        with pytest.raises(owner.Refusal):
            producer.bootstrap_identity(env, event, "b" * 40, parents)
    event["pull_request"]["head"]["sha"] = "d" * 40
    with pytest.raises(owner.Refusal):
        producer.bootstrap_identity(env, event, "b" * 40, ["c" * 40, "a" * 40])


@pytest.mark.parametrize(
    "field,value",
    [
        ("CI_BOOTSTRAP_APPROVED_HEAD", ""),
        ("GITHUB_REPOSITORY_ID", "1"),
        ("GITHUB_REPOSITORY", "other/repository"),
        ("GITHUB_ACTIONS", "false"),
        ("GITHUB_SHA", "c" * 40),
        ("GITHUB_EVENT_NAME", "pull_request_target"),
        ("GITHUB_REF", "refs/heads/unreviewed"),
        ("GITHUB_RUN_ID", ""),
    ],
)
def test_missing_approval_or_forged_hosted_coordinates_refuse(
    field: str, value: str
) -> None:
    env, event = hosted()
    env[field] = value
    with pytest.raises(owner.Refusal):
        producer.bootstrap_identity(env, event, "b" * 40, ["c" * 40, "a" * 40])


def test_fork_and_wrong_base_repository_refuse() -> None:
    for side in ("head", "base"):
        env, event = hosted()
        event["pull_request"][side]["repo"]["id"] = 1
        with pytest.raises(owner.Refusal):
            producer.bootstrap_identity(env, event, "b" * 40, ["c" * 40, "a" * 40])


def test_dispatch_requires_branch_head_and_main_push_requires_second_merge_parent() -> (
    None
):
    env, event = hosted()
    env.update(
        GITHUB_EVENT_NAME="workflow_dispatch",
        GITHUB_REF="refs/heads/bootstrap",
        GITHUB_SHA="a" * 40,
    )
    assert (
        producer.bootstrap_identity(env, event, "a" * 40, ["c" * 40])["event"]
        == "workflow_dispatch"
    )
    env["GITHUB_SHA"] = "b" * 40
    with pytest.raises(owner.Refusal):
        producer.bootstrap_identity(env, event, "b" * 40, ["a" * 40])
    env.update(GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main")
    event.update(ref="refs/heads/main", after="b" * 40)
    assert (
        producer.bootstrap_identity(env, event, "b" * 40, ["c" * 40, "a" * 40])["event"]
        == "push"
    )
    with pytest.raises(owner.Refusal):
        producer.bootstrap_identity(env, event, "b" * 40, ["a" * 40])


def test_bootstrap_expires_at_the_exact_boundary() -> None:
    producer.bootstrap_window(datetime(2026, 12, 5, 23, 59, 59, tzinfo=UTC))
    with pytest.raises(owner.Refusal, match="expired"):
        producer.bootstrap_window(datetime(2026, 12, 6, tzinfo=UTC))


def synthetic_archive(
    monkeypatch: pytest.MonkeyPatch,
    *,
    name: str = "files/opaque.whl",
    mode: int = stat.S_IFREG | 0o444,
    duplicate: bool = False,
) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        info = zipfile.ZipInfo(name)
        info.create_system = 3
        info.external_attr = mode << 16
        archive.writestr(info, b"synthetic opaque bytes")
        if duplicate:
            archive.writestr(info, b"synthetic opaque bytes")
    data = stream.getvalue()
    monkeypatch.setattr(producer, "BOOTSTRAP_SIZE", len(data))
    monkeypatch.setattr(producer, "BOOTSTRAP_SHA", owner.sha256_hex(data))
    monkeypatch.setattr(
        producer,
        "BOOTSTRAP_MEMBERS",
        {name: (owner.sha256_hex(b"synthetic opaque bytes"), 22)},
    )
    return data


def test_archive_binds_all_bytes_and_closed_member_set_before_extraction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = synthetic_archive(monkeypatch)
    assert producer.bootstrap_archive(data) == {
        "files/opaque.whl": b"synthetic opaque bytes"
    }
    with pytest.raises(owner.Refusal):
        producer.bootstrap_archive(data + b"changed")
    monkeypatch.setattr(producer, "BOOTSTRAP_MEMBERS", {})
    with pytest.raises(owner.Refusal):
        producer.bootstrap_archive(data)


@pytest.mark.parametrize(
    "name,mode,duplicate",
    [
        ("../escape", stat.S_IFREG | 0o444, False),
        ("/absolute", stat.S_IFREG | 0o444, False),
        ("files/symlink", stat.S_IFLNK | 0o777, False),
        ("files/device", stat.S_IFCHR | 0o444, False),
        ("files/opaque.whl", stat.S_IFREG | 0o444, True),
    ],
)
def test_zip_traversal_special_files_and_duplicates_refuse(
    monkeypatch: pytest.MonkeyPatch, name: str, mode: int, duplicate: bool
) -> None:
    data = synthetic_archive(monkeypatch, name=name, mode=mode, duplicate=duplicate)
    with pytest.raises(owner.Refusal):
        producer.bootstrap_archive(data)


def test_zip_uncompressed_size_and_member_digest_are_capped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = synthetic_archive(monkeypatch)
    monkeypatch.setattr(producer, "BOOTSTRAP_MAX_UNPACKED", 1)
    with pytest.raises(owner.Refusal):
        producer.bootstrap_archive(data)
    monkeypatch.setattr(producer, "BOOTSTRAP_MAX_UNPACKED", 1000)
    monkeypatch.setattr(
        producer, "BOOTSTRAP_MEMBERS", {"files/opaque.whl": ("0" * 64, 22)}
    )
    with pytest.raises(owner.Refusal):
        producer.bootstrap_archive(data)


def test_downloader_has_no_proxy_auth_or_mutable_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = synthetic_archive(monkeypatch)

    class Response(io.BytesIO):
        pass

    class Opener:
        def open(self, request: Any, timeout: int) -> Any:
            assert request.full_url == producer.BOOTSTRAP_URL
            assert request.get_header("Authorization") is None
            assert timeout == 60
            return Response(data)

    def opener(*handlers: Any) -> Any:
        assert handlers[0].proxies == {}
        assert isinstance(handlers[1], producer._BootstrapRedirect)
        return Opener()

    monkeypatch.setattr(producer.urllib.request, "build_opener", opener)
    assert producer.bootstrap_download() == data
    redirect = producer._BootstrapRedirect()
    for url in (
        "http://github.com/file",
        "https://evil.invalid/file",
        "https://user:pass@github.com/file",
    ):
        with pytest.raises(owner.Refusal):
            redirect.redirect_request(None, None, 302, "", {}, url)


def test_mounted_inputs_reject_extra_missing_altered_and_forged_normal_origin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(producer, "bootstrap_window", lambda: None)
    payload = b"synthetic"
    monkeypatch.setattr(
        producer,
        "BOOTSTRAP_MEMBERS",
        {"files/a.whl": (owner.sha256_hex(payload), len(payload))},
    )
    (tmp_path / "files").mkdir()
    artifact = tmp_path / "files/a.whl"
    artifact.write_bytes(payload)
    env, event = hosted()
    identity = producer.bootstrap_identity(env, event, "b" * 40, ["c" * 40, "a" * 40])
    origin = {
        "kind": "FINITE_PUBLIC_OPERATOR_BOOTSTRAP",
        "archive_sha256": producer.BOOTSTRAP_SHA,
        "expires": producer.BOOTSTRAP_EXPIRES,
        "repository": producer.REPOSITORY,
        "repository_id": producer.BOOTSTRAP_REPOSITORY_ID,
        "normal_producer_admission": False,
        "operator_only_provenance": True,
        "hosted_identity": identity,
    }
    path = tmp_path / "bootstrap-origin.json"
    path.write_text(json.dumps(origin))
    producer.bootstrap_verify_inputs(tmp_path)
    origin["normal_producer_admission"] = True
    path.write_text(json.dumps(origin))
    with pytest.raises(owner.Refusal):
        producer.bootstrap_verify_inputs(tmp_path)
    origin["normal_producer_admission"] = False
    path.write_text(json.dumps(origin))
    artifact.write_bytes(b"changed")
    with pytest.raises(owner.Refusal):
        producer.bootstrap_verify_inputs(tmp_path)
    artifact.write_bytes(payload)
    extra = tmp_path / "binding.json"
    extra.write_text("{}")
    with pytest.raises(owner.Refusal):
        producer.bootstrap_verify_inputs(tmp_path)
    extra.unlink()
    artifact.unlink()
    with pytest.raises(owner.Refusal):
        producer.bootstrap_verify_inputs(tmp_path)


def test_pair_is_restored_even_when_install_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(producer, "bootstrap_pair", lambda *args: {})
    manifest, lock = tmp_path / "pyproject.toml", tmp_path / "poetry.lock"
    original = b"original manifest", b"original lock"
    manifest.write_bytes(original[0])
    lock.write_bytes(original[1])
    with pytest.raises(subprocess.CalledProcessError):
        with producer.bootstrap_restored_pair(manifest, lock):
            manifest.write_bytes(b"temporary mirror manifest")
            lock.write_bytes(b"temporary mirror lock")
            raise subprocess.CalledProcessError(1, ["synthetic-poetry"])
    assert (manifest.read_bytes(), lock.read_bytes()) == original


def test_disposable_database_password_is_not_index_auth_and_venv_policy_survives(
    tmp_path: Path,
) -> None:
    env = producer.bootstrap_environment(
        {
            "HOME": str(tmp_path),
            "TEST_DB_ADMIN_PASSWORD": "postgres",
            "POETRY_VIRTUALENVS_IN_PROJECT": "true",
            "VIRTUAL_ENV": "/app/.venv",
            "HTTPS_PROXY": "synthetic-discarded",
            "PYTHONPATH": "synthetic-discarded",
        },
        tmp_path,
    )
    assert env["POETRY_VIRTUALENVS_IN_PROJECT"] == "true"
    assert env["VIRTUAL_ENV"] == "/app/.venv"
    assert env["POETRY_INSTALLER_ONLY_BINARY"] == ":all:"
    assert env["POETRY_INSTALLER_RE_RESOLVE"] == "false"
    assert not {"TEST_DB_ADMIN_PASSWORD", "HTTPS_PROXY", "PYTHONPATH"} & set(env)


@pytest.mark.parametrize(
    "key",
    [
        "FORGEJO_READ_TOKEN",
        "FORGEJO_BUNDLE_READ_TOKEN",
        "POETRY_HTTP_BASIC_FORGEJO_PASSWORD",
        "POETRY_PYPI_TOKEN_FORGEJO",
        "REGISTRY_PASSWORD",
        "PIP_EXTRA_INDEX_URL",
        "GITHUB_TOKEN",
    ],
)
def test_actual_index_credential_channels_refuse(key: str, tmp_path: Path) -> None:
    with pytest.raises(owner.Refusal, match="index credential"):
        producer.bootstrap_environment(
            {"HOME": str(tmp_path), key: "synthetic"}, tmp_path
        )
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "lane", ["finite", "normal-a17", "normal-a18", "normal-historical"]
)
@pytest.mark.parametrize("only_main", [False, True])
@pytest.mark.parametrize("installer_fails", [False, True])
def test_installer_restores_pair_and_closes_server_in_both_outcomes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    only_main: bool,
    installer_fails: bool,
    lane: str,
) -> None:
    manifest = (
        '[[tool.poetry.source]]\nname = "forgejo"\nurl = "'
        + owner.INDEX_URL
        + '"\npriority = "explicit"\n'
    ).encode()
    lock = (
        "".join(
            '[[package]]\nname = "package-'
            + str(i)
            + '"\n[package.source]\ntype = "legacy"\nurl = "'
            + owner.INDEX_URL
            + '"\nreference = "forgejo"\n'
            for i in range(7)
        )
        + '[metadata]\ncontent-hash = "'
        + "a" * 64
        + '"\n'
    ).encode()
    (tmp_path / "pyproject.toml").write_bytes(manifest)
    (tmp_path / "poetry.lock").write_bytes(lock)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        producer.os,
        "environ",
        {
            "HOME": str(tmp_path),
            "TEST_DB_ADMIN_PASSWORD": "postgres",
            "POETRY_VIRTUALENVS_IN_PROJECT": "true",
        },
    )
    monkeypatch.setattr(producer, "bootstrap_verify_inputs", lambda inputs: {})
    monkeypatch.setattr(producer, "bootstrap_window", lambda: None)
    monkeypatch.setattr(producer, "bootstrap_pair", lambda *args: {})
    monkeypatch.setattr(producer, "bootstrap_index", lambda *args: None)
    monkeypatch.setattr(importlib.metadata, "version", lambda name: "2.4.1")
    monkeypatch.setattr(owner, "poetry_content_hash", lambda *args: "b" * 64)
    closed: list[str] = []

    class Server:
        def __init__(self, address: Any, handler: Any) -> None:
            assert address == ("127.0.0.1", 8899)

        def serve_forever(self) -> None:
            pass

        def shutdown(self) -> None:
            closed.append("shutdown")

        def server_close(self) -> None:
            closed.append("close")

    class Thread:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def join(self, timeout: int) -> None:
            closed.append("join")

    monkeypatch.setattr(producer.http.server, "ThreadingHTTPServer", Server)
    monkeypatch.setattr(producer.threading, "Thread", Thread)
    commands: list[list[str]] = []

    def fail(command: list[str], **kwargs: Any) -> None:
        commands.append(command)
        assert command[:7] == [
            sys.executable,
            "-I",
            "-B",
            "-m",
            "poetry",
            "--no-plugins",
            "install",
        ]
        assert ("--only" in command) is only_main
        assert ("--no-root" in command) is only_main
        assert "lock" not in command
        assert kwargs["env"]["POETRY_VIRTUALENVS_IN_PROJECT"] == "true"
        assert "TEST_DB_ADMIN_PASSWORD" not in kwargs["env"]
        assert owner.INDEX_URL not in (tmp_path / "poetry.lock").read_text()
        assert producer.BOOTSTRAP_MIRROR in (tmp_path / "pyproject.toml").read_text()
        if installer_fails:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(producer.subprocess, "run", fail)
    validated = []

    def install() -> None:
        if lane == "finite":
            producer.bootstrap_install(tmp_path / "synthetic-inputs", only_main)
        else:

            def validate(actual_manifest: bytes, actual_lock: bytes) -> None:
                assert (actual_manifest, actual_lock) == (manifest, lock)
                validated.append(lane)

            producer.shared_install(
                tmp_path / "synthetic-inputs",
                only_main,
                verify_inputs=lambda inputs: {},
                origin="PROTECTED_MAIN_PRIVATE_INPUTS",
                pair_validator=validate,
                index_builder=lambda *args: None,
            )

    if installer_fails:
        with pytest.raises(subprocess.CalledProcessError):
            install()
    else:
        install()
    assert validated == ([] if lane == "finite" else [lane])
    assert len(commands) == 1
    assert (tmp_path / "pyproject.toml").read_bytes() == manifest
    assert (tmp_path / "poetry.lock").read_bytes() == lock
    assert closed == ["shutdown", "close", "join"]
    assert producer.os.environ["TEST_DB_ADMIN_PASSWORD"] == "postgres"


def test_installer_dispatch_keeps_private_sdists_opaque() -> None:
    source = (ROOT / "scripts/warm_reviewed_private_artifacts.py").read_text()
    tree = ast.parse(source)
    install = next(
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "bootstrap_install"
    )
    text = ast.get_source_segment(source, install)
    assert "bootstrap_verify_inputs(inputs)" in text
    assert "shared_install(" in text
    install = next(
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "shared_install"
    )
    text = ast.get_source_segment(source, install)
    assert 'POETRY_INSTALLER_ONLY_BINARY=":all:"' in source
    assert 'POETRY_INSTALLER_RE_RESOLVE="false"' in source
    command = next(
        n.value
        for n in ast.walk(install)
        if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "command" for t in n.targets)
    )
    assert [n.value for n in command.elts if isinstance(n, ast.Constant)] == [
        "-I",
        "-B",
        "-m",
        "poetry",
        "--no-plugins",
        "install",
        "--no-interaction",
        "--no-ansi",
    ]
    assert "bootstrap_restored_pair(manifest, lock, pair_validator)" in text
    assert '"--only", "main", "--no-root"' in text
    assert '"lock"' not in text
    choices = next(
        keyword.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        for keyword in node.keywords
        if keyword.arg == "choices"
    )
    assert ast.literal_eval(choices) == (
        "bind",
        "acquire",
        "bootstrap-fetch",
        "bootstrap-install",
    )
    assert "bootstrap-origin.json" in source
    assert producer.MANIFEST_SHA256S == {
        "57eb78949f1b652614ba0670a09a9d6814d4149d2f61c4e403d1a6b50d3d9e78",
        "22311a7d1927cac7c4ebdef1490a977063c1fed616dedc6672a500c2b61c280c",
    }
