#!/usr/bin/env python3
"""Admit protected-main inputs; use finite bootstrap only without a profile."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import warm_reviewed_private_artifacts as baseline

Refusal = baseline.owner.Refusal
REPOSITORY = baseline.REPOSITORY
REPOSITORY_ID = 1317527604
WORKFLOW = ".github/workflows/private-artifact-produce.yml"
SCHEMA = "dotmac.cp-private-inputs/1"
SCHEMA_V2 = "dotmac.cp-private-inputs/2"
ORIGIN_SCHEMA = "dotmac.cp-private-input-admission/1"
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_UNPACKED = 32 * 1024 * 1024
MAX_JSON = 128 * 1024
MAX_PAGE = 1024 * 1024
PROFILE_KEYS = {"run_id", "run_attempt", "producer_sha", "workflow_sha256"}
ORIGIN_KEYS = {
    "schema",
    "profile",
    "repository",
    "checkout_head",
    "reviewed_head",
    "archive_sha256",
    "normal_producer_admission",
}


def require(condition: Any, reason: str) -> None:
    if not condition:
        raise Refusal(reason)


def json_document(data: bytes) -> dict[str, Any]:
    require(len(data) <= MAX_JSON, "JSON exceeds bound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(_value: str) -> Any:
        raise Refusal("nonfinite JSON number refused")

    try:
        result = json.loads(
            data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant
        )
    except (UnicodeError, ValueError):
        raise Refusal("invalid UTF-8 JSON") from None
    require(isinstance(result, dict), "JSON document must be an object")
    return result


def profile_document(value: Any) -> dict[str, str]:
    require(
        isinstance(value, dict) and set(value) == PROFILE_KEYS, "profile shape differs"
    )
    for key in PROFILE_KEYS:
        pattern = (
            r"[1-9][0-9]{0,19}"
            if key in {"run_id", "run_attempt"}
            else r"[0-9a-f]{40}"
            if key == "producer_sha"
            else r"[0-9a-f]{64}"
        )
        require(
            isinstance(value[key], str) and re.fullmatch(pattern, value[key]),
            "profile coordinate malformed",
        )
    return dict(value)


def fixed_files(baseline_id: str | None = None) -> dict[str, tuple[str, int]]:
    if baseline_id is not None:
        return dict(baseline.normal_definition(baseline_id)["files"])
    # Only reviewed archives and canonical pairs are inherited, never old pages.
    return {
        name: record
        for name, record in baseline.BOOTSTRAP_MEMBERS.items()
        if name.startswith(("files/", "pairs/"))
    }


def data_names(baseline_id: str | None = None) -> set[str]:
    return set(fixed_files(baseline_id)) | {
        f"upstream-pages/{name}.html" for name in baseline.PRIVATE
    }


def receipt(
    binding: Any, profile: dict[str, str], baseline_id: str | None = None
) -> dict[str, str]:
    require(isinstance(binding, dict), "binding is not an object")
    definition = (
        baseline.normal_definition(baseline_id) if baseline_id is not None else None
    )
    expected = {
        "repository": REPOSITORY,
        "reviewed-pr": binding.get("reviewed-pr"),
        "reviewed-head": binding.get("reviewed-head"),
        "tooling-revision": baseline.TOOLING_REVISION,
        "tooling-sha256": baseline.BINDER_SHA256,
        "github_run_id": profile["run_id"],
        "github_run_attempt": profile["run_attempt"],
        "trusted-main-sha": profile["producer_sha"],
        "workflow-ref": f"{REPOSITORY}/{WORKFLOW}@refs/heads/main",
        "workflow-sha": profile["producer_sha"],
        "workflow-file-sha256": profile["workflow_sha256"],
        "manifest-sha256": definition["manifest"]
        if definition is not None
        else baseline.BOOTSTRAP_PAIR_HASHES["bootstrap-main"],
        "lock-sha256": definition["lock"]
        if definition is not None
        else baseline.LOCK_SHA256,
    }
    require(
        isinstance(expected["reviewed-pr"], str)
        and re.fullmatch(r"[1-9][0-9]{0,6}", expected["reviewed-pr"]),
        "reviewed PR unavailable",
    )
    require(
        isinstance(expected["reviewed-head"], str)
        and re.fullmatch(r"[0-9a-f]{40}", expected["reviewed-head"]),
        "reviewed head unavailable",
    )
    require(binding == expected, "producer receipt binding differs")
    return expected


def manifest_document(document: Any, profile: dict[str, str]) -> dict[str, Any]:
    require(isinstance(document, dict), "normal manifest must be an object")
    schema = document.get("schema")
    require(
        isinstance(schema, str) and schema in {SCHEMA, SCHEMA_V2},
        "normal manifest schema differs",
    )
    selected = document.get("baseline_id") if schema == SCHEMA_V2 else None
    if schema == SCHEMA_V2:
        baseline.normal_definition(selected)
    require(
        set(document)
        == {"schema", "binding", "excluded_kernel", "files"}
        | ({"baseline_id"} if schema == SCHEMA_V2 else set()),
        "normal manifest shape differs",
    )
    require(document["excluded_kernel"] == "0.1.0a99", "excluded kernel differs")
    receipt(document["binding"], profile, selected)
    fixed = fixed_files(selected)
    files = document["files"]
    require(
        isinstance(files, dict) and set(files) == data_names(selected),
        "normal file closure differs",
    )
    require(
        len(fixed) == (22 if selected is not None else 20)
        and len(files) == (29 if selected is not None else 27),
        "reviewed tuple is not closed",
    )
    for name, record in files.items():
        require(
            isinstance(record, dict) and set(record) == {"sha256", "size"},
            "file record shape differs",
        )
        require(
            isinstance(record["sha256"], str)
            and re.fullmatch(r"[0-9a-f]{64}", record["sha256"])
            and type(record["size"]) is int
            and 0 < record["size"] <= MAX_UNPACKED,
            "file record is unbounded",
        )
        if name in fixed:
            require(
                (record["sha256"], record["size"]) == fixed[name],
                "reviewed archive/pair bytes differ",
            )
        else:
            require(record["size"] <= MAX_PAGE, "upstream page exceeds bound")
    require(
        sum(row["size"] for row in files.values()) <= MAX_UNPACKED,
        "unpacked input exceeds bound",
    )
    return document


def repository(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and type(value.get("id")) is int
        and value["id"] == REPOSITORY_ID
        and value.get("full_name") == REPOSITORY
        and value.get("private") is False
    )


def admit_metadata(
    run: Any, artifact: Any, profile: dict[str, str], now: datetime | None = None
) -> dict[str, Any]:
    profile_document(profile)
    require(
        isinstance(run, dict) and isinstance(artifact, dict),
        "external metadata unavailable",
    )
    require(
        type(run.get("id")) is int
        and str(run["id"]) == profile["run_id"]
        and type(run.get("run_attempt")) is int
        and str(run["run_attempt"]) == profile["run_attempt"]
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and run.get("event") == "workflow_dispatch"
        and run.get("head_branch") == "main"
        and run.get("head_sha") == profile["producer_sha"]
        and run.get("path") == WORKFLOW
        and repository(run.get("repository"))
        and repository(run.get("head_repository")),
        "external producer run is not the selected successful main dispatch",
    )
    require(
        type(artifact.get("id")) is int
        and artifact["id"] > 0
        and artifact.get("name")
        == f"cp-private-artifacts-{profile['run_id']}-{profile['run_attempt']}"
        and artifact.get("expired") is False
        and type(artifact.get("size_in_bytes")) is int
        and 0 < artifact["size_in_bytes"] <= MAX_ARCHIVE
        and isinstance(artifact.get("digest"), str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"]),
        "external artifact identity/hash/size differs",
    )
    link = artifact.get("workflow_run", {})
    require(
        isinstance(link, dict)
        and type(link.get("id")) is int
        and str(link["id"]) == profile["run_id"]
        and type(link.get("repository_id")) is int
        and link["repository_id"] == REPOSITORY_ID
        and type(link.get("head_repository_id")) is int
        and link["head_repository_id"] == REPOSITORY_ID
        and link.get("head_branch") == "main"
        and link.get("head_sha") == profile["producer_sha"],
        "artifact is not attached to selected producer run",
    )
    require(isinstance(artifact.get("expires_at"), str), "artifact expiry unavailable")
    try:
        expires = datetime.fromisoformat(artifact["expires_at"].replace("Z", "+00:00"))
        require(
            expires.tzinfo is not None and expires > (now or datetime.now(UTC)),
            "artifact expired",
        )
    except (KeyError, TypeError, ValueError):
        raise Refusal("artifact expiry unavailable") from None
    return artifact


def archive_members(
    data: bytes, artifact: dict[str, Any], profile: dict[str, str]
) -> dict[str, bytes]:
    require(
        len(data) == artifact["size_in_bytes"] <= MAX_ARCHIVE
        and "sha256:" + hashlib.sha256(data).hexdigest() == artifact["digest"],
        "archive API size/hash mismatch",
    )
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            require(
                len(members) <= 30
                and len({item.filename for item in members}) == len(members)
                and all(
                    re.fullmatch(r"[A-Za-z0-9_./-]+", item.filename)
                    and not Path(item.filename).is_absolute()
                    and ".." not in Path(item.filename).parts
                    and Path(item.filename).as_posix() == item.filename
                    for item in members
                ),
                "ZIP closure/duplicates differ",
            )
            require(
                "normal-inputs.json" in {item.filename for item in members},
                "normal manifest unavailable",
            )
            manifest_info = archive.getinfo("normal-inputs.json")
            require(manifest_info.file_size <= MAX_JSON, "JSON exceeds bound")
            with archive.open(manifest_info) as stream:
                document = manifest_document(
                    json_document(stream.read(MAX_JSON + 1)), profile
                )
            selected = document.get("baseline_id")
            fixed = fixed_files(selected)
            require(
                {item.filename for item in members}
                == data_names(selected) | {"normal-inputs.json"},
                "ZIP closure/duplicates differ",
            )
            require(
                sum(item.file_size for item in members) <= MAX_UNPACKED + MAX_JSON,
                "ZIP unpacked size exceeds bound",
            )
            result = {}
            for item in members:
                mode = item.external_attr >> 16
                require(
                    not item.is_dir()
                    and stat.S_ISREG(mode)
                    and stat.S_IMODE(mode) in {0o400, 0o444, 0o600, 0o644}
                    and not item.flag_bits & 1
                    and item.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                    and item.file_size
                    <= (
                        MAX_JSON
                        if item.filename == "normal-inputs.json"
                        else MAX_PAGE
                        if item.filename.startswith("upstream-pages/")
                        else fixed[item.filename][1]
                    ),
                    "unsafe ZIP file type/mode/size",
                )
                with archive.open(item) as stream:
                    payload = stream.read(item.file_size + 1)
                require(len(payload) == item.file_size, "ZIP member size differs")
                result[item.filename] = payload
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
        raise Refusal("unreadable ZIP input") from None
    document = manifest_document(json_document(result["normal-inputs.json"]), profile)
    for name, record in document["files"].items():
        require(
            len(result[name]) == record["size"]
            and hashlib.sha256(result[name]).hexdigest() == record["sha256"],
            "ZIP member bytes differ from normal manifest",
        )
    return result


class DownloadRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, request: Any, fp: Any, code: int, message: str, headers: Any, newurl: str
    ) -> Any:
        parsed = urllib.parse.urlsplit(newurl)
        host = parsed.hostname or ""
        require(
            parsed.scheme == "https"
            and parsed.port in (None, 443)
            and parsed.username is None
            and parsed.password is None
            and any(
                host.endswith("." + suffix)
                for suffix in ("blob.core.windows.net", "actions.githubusercontent.com")
            ),
            "artifact redirect host refused",
        )
        # Construct a new request so no Authorization survives the API redirect.
        return urllib.request.Request(  # noqa: S310 - validated HTTPS artifact host
            newurl, headers={"Accept": "application/octet-stream"}
        )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *unused: Any) -> Any:
        raise Refusal("API metadata redirect refused")


def api_read(
    path: str,
    token: str,
    limit: int,
    *,
    download: bool = False,
    expected_sha256: str | None = None,
) -> bytes:
    require(
        path.startswith(f"/repos/{REPOSITORY}/actions/") and ".." not in path,
        "API path refused",
    )
    require(
        bool(token) and not any(ord(char) < 33 for char in token),
        "read API token unavailable",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        DownloadRedirect() if download else NoRedirect(),
    )
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with opener.open(request, timeout=60) as response:  # noqa: S310 - fixed API origin
        chunks = []
        digest = hashlib.sha256()
        total = 0
        while total <= limit:
            chunk = response.read(min(65536, limit + 1 - total))
            if not chunk:
                break
            digest.update(chunk)
            chunks.append(chunk)
            total += len(chunk)
        require(total <= limit, "API response exceeds bound")
    if expected_sha256 is not None:
        require(digest.hexdigest() == expected_sha256, "streamed artifact hash differs")
    return b"".join(chunks)


def checkout_identity(binding: dict[str, str]) -> dict[str, str]:
    event_path = Path(os.environ.get("GITHUB_EVENT_PATH", "/nonexistent"))
    require(
        event_path.is_file()
        and not event_path.is_symlink()
        and event_path.stat().st_size <= MAX_JSON,
        "hosted event unavailable",
    )
    event = json_document(event_path.read_bytes())

    def git(*arguments: str) -> str:
        return subprocess.run(  # noqa: S603 - fixed git arguments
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
    parents = git("rev-list", "--parents", "-n", "1", "HEAD").split()
    require(parents and parents[0] == head, "actual checkout unavailable")
    env = dict(os.environ, CI_BOOTSTRAP_APPROVED_HEAD=binding["reviewed-head"])
    identity = baseline.bootstrap_identity(env, event, head, parents[1:])
    if identity["event"] == "pull_request":
        require(
            str(event["number"]) == binding["reviewed-pr"], "actual reviewed PR differs"
        )
    return identity


def fetch(out: Path) -> None:
    raw_profile = os.environ.get("CP_PRIVATE_INPUTS_PROFILE", "")
    if not raw_profile:
        baseline.bootstrap_fetch(out)
        return
    profile = profile_document(json_document(raw_profile.encode()))
    require(
        not out.exists() and not out.is_symlink(), "fresh admission output required"
    )
    token = os.environ.get("GITHUB_TOKEN", "")
    prefix = f"/repos/{REPOSITORY}/actions"
    run = json_document(api_read(f"{prefix}/runs/{profile['run_id']}", token, MAX_JSON))
    listing = json_document(
        api_read(
            f"{prefix}/runs/{profile['run_id']}/artifacts?per_page=100", token, MAX_JSON
        )
    )
    artifacts = listing.get("artifacts")
    require(
        isinstance(artifacts, list)
        and type(listing.get("total_count")) is int
        and listing["total_count"] == len(artifacts) <= 100,
        "artifact listing incomplete",
    )
    expected_name = f"cp-private-artifacts-{profile['run_id']}-{profile['run_attempt']}"
    selected = [
        item
        for item in artifacts
        if isinstance(item, dict) and item.get("name") == expected_name
    ]
    require(len(selected) == 1, "selected artifact missing/duplicated")
    artifact = admit_metadata(run, selected[0], profile)
    data = api_read(
        f"{prefix}/artifacts/{artifact['id']}/zip",
        token,
        artifact["size_in_bytes"],
        download=True,
        expected_sha256=artifact["digest"][7:],
    )
    members = archive_members(data, artifact, profile)
    document = json_document(members["normal-inputs.json"])
    identity = checkout_identity(document["binding"])
    origin = {
        "schema": ORIGIN_SCHEMA,
        "profile": profile,
        "repository": REPOSITORY,
        "checkout_head": identity["checkout_head"],
        "reviewed_head": document["binding"]["reviewed-head"],
        "archive_sha256": artifact["digest"][7:],
        "normal_producer_admission": True,
    }
    # The destination never exposes rejected or partly written inputs. Only
    # this invocation's sibling staging directory belongs to its cleanup owner.
    with tempfile.TemporaryDirectory(
        prefix=".cp-private-inputs-", dir=out.parent
    ) as temporary:
        staged = Path(temporary)
        for name, payload in members.items():
            path = staged / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            path.chmod(0o444)
        (staged / "normal-origin.json").write_text(
            json.dumps(origin, sort_keys=True) + "\n"
        )
        (staged / "normal-origin.json").chmod(0o444)
        verify_inputs(staged)
        require(
            not out.exists() and not out.is_symlink(),
            "admission destination appeared during validation",
        )
        staged.rename(out)


def verify_inputs(inputs: Path) -> dict[str, Any]:
    """Recheck local integrity, not independent producer provenance.

    External provenance is admitted by fetch and preserved by a trusted handoff;
    a standalone origin JSON document cannot authenticate its own claims.
    """
    require(inputs.is_dir() and not inputs.is_symlink(), "normal input root refused")
    manifest_path = inputs / "normal-inputs.json"
    require(
        not manifest_path.is_symlink()
        and manifest_path.is_file()
        and manifest_path.stat().st_size <= MAX_JSON,
        "normal manifest unavailable",
    )
    raw_document = json_document(manifest_path.read_bytes())
    # Select a trusted definition; validate the full document with its origin below.
    selected = (
        raw_document.get("baseline_id")
        if raw_document.get("schema") == SCHEMA_V2
        else None
    )
    if raw_document.get("schema") == SCHEMA_V2:
        baseline.normal_definition(selected)
    expected = data_names(selected) | {"normal-inputs.json", "normal-origin.json"}
    actual = set()
    for path in inputs.rglob("*"):
        name = path.relative_to(inputs).as_posix()
        require(not path.is_symlink(), "normal input symlink refused")
        if path.is_dir():
            require(
                any(member.startswith(name + "/") for member in expected),
                "extra input directory",
            )
            continue
        require(stat.S_ISREG(path.stat().st_mode), "nonregular input refused")
        actual.add(name)
    require(actual == expected, "normal input closure differs")
    for filename in ("normal-origin.json", "normal-inputs.json"):
        require(
            (inputs / filename).stat().st_size <= MAX_JSON, "local JSON exceeds bound"
        )
    origin = json_document((inputs / "normal-origin.json").read_bytes())
    require(
        set(origin) == ORIGIN_KEYS
        and origin["schema"] == ORIGIN_SCHEMA
        and origin["repository"] == REPOSITORY
        and origin["normal_producer_admission"] is True,
        "normal origin shape differs",
    )
    profile = profile_document(origin["profile"])
    for name, length in (
        ("checkout_head", 40),
        ("reviewed_head", 40),
        ("archive_sha256", 64),
    ):
        require(
            isinstance(origin[name], str)
            and re.fullmatch(r"[0-9a-f]{" + str(length) + r"}", origin[name]),
            "normal origin coordinate malformed",
        )
    document = manifest_document(
        json_document((inputs / "normal-inputs.json").read_bytes()), profile
    )
    require(
        origin["reviewed_head"] == document["binding"]["reviewed-head"],
        "origin reviewed head differs",
    )
    for name, record in document["files"].items():
        path = inputs / name
        require(path.stat().st_size == record["size"], "normal file size differs")
        require(
            hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"],
            "normal file hash differs",
        )
    return origin


def install_pair(inputs: Path, manifest: bytes, lock: bytes) -> dict[str, Any]:
    document = json_document((inputs / "normal-inputs.json").read_bytes())
    selected = document.get("baseline_id")
    if selected is None:
        return baseline.bootstrap_pair(manifest, lock)
    baseline.normal_definition(selected)
    identity = (baseline.owner.sha256_hex(manifest), baseline.owner.sha256_hex(lock))
    if identity == (baseline.NORMAL_A18_MANIFEST, baseline.NORMAL_A18_LOCK):
        baseline.closed_plan(manifest, lock, baseline_id=selected)
        return baseline.tomllib.loads(lock.decode())
    # Compatibility main and the historical lane keep their own declared a17 pair.
    if identity[0] in baseline.MANIFEST_SHA256S and identity[1] == baseline.LOCK_SHA256:
        baseline.closed_plan(manifest, lock)
        return baseline.tomllib.loads(lock.decode())
    return baseline.bootstrap_pair(manifest, lock)


def install_index(inputs: Path, index: Path) -> None:
    document = json_document((inputs / "normal-inputs.json").read_bytes())
    selected = document.get("baseline_id")
    if selected is None:
        baseline.bootstrap_index(inputs, index)
        return
    definition = baseline.normal_definition(selected)
    versions = {name: [value] for name, value in baseline.PRIVATE.items()}
    versions["dotmac-deployment-control"].append(
        definition["private"]["dotmac-deployment-control"]
    )
    versions[baseline.owner.KERNEL].append("0.1.0a99")
    baseline.bootstrap_index(
        inputs, index, members=definition["files"], versions=versions
    )


def install(inputs: Path, only_main: bool = False) -> None:
    if (inputs / "normal-origin.json").exists() or (
        inputs / "normal-origin.json"
    ).is_symlink():
        verify_inputs(inputs)
        baseline.shared_install(
            inputs,
            only_main,
            verify_inputs=verify_inputs,
            origin="PROTECTED_MAIN_PRIVATE_INPUTS",
            pair_validator=lambda manifest, lock: install_pair(inputs, manifest, lock),
            index_builder=lambda source, index: install_index(source, index),
        )
    else:
        baseline.bootstrap_install(inputs, only_main)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("fetch", "install"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--only-main", action="store_true")
    args = parser.parse_args()
    try:
        if args.operation == "fetch":
            require(
                args.out is not None and args.inputs is None and not args.only_main,
                "fetch arguments differ",
            )
            fetch(args.out)
        else:
            require(
                args.inputs is not None and args.out is None, "install arguments differ"
            )
            install(args.inputs, args.only_main)
    except (Refusal, OSError, ValueError, KeyError, TypeError) as error:
        print(
            f"normal private inputs refused: {type(error).__name__}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
