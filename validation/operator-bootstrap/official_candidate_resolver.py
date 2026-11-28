#!/usr/bin/env python3
"""Bounded, secret-free official Control a18 lock qualification. No installation."""
from __future__ import annotations

import argparse
import copy
import functools
import hashlib
import html
import http.server
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
import tomllib

HEAD = "79735d0d573231723ad4cad2d2348f8dc42ce6c4"
CONTROL = "dotmac-deployment-control"
WHEEL = "dotmac_deployment_control-0.1.0a18-py3-none-any.whl"
WHEEL_SHA = "a3d297c819da2a5fda8a6656060d68e20c3a67e09a327eefb30c0c93aec7eced"
SDIST = "dotmac_deployment_control-0.1.0a18.tar.gz"
SDIST_SHA = "681291a1951d6b3927b5235f53d1e0125f7f645549f541610be5b3a3a87ab590"
OFFICIAL_FILES = {WHEEL: WHEEL_SHA, SDIST: SDIST_SHA}
CONTROL_SOURCE = "b48ebb9f824fa2a63adca33491308431bebd13ab"
TAG_OBJECT = "8a9c712536f56cdb72f551b5e1f57de634d8c937"
CANONICAL = "https://registry.dotmac.io/api/packages/dotmac/pypi/simple"
MIRROR = "http://127.0.0.1:8899/baseline/simple"
BINDINGS = {
    "README.md": "4e1715a20142eaf69deac87c25be71a0bbff4b042cdf55db4f9661e22c56f271",
    "scripts/kernel_lock.py": "ef80e927e1aefba218ec528ac165d2b2c590645dfa9ab1f24b080e2b186ed27d",
    "scripts/warm_reviewed_private_artifacts.py": "568870bc0e1fbd9be262490ac9022a97240569feb0dcf6c58be45676f505ba12",
    ".github/bootstrap/poetry-requirements.txt": "8416ab4e2a619884937ed3be34ea1928829fee0df76773e25108e73acd97ab1f",
    "pyproject.toml": "22311a7d1927cac7c4ebdef1490a977063c1fed616dedc6672a500c2b61c280c",
    "poetry.lock": "92a147efe3c1cd5c7997d2eb5e982342b40ac3e0e604e1d4837829f8fc0a9301",
}


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def regular(path):
    require(not path.is_symlink() and stat.S_ISREG(path.stat().st_mode), "nonregular input")


def verify_flat_inputs(directory, expected):
    require(not directory.is_symlink() and directory.is_dir(), "invalid bundle directory")
    require({p.name for p in directory.iterdir()} == set(expected), "bundle file closure mismatch")
    for name, value in expected.items():
        require(Path(name).name == name, "unsafe artifact name")
        regular(directory / name)
        require(digest(directory / name) == value, "artifact hash mismatch")


def entries(document):
    found = {}
    for entry in document.get("package", []):
        name = entry.get("name")
        require(isinstance(name, str), "missing lock identity")
        require(name == re.sub(r"[-_.]+", "-", name).lower() and name not in found,
                "duplicate or aliased lock identity")
        files = entry.get("files", [])
        require(len({f.get("file") for f in files}) == len(files), "duplicate lock file")
        found[name] = entry
    require(bool(found), "empty lock")
    return found


def reject_temporary_sources(text):
    require(not any(value in text.lower() for value in
                    ("a2-control-candidate", "localhost", "127.0.0.1", "[::1]")),
            "temporary candidate/loopback source leaked into final pair")


def verify_official_inputs(directory, acceptance_path, acceptance_sha, publication_path, acquisition_path):
    require(re.fullmatch(r"[0-9a-f]{64}", acceptance_sha), "official acceptance hash missing")
    for path in (acceptance_path, publication_path, acquisition_path):
        regular(path)
    require(digest(acceptance_path) == acceptance_sha, "official acceptance hash mismatch")
    acceptance = json.loads(acceptance_path.read_text())
    require(set(acceptance) == {"status", "files", "source_commit", "tag_object",
            "publisher_run_id", "verifier_run_id", "artifact_id", "publication_record_sha256",
            "acquisition_receipt_sha256", "operator_only_provenance", "normal_producer_admission"},
            "official acceptance fields mismatch")
    require(acceptance["status"] == "ACCEPTED_OFFICIAL_CONTROL_A18"
            and acceptance["files"] == OFFICIAL_FILES and acceptance["source_commit"] == CONTROL_SOURCE
            and acceptance["tag_object"] == TAG_OBJECT
            and acceptance["publisher_run_id"] == 45582723136
            and acceptance["verifier_run_id"] == 45585825504 and acceptance["artifact_id"] == 15007922748
            and acceptance["operator_only_provenance"] is True
            and acceptance["normal_producer_admission"] is False
            and acceptance["publication_record_sha256"] == digest(publication_path)
            and acceptance["acquisition_receipt_sha256"] == digest(acquisition_path),
            "official acceptance coordinates/provenance mismatch")
    publication = json.loads(publication_path.read_text())
    require(publication.get("version") == "0.1.0a18" and publication.get("status") == "released"
            and publication.get("tag") == "dotmac-deployment-control-v0.1.0a18"
            and publication.get("tag_object") == TAG_OBJECT and publication.get("peeled_commit") == CONTROL_SOURCE
            and publication.get("release_run") == "45582723136" and publication.get("verify_run") == "45585825504"
            and publication.get("sha256") == OFFICIAL_FILES and publication.get("pinnable") is True
            and publication.get("declared_kernel_floor") == ">=0.1.0a100",
            "publication record mismatch")
    acquisition = json.loads(acquisition_path.read_text())
    require(acquisition.get("status") == "READ_ONLY_OFFICIAL_RELEASE_ARTIFACT_BYTES_HASH_VERIFIED_QUARANTINED"
            and acquisition.get("source") == CONTROL_SOURCE and acquisition.get("release_run") == 45582723136
            and acquisition.get("independent_verify_run") == 45585825504
            and acquisition.get("artifact_id") == 15007922748 and acquisition.get("files") == OFFICIAL_FILES
            and acquisition.get("new_registry_credential") is False
            and acquisition.get("normal_protected_main_producer_admission") is False
            and acquisition.get("installed_or_imported") is False, "acquisition receipt mismatch")
    verify_flat_inputs(directory, OFFICIAL_FILES)


def restore_pair(manifest, lock, owner):
    """Restore seven actual mirror sources, checking both whole parsed transforms."""
    manifest_text, lock_text = manifest.read_text(), lock.read_text()
    require(manifest_text.count(MIRROR) == 1 and lock_text.count(MIRROR) == 7
            and CANONICAL not in manifest_text and CANONICAL not in lock_text,
            "temporary source count mismatch")
    expected_manifest, expected_lock = tomllib.loads(manifest_text), tomllib.loads(lock_text)
    sources = expected_manifest["tool"]["poetry"]["source"]
    require(sources == [{"name": "forgejo", "url": MIRROR, "priority": "explicit"}], "temporary source closure mismatch")
    sources[0]["url"] = CANONICAL
    private = [p for p in expected_lock["package"] if "source" in p]
    require(len(private) == 7 and all(p["source"] == {
        "type": "legacy", "url": MIRROR, "reference": "forgejo"} for p in private),
        "temporary lock source closure mismatch")
    for package in private:
        package["source"]["url"] = CANONICAL
    manifest.write_text(owner.restore_index_url(manifest_text, MIRROR))
    lock.write_text(owner.restore_index_url(lock_text, MIRROR))
    require(tomllib.loads(manifest.read_text()) == expected_manifest
            and tomllib.loads(lock.read_text()) == expected_lock, "source restoration escaped plan")
    reject_temporary_sources(manifest.read_text())
    reject_temporary_sources(lock.read_text())
    content_hash = owner.poetry_content_hash(manifest, lock)
    lock.write_text(owner.set_content_hash(lock.read_text(), content_hash))
    expected_lock["metadata"]["content-hash"] = content_hash
    require(tomllib.loads(lock.read_text()) == expected_lock, "restored content hash escaped plan")


def verify_candidate_pair(before, actual, manifest, planned, owner, bundle, digests, private):
    """Compare the actual normal-source pair directly through the unchanged owner."""
    require(manifest == planned, "actual manifest differs from explicit plan")
    reject_temporary_sources(json.dumps(manifest))
    reject_temporary_sources(json.dumps(actual))
    old, new = entries(before), entries(actual)
    require(set(old) == set(new), "package set changed")
    control = new[CONTROL]
    require(control.get("version") == "0.1.0a18", "wrong Control version")
    require(control.get("source") == {"type": "legacy", "url": CANONICAL,
                                     "reference": "forgejo"}, "wrong actual official source")
    require(control.get("files") == [{"file": WHEEL, "hash": "sha256:" + WHEEL_SHA},
                                    {"file": SDIST, "hash": "sha256:" + SDIST_SHA}],
            "official candidate must retain both exact release files")
    require(control.get("dependencies") == old[CONTROL].get("dependencies"), "Control dependencies changed")
    require(all(new[name] == entry for name, entry in old.items() if name != CONTROL),
            "Kernel or unrelated entry changed")
    allowed = copy.deepcopy(old[CONTROL])
    allowed.update(version="0.1.0a18", files=control["files"], source=control["source"])
    require(control == allowed, "unexpected Control field changed")
    for key in set(before) | set(actual):
        if key not in {"package", "metadata"}:
            require(before.get(key) == actual.get(key), "top-level lock table changed")
    old_meta, new_meta = copy.deepcopy(before.get("metadata", {})), copy.deepcopy(actual.get("metadata", {}))
    old_hash, new_hash = old_meta.pop("content-hash", None), new_meta.pop("content-hash", None)
    require(old_meta == new_meta and bool(new_hash) and new_hash != old_hash, "lock metadata drift")
    delta = owner.parse_dependency_delta(CONTROL, "0.1.0a17", "0.1.0a18")
    require(not owner.drift_problems(before, actual, delta, bundle), "owner drift gate refused")
    verify_flat_inputs(bundle / "files", digests)
    require(json.loads((bundle / "digests.json").read_text()) == digests, "bundle digest record drift")
    require(not owner.hash_problems(actual, digests, "0.1.0a100"), "all-private hash gate refused")
    for name, version in private.items():
        version = "0.1.0a18" if name == CONTROL else version
        require(not owner.acquired_matches_lock(digests, actual, name, version), "actual acquired/lock mismatch")
        wheels = [bundle / "files" / f for f in digests if f.endswith(".whl") and owner.artifact_belongs_to(f, name, version)]
        require(len(wheels) == 1, "missing or ambiguous private wheel")
        require(not owner.wheel_identity_problems(wheels[0], name, version), "actual wheel identity mismatch")
        owner.wheel_metadata(wheels[0], name, version)
        if name == CONTROL:
            require(not owner.metadata_binding_problems(new[name], wheels[0], digests), "actual Control metadata mismatch")
    require(not owner.lock_wheel_problems(actual), "closing wheel-only gate refused")
    return True


def build_index(index, files, digests, private, owner):
    """Copy opaque sdists and wheels; no extraction or package code imports."""
    for lane, packages in (("baseline", {n: "0.1.0a18" if n == CONTROL else v
                                         for n, v in private.items()}),):
        root = index / lane
        (root / "files").mkdir(parents=True)
        for name, version in packages.items():
            offered = sorted(f for f in digests if owner.artifact_belongs_to(f, name, version))
            require(not owner.wheel_only_problems([(name, version, offered)]), "index wheel gate refused")
            page = root / "simple" / name
            page.mkdir(parents=True)
            links = []
            for filename in offered:
                shutil.copyfile(files / filename, root / "files" / filename)
                links.append(f'<a href="../../files/{html.escape(filename)}#sha256={digests[filename]}">{html.escape(filename)}</a>')
            (page / "index.html").write_text("\n".join(links) + "\n")
    for path in sorted(index.rglob("*"), reverse=True):
        path.chmod(0o555 if path.is_dir() else 0o444)
    index.chmod(0o555)


def load_verified(source):
    for relative, value in BINDINGS.items():
        regular(source / relative)
        require(digest(source / relative) == value, "source binding mismatch")
    owner_path = source / "scripts/kernel_lock.py"
    def load(name, path):
        module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
        sys.modules[name] = module
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
        return module
    require("kernel_lock" not in sys.modules, "ambient owner module")
    owner = load("kernel_lock", owner_path)
    producer = load("verified_private_producer", source / "scripts/warm_reviewed_private_artifacts.py")
    return owner, producer


def planned_manifest(text, owner):
    delta = owner.parse_dependency_delta(CONTROL, "0.1.0a17", "0.1.0a18")
    edited = owner.replace_dependency_version(text, delta)
    doc = tomllib.loads(edited)
    require(not owner.manifest_problems(doc, "0.1.0a100", delta), "unchanged normal manifest guard refused")
    require(not owner.declared_version_problems(doc, CONTROL, "0.1.0a18"), "Control declaration refused")
    reject_temporary_sources(edited)
    return edited, doc


def clean_environment(out):
    for key, value in os.environ.items():
        require(not value or not re.search(r"TOKEN|PASSWORD|SECRET|CREDENTIAL|FORGEJO|POETRY_HTTP_BASIC|NETRC|TWINE|GITHUB|^GH_|DOTMAC_KNOWLEDGE|OPENBAO|VAULT", key.upper()),
                "credential-shaped environment refused")
    home = Path(os.environ.get("HOME", "/nonexistent"))
    require(not (home / ".netrc").exists() and not (home / ".netrc").is_symlink(), "ambient netrc refused")
    env = {"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
           "POETRY_KEYRING_ENABLED": "false", "POETRY_INSTALLER_ONLY_BINARY": ":all:",
           "POETRY_NO_INTERACTION": "1", "POETRY_VIRTUALENVS_CREATE": "false"}
    for key, name in (("HOME", "home"), ("POETRY_CONFIG_DIR", "config"), ("POETRY_DATA_DIR", "data"),
                      ("POETRY_CACHE_DIR", "cache"), ("XDG_CONFIG_HOME", "xdg-config"), ("XDG_CACHE_HOME", "xdg-cache")):
        path = out / name
        path.mkdir(mode=0o700)
        env[key] = str(path)
    return env


def poetry_argv(*arguments):
    """Disable installed Poetry plugins for every resolver/check invocation."""
    return [sys.executable, "-I", "-B", "-m", "poetry", "--no-plugins", *arguments]


def verify_control_dependencies(headers, baseline_entry, owner):
    """Use the unchanged owner's dependency map AND its canonical key spelling."""
    deps = owner.metadata_dependencies(owner.requires_dist(headers))
    require(deps == owner.locked_dependencies(baseline_entry)
            and deps.get(owner._normalised("dotmac-kernel")) == ">=0.1.0a100",
            "a18 dependencies mismatch")
    return deps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source-root", "baseline-bundle", "control-artifacts", "out", "acceptance", "transfer-receipt",
                   "official-acceptance", "publication-record", "acquisition-receipt"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--official-acceptance-sha256", required=True)
    args = parser.parse_args()
    source, out = args.source_root.resolve(), args.out.absolute()
    require(os.geteuid() != 0, "nonroot driver required")
    require(sys.flags.isolated and sys.dont_write_bytecode, "isolated no-bytecode driver required")
    require(sys.version_info[:2] == (3, 12), "Python 3.12 required")
    require(importlib.metadata.version("poetry") == "2.4.1", "Poetry 2.4.1 required in driver interpreter")
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    env = clean_environment(out)
    os.environ.clear()
    os.environ.update(env)
    def run(argv, cwd=out):
        with (out / "resolver.log").open("ab") as log:
            result = subprocess.run(argv, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=900, check=False, shell=False)
        require(result.returncode == 0, "subprocess refused; retained private resolver.log")
    revision = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], env=env,
                              capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    require(revision == HEAD, "source HEAD mismatch")
    owner, producer = load_verified(source)
    manifest_bytes, lock_bytes = (source / "pyproject.toml").read_bytes(), (source / "poetry.lock").read_bytes()
    private, expected = producer.closed_plan(manifest_bytes, lock_bytes)
    require(len(private) == 7 and len(expected) == 14, "baseline closure mismatch")
    for path in (args.acceptance, args.transfer_receipt):
        regular(path)
    acceptance = json.loads(args.acceptance.read_text())
    transfer = json.loads(args.transfer_receipt.read_text())
    require(acceptance.get("status") == "ACCEPTED_OPERATOR_BOOTSTRAP_BASELINE_ONLY" and acceptance.get("artifacts") == expected
            and acceptance.get("fresh_cp_tokens") == 0 and acceptance.get("root_authorized_secret_free_next_steps") is True
            and acceptance.get("operator_only_provenance") is True and acceptance.get("normal_producer_admission") is False,
            "independent acceptance mismatch")
    require(transfer.get("status") == "SECRET_FREE_ACCEPTED_ARTIFACT_TRANSFER_VERIFIED" and transfer.get("files") == expected
            and transfer.get("source_receipt_sha256") == acceptance.get("remote_receipt_sha256")
            and transfer.get("no_package_code_executed") is True, "transfer receipt mismatch")
    verify_flat_inputs(args.baseline_bundle, expected)
    require(sum(p.stat().st_size for p in args.baseline_bundle.iterdir()) == 2427617
            and acceptance.get("total_bytes") == 2427617 and transfer.get("bytes") == 2427617
            and acceptance.get("artifact_count") == 14 and transfer.get("count") == 14, "accepted byte/count mismatch")
    verify_official_inputs(args.control_artifacts, args.official_acceptance,
                           args.official_acceptance_sha256, args.publication_record, args.acquisition_receipt)
    control_wheel = args.control_artifacts / WHEEL
    before = tomllib.loads(lock_bytes.decode())
    old_entries = entries(before)
    require(len(old_entries) == 54 and old_entries["dotmac-kernel"]["version"] == "0.1.0a100",
            "baseline graph closure mismatch")
    require(not owner.hash_problems(before, expected, "0.1.0a100"), "baseline hash gate refused")
    for name, version in private.items():
        wheel = args.baseline_bundle / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
        require(not owner.acquired_matches_lock(expected, before, name, version), "baseline acquired/lock mismatch")
        require(not owner.wheel_identity_problems(wheel, name, version), "baseline wheel identity refused")
        owner.wheel_metadata(wheel, name, version)
        if name == CONTROL:
            require(not owner.metadata_binding_problems(old_entries[name], wheel, expected), "baseline Control metadata binding refused")
    require(not owner.wheel_identity_problems(control_wheel, CONTROL, "0.1.0a18"), "a18 identity refused")
    verify_control_dependencies(owner.wheel_metadata(control_wheel, CONTROL, "0.1.0a18"), old_entries[CONTROL], owner)
    selected = {f: d for f, d in expected.items() if not owner.artifact_belongs_to(f, CONTROL, "0.1.0a17")}
    selected.update(OFFICIAL_FILES)
    require(len(selected) == 14, "official selected closure mismatch")
    bundle = out / "candidate_bundle"
    (bundle / "files").mkdir(parents=True)
    for filename in selected:
        shutil.copyfile(args.control_artifacts / filename if filename in OFFICIAL_FILES
                        else args.baseline_bundle / filename, bundle / "files" / filename)
    (bundle / "digests.json").write_text(json.dumps(selected, sort_keys=True) + "\n")
    verify_flat_inputs(bundle / "files", selected)
    build_index(out / "index", bundle / "files", selected, private, owner)
    require(sum(p.is_file() for p in (out / "index").rglob("*")) == 21, "official index closure mismatch")
    work = out / "pair"
    work.mkdir()
    manifest, lock = work / "pyproject.toml", work / "poetry.lock"
    shutil.copyfile(source / "README.md", work / "README.md")
    text, planned = planned_manifest(manifest_bytes.decode(), owner)
    manifest.write_text(owner.point_at_mirror(text, MIRROR))
    lock.write_bytes(lock_bytes)
    require(not owner.lock_wheel_problems(before), "opening wheel-only gate refused")
    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *unused):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8899), functools.partial(QuietHandler, directory=str(out / "index")))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        run(poetry_argv("lock"), work)
        restore_pair(manifest, lock, owner)
        delta = owner.parse_dependency_delta(CONTROL, "0.1.0a17", "0.1.0a18")
        final_manifest = tomllib.loads(manifest.read_text())
        require(not owner.manifest_problems(final_manifest, "0.1.0a100", delta), "final normal manifest guard refused")
        require(not owner.declared_version_problems(final_manifest, CONTROL, "0.1.0a18"), "final Control declaration refused")
        run(poetry_argv("check", "--lock"), work)
        actual = tomllib.loads(lock.read_text())
        require(actual["metadata"]["content-hash"] == owner.poetry_content_hash(manifest, lock), "actual content hash mismatch")
        verify_candidate_pair(before, actual, tomllib.loads(manifest.read_text()), planned, owner, bundle, selected, private)
        verify_flat_inputs(args.baseline_bundle, expected)
        verify_official_inputs(args.control_artifacts, args.official_acceptance,
                               args.official_acceptance_sha256, args.publication_record, args.acquisition_receipt)
        require(all(digest(source / p) == d for p, d in BINDINGS.items()), "source changed during resolve")
        closing_revision = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], env=env,
                                          capture_output=True, text=True, timeout=30, check=True).stdout.strip()
        require(closing_revision == HEAD, "source HEAD changed during resolve")
        evidence = {"status": "OFFICIAL_CONTROL_A18_LOCK_QUALIFIED", "source_revision": HEAD,
                    "source_bindings_before_after": BINDINGS, "driver_sha256": digest(Path(__file__)),
                    "acceptance_sha256": digest(args.acceptance), "transfer_receipt_sha256": digest(args.transfer_receipt),
                    "manifest_sha256": digest(manifest), "lock_sha256": digest(lock), "control_wheel_sha256": WHEEL_SHA,
                    "control_sdist_sha256": SDIST_SHA, "control_source_commit": CONTROL_SOURCE,
                    "official_acceptance_sha256": args.official_acceptance_sha256,
                    "publication_record_sha256": digest(args.publication_record),
                    "acquisition_receipt_sha256": digest(args.acquisition_receipt),
                    "runtime": {"python": sys.version.split()[0], "poetry": "2.4.1"},
                    "actual_control_source": actual["package"][[e["name"] for e in actual["package"]].index(CONTROL)]["source"],
                    "checks": {"normal_manifest_guard_before_and_after": True, "opening_closing_wheel_only": True,
                               "actual_pair_and_owner_drift": True, "actual_wheel_identity_all_seven_and_control_metadata": True,
                               "input_rehash_before_after": True, "poetry_check_lock": True},
                    "source_ephemeral": True, "artifact_published": True, "image_qualified": False,
                    "normal_producer_admission": False, "image_published": False, "deployment": False,
                    "input_provenance": {"baseline": "accepted R2 operator registry bootstrap",
                                         "official_control": "independently accepted read-only GitHub release artifact"}}
        (out / "qualification.json").write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"official candidate resolver refused ({type(error).__name__}); outputs retained", file=sys.stderr)
        sys.exit(1)
