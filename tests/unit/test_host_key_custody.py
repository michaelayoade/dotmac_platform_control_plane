# ruff: noqa: S103, E501
# (scratch directories are made 0755/0775 on purpose; long lines are data)
"""CP149 boot materialiser (deploy/host/key-custody), design section 2.3/4.

The materialiser is a stdlib script, loaded here by path. Everything runs in a
scratch root directory with the invoking user standing in for root and for the
app uid; `systemd-creds` is replaced by a name-binding fake. Only throwaway
keys generated per test are used. The real systemd-creds round trip lives in
tests/unit/test_host_key_custody_noble.py (skipped when it cannot run).
"""

from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "deploy/host/key-custody/dotmac-cp-key-custody"
)


def _load() -> Any:
    loader = importlib.machinery.SourceFileLoader("dotmac_cp_key_custody", str(SCRIPT))
    spec = importlib.util.spec_from_loader("dotmac_cp_key_custody", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["dotmac_cp_key_custody"] = module
    loader.exec_module(module)
    return module


kc = _load()
UID, GID = os.geteuid(), os.getegid()


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def public_of(seed: bytes) -> bytes:
    return (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


class FakeRunner(kc.Runner):
    """Name-bound fake of systemd-creds; public key derived with `cryptography`."""

    def __init__(self, cfg: Any) -> None:
        super().__init__(cfg)
        self.calls: list[str] = []
        self.fail_decrypt = False

    @staticmethod
    def encrypt(name: str, plain: bytes) -> bytes:
        return b"FAKECRED\0" + name.encode() + b"\0" + plain[::-1]

    def decrypt(self, name: str, blob: bytes) -> bytes:
        self.calls.append("decrypt")
        if self.fail_decrypt:
            raise OSError("fail")
        head, got, body = blob.split(b"\0", 2)
        if head != b"FAKECRED" or got.decode() != name:
            raise subprocess.CalledProcessError(1, "systemd-creds")
        return body[::-1]

    def public_der(self, seed: bytes) -> bytes:
        self.calls.append("public")
        return bytes.fromhex("302a300506032b6570032100") + public_of(seed)

    def child_can_read(self, path: str, uid: int, gid: int) -> bool:
        return True


class Env:
    def __init__(self, tmp: Path) -> None:
        self.root = Path(os.path.realpath(tmp)) / "root"
        self.cfg = kc.Config(
            root=str(self.root),
            root_uid=UID,
            root_gid=GID,
            key_uid=UID,
            key_gid=GID,
            require_root=False,
        )
        self.runner = FakeRunner(self.cfg)
        self.seeds = {k.name: os.urandom(32) for k in kc.KINDS}
        self.identity = b'{"key_id":"test-desired"}\n'
        (self.root / "etc").mkdir(parents=True)
        (self.root / "etc/dotmac-host-id").write_text("vendor-cp-prod\n")
        (self.root / "run").mkdir()
        (self.root / "run").chmod(0o755)
        self.at = self.root / "var/lib/dotmac-cp-key-custody"
        self.at.mkdir(parents=True)
        self.at.chmod(0o700)
        os.chmod(self.root / "var", 0o755)
        os.chmod(self.root / "var/lib", 0o755)
        self.provision()

    def plain(self, kind: Any) -> bytes:
        return (b64u(self.seeds[kind.name]) + "\n").encode()

    def provision(
        self, only: tuple[str, ...] = ("licence-signing", "desired-state")
    ) -> None:
        keys = {}
        for kind in kc.KINDS:
            name = f"dotmac-cp.{kind.name}.v1"
            blob = FakeRunner.encrypt(name, self.plain(kind))
            if kind.name in only:
                self.write_at(f"{kind.name}.cred", blob)
            mode = "0400" if kind is kc.LICENCE else "0600"
            entry: dict[str, Any] = {
                "key_id": kind.name,
                "kv_version": 1,
                "credential_name": name,
                "public_key_b64url": b64u(public_of(self.seeds[kind.name])),
                "cred_sha256": hashlib.sha256(blob).hexdigest(),
                "target": {
                    "path": kind.path,
                    "uid": UID,
                    "gid": GID,
                    "mode": mode,
                    "parent": {"uid": UID, "gid": GID, "mode": "0700"},
                },
            }
            if kind.has_identity:
                entry["identity_json_b64"] = base64.b64encode(self.identity).decode()
            keys[kind.name] = entry
        doc = {"schema": kc.SCHEMA, "custody_version": 1, "keys": keys}
        self.write_at("custody.json", json.dumps(doc).encode())

    def write_at(self, name: str, data: bytes) -> None:
        path = self.at / name
        if path.exists():
            path.chmod(0o600)
        path.write_bytes(data)
        path.chmod(0o400)

    def p(self, kind: Any) -> Path:
        return self.root / kind.path.lstrip("/")

    def boot(self) -> int:
        return kc.main(["--boot"], cfg=self.cfg, runner=self.runner)

    def verify(self) -> tuple[int, dict[str, Any]]:
        buf = io.StringIO()
        rc = kc.main(["--verify"], cfg=self.cfg, runner=self.runner, out=buf)
        return rc, json.loads(buf.getvalue())

    def status(self) -> dict[str, Any]:
        return json.loads(
            (self.root / "run/dotmac-cp-key-custody/status.json").read_text()
        )

    def states(self) -> dict[str, str]:
        return {k: v["state"] for k, v in self.status()["keys"].items()}


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def test_boot_materialises_both_keys_with_bound_metadata(env: Env) -> None:
    assert env.boot() == 0
    assert env.states() == {
        "licence-signing": "MATERIALISED",
        "desired-state": "MATERIALISED",
    }
    for kind, mode in ((kc.LICENCE, 0o400), (kc.DESIRED, 0o600)):
        info = env.p(kind).lstat()
        assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == mode
        assert info.st_nlink == 1
        assert env.p(kind).read_bytes() == env.plain(kind)
        assert stat.S_IMODE(env.p(kind).parent.stat().st_mode) == 0o700
    desired_dir = env.p(kc.DESIRED).parent
    assert sorted(x.name for x in desired_dir.iterdir()) == [
        "identity.json",
        "primary.key",
    ]
    assert (desired_dir / "identity.json").read_bytes() == env.identity
    assert stat.S_IMODE((desired_dir / "identity.json").stat().st_mode) == 0o600
    # ancestors created root-style 0755
    assert stat.S_IMODE((env.root / "run/secrets/dotmac").stat().st_mode) == 0o755


def test_status_marker_is_public_only_and_copied(env: Env) -> None:
    assert env.boot() == 0
    text = (env.root / "run/dotmac-cp-key-custody/status.json").read_text()
    assert (
        stat.S_IMODE(
            (env.root / "run/dotmac-cp-key-custody/status.json").stat().st_mode
        )
        == 0o644
    )
    for kind in kc.KINDS:
        assert env.plain(kind).decode().strip() not in text
        assert hashlib.sha256(public_of(env.seeds[kind.name])).hexdigest() in text
    assert (env.at / "last-boot.json").read_text() == text
    assert env.status()["result"] == "OK"
    assert env.status()["boot_id"]


def test_guard_is_written_before_any_decryption(env: Env) -> None:
    seen: list[str] = []
    orig = env.runner.decrypt

    def spy(name: str, blob: bytes) -> bytes:
        for kind in kc.KINDS:
            if kind.name in name:
                info = env.p(kind).lstat()
                seen.append(
                    f"{kind.name}:{stat.S_IMODE(info.st_mode):o}:{info.st_size}"
                )
        return orig(name, blob)

    env.runner.decrypt = spy  # type: ignore[method-assign]
    assert env.boot() == 0
    assert seen == ["licence-signing:0:0", "desired-state:0:0"]


@pytest.mark.parametrize(
    ("breakage", "reason"),
    [
        ("missing_cred", "MISSING_AT_REST"),
        ("corrupt_cred", "CORRUPT"),
        ("decrypt_fails", "DECRYPT_FAILED"),
        ("fingerprint", "FINGERPRINT_MISMATCH"),
        ("wrong_name", "DECRYPT_FAILED"),
    ],
)
def test_guarded_states_leave_the_guard_file(
    env: Env, breakage: str, reason: str
) -> None:
    kind = kc.LICENCE
    cred = env.at / "licence-signing.cred"
    if breakage == "missing_cred":
        cred.unlink()
    elif breakage == "corrupt_cred":
        env.write_at("licence-signing.cred", b"garbage")
    elif breakage == "decrypt_fails":
        env.runner.fail_decrypt = True
    elif breakage == "fingerprint":
        env.seeds["licence-signing"] = os.urandom(32)  # cred keeps the old seed
        old = env.at / "licence-signing.cred"
        blob = old.read_bytes()
        env.provision()
        env.write_at("licence-signing.cred", blob)
        doc = json.loads((env.at / "custody.json").read_text())
        doc["keys"]["licence-signing"]["cred_sha256"] = hashlib.sha256(blob).hexdigest()
        env.write_at("custody.json", json.dumps(doc).encode())
    elif breakage == "wrong_name":
        blob = FakeRunner.encrypt("dotmac-cp.licence-signing.v9", env.plain(kind))
        env.write_at("licence-signing.cred", blob)
        doc = json.loads((env.at / "custody.json").read_text())
        doc["keys"]["licence-signing"]["cred_sha256"] = hashlib.sha256(blob).hexdigest()
        env.write_at("custody.json", json.dumps(doc).encode())
    assert env.boot() == 1
    state = env.states()["licence-signing"]
    if breakage == "decrypt_fails":
        assert env.states() == {k: f"GUARDED_{reason}" for k in env.states()}
    assert state == f"GUARDED_{reason}"
    info = env.p(kind).lstat()
    assert (
        stat.S_ISREG(info.st_mode)
        and info.st_size == 0
        and stat.S_IMODE(info.st_mode) == 0
    )
    assert env.status()["result"] == "FAILED"


def test_missing_or_corrupt_custody_still_guards_both_paths(env: Env) -> None:
    (env.at / "custody.json").chmod(0o600)
    (env.at / "custody.json").write_bytes(b"{not json")
    (env.at / "custody.json").chmod(0o400)
    assert env.boot() == 1
    assert env.states() == {
        "licence-signing": "GUARDED_CORRUPT",
        "desired-state": "GUARDED_CORRUPT",
    }
    for kind in kc.KINDS:
        assert env.p(kind).stat().st_size == 0
    assert env.runner.calls == []


def test_missing_at_rest_directory_guards(env: Env) -> None:
    for item in env.at.iterdir():
        item.chmod(0o600)
        item.unlink()
    env.at.rmdir()
    assert env.boot() == 1
    assert set(env.states().values()) == {"GUARDED_MISSING_AT_REST"}
    assert env.p(kc.LICENCE).lstat().st_size == 0


def test_custody_path_and_mode_are_constrained(env: Env) -> None:
    doc = json.loads((env.at / "custody.json").read_text())
    doc["keys"]["licence-signing"]["target"]["path"] = (
        "/run/secrets/dotmac/other/primary.key"
    )
    env.write_at("custody.json", json.dumps(doc).encode())
    assert env.boot() == 1
    assert env.states()["licence-signing"] == "GUARDED_CORRUPT"
    doc["keys"]["licence-signing"]["target"]["path"] = kc.LICENCE.path
    doc["keys"]["licence-signing"]["target"]["mode"] = "0644"
    env.write_at("custody.json", json.dumps(doc).encode())
    assert kc.main(["--verify"], cfg=env.cfg, runner=env.runner, out=io.StringIO()) == 1


def test_empty_placeholder_directory_is_removed_not_recreated(env: Env) -> None:
    env.p(kc.LICENCE).mkdir(
        parents=True
    )  # the 10-23 placeholder: empty dir at the key path
    os.chmod(env.p(kc.LICENCE).parent, 0o700)
    assert env.boot() == 0
    assert env.p(kc.LICENCE).is_file()


def test_placeholder_is_kept_when_docker_is_active(env: Env) -> None:
    env.p(kc.LICENCE).mkdir(parents=True)
    os.chmod(env.p(kc.LICENCE).parent, 0o700)
    (env.root / "run/docker.pid").write_text(f"{os.getpid()}\n")
    assert env.boot() == 1
    assert env.p(kc.LICENCE).is_dir()  # never removed with docker live
    assert env.states()["licence-signing"] == "REFUSED_DOCKER_ACTIVE"
    assert env.states()["desired-state"] == "MATERIALISED"


def test_guard_is_swapped_for_the_key_while_docker_runs(env: Env) -> None:
    """Design amendment (projects-88): restart of the unit repairs a GUARD."""
    env.runner.fail_decrypt = True
    assert env.boot() == 1
    assert env.p(kc.LICENCE).stat().st_size == 0
    env.runner.fail_decrypt = False
    (env.root / "run/docker.pid").write_text(f"{os.getpid()}\n")  # docker live
    assert env.boot() == 0
    assert env.states()["licence-signing"] == "MATERIALISED"
    assert env.p(kc.LICENCE).read_bytes() == env.plain(kc.LICENCE)


def test_absent_target_with_docker_live_gets_guard_then_key(env: Env) -> None:
    (env.root / "run/docker.pid").write_text(f"{os.getpid()}\n")
    assert env.boot() == 0


def test_both_guards_exist_before_the_first_decrypt(env: Env) -> None:
    seen: list[bool] = []
    orig = env.runner.decrypt

    def spy(name: str, blob: bytes) -> bytes:
        seen.append(all(env.p(k).exists() for k in kc.KINDS))
        return orig(name, blob)

    env.runner.decrypt = spy  # type: ignore[method-assign]
    assert env.boot() == 0
    assert seen and all(seen)


def test_unexpected_exception_on_one_key_does_not_stop_the_other(env: Env) -> None:
    orig = env.runner.public_der
    calls = {"n": 0}

    def boom(seed: bytes) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            raise TypeError("unexpected")
        return orig(seed)

    env.runner.public_der = boom  # type: ignore[method-assign]
    env.boot()
    assert env.states()["desired-state"] == "MATERIALISED"
    # the licence key still has its GUARD, never an absent path
    assert env.p(kc.LICENCE).lstat().st_size == 0
    assert env.states()["licence-signing"] == "ERROR_INTERNAL"


def test_worst_case_subprocess_timeouts_fit_the_unit_budget() -> None:
    text = SCRIPT.read_text()
    timeouts = [int(x) for x in re.findall(r"timeout=(\d+)", text)]
    unit = (HOST / "dotmac-cp-key-custody.service").read_text()
    budget = int(re.search(r"TimeoutStartSec=(\d+)", unit).group(1))  # type: ignore[union-attr]
    assert 2 * 2 * max(timeouts) < budget  # 2 keys x (decrypt + openssl)


def test_stale_docker_pid_is_ignored(env: Env) -> None:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])  # noqa: S603 -- fixed interpreter, constant program
    proc.wait()
    (env.root / "run/docker.pid").write_text(f"{proc.pid}\n")
    assert env.boot() == 0


def test_unparseable_docker_pid_means_active(env: Env) -> None:
    env.p(kc.LICENCE).mkdir(parents=True)
    os.chmod(env.p(kc.LICENCE).parent, 0o700)
    (env.root / "run/docker.pid").write_text("not a pid\n")
    assert env.boot() == 1
    assert env.p(kc.LICENCE).is_dir()
    assert env.states()["licence-signing"] == "REFUSED_DOCKER_ACTIVE"


def test_wrong_host_id_refuses(env: Env) -> None:
    (env.root / "etc/dotmac-host-id").write_text("someone-else\n")
    assert env.boot() == 1
    assert not (env.root / "run/secrets").exists()


def test_non_root_refuses_when_root_is_required(env: Env) -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root")
    cfg = kc.Config(**{**env.cfg.__dict__, "require_root": True})
    assert kc.main(["--boot"], cfg=cfg, runner=env.runner) == 1
    assert not (env.root / "run/secrets").exists()


@pytest.mark.parametrize(
    "shape", ["nonempty_dir", "symlink", "other_file", "wrong_mode"]
)
def test_unexpected_targets_are_refused_untouched(env: Env, shape: str) -> None:
    target = env.p(kc.LICENCE)
    target.parent.mkdir(parents=True)
    os.chmod(target.parent, 0o700)
    if shape == "nonempty_dir":
        target.mkdir()
        (target / "x").write_text("x")
        expected = "REFUSED_UNEXPECTED_DIR"
    elif shape == "symlink":
        os.symlink("/etc/hosts", target)
        expected = "REFUSED_UNEXPECTED_SYMLINK"
    elif shape == "other_file":
        target.write_text("hand written\n")
        os.chmod(target, 0o640)
        expected = "REFUSED_UNEXPECTED_FILE"
    else:
        target.write_text("x")
        os.chmod(target, 0o644)
        expected = "REFUSED_UNEXPECTED_FILE"
    before = target.lstat()
    assert env.boot() == 1
    assert env.states()["licence-signing"] == expected
    after = target.lstat()
    assert (before.st_ino, before.st_mode) == (after.st_ino, after.st_mode)
    if shape == "nonempty_dir":
        assert (target / "x").read_text() == "x"
    # the other key is unaffected
    assert env.states()["desired-state"] == "MATERIALISED"


def test_symlinked_ancestor_is_refused(env: Env) -> None:
    (env.root / "run/secrets").mkdir(mode=0o755)
    os.chmod(env.root / "run/secrets", 0o755)
    (env.root / "elsewhere").mkdir()
    os.symlink(env.root / "elsewhere", env.root / "run/secrets/dotmac")
    assert env.boot() == 1
    assert set(env.states().values()) == {"REFUSED_UNEXPECTED_ANCESTOR"}
    assert list((env.root / "elsewhere").iterdir()) == []


def test_group_writable_ancestor_is_refused(env: Env) -> None:
    (env.root / "run/secrets").mkdir()
    os.chmod(env.root / "run/secrets", 0o775)
    assert env.boot() == 1
    assert set(env.states().values()) == {"REFUSED_UNEXPECTED_ANCESTOR"}


def test_never_creates_a_directory_at_a_key_path(env: Env) -> None:
    assert env.boot() == 0
    env.runner.fail_decrypt = True
    # second boot: the key is already there and decrypt fails: untouched file
    assert env.boot() == 1
    for kind in kc.KINDS:
        assert env.p(kind).is_file()
        assert env.p(kind).read_bytes() == env.plain(kind)
    assert env.states()["licence-signing"] == "REFUSED_KEY_UNVERIFIED_DECRYPT_FAILED"


def test_rerun_is_idempotent_and_writes_nothing(env: Env) -> None:
    assert env.boot() == 0
    before = {
        k.name: (env.p(k).stat().st_ino, env.p(k).stat().st_mtime_ns) for k in kc.KINDS
    }
    assert env.boot() == 0
    assert env.states() == {
        "licence-signing": "ALREADY_PRESENT",
        "desired-state": "ALREADY_PRESENT",
    }
    after = {
        k.name: (env.p(k).stat().st_ino, env.p(k).stat().st_mtime_ns) for k in kc.KINDS
    }
    assert before == after


def test_conflicting_live_key_is_refused_and_untouched(env: Env) -> None:
    assert env.boot() == 0
    target = env.p(kc.LICENCE)
    other = (b64u(os.urandom(32)) + "\n").encode()
    os.chmod(target, 0o600)
    target.write_bytes(other)
    os.chmod(target, 0o400)
    assert env.boot() == 1
    assert env.states()["licence-signing"] == "REFUSED_CONFLICT"
    assert target.read_bytes() == other


def test_identity_conflict_is_refused(env: Env) -> None:
    assert env.boot() == 0
    ident = env.p(kc.DESIRED).parent / "identity.json"
    ident.write_bytes(b"tampered")
    assert env.boot() == 1
    assert env.states()["desired-state"] == "REFUSED_CONFLICT"


def test_stale_temp_file_from_a_crash_is_replaced(env: Env) -> None:
    target = env.p(kc.LICENCE)
    target.parent.mkdir(parents=True)
    os.chmod(target.parent, 0o700)
    (target.parent / ".primary.key.tmp").write_text("left over")
    assert env.boot() == 0
    assert target.read_bytes() == env.plain(kc.LICENCE)
    assert not (target.parent / ".primary.key.tmp").exists()


def test_guard_left_by_a_crash_is_upgraded(env: Env) -> None:
    env.runner.fail_decrypt = True
    assert env.boot() == 1
    env.runner.fail_decrypt = False
    assert env.boot() == 0
    assert env.p(kc.LICENCE).read_bytes() == env.plain(kc.LICENCE)


def test_at_rest_copy_with_loose_metadata_is_corrupt(env: Env) -> None:
    os.chmod(env.at / "licence-signing.cred", 0o444)
    assert env.boot() == 1
    assert env.states()["licence-signing"] == "GUARDED_CORRUPT"
    os.chmod(env.at, 0o755)
    assert env.boot() == 1
    assert env.states() == {
        "licence-signing": "GUARDED_CORRUPT",
        "desired-state": "REFUSED_KEY_UNVERIFIED_CORRUPT",  # live key left alone
    }


def test_decrypt_argv_is_fixed_and_uses_no_shell(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = kc.Runner(env.cfg)
    seen: list[dict[str, Any]] = []

    def fake_run(argv: list[str], **kw: Any) -> Any:
        seen.append({"argv": argv, **kw})
        return subprocess.CompletedProcess(argv, 0, stdout=b"out", stderr=b"")

    monkeypatch.setattr(kc.subprocess, "run", fake_run)
    runner.decrypt("dotmac-cp.licence-signing.v1", b"blob")
    runner.public_der(b"\x01" * 32)
    assert seen[0]["argv"] == [
        env.cfg.creds_bin,
        "decrypt",
        "--name=dotmac-cp.licence-signing.v1",
        "-",
        "-",
    ]
    assert seen[1]["argv"] == [
        env.cfg.openssl_bin,
        "pkey",
        "-inform",
        "DER",
        "-pubout",
        "-outform",
        "DER",
    ]
    for call in seen:
        assert call["shell"] is False and call["timeout"] and "PATH" in call["env"]
        assert all(isinstance(a, str) for a in call["argv"])
    assert seen[0]["input"] == b"blob"


def test_script_has_no_network_or_shell_surface() -> None:
    text = SCRIPT.read_text()
    for banned in (
        "import socket",
        "urllib",
        "http.client",
        "shell=True",
        "os.system",
        "os.popen",
    ):
        assert banned not in text


def test_pkcs8_wrap_matches_cryptography_for_random_seeds() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K
    from cryptography.hazmat.primitives.serialization import load_der_private_key

    for _ in range(8):
        seed = os.urandom(32)
        der = kc.PKCS8_ED25519_PREFIX + seed
        key = load_der_private_key(der, None)
        assert isinstance(key, K)
        assert key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        ) == public_of(seed)


def _openssl_ed25519() -> bool:
    try:
        r = subprocess.run(  # noqa: S603 -- fixed openssl path and argv, throwaway seed
            [
                "/usr/bin/openssl",
                "pkey",
                "-inform",
                "DER",
                "-pubout",
                "-outform",
                "DER",
            ],
            input=kc.PKCS8_ED25519_PREFIX + os.urandom(32),
            capture_output=True,
            timeout=10,
        )
    except OSError:
        return False
    return r.returncode == 0


@pytest.mark.skipif(
    not _openssl_ed25519(), reason="/usr/bin/openssl lacks Ed25519 (LibreSSL)"
)
def test_openssl_public_key_equals_cryptography_key() -> None:
    runner = kc.Runner(kc.Config())
    for _ in range(8):
        seed = os.urandom(32)
        assert runner.public_der(seed)[-32:] == public_of(seed)


def test_verify_reports_booleans_and_public_fingerprints_only(env: Env) -> None:
    assert env.boot() == 0
    rc, report = env.verify()
    assert rc == 0 and report["ok"] is True
    row = report["keys"]["licence-signing"]
    assert row["at_rest_ok"] and row["live_equals_at_rest"] and row["live_metadata_ok"]
    assert (
        row["public_key_sha256"]
        == hashlib.sha256(public_of(env.seeds["licence-signing"])).hexdigest()
    )
    assert env.plain(kc.LICENCE).decode().strip() not in json.dumps(report)


def test_verify_is_read_only(env: Env) -> None:
    assert env.boot() == 0
    snap = {
        str(p): (p.stat().st_ino, p.stat().st_mtime_ns) for p in env.root.rglob("*")
    }
    env.verify()
    assert snap == {
        str(p): (p.stat().st_ino, p.stat().st_mtime_ns) for p in env.root.rglob("*")
    }


def test_verify_on_a_bare_host_creates_nothing(env: Env) -> None:
    rc, report = env.verify()
    assert rc == 1 and report["ok"] is False
    assert report["keys"]["licence-signing"]["live_state"] == "ABSENT"
    assert not (env.root / "run/secrets").exists()


def test_verify_detects_live_mismatch(env: Env) -> None:
    assert env.boot() == 0
    target = env.p(kc.DESIRED)
    os.chmod(target, 0o700)
    target.write_bytes((b64u(os.urandom(32)) + "\n").encode())
    os.chmod(target, 0o600)
    rc, report = env.verify()
    assert rc == 1
    assert report["keys"]["desired-state"]["live_equals_at_rest"] is False


def test_readback_permission_model() -> None:
    class S:
        def __init__(self, uid: int, gid: int, mode: int) -> None:
            self.st_uid, self.st_gid, self.st_mode = uid, gid, mode

    assert kc.can_read_file(S(10001, 10001, 0o100400), 10001, 10001)
    assert not kc.can_read_file(S(0, 0, 0o100000), 10001, 10001)
    assert not kc.can_read_file(S(0, 0, 0o100400), 10001, 10001)
    assert kc.can_traverse(S(10001, 10001, 0o040700), 10001, 10001)
    assert not kc.can_traverse(S(0, 0, 0o040700), 10001, 10001)


# ---- units and drop-ins are static contracts ---------------------------------

HOST = SCRIPT.parent


def test_unit_matches_the_design() -> None:
    text = (HOST / "dotmac-cp-key-custody.service").read_text()
    for needle in (
        "Type=oneshot",
        "RemainAfterExit=yes",
        "Before=docker.service",
        "After=local-fs.target systemd-tmpfiles-setup.service",
        "RequiresMountsFor=/var/lib/dotmac-cp-key-custody /run/secrets",
        "TimeoutStartSec=60",
        "ExecStart=/usr/bin/python3.12 -I -B /usr/local/libexec/dotmac-cp-key-custody --boot",
        "PrivateNetwork=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "NoNewPrivileges=yes",
        "UMask=0077",
        "CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE",
        "RestrictAddressFamilies=AF_UNIX",
        "LockPersonality=yes",
        "WantedBy=multi-user.target",
    ):
        assert needle in text, needle
    assert "RequiredBy" not in text and "Requires=" not in text.replace(
        "RequiresMountsFor=", ""
    )


def test_docker_dropin_is_soft() -> None:
    lines = [
        ln
        for ln in (HOST / "10-dotmac-cp-key-custody.conf").read_text().splitlines()
        if ln and not ln.startswith("#")
    ]
    assert lines == [
        "[Unit]",
        "Wants=dotmac-cp-key-custody.service",
        "After=dotmac-cp-key-custody.service",
    ]


def test_tmpfiles_line_matches_github_auth_owner_and_mode() -> None:
    lines = [
        ln
        for ln in (HOST / "dotmac-cp-github-mountpoint.conf").read_text().splitlines()
        if ln and not ln.startswith("#")
    ]
    assert lines == ["d /run/secrets/dotmac/platform-cp/github 0750 root 10001 -"]
    auth = (HOST.parent / "dotmac-cp-github-auth.service").read_text()
    assert "/run/secrets/dotmac/platform-cp/github" in auth


def test_key_paths_match_the_compose_files() -> None:
    repo = HOST.parents[2]
    prod = (repo / "docker-compose.production.yml").read_text()
    keyless = (repo / "docker-compose.keyless.yml").read_text()
    # container TARGET paths
    assert f":{kc.LICENCE.path}:ro" in prod
    assert f"target: {kc.DESIRED.path}" in keyless
    # the licence host SOURCE is an env var the deploy sets; the constant must
    # be what R0 binds (live mount source), not something the compose proves.
    assert "VENDOR_LICENCE_SIGNING_KEY_HOST_FILE" in prod
    assert f"source: {kc.DESIRED.path}" in keyless


# ---- the operator's own checks accept the output -------------------------------


def test_materialised_files_pass_the_operators_loaders(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vendor_cp.deploy_agent.keys import ConfiguredDesiredSigner
    from vendor_cp.licensing.signing_adapter import _load_private_key

    assert env.boot() == 0
    key = _load_private_key(str(env.p(kc.LICENCE)))
    assert key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) == public_of(
        env.seeds["licence-signing"]
    )
    signer = ConfiguredDesiredSigner("test-desired", str(env.p(kc.DESIRED)))
    assert base64.urlsafe_b64decode(signer.public_key_b64 + "==") == public_of(
        env.seeds["desired-state"]
    )


def test_desired_directory_equals_the_operators_own_layout(env: Env) -> None:
    """materialize_desired_signer on the booted directory must report installed False."""
    from vendor_cp import production_secrets as ps

    # the operator's identity.json is its own public_identity; use it verbatim
    bundle = ps.DesiredSignerBundle(
        key_id="test-desired",
        private_key_b64url=b64u(env.seeds["desired-state"]),
        custody_version=1,
    )
    env.identity = (
        json.dumps(bundle.public_identity(), sort_keys=True) + "\n"
    ).encode()
    env.provision()
    assert env.boot() == 0
    directory = env.p(kc.DESIRED).parent
    result = ps.materialize_desired_signer(
        bundle, directory=directory, app_owner=(UID, GID)
    )
    assert result["installed"] is False


def test_verify_reports_name_binding(env: Env) -> None:
    assert env.boot() == 0
    rc, report = env.verify()
    assert rc == 0
    assert all(row["name_bound"] is True for row in report["keys"].values())

    class Unbound(FakeRunner):  # a credential made with an empty --name
        def decrypt(self, name: str, blob: bytes) -> bytes:
            return super().decrypt(
                name
                if name.endswith(".v1")
                else "dotmac-cp.{}.v1".format(name.split(".")[1]),
                blob,
            )

    env.runner = Unbound(env.cfg)
    rc, report = env.verify()
    assert rc == 1
    assert all(row["name_bound"] is False for row in report["keys"].values())


def test_verify_checks_the_host_id(env: Env) -> None:
    (env.root / "etc/dotmac-host-id").write_text("someone-else\n")
    rc, report = env.verify()
    assert rc == 1 and report["error"] == "REFUSED_HOST_ID"


def test_desired_dir_must_hold_exactly_the_two_files(env: Env) -> None:
    assert env.boot() == 0
    (env.p(kc.DESIRED).parent / "extra").write_text("x")
    rc, report = env.verify()
    assert rc == 1
    assert report["keys"]["desired-state"]["live_metadata_ok"] is False


def test_kv_version_must_match_the_credential_name(env: Env) -> None:
    doc = json.loads((env.at / "custody.json").read_text())
    doc["keys"]["licence-signing"]["kv_version"] = 7
    env.write_at("custody.json", json.dumps(doc).encode())
    assert env.boot() == 1
    assert env.states()["licence-signing"] == "GUARDED_CORRUPT"


def test_fifo_swapped_in_for_identity_does_not_block(env: Env) -> None:
    assert env.boot() == 0
    ident = env.p(kc.DESIRED).parent / "identity.json"
    ident.unlink()
    os.mkfifo(ident)
    assert env.boot() == 1  # returns instead of hanging
    assert env.states()["desired-state"] == "REFUSED_CONFLICT"


def test_tmpfiles_creates_the_run_secrets_parents() -> None:
    """F1: every `-`-prefixed /run ReadWritePaths entry must be created by a
    shipped tmpfiles line, or the GUARD cannot be written after a reboot."""
    conf = [
        ln.split()
        for ln in (HOST / "dotmac-cp-key-custody.tmpfiles.conf")
        .read_text()
        .splitlines()
        if ln and not ln.startswith("#")
    ]
    assert conf == [
        ["d", "/run/secrets", "-", "-", "-", "-"],
        ["d", "/run/secrets/dotmac", "-", "-", "-", "-"],
    ]
    unit = (HOST / "dotmac-cp-key-custody.service").read_text()
    rw = re.search(r"^ReadWritePaths=(.*)$", unit, re.M).group(1).split()  # type: ignore[union-attr]
    created = {c[1] for c in conf} | {
        "/run/secrets/dotmac/platform-cp/github",
        "/run/dotmac-cp-key-custody",  # RuntimeDirectory=
    }
    assert "RuntimeDirectory=dotmac-cp-key-custody" in unit
    for path in rw:
        if path.startswith("-/run/"):
            assert path[1:] in created, path


def test_name_binding_fails_closed_when_the_cred_cannot_be_read(env: Env) -> None:
    assert env.boot() == 0
    real = kc.read_cred
    calls = {"n": 0}

    def flaky(fs: Any, at_fd: int, kind: Any, entry: Any) -> bytes:
        calls["n"] += 1
        raise kc.Guarded("CORRUPT")

    kc.read_cred = flaky
    try:
        rc, report = env.verify()
    finally:
        kc.read_cred = real
    assert rc == 1
    assert all(r["name_bound"] is False for r in report["keys"].values())


def test_name_binding_uses_the_hash_checked_bytes(env: Env) -> None:
    assert env.boot() == 0
    seen: list[bytes] = []
    orig = env.runner.decrypt

    def spy(name: str, blob: bytes) -> bytes:
        seen.append(blob)
        return orig(name, blob)

    env.runner.decrypt = spy  # type: ignore[method-assign]
    rc, _ = env.verify()
    assert rc == 0
    for blob in seen:
        assert hashlib.sha256(blob).hexdigest() in {
            e["cred_sha256"]
            for e in json.loads((env.at / "custody.json").read_text())["keys"].values()
        }


def test_identity_json_must_be_owned_by_root(env: Env) -> None:
    assert env.boot() == 0
    entry = kc.parse_custody(env.cfg, (env.at / "custody.json").read_bytes())
    fd = os.open(env.p(kc.DESIRED).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert kc._identity_matches(env.cfg, fd, entry["desired-state"])
        other = kc.Config(**{**env.cfg.__dict__, "root_uid": UID + 1})
        assert not kc._identity_matches(other, fd, entry["desired-state"])
    finally:
        os.close(fd)


def test_fifo_swapped_in_after_lstat_does_not_block(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert env.boot() == 0
    ident = env.p(kc.DESIRED).parent / "identity.json"
    entry = kc.parse_custody(env.cfg, (env.at / "custody.json").read_bytes())
    orig = kc._lstat
    state = {"done": False}

    def swap_after(dirfd: int, name: str) -> Any:
        info = orig(dirfd, name)  # lstat sees the regular file ...
        if name == "identity.json" and not state["done"]:
            state["done"] = True
            ident.unlink()
            os.mkfifo(ident, 0o600)  # ... then it becomes a FIFO
        return info

    monkeypatch.setattr(kc, "_lstat", swap_after)
    fd = os.open(env.p(kc.DESIRED).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert kc._identity_matches(env.cfg, fd, entry["desired-state"]) is False
    finally:
        os.close(fd)
    assert state["done"]


@pytest.mark.parametrize(
    "error",
    [
        subprocess.TimeoutExpired("systemd-creds", 10),
        OSError("exec failed"),
        subprocess.SubprocessError("other"),
    ],
)
def test_name_binding_is_not_bound_on_timeout_or_oserror(
    env: Env, error: Exception
) -> None:
    assert env.boot() == 0
    orig = env.runner.decrypt

    def flaky(name: str, blob: bytes) -> bytes:
        if name.endswith(".v0"):  # the deliberately wrong name
            raise error
        return orig(name, blob)

    env.runner.decrypt = flaky  # type: ignore[method-assign]
    rc, report = env.verify()
    assert rc == 1
    assert all(r["name_bound"] is False for r in report["keys"].values())
