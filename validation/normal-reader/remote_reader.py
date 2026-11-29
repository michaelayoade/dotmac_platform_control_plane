"""Fixed registry-side CP reader effects; no invocation supplies live authority."""

import argparse
import fcntl
import hashlib
import http.client
import base64
import json
import os
from pathlib import Path
import resource
import re
import socket
import stat
import ssl
import sys
import types
import time
from datetime import datetime, timezone

ROOT = Path("/root/cp-normal-live-20261129-r1")
RUN = "cp-normal-live-20261129-r1"
USER = "cp-bundle-reader"
NAME = "cp-normal-bundle-20261129-r1"
CUTOFF_TEXT = "2026-12-06T00:00:00Z"
CUTOFF = datetime(2026, 12, 6, tzinfo=timezone.utc).timestamp()
R2_RECEIPT = Path(
    "/root/cp-artifact-bootstrap-receipts/cp-artifact-bootstrap-20261127-r2/lifecycle/receipt.json"
)
R2_SHA = "f8d3f4d4215b91ec04f44f06344254f944ee6e4f2d5a83658f13cff30fe88b98"
CORE_NAMES = (
    "runtime",
    "audit",
    "host_gate",
    "orchestrator",
    "reader_revocation_sql",
    "reader_backend",
)


class Refused(Exception):
    pass


def protected(path, limit=1048576):
    for parent in path.absolute().parents:
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise Refused("unsafe_ancestor")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        if (
            not stat.S_ISREG(a.st_mode)
            or a.st_uid != 0
            or a.st_nlink != 1
            or a.st_mode & 0o077
            or a.st_size > limit
        ):
            raise Refused("unsafe_file")
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(limit + 1)
        b = os.fstat(fd)
        if len(raw) > limit or any(
            getattr(a, k) != getattr(b, k)
            for k in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        ):
            raise Refused("file_changed")
        return raw
    finally:
        os.close(fd)


def exclusive_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load(config_sha, cleanup=False):
    if (
        os.geteuid() != 0
        or socket.gethostname() != "dotmac-s3"
        or sys.version_info < (3, 11)
        or not sys.flags.isolated
        or not sys.flags.no_site
        or not sys.dont_write_bytecode
        or Path(sys.executable).resolve() != Path("/usr/bin/python3").resolve()
    ):
        raise Refused("runtime")
    raw = protected(ROOT / "config.json")
    if hashlib.sha256(raw).hexdigest() != config_sha:
        raise Refused("config_hash")
    cfg = json.loads(raw)
    if (
        set(cfg["source_pins"])
        != {name + ".py" for name in CORE_NAMES} | {"remote_reader.py"}
        or hashlib.sha256(protected(ROOT / "remote_reader.py")).hexdigest()
        != cfg["source_pins"]["remote_reader.py"]
    ):
        raise Refused("entrypoint_source_hash")
    if (
        cfg.get("expires") != CUTOFF_TEXT
        or cfg["run"] != RUN
        or cfg["reader_token_name"] != NAME
        or cfg["cp_require_restricted"] is not False
    ):
        raise Refused("config_scope")
    if not cleanup and hashlib.sha256(protected(R2_RECEIPT)).hexdigest() != R2_SHA:
        raise Refused("accepted_R2_receipt")
    payloads = {}
    for name in CORE_NAMES:
        path = ROOT / (name + ".py")
        payloads[name] = protected(path)
        if (
            hashlib.sha256(payloads[name]).hexdigest()
            != cfg["source_pins"][name + ".py"]
        ):
            raise Refused("source_hash")
    modules = {}
    for name in CORE_NAMES:
        module = types.ModuleType(name)
        module.__file__ = str(ROOT / (name + ".py"))
        sys.modules[name] = module
        exec(compile(payloads[name], module.__file__, "exec"), module.__dict__)
        modules[name] = module
    # No imports or module loads occur after reading/minting token material.
    backend = modules["reader_backend"].make_reader_backend(
        cfg,
        modules["host_gate"].__dict__,
        modules["runtime"].__dict__,
        modules["audit"].__dict__,
        modules["reader_revocation_sql"].__dict__,
        modules["orchestrator"].__dict__,
        lambda *a, **k: (_ for _ in ()).throw(Refused("API_disabled")),
        lambda *a: (_ for _ in ()).throw(Refused("acquisition_disabled")),
    )
    if not cleanup:
        backend.check_container("forgejo")
    backend.check_container("database")
    backend.schema_probe()
    return cfg, backend


def action(operation, backend):
    if operation == "status":
        raw = sys.stdin.buffer.read(42)
        if raw and re.fullmatch(rb"[0-9a-f]{40}", raw) is None:
            raise Refused("status_shape")
        headers = {"Accept": "text/html"}
        if raw:
            headers["Authorization"] = "Basic " + base64.b64encode(
                b"cp-bundle-reader:" + raw
            ).decode("ascii")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
        connection = http.client.HTTPSConnection(
            "registry.dotmac.io", 443, context=context, timeout=15
        )
        try:
            connection.request(
                "GET",
                "/api/packages/dotmac/pypi/simple/dotmac-kernel/",
                headers=headers,
            )
            response = connection.getresponse()
            status = response.status
            response.close()
            return {"status": status, "observed_unix": int(time.time())}
        finally:
            connection.close()
    if operation == "metadata":
        return backend.metadata(USER)
    if operation == "mint":
        if time.time() >= CUTOFF:
            raise Refused("packet_expired")
        baseline = backend.metadata(USER)
        backend.require_reader_ready(baseline)
        exclusive_json(ROOT / "mint-intent.json", {"run": RUN, "baseline": baseline})
        if time.time() >= CUTOFF:
            raise Refused("packet_expired")
        return backend.mint(USER, NAME, "read:package")
    if operation == "revoke":
        raw = sys.stdin.buffer.read(4097)
        if len(raw) > 4096:
            raise Refused("binding_size")
        binding = json.loads(raw)
        backend.sql["build_revocation_sql"](binding)
        # Durable one-shot intent survives disconnects/process restarts.
        exclusive_json(ROOT / "revoke-intent.json", {"run": RUN, "binding": binding})
        backend.revoke(binding)
        after = backend.metadata(USER)
        backend.require_reader_ready(after)
        baseline = json.loads(protected(ROOT / "mint-intent.json"))["baseline"]
        if after != baseline:
            raise Refused("revoke_absence_or_collateral")
        exclusive_json(ROOT / "revoke-committed.json", {"run": RUN, "binding": binding})
        return {"status": "COMMITTED_ABSENCE_VERIFIED", "binding": binding}
    raise Refused("operation")


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("metadata", "mint", "revoke", "status"))
    parser.add_argument("--expect-config-sha256", required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not args.apply:
        print("PLAN_ONLY_NO_CONTACT")
        return 0
    cfg, backend = load(args.expect_config_sha256, cleanup=args.operation == "revoke")
    fd = os.open(ROOT / "reader.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != 0
            or st.st_nlink != 1
            or st.st_mode & 0o077
        ):
            raise Refused("lock_file")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = action(args.operation, backend)
        if args.operation == "mint":
            if (
                not isinstance(result, bytes)
                or re.fullmatch(rb"[0-9a-f]{40}\n?", result) is None
            ):
                raise Refused("mint_shape")
            sys.stdout.buffer.write(result)
            sys.stdout.buffer.flush()
        else:
            print(json.dumps(result, sort_keys=True))
    finally:
        os.close(fd)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print(
            "STOP: fixed reader action refused; retain state, no retry", file=sys.stderr
        )
        raise SystemExit(2)
