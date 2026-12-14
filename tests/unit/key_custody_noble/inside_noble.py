# ruff: noqa: S603, S103, E402
# (runs as root inside a disposable container; fixed argv, no shell)
"""Runs INSIDE an Ubuntu noble container as root (see test_host_key_custody_noble.py).

Real systemd-creds (host key), real openssl, real uid 10001, throwaway keys.
Prints one JSON line of booleans; exit 0 only if every check passed.
"""

import base64
import hashlib
import json
import os
import stat
import subprocess
import sys

SCRIPT = "/work/dotmac-cp-key-custody"
LIB = "/usr/local/libexec/dotmac-cp-key-custody"
checks: dict[str, bool] = {}


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def run(argv, data=None):
    return subprocess.run(argv, input=data, capture_output=True, check=False)


os.makedirs("/usr/local/libexec", exist_ok=True)
os.makedirs("/var/lib/dotmac-cp-key-custody", mode=0o700, exist_ok=True)
os.chmod("/var/lib/dotmac-cp-key-custody", 0o700)
with open(SCRIPT, "rb") as src, open(LIB, "wb") as dst:
    dst.write(src.read())
os.chmod(LIB, 0o555)
open("/etc/dotmac-host-id", "w").write("vendor-cp-prod\n")
if run(["/usr/bin/systemd-creds", "setup"]).returncode != 0:
    print(json.dumps({"setup": False}))
    sys.exit(2)

import importlib.machinery
import importlib.util

_loader = importlib.machinery.SourceFileLoader("kc", SCRIPT)
_spec = importlib.util.spec_from_loader("kc", _loader)
_mod = importlib.util.module_from_spec(_spec)
sys.modules["kc"] = _mod
_loader.exec_module(_mod)
g = _mod.__dict__
seeds = {"licence-signing": os.urandom(32), "desired-state": os.urandom(32)}
ident = b'{"key_id":"noble-test"}\n'
keys = {}
for kind in g["KINDS"]:
    name = f"dotmac-cp.{kind.name}.v1"
    plain = (b64u(seeds[kind.name]) + "\n").encode()
    enc = run(
        [
            "/usr/bin/systemd-creds",
            "encrypt",
            "--with-key=host",
            f"--name={name}",
            "-",
            "-",
        ],
        plain,
    )
    assert enc.returncode == 0, enc.stderr[:200]
    path = f"/var/lib/dotmac-cp-key-custody/{kind.name}.cred"
    open(path, "wb").write(enc.stdout)
    os.chmod(path, 0o400)
    der = run(
        ["/usr/bin/openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        g["PKCS8_ED25519_PREFIX"] + seeds[kind.name],
    ).stdout
    entry = {
        "credential_name": name,
        "public_key_b64url": b64u(der[-32:]),
        "cred_sha256": hashlib.sha256(enc.stdout).hexdigest(),
        "target": {
            "path": kind.path,
            "uid": 10001,
            "gid": 10001,
            "mode": "0400" if kind.name == "licence-signing" else "0600",
            "parent": {
                "uid": 10001 if kind.parent_owner == "key" else 0,
                "gid": 10001 if kind.parent_owner == "key" else 0,
                "mode": "0700",
            },
        },
    }
    if kind.has_identity:
        entry["identity_json_b64"] = base64.b64encode(ident).decode()
    keys[kind.name] = entry
open("/var/lib/dotmac-cp-key-custody/custody.json", "w").write(
    json.dumps({"schema": "dotmac-cp-key-custody/1", "keys": keys})
)
os.chmod("/var/lib/dotmac-cp-key-custody/custody.json", 0o400)

PY = [sys.executable, "-I", "-B", LIB]
r = run(PY + ["--boot"])
checks["boot_exit_0"] = r.returncode == 0
for kind in g["KINDS"]:
    info = os.lstat(kind.path)
    checks[f"{kind.name}_owner_mode"] = (
        info.st_uid == 10001
        and info.st_gid == 10001
        and stat.S_IMODE(info.st_mode)
        == (0o400 if kind.name == "licence-signing" else 0o600)
    )
    checks[f"{kind.name}_content"] = (
        open(kind.path, "rb").read() == (b64u(seeds[kind.name]) + "\n").encode()
    )
checks["boot_idempotent"] = run(PY + ["--boot"]).returncode == 0
v = run(PY + ["--verify"])
checks["verify_ok"] = v.returncode == 0 and json.loads(v.stdout)["ok"] is True
checks["verify_child_read"] = (
    json.loads(v.stdout)["keys"]["licence-signing"]["live_readable_by_app"] is True
)
leak = any(
    (b64u(s)).encode() in r.stdout + r.stderr + v.stdout + v.stderr
    for s in seeds.values()
)
checks["no_secret_in_output"] = not leak
AT = "/var/lib/dotmac-cp-key-custody"


def rewrite_custody(mutate):
    doc = json.load(open(f"{AT}/custody.json"))
    mutate(doc)
    os.chmod(f"{AT}/custody.json", 0o600)
    json.dump(doc, open(f"{AT}/custody.json", "w"))
    os.chmod(f"{AT}/custody.json", 0o400)


def set_cred(kind_name, blob):
    path = f"{AT}/{kind_name}.cred"
    os.chmod(path, 0o600)
    open(path, "wb").write(blob)
    os.chmod(path, 0o400)

    def mut(doc):
        doc["keys"][kind_name]["cred_sha256"] = hashlib.sha256(blob).hexdigest()

    rewrite_custody(mut)


rows = json.loads(v.stdout)["keys"]
checks["named_cred_is_name_bound"] = all(r["name_bound"] is True for r in rows.values())
good = open(f"{AT}/licence-signing.cred", "rb").read()
# 1. a credential made WITHOUT a name decrypts under any name: verify must say so
plain_lic = (b64u(seeds["licence-signing"]) + "\n").encode()
unnamed = run(
    ["/usr/bin/systemd-creds", "encrypt", "--with-key=host", "--name=", "-", "-"],
    plain_lic,
).stdout
set_cred("licence-signing", unnamed)
vu = run(PY + ["--verify"])
checks["unnamed_cred_detected"] = (
    vu.returncode == 1
    and json.loads(vu.stdout)["keys"]["licence-signing"]["name_bound"] is False
)
# 2. a credential bound to another name is refused by the real tool
other = run(
    [
        "/usr/bin/systemd-creds",
        "encrypt",
        "--with-key=host",
        "--name=dotmac-cp.licence-signing.v2",
        "-",
        "-",
    ],
    plain_lic,
).stdout
set_cred("licence-signing", other)  # custody.json still says ...v1
vw = run(PY + ["--verify"])
checks["wrong_name_refused"] = (
    vw.returncode == 1
    and json.loads(vw.stdout)["keys"]["licence-signing"]["reason"] == "DECRYPT_FAILED"
)
set_cred("licence-signing", good)
# name binding and corruption through the REAL tool
os.chmod("/var/lib/dotmac-cp-key-custody/licence-signing.cred", 0o600)
blob = open("/var/lib/dotmac-cp-key-custody/licence-signing.cred", "rb").read()
open("/var/lib/dotmac-cp-key-custody/licence-signing.cred", "wb").write(
    blob[:-1] + bytes([blob[-1] ^ 1])
)
os.chmod("/var/lib/dotmac-cp-key-custody/licence-signing.cred", 0o400)
doc = json.load(open("/var/lib/dotmac-cp-key-custody/custody.json"))
doc["keys"]["licence-signing"]["cred_sha256"] = hashlib.sha256(
    open("/var/lib/dotmac-cp-key-custody/licence-signing.cred", "rb").read()
).hexdigest()
os.chmod("/var/lib/dotmac-cp-key-custody/custody.json", 0o600)
json.dump(doc, open("/var/lib/dotmac-cp-key-custody/custody.json", "w"))
os.chmod("/var/lib/dotmac-cp-key-custody/custody.json", 0o400)
os.unlink(g["LICENCE"].path)  # simulate a fresh /run for that key
r2 = run(PY + ["--boot"])
st = json.load(open("/run/dotmac-cp-key-custody/status.json"))
checks["tampered_cred_guarded"] = (
    r2.returncode == 1
    and st["keys"]["licence-signing"]["state"] == "GUARDED_DECRYPT_FAILED"
    and os.lstat(g["LICENCE"].path).st_size == 0
)
print(json.dumps(checks, sort_keys=True))
sys.exit(0 if all(checks.values()) else 1)
