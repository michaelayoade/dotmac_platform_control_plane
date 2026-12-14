# ruff: noqa: S603, S607
# (fixed docker argv, no shell, no external input)
"""Real systemd-creds/openssl round trip in an Ubuntu noble container.

Builder-local job (design section 4). Opt in with DOTMAC_KEY_CUSTODY_NOBLE=1;
needs docker and the ubuntu:24.04 image (systemd, python3.12 and openssl are
apt-installed inside a disposable container; the unit itself never uses a
network). Skipped otherwise.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parents[1] / "deploy/host/key-custody/dotmac-cp-key-custody"


@pytest.mark.skipif(
    os.environ.get("DOTMAC_KEY_CUSTODY_NOBLE") != "1" or shutil.which("docker") is None,
    reason="set DOTMAC_KEY_CUSTODY_NOBLE=1 with docker available",
)
def test_real_systemd_creds_round_trip_in_noble() -> None:
    inner = (
        "export DEBIAN_FRONTEND=noninteractive; "
        "apt-get update -qq >/dev/null && "
        "apt-get install -y -qq systemd python3.12 openssl >/dev/null 2>&1 && "
        "python3.12 -I -B /inside/inside_noble.py"
    )
    done = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{SCRIPT}:/work/dotmac-cp-key-custody:ro",
            "-v",
            f"{HERE / 'key_custody_noble'}:/inside:ro",
            "ubuntu:24.04",
            "bash",
            "-c",
            inner,
        ],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
