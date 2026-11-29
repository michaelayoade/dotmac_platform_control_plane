#!/usr/bin/env bash
# Disposable validation input, rebuilt from immutable historical source.
# This is neither the previous accepted artifact's bytes nor a release image.
set -euo pipefail
SOURCE_REVISION=348c31315efaaca9ea23ea7c025d137a3afaad74
SOURCE_IMAGE=dotmac-native-source-fixture:348c31315efaaca9ea23ea7c025d137a3afaad74
: "${CP_BOOTSTRAP_INPUTS:?admitted secret-free bootstrap inputs are required}"
test -d "$CP_BOOTSTRAP_INPUTS"
fixture_root="$(mktemp -d)"
trap 'rm -rf "$fixture_root"' EXIT
# A new bare repository carries no checkout credentials, hooks or remotes.
git init --bare "$fixture_root/objects" >/dev/null
git -C "$fixture_root/objects" -c credential.helper= -c core.hooksPath=/dev/null \
    fetch --no-tags \
    https://github.com/michaelayoade/dotmac_platform_control_plane.git "$SOURCE_REVISION"
test "$(git -C "$fixture_root/objects" rev-parse FETCH_HEAD)" = "$SOURCE_REVISION"
git -C "$fixture_root/objects" update-ref refs/heads/source-fixture "$SOURCE_REVISION"
git -C "$fixture_root/objects" bundle create "$PWD/native-source.bundle" source-fixture
mkdir "$fixture_root/build"
git -C "$fixture_root/objects" archive "$SOURCE_REVISION" | tar -x -C "$fixture_root/build"
# Apply only the owned dependency-install overlay. Historical application source,
# manifest, lock and descriptor remain unchanged. Retain both Dockerfile digests.
python3 - "$fixture_root/build" "$PWD" "$SOURCE_REVISION" <<'PY'
import hashlib
import json
import pathlib
import shutil
import sys

build, caller = map(pathlib.Path, sys.argv[1:3])
revision = sys.argv[3]
dockerfile = build / "Dockerfile"
original = dockerfile.read_bytes()
old = (
    'RUN --mount=type=secret,id=forgejo_token \\\n'
    '    POETRY_HTTP_BASIC_FORGEJO_USERNAME=ci-reader \\\n'
    '    POETRY_HTTP_BASIC_FORGEJO_PASSWORD="$(cat /run/secrets/forgejo_token)" \\\n'
    '    poetry install --only main --no-root --no-interaction --no-ansi'
)
new = (
    'COPY scripts/kernel_lock.py scripts/warm_reviewed_private_artifacts.py scripts/normal_private_inputs.py /tmp/cp-bootstrap-tools/\n'
    'RUN --mount=type=bind,from=cp_private,target=/run/cp-private,readonly \\\n'
    '    /opt/poetry/bin/python /tmp/cp-bootstrap-tools/normal_private_inputs.py \\\n'
    '        install --inputs /run/cp-private --only-main \\\n'
    '    && rm -rf /tmp/cp-bootstrap-tools'
)
text = original.decode()
if text.count(old) != 1:
    raise SystemExit("historical dependency install block differs; no overlay applied")
overlay = text.replace(old, new).encode()
dockerfile.write_bytes(overlay)
tools = {}
for name in ("kernel_lock.py", "warm_reviewed_private_artifacts.py", "normal_private_inputs.py"):
    source = caller / "scripts" / name
    target = build / "scripts" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    tools[name] = hashlib.sha256(source.read_bytes()).hexdigest()
receipt = {
    "scope": "rebuilt historical fixture with dependency-only bootstrap overlay; not accepted-image continuity",
    "source_revision": revision,
    "original_dockerfile_sha256": hashlib.sha256(original).hexdigest(),
    "overlay_dockerfile_sha256": hashlib.sha256(overlay).hexdigest(),
    "tools": tools,
    "source_pair_unchanged": True,
}
(caller / "native-source-build-inputs.json").write_text(json.dumps(receipt, indent=2) + "\n")
PY
docker build --build-context "cp_private=$CP_BOOTSTRAP_INPUTS" \
    --build-arg "SOURCE_REVISION=$SOURCE_REVISION" \
    --tag "$SOURCE_IMAGE" "$fixture_root/build"
# Public source declarations remain historical; never rewrite them as observations.
git -C "$fixture_root/objects" show "$SOURCE_REVISION:deploy/product.toml" \
    > native-source-descriptor.toml
if test -n "${GITHUB_ENV:-}"; then
    printf 'NATIVE_SOURCE_IMAGE=%s\n' "$SOURCE_IMAGE" >> "$GITHUB_ENV"
fi
