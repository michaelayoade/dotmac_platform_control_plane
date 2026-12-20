"""Production deployment is immutable, isolated, and fail-closed.

These are shape guards for the deployment boundary rather than a substitute for
the live first-deploy rehearsal.  They prevent the cheap regressions that would
turn the production host back into a build machine, expose PostgreSQL, mount
source code, or start the application before its backup and composed migrations.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _commands(script: str) -> str:
    """The script with its comment lines blanked, for ORDERING assertions.

    `str.index` finds the first occurrence, and a comment that explains the
    order necessarily quotes the same literals the probes search for — so a
    paragraph beginning "`compose up -d app` is the SEVENTH action" makes the
    ordering guard measure the prose instead of the script. Measured: it did.

    This is the same correction as `test_the_import_path_guard_can_still_see_an
    _assignment` below. The property is about what the script DOES, and writing
    down why is exactly the documentation these rules most want to exist.
    """
    return "\n".join(
        "" if line.lstrip().startswith("#") else line for line in script.splitlines()
    )


def test_runtime_image_uses_admitted_inputs_and_runs_unprivileged() -> None:
    dockerfile = _text("Dockerfile")

    assert dockerfile.startswith("# syntax=docker/dockerfile:")
    stages = re.findall(r"(?m)^FROM (.+)$", dockerfile)
    assert len(stages) == 3
    python_base = stages[0].split(" AS ", 1)[0]
    assert re.fullmatch(r"python:3\.12-slim@sha256:[0-9a-f]{64}", python_base)
    assert stages == [
        f"{python_base} AS {name}" for name in ("builder", "github-cli", "runtime")
    ]
    assert "--require-hashes --only-binary=:all:" in dockerfile
    assert ".github/bootstrap/poetry-requirements.txt" in dockerfile
    assert (
        "--mount=type=bind,from=cp_private,target=/run/cp-private,readonly"
        in dockerfile
    )
    assert "install --inputs /run/cp-private --only-main" in dockerfile
    assert "--mount=type=secret" not in dockerfile
    assert "POETRY_HTTP_BASIC_FORGEJO_PASSWORD" not in dockerfile
    assert not re.search(
        r"^(?:ARG|ENV) .*FORGEJO.*(?:TOKEN|PASSWORD)", dockerfile, re.M
    )
    assert "USER 10001:10001" in dockerfile
    assert 'CMD ["uvicorn", "vendor_cp.main:app"' in dockerfile

    cmd = dockerfile.split("CMD ", 1)[1]
    assert "migrate" not in cmd.lower()
    assert "alembic" not in cmd.lower()


def test_the_runtime_image_installs_the_wheel_and_carries_no_source_tree() -> None:
    """The assembly is INSTALLED, and the runtime stage has nothing else to run.

    Three properties, and the third is what makes the first two provable. The
    wheel is built and installed, so `vendor_cp` has distribution metadata and
    `dotmac-platform` is a console script. There is no `PYTHONPATH`, so nothing
    is imported from a directory somebody copied. And the runtime stage copies
    no `src` and no `scripts` AT ALL, so a checkout-relative invocation has
    nothing to resolve against — it fails loudly instead of quietly running
    whichever bytes were last written there.

    The builder stage runs `dotmac-platform --version` against the freshly
    installed wheel, which fails the BUILD if the entry point is not wired.
    """
    dockerfile = _text("Dockerfile")
    runtime = dockerfile.split("AS runtime", 1)[1]
    builder = dockerfile.split("AS runtime", 1)[0]

    # `poetry build` with no `--format`, deliberately: BOTH distributions are
    # produced so the release receipt can carry a per-file digest for each
    # (this repository's ADR-0018 § 2.1). Only the wheel is installed — the
    # sdist exists to answer "which source archive corresponds to this image?"
    # without a rebuild, and the build refuses if either one is missing.
    assert "poetry build --no-interaction" in builder
    assert "--format wheel" not in builder
    assert "no wheel was built" in builder
    assert "no sdist was built" in builder
    assert '/bin/pip" install --no-deps --no-index dist/*.whl' in builder
    assert "/bin/dotmac-platform" in builder
    assert "--version" in builder

    # The property is that nothing SETS an import path, not that the word is
    # unmentionable. A blunt substring test failed on the comment explaining the
    # absence — which is the documentation this rule most wants written, and is
    # the same mistake as a ledger checking a name instead of an identity.
    assignments = [
        line
        for line in dockerfile.splitlines()
        if not line.lstrip().startswith("#") and "PYTHONPATH=" in line
    ]
    assert assignments == [], assignments
    assert "COPY --chown=10001:10001 src" not in runtime
    assert "COPY --chown=10001:10001 scripts" not in runtime
    assert "VENDOR_MIGRATION_ROOT=/app" in runtime
    assert "COPY --chown=10001:10001 alembic ./alembic" in runtime


def test_the_import_path_guard_can_still_see_an_assignment() -> None:
    """SENSITIVITY. An empty offender list is also what a broken check returns,
    and this one has already been wrong once in the permissive direction.

    The planted value is deliberately NOT the production shape. The guard's
    property is "something assigns an import path", which any path proves, and
    `vendor_cp.installed_surface` is the owner of production-shape detection —
    with its own two-directional sensitivity proof. Planting the real string
    here would put a production-shaped occurrence into a file the ratchet
    scans, which would then have to be declared as debt it is not.
    """
    planted = [
        "# There is deliberately no PYTHONPATH here.",
        "ENV PYTHONPATH=/opt/elsewhere \\",
    ]
    assignments = [
        line
        for line in planted
        if not line.lstrip().startswith("#") and "PYTHONPATH=" in line
    ]
    assert assignments == ["ENV PYTHONPATH=/opt/elsewhere \\"]


def test_the_ops_container_runs_the_console_script_not_an_interpreter() -> None:
    """`run ... ops dotmac-platform ...` must reach the CLI, not `python <path>`.

    The ops service used to declare `entrypoint: ["python"]`, which turned the
    first argument of every `docker compose run` into a FILE PATH resolved
    against `/app`. That worked only because the image copied `scripts/` in.
    With no entrypoint the command is executed directly, so what runs is the
    installed console script and a path would resolve against nothing.
    """
    compose = _text("docker-compose.production.yml")
    ops = compose.split("  ops:" + chr(10), 1)[1]

    assert "entrypoint:" not in ops
    assert 'command: ["dotmac-platform", "diagnose", "self"]' in ops
    assert "scripts/" not in ops


def test_production_compose_pulls_only_and_keeps_state_private() -> None:
    compose = _text("docker-compose.production.yml")

    assert "build:" not in compose
    assert "image: ${VENDOR_APP_IMAGE:?" in compose
    assert '"127.0.0.1:${VENDOR_APP_PORT:-8100}:8000"' in compose
    assert "vendor_postgres_data:/var/lib/postgresql/data" in compose
    assert "vendor_product_manifests:/run/dotmac/product-manifests:ro" in compose
    assert "vendor_product_manifests:/run/dotmac/product-manifests:rw" in compose
    assert "${VENDOR_LICENCE_SIGNING_KEY_HOST_FILE:?" in compose
    assert (
        ":/run/secrets/dotmac/vendor-control-plane/licence-signing/primary.key:ro"
        in compose
    )
    assert 'profiles: ["ops"]' in compose
    assert "no-new-privileges:true" in compose
    assert "cap_drop:" in compose and "- ALL" in compose
    assert "headers={'Host': 'platform.dotmac.io'}" in compose
    assert "vendor_backend:\n    internal: true" in compose
    assert 'com.docker.network.bridge.host_binding_ipv4: "127.0.0.1"' in compose

    manifest_init = compose.split("  manifest-init:\n", 1)[1].split("  app:\n", 1)[0]
    assert 'profiles: ["ops"]' in manifest_init
    assert 'user: "0:0"' in manifest_init
    assert "network_mode: none" in manifest_init
    assert "vendor_product_manifests:/manifests:rw" in manifest_init
    assert "chown 10001:10001 /manifests" in manifest_init
    assert "chmod 0750 /manifests" in manifest_init
    assert "cap_drop:" in manifest_init and "- ALL" in manifest_init
    assert "cap_add:" in manifest_init and "- CHOWN" in manifest_init
    assert "- FOWNER" in manifest_init
    assert "no-new-privileges:true" in manifest_init

    db_block = compose.split("  db:\n", 1)[1].split("  app:\n", 1)[0]
    assert "ports:" not in db_block
    assert "POSTGRES_USER: postgres" in db_block
    assert "POSTGRES_PASSWORD: ${VENDOR_DB_BOOTSTRAP_PASSWORD:?" in db_block
    assert "POSTGRES_PASSWORD: ${VENDOR_DB_ADMIN_PASSWORD" not in db_block
    assert "pg_isready -U app_admin" in db_block


def test_database_initialization_never_embeds_passwords() -> None:
    initializer = _text("deploy/postgres/init-roles.sh")

    assert "\\getenv admin_password VENDOR_DB_ADMIN_PASSWORD" in initializer
    assert "\\getenv app_user_password VENDOR_DB_APP_USER_PASSWORD" in initializer
    assert (
        "\\getenv platform_api_password VENDOR_DB_PLATFORM_API_PASSWORD" in initializer
    )
    assert "CREATE ROLE app_admin LOGIN NOSUPERUSER BYPASSRLS" in initializer
    assert "CREATE ROLE outbox_dispatcher LOGIN NOSUPERUSER NOBYPASSRLS" in initializer
    assert (
        "CREATE ROLE platform_outbox_dispatcher LOGIN NOSUPERUSER NOBYPASSRLS"
        in initializer
    )
    assert (
        "ALTER ROLE app_admin NOSUPERUSER NOCREATEROLE BYPASSRLS LOGIN" in initializer
    )
    assert "ALTER ROLE app_admin PASSWORD :'admin_password'" in initializer
    assert 'ALTER DATABASE :"database_name" OWNER TO app_admin' in initializer
    assert "ALTER SCHEMA public OWNER TO app_admin" in initializer
    assert "ALTER ROLE postgres PASSWORD NULL" in initializer
    assert "PASSWORD :'app_user_password'" in initializer
    assert "PASSWORD :'platform_api_password'" in initializer
    assert "set -x" not in initializer


def test_platform_admin_bootstrap_uses_kernel_transaction_authority() -> None:
    """The bootstrap moved from a script into the installed CLI; the rules did not.

    It reads the same three properties out of `vendor_cp.cli.commands` that it
    used to read out of `scripts/create_platform_admin.py`: the kernel owns the
    transaction, no second engine is built, and the password never appears as
    the value of a flag. The secret rule is now checked in its strongest form —
    the parser is built and every option name inspected — in
    `tests/architecture/test_installed_cli.py`.
    """
    bootstrap = _text("src/vendor_cp/cli/commands.py")
    runtime = _text("src/vendor_cp/cli/runtime.py")

    assert "platform_session" in runtime
    assert "upsert_platform_admin" in bootstrap
    assert "read_secret" in bootstrap
    assert "create_engine" not in bootstrap
    assert "sessionmaker" not in bootstrap
    assert '"--password"' not in bootstrap


def test_deploy_backs_up_and_runs_the_composed_migration_owner_before_app() -> None:
    deploy = _text("scripts/deploy_production.sh")
    compose = _text("docker-compose.production.yml")

    assert "docker compose" in deploy
    assert "docker compose build" not in deploy
    # The INSTALLED console script, not a path into the image. `scripts/` is
    # not copied into the runtime stage at all any more, so a path here would
    # resolve against nothing.
    assert "ops dotmac-platform admin migrate" in deploy
    assert "scripts/migrate.py" not in deploy
    assert "alembic upgrade" not in deploy
    assert "ghcr.io/michaelayoade/dotmac_vendor_control_plane@${DIGEST}" in deploy
    assert "APP_ENV=production" in deploy
    assert "SERVER_NAME=vendor-cp-prod" in deploy

    commands = _commands(deploy)
    # Two DISTINCT literals, because "pg_dump" is a substring of "pg_dumpall"
    # and `str.index` returns the first hit: after the globals capture landed,
    # a probe for "pg_dump" resolved to the globals line and the dump itself
    # was ordered by nothing. The dump is identified by `--format custom`,
    # which only it carries.
    globals_capture = commands.index("pg_dumpall")
    backup = commands.index("--format custom")
    bootstrap_password = commands.index("secrets.token_urlsafe")
    require_existing_db = commands.index("compose ps --status running -q db")
    initialize_manifests = commands.index("run --rm --no-deps manifest-init")
    manifest_init_command = "compose --profile ops run --rm --no-deps manifest-init"
    assert [
        line.strip()
        for line in commands.splitlines()
        if line.strip() == manifest_init_command
    ] == [manifest_init_command]
    verify_roles = commands.index("module database role contract is not satisfied")
    migrate = commands.index("dotmac-platform admin migrate")
    start_relay = commands.index("up -d --no-deps relay")
    replace = commands.index("up -d --no-deps app --wait")
    verify = commands.index("sha256sum --quiet --check SHA256SUMS")
    assert (
        bootstrap_password
        < require_existing_db
        < verify_roles
        < globals_capture
        < backup
        < verify
        < initialize_manifests
        < migrate
        < start_relay
        < replace
    )
    # DB was required to be already running and healthy. Recreating it would be
    # a destructive attempt to make the old, initialized volume look new.
    assert "compose up -d --wait db" not in commands
    assert not re.search(r"compose up\b[^\n]*\bdb\b", commands)
    assert '"${#DB_CONTAINER_IDS[@]}" -eq 1' in commands
    assert '"$DB_HEALTH" == "healthy"' in commands
    assert "compose up -d --no-deps relay" in commands
    assert "compose up -d --no-deps app --wait" in commands
    assert "ALTER ROLE app_admin" not in deploy
    assert '"false|false|true|true"' in deploy
    assert '--header "Host: platform.dotmac.io"' in deploy
    assert (
        "VENDOR_DB_BOOTSTRAP_PASSWORD"
        not in compose.split("  app:\n", 1)[1].split("  ops:\n", 1)[0]
    )
    assert "VENDOR_DB_BOOTSTRAP_PASSWORD" not in compose.split("  ops:\n", 1)[1]


def test_production_environment_has_no_secret_defaults() -> None:
    example = _text(".env.production.example")

    required_empty = {
        "VENDOR_DB_ADMIN_PASSWORD",
        "VENDOR_DB_APP_USER_PASSWORD",
        "VENDOR_DB_PLATFORM_API_PASSWORD",
        "JWT_SECRET",
        "SESSION_HASH_SECRET",
        # Declared 2026-09-01. Kernel a98 makes a production CSRF_SECRET fatal
        # three ways, and this template previously declared `CSRF_ENABLED=true`
        # and no secret at all — so a host materialized from it could not boot
        # the artifact.
        "CSRF_SECRET",
    }
    values = dict(
        line.split("=", 1)
        for line in example.splitlines()
        if line and not line.startswith("#") and "=" in line
    )
    assert required_empty <= values.keys()
    assert all(values[key] == "" for key in required_empty)
    assert values["ENVIRONMENT"] == "production"
    assert values["PLATFORM_ROOT_DOMAIN"] == "platform.dotmac.io"
    assert values["VENDOR_LICENCE_SIGNING_MODE"] == "configured"
    assert values["VENDOR_PRODUCT_RELEASE_PINS_JSON"] == "{}"
    # The profile is required on the host, not defaulted in the image. Since
    # ADR-0015 the loader ALSO refuses an absent profile in a production
    # environment, so this line is the cheap early check rather than the only
    # thing between the host and `full` — which would publish every withheld
    # surface, the provisioning laboratory included.
    assert values["VENDOR_DEPLOYMENT_PROFILE"] == "production-bootstrap"
    deploy = _text("scripts/deploy_production.sh")
    assert "${EXPECTED_DEPLOYMENT_PROFILE-production-bootstrap}" in deploy
    assert (
        'grep -Fqx "VENDOR_DEPLOYMENT_PROFILE=$EXPECTED_DEPLOYMENT_PROFILE"' in deploy
    )


def test_image_workflow_builds_on_github_hosted_runner_and_publishes_a_digest() -> None:
    workflow = _text(".github/workflows/production-image.yml")

    assert "runs-on: ubuntu-latest" in workflow
    assert "self-hosted" not in workflow
    assert "docker build" in workflow
    assert "docker push" in workflow
    # Admitted private inputs, never a registry secret (see test_image_route).
    assert '--build-context cp_private="$RUNNER_TEMP/cp-ci-inputs"' in workflow
    assert "FORGEJO" not in workflow and "--secret" not in workflow
    assert "${{ steps.publish.outputs.digest }}" in workflow
    assert ":latest" not in workflow


def test_image_smokes_use_the_production_database_dialect() -> None:
    """No artifact check may run against a dialect production does not use.

    The candidate battery moved out of the workflow and into
    `.github/candidate/acceptance.sh`, which builds its DSNs through one `dsn`
    helper rather than repeating a literal — so the assertion is on the scheme
    and the roles, which is the property, rather than on a string that happened
    to be spelled out when the checks lived inline.
    """
    workflow = _text(".github/workflows/ci.yml")
    assert "sqlite+pysqlite" not in workflow
    assert "DATABASE_URL=postgresql+psycopg://app_user@" in workflow
    assert "PLATFORM_DATABASE_URL=postgresql+psycopg://platform_api@" in workflow

    acceptance = _text(".github/candidate/acceptance.sh")
    assert "sqlite+pysqlite" not in acceptance
    assert "postgresql+psycopg://%s:%s@127.0.0.1" in acceptance
    for role in ("app_admin", "app_user", "platform_api"):
        assert f"dsn {role}" in acceptance


def test_image_smokes_prove_only_the_document_plane_is_published() -> None:
    """The built artifact serves OpenAPI JSON but no interactive docs routes.

    The image smoke reads FastAPI's public route attributes, so a kernel-pin
    mutation fails on the intended missing symbol rather than on a hard-coded
    kernel-module import (`test_kernel_floor.py`'s mutation lane refuses a
    workflow that names one). Candidate acceptance separately audits the
    kernel's own policy against the built bytes (ADR-0016). Shape from CP #187.
    """
    workflow = _text(".github/workflows/ci.yml")
    assert "app.openapi_url == '/openapi.json'" in workflow
    assert "'/openapi.json' in paths" in workflow
    for field in ("docs_url", "redoc_url"):
        assert f"app.{field} is None" in workflow
    assert "'/docs', '/docs/oauth2-redirect', '/redoc'" in workflow

    acceptance = _text(".github/candidate/acceptance.sh")
    assert "import dotmac_kernel.api_documentation as policy" in acceptance
    assert "policy.classify_environment(None) == policy.PRODUCTION" in acceptance
    assert "'/docs', '/docs/oauth2-redirect', '/redoc'" in acceptance
    assert "policy.audit_api_documentation(" in acceptance


def test_every_test_job_runs_on_a_github_hosted_runner() -> None:
    workflow = _text(".github/workflows/ci.yml")

    assert "self-hosted" not in workflow
    # Four hosted jobs: check, postgres, image, kernel-pin. Postgres pins the
    # Ubuntu release supplying native PG16 clients. Both counts remain closed,
    # so a job that stops being hosted fails as loudly as one that is added.
    assert workflow.count("runs-on: ubuntu-latest") == 3
    assert workflow.count("runs-on: ubuntu-24.04") == 1
    assert re.search(
        r"^  postgres:\n(?:    #[^\n]*\n)*    runs-on: ubuntu-24\.04$",
        workflow,
        re.MULTILINE,
    )
    assert "DOCKER_BUILDKIT=1 docker build" in workflow
    assert "from vendor_cp.main import app" in workflow
    assert "postgresql+psycopg://app_admin@127.0.0.1:5439/vendor_cp_test" in workflow
    test_compose = _text("docker-compose.test.yml")
    assert "POSTGRES_USER: postgres" in test_compose
    assert (
        "./deploy/postgres/init-roles.sh:/docker-entrypoint-initdb.d/" in test_compose
    )


def test_hosted_ci_executes_the_manifest_volume_initializer() -> None:
    workflow = _text(".github/workflows/ci.yml")

    assert "Rehearse production manifest-volume ownership" in workflow
    assert "run --rm --no-deps manifest-init" in workflow
    assert "postgres:16 stat -c '%u:%g %a' /manifests" in workflow
    assert 'test "$observed" = "10001:10001 750"' in workflow


def test_deploy_workflow_requires_the_named_target_and_an_immutable_digest() -> None:
    workflow = _text(".github/workflows/production-deploy.yml")

    assert "runs-on: ubuntu-latest" in workflow
    assert "self-hosted" not in workflow
    assert "environment: production" in workflow
    assert '"$TARGET_SERVER_NAME" != "vendor-cp-prod"' in workflow
    assert "sha256:[0-9a-f]{64}" in workflow
    # A digest an operator pasted is not evidence. The deploy verifies the CI
    # run that produced the revision, then requires the release receipt that
    # binds these exact bytes to it.
    assert "verify_source_revision.py" in workflow
    assert "release-receipt-${SOURCE_SHA}" in workflow
    assert "dotmac-candidate-release-receipt/1" in workflow
    assert "VENDOR_PRODUCTION_KNOWN_HOSTS" in workflow
    assert "VENDOR_PRODUCTION_SSH_KEY" in workflow
    reconcile = workflow.index("Reconcile assembly-owned host declarations")
    deploy = workflow.index("Deploy the approved digest")
    assert reconcile < deploy
    assert "--env-template .env.production.example" in workflow
    assert "--env-file .env" in workflow


def test_deploy_uses_an_ephemeral_registry_credential_over_stdin() -> None:
    workflow = _text(".github/workflows/production-deploy.yml")
    wrapper = _text("scripts/deploy_production_with_registry_token.sh")
    operations = _text("docs/operations/production-deployment.md")

    assert "GHCR_TOKEN: ${{ secrets.GITHUB_TOKEN }}" in workflow
    assert "printf '%s' \"$GHCR_TOKEN\"" in workflow
    assert "deploy_production_with_registry_token.sh" in workflow
    assert 'DOCKER_CONFIG="$(mktemp -d /run/vendor-cp-docker.' in wrapper
    assert "--password-stdin" in wrapper
    assert "trap cleanup EXIT HUP INT TERM" in wrapper
    assert 'rm -rf -- "$DOCKER_CONFIG"' in wrapper
    assert ".docker/config" not in wrapper
    assert "production/ghcr-read" not in operations


def test_deployment_adapter_includes_the_owned_secret_materializer() -> None:
    workflow = _text(".github/workflows/production-deploy.yml")
    service = _text("src/vendor_cp/production_secrets.py")
    operations = _text("docs/operations/production-deployment.md")

    assert "scripts/materialize_production_secrets.py" in workflow
    assert "src/vendor_cp/production_secrets.py" in workflow
    assert "src/vendor_cp/product_release_pins.py" in workflow
    assert "pin-product-release" in _text("scripts/materialize_production_secrets.py")
    assert '"options": {"cas": 0}' in service
    # Four production records: database, runtime, deploy-ssh, and the relay
    # dispatcher. The fourth is its own record rather than a field on the
    # database one, because that record is the rotation ceremony's subject.
    assert service.count("secret/dotmac/vendor-control-plane/production/") == 4
    assert "secret/dotmac/licensing/signing-key" in service
    assert "production/ghcr-read" not in service
    assert "required reviewer" in operations.lower()
    assert "first production dispatch on 2026-08-17 was held at that gate" in operations


def test_deploy_key_sync_targets_the_current_repository() -> None:
    """The operator runbook must not write the deploy key to the retired name."""
    operations = _text("docs/operations/production-deployment.md")
    command = operations.split("sync-github-deploy-key", 1)[1].split("```", 1)[0]

    assert "--repository michaelayoade/dotmac_platform_control_plane" in command
    assert "--repository michaelayoade/dotmac_vendor_control_plane" not in command


def test_deployment_adapter_delivers_relay_bootstrap_material_for_an_old_database() -> (
    None
):
    """An initialized database never reruns Docker's init directory.

    The one-time, superuser-owned function and the typed caller must therefore
    arrive with the deployment adapter. Copying them is not an instruction to
    replay init-roles or recreate the service/volume; it gives the authorized
    recovery-forward credential ceremony its versioned inputs.
    """
    workflow = _text(".github/workflows/production-deploy.yml")

    assert "deploy/postgres/bootstrap-credential-function.sql" in workflow
    assert "deploy/postgres/init-roles.sh" in workflow
    install = workflow.index("Install the versioned deployment adapter")
    deploy = workflow.index("Deploy the approved digest")
    assert install < deploy


def test_nginx_contract_routes_only_to_the_loopback_vendor_app() -> None:
    nginx = _text("deploy/nginx/vendor.dotmac.io.conf")

    assert "server_name vendor.dotmac.io;" in nginx
    assert "proxy_pass http://127.0.0.1:8100;" in nginx
    assert (
        "ssl_certificate /etc/letsencrypt/live/vendor.dotmac.io/fullchain.pem;" in nginx
    )
    assert (
        "ssl_certificate_key /etc/letsencrypt/live/vendor.dotmac.io/privkey.pem;"
        in nginx
    )


def test_host_bootstrap_requires_held_key_and_a_registered_certbot_contact() -> None:
    bootstrap = _text("scripts/bootstrap_production_host.sh")

    assert "CERTBOT_EMAIL" in bootstrap
    assert "certbot show_account --non-interactive" in bootstrap
    assert "--register-unsafely-without-email" not in bootstrap
    assert "vendor-cp-prod" in bootstrap
    assert (
        "/run/secrets/dotmac/vendor-control-plane/licence-signing/primary.key"
        in bootstrap
    )
    assert "secret/dotmac/licensing/signing-key" in bootstrap
    assert "certbot certonly" in bootstrap


def test_the_deploy_probes_runtime_material_before_database_work() -> None:
    """Keep the cheap CSRF floor, then delegate acceptance to the product CLI."""
    deploy = _text("scripts/deploy_production.sh")
    commands = _commands(deploy)

    csrf_present = commands.index("CSRF_SECRET is absent or empty")
    csrf_length = commands.index("CSRF_SECRET is shorter than 32 bytes")
    csrf_distinct = commands.index("CSRF_SECRET must differ from JWT_SECRET")
    pull = commands.index('docker pull "$VENDOR_APP_IMAGE"')
    probe = commands.index("deployment candidate-material-probe")
    require_existing_db = commands.index("compose ps --status running -q db")
    backup = commands.index('mkdir -p "$BACKUP_DIR"')
    migrate = commands.index("dotmac-platform admin migrate")
    assert (
        csrf_present
        < csrf_length
        < csrf_distinct
        < pull
        < probe
        < require_existing_db
        < backup
        < migrate
    )
    assert "validate_settings" not in commands
    assert "placeholder" not in commands
    assert "docker run" not in commands


@pytest.mark.parametrize(
    "expected_profile", ["production-bootstrap", "production-keyless-v1"]
)
@pytest.mark.parametrize(
    "alternate",
    [
        None,
        "VENDOR_DEPLOYMENT_PROFILE: {other}",
        "export VENDOR_DEPLOYMENT_PROFILE : {other}",
        " VENDOR_DEPLOYMENT_PROFILE:{other}",
        "VENDOR_DEPLOYMENT_PROFILE",
    ],
)
@pytest.mark.parametrize("relative_env_file", [False, True])
def test_profile_guard_rejects_alternate_overrides(
    tmp_path: Path,
    expected_profile: str,
    alternate: str | None,
    relative_env_file: bool,
) -> None:
    """Execute the exact early guards without locks, Docker or private env data."""
    script = _text("scripts/deploy_production.sh")
    guard = script[script.index("die() {") : script.index("[[ $#")]
    guard += script[
        script.index("# Opt-in surface selection") : script.index(
            "# This script's own cleanup."
        )
    ]
    guard += script[
        script.index("# Require one canonical assignment") : script.index(
            "# ── Fast environment floor"
        )
    ]
    guard += 'printf "%s" "$VENDOR_CP_RUNTIME_ENV_FILE"'
    other = (
        "production-keyless-v1"
        if expected_profile == "production-bootstrap"
        else "production-bootstrap"
    )
    env_file = tmp_path / "public-profile.env"
    env_file.write_text(
        f"VENDOR_DEPLOYMENT_PROFILE={expected_profile}\n"
        + (alternate.format(other=other) + "\n" if alternate else ""),
        encoding="utf-8",
    )
    result = subprocess.run(  # noqa: S603 -- repository source guard, public fixtures
        ["bash", "-c", guard],  # noqa: S607 -- fixed interpreter, no host operations
        env={
            **os.environ,
            "ENV_FILE": env_file.name if relative_env_file else str(env_file),
            "EXPECTED_DEPLOYMENT_PROFILE": expected_profile,
            "VENDOR_DEPLOYMENT_PROFILE": other,
            "VENDOR_CP_RUNTIME_ENV_FILE": "/ignored-external-file",
        },
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    assert result.returncode == (1 if alternate else 0)
    assert result.stdout == ("" if alternate else str(env_file))
    if alternate:
        assert result.stderr == "deployment profile requires exactly one assignment\n"


@pytest.mark.parametrize(
    ("expected_profile", "profile_assignment", "profile_refusal"),
    [
        (None, "production-bootstrap", None),
        ("production-keyless-v1", "production-keyless-v1", None),
        (None, "production-keyless-v1", "does not match expected profile"),
        (
            "production-keyless-v1",
            "production-bootstrap",
            "does not match expected profile",
        ),
        ("full", "full", "must be production-bootstrap or production-keyless-v1"),
        (
            "",
            "production-bootstrap",
            "must be production-bootstrap or production-keyless-v1",
        ),
        (None, "", "requires exactly one assignment"),
        (None, "full", "does not match expected profile"),
        (
            None,
            "production-bootstrap\nVENDOR_DEPLOYMENT_PROFILE=full",
            "requires exactly one assignment",
        ),
        (
            None,
            "production-bootstrap\nexport VENDOR_DEPLOYMENT_PROFILE=full",
            "requires exactly one assignment",
        ),
        (
            None,
            "production-bootstrap\n VENDOR_DEPLOYMENT_PROFILE =full",
            "requires exactly one assignment",
        ),
    ],
)
@pytest.mark.parametrize(
    ("failed_role", "probe_status"),
    [
        (None, 0),
        ("app", 3),
        ("app", 4),
        ("app", 127),
        ("relay", 3),
        ("relay", 4),
        ("relay", 125),
        ("relay", 127),
    ],
)
def test_material_probe_commands_fail_closed_before_database_work(
    tmp_path: Path,
    failed_role: str | None,
    probe_status: int,
    expected_profile: str | None,
    profile_assignment: str,
    profile_refusal: str | None,
) -> None:
    """Record real adapter commands; fake Docker never opens a daemon/socket.

    Successful probes reach an intentionally absent database barrier. Every
    refusal must stop sooner, even when a broken CLI emits raw secret prose.
    """
    env_file = tmp_path / "runtime.env"
    env_file.write_text(
        "APP_ENV=production\nSERVER_NAME=vendor-cp-prod\n"
        "ENVIRONMENT=production\nPLATFORM_ROOT_DOMAIN=platform.dotmac.io\n"
        + (
            f"VENDOR_DEPLOYMENT_PROFILE={profile_assignment}\n"
            if profile_assignment
            else ""
        )
        + "CSRF_ENABLED=true\n"
        f"CSRF_SECRET={'c' * 32}\nJWT_SECRET={'j' * 32}\n"
        f"SESSION_HASH_SECRET={'s' * 32}\n",
        encoding="utf-8",
    )
    host_id = tmp_path / "host-id"
    host_id.write_text("vendor-cp-prod\n", encoding="utf-8")
    compose_file = tmp_path / "selected-compose.yml"
    compose_file.write_text(_text("docker-compose.production.yml"), encoding="utf-8")
    record = tmp_path / "docker.jsonl"
    fake_docker = tmp_path / "docker"
    fake_docker.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "args = sys.argv[1:]\n"
        "with open(os.environ['COMMAND_RECORD'], 'a') as stream:\n"
        "    stream.write(json.dumps({'args': args, "
        "'image': os.environ.get('VENDOR_APP_IMAGE'), "
        "'runtime_env_file': os.environ.get('VENDOR_CP_RUNTIME_ENV_FILE')}) + '\\n')\n"
        "if args[0] == 'pull':\n"
        "    sys.exit(0)\n"
        "if 'candidate-material-probe' in args:\n"
        "    print('raw-secret-canary-out')\n"
        "    print('raw-secret-canary-err', file=sys.stderr)\n"
        "    sys.exit(int(os.environ['PROBE_STATUS']) "
        "if args[-1] == os.environ['FAILED_ROLE'] else 0)\n"
        "if 'ps' in args:\n"
        "    sys.exit(0)\n"
        "sys.exit(99)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o700)
    backup_dir = tmp_path / "backups"
    digest = "sha256:" + "a" * 64
    image = f"ghcr.io/michaelayoade/dotmac_vendor_control_plane@{digest}"
    result = subprocess.run(  # noqa: S603 -- fixed bash and repository script
        [  # noqa: S607 -- executable is fixed to bash
            "bash",
            str(ROOT / "scripts/deploy_production.sh"),
            digest,
            "test-change",
        ],
        env={
            **{
                key: value
                for key, value in os.environ.items()
                if key != "EXPECTED_DEPLOYMENT_PROFILE"
            },
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "ENV_FILE": str(env_file),
            "COMPOSE_FILE": str(compose_file),
            "HOST_ID_FILE": str(host_id),
            "BACKUP_DIR": str(backup_dir),
            "LOCK_FILE": str(tmp_path / "deploy.lock"),
            **(
                {"EXPECTED_DEPLOYMENT_PROFILE": expected_profile}
                if expected_profile is not None
                else {}
            ),
            "COMMAND_RECORD": str(record),
            "FAILED_ROLE": failed_role or "",
            "PROBE_STATUS": str(probe_status),
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert result.returncode == 1
    assert "raw-secret-canary" not in result.stdout + result.stderr
    assert not backup_dir.exists()
    if profile_refusal is not None:
        assert profile_refusal in result.stderr
        assert not record.exists()
        return
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    for call in calls:
        assert call.pop("runtime_env_file") == str(env_file)
    assert calls[0] == {"args": ["pull", image], "image": image}
    prefix = ["compose", "--env-file", str(env_file), "-f", str(compose_file)]
    roles = ["app"] if failed_role == "app" else ["app", "relay"]
    expected = [
        {
            "args": prefix
            + [
                "run",
                "--rm",
                "--no-deps",
                "-T",
                "--entrypoint",
                "dotmac-platform",
                role,
                "deployment",
                "candidate-material-probe",
                "--role",
                role,
            ],
            "image": image,
        }
        for role in roles
    ]
    if failed_role is None:
        expected.append(
            {
                "args": prefix + ["ps", "--status", "running", "-q", "db"],
                "image": image,
            }
        )
        assert "expected exactly one running existing db container" in result.stderr
    else:
        assert result.stderr == (
            f"candidate material probe failed for {failed_role}; "
            "deployment stopped before database checks, backup or migration\n"
        )
    # No exec, backup, DDL, manifest-init or service replacement can precede refusal.
    assert calls[1:] == expected


def test_deployment_services_consume_the_validated_environment_file() -> None:
    deploy = _commands(_text("scripts/deploy_production.sh"))
    binding = 'case "$ENV_FILE" in'
    assert '/*) export VENDOR_CP_RUNTIME_ENV_FILE="$ENV_FILE"' in deploy
    assert '*) export VENDOR_CP_RUNTIME_ENV_FILE="$PWD/$ENV_FILE"' in deploy
    assert deploy.index(
        "deployment profile does not match expected profile"
    ) < deploy.index(binding)
    assert deploy.index(binding) < deploy.index('docker pull "$VENDOR_APP_IMAGE"')
    for role in ("app", "relay", "ops"):
        block = _compose_service_block(_text("docker-compose.production.yml"), role)
        assert "env_file: ${VENDOR_CP_RUNTIME_ENV_FILE:-.env}" in block


def test_material_probes_reuse_runtime_service_environment_and_signing_mount() -> None:
    """Command recording binds roles; this checks the existing service bindings."""
    compose = _text("docker-compose.production.yml")
    for role in ("app", "relay"):
        block = _compose_service_block(compose, role)
        assert "env_file: ${VENDOR_CP_RUNTIME_ENV_FILE:-.env}" in block
        assert (
            "DATABASE_URL: postgresql+psycopg://app_user:"
            "${VENDOR_DB_APP_USER_PASSWORD:?" in block
        )
        assert (
            "PLATFORM_DATABASE_URL: postgresql+psycopg://platform_api:"
            "${VENDOR_DB_PLATFORM_API_PASSWORD:?" in block
        )
        assert (
            "${VENDOR_LICENCE_SIGNING_KEY_HOST_FILE:?Set "
            "VENDOR_LICENCE_SIGNING_KEY_HOST_FILE}:"
            "/run/secrets/dotmac/vendor-control-plane/licence-signing/primary.key:ro"
            in block
        )
        assert "MIGRATION_DATABASE_URL:" not in block
    relay = _compose_service_block(compose, "relay")
    assert (
        "VENDOR_RELAY_DISPATCHER_DATABASE_URL: postgresql+psycopg://"
        "platform_outbox_dispatcher:${VENDOR_DB_DISPATCHER_PASSWORD:?" in relay
    )


def test_the_recovery_bundle_is_atomic_and_gates_the_migration() -> None:
    """A dump alone restored with 114 missing-role errors and looked recovered.

    `pg_dump` of one database carries ACLs and policies but never roles,
    memberships or tablespaces — those are CLUSTER objects. So the backup is a
    bundle, it is published with one rename, and the migration does not start
    without it.
    """
    deploy = _text("scripts/deploy_production.sh")
    commands = _commands(deploy)

    # Stripping either of these by flag would reproduce, deliberately, the exact
    # state the rehearsal found by accident.
    assert "--no-owner" not in commands
    assert "--no-privileges" not in commands

    assert "pg_dumpall" in commands
    assert "--globals-only" in commands
    assert "--no-role-passwords" in commands
    # The cluster dump runs as the container-local superuser: `app_admin` is
    # NOSUPERUSER by contract and owns one database.
    assert "--user postgres" in commands

    # Published with a single rename, from a dot-prefixed temporary directory no
    # reader will mistake for a bundle.
    assert 'mktemp -d "${BACKUP_DIR}/.bundle-' in commands
    assert 'mv "$BUNDLE_TMP" "$BUNDLE_PATH"' in commands

    publish = commands.index('mv "$BUNDLE_TMP" "$BUNDLE_PATH"')
    verify = commands.index("sha256sum --quiet --check SHA256SUMS")
    initialize_manifests = commands.index(
        "compose --profile ops run --rm --no-deps manifest-init"
    )
    migrate = commands.index("dotmac-platform admin migrate")
    assert publish < verify < initialize_manifests < migrate, (
        "the bundle must be published and re-verified from its published "
        "location before manifest initialization and schema advancement; a "
        "rollback discovered to be absent afterwards is not a rollback"
    )


def test_bundle_digest_passes_readonly_tmp_through_env(tmp_path: Path) -> None:
    """The digest helper must not assign to the readonly shell variable.

    A command-prefix assignment is evaluated by the shell before Python runs;
    with ``BUNDLE_TMP`` readonly that aborts the command substitution and leaves
    the later Python process without its required environment variable.  Keep
    this detector narrow so a future refactor cannot silently restore the
    production failure while retaining the manifest helper's working pattern.
    """
    deploy = _text("scripts/deploy_production.sh")
    digest = deploy.split("# 7. The bundle digest", 1)[1].split(
        "# 8. Publish atomically", 1
    )[0]
    assignment = digest.split("BUNDLE_DIGEST=", 1)[1].split(
        "\nreadonly BUNDLE_DIGEST", 1
    )[0]

    (tmp_path / "manifest.json").write_text('{"schema":"test"}\n', encoding="utf-8")
    result = subprocess.run(  # noqa: S603, S607 -- fixed bash and repository block
        [  # noqa: S607 -- executable is fixed to bash
            "bash",
            "-c",
            "\n".join(
                (
                    "set -euo pipefail",
                    'readonly BUNDLE_TMP="$1"',
                    f"BUNDLE_DIGEST={assignment}",
                    'printf "%s\\n" "$BUNDLE_DIGEST"',
                )
            ),
            "bundle-digest-test",
            str(tmp_path),
        ],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert re.fullmatch(r"sha256:[0-9a-f]{64}\n", result.stdout)

    assert (
        'BUNDLE_DIGEST="$(env BUNDLE_TMP="$BUNDLE_TMP" python3 - <<\'DIGEST\'' in digest
    )
    assert (
        'BUNDLE_DIGEST="$(BUNDLE_TMP="$BUNDLE_TMP" python3 - <<\'DIGEST\'' not in digest
    )


def test_the_bundle_refuses_a_globals_capture_that_carries_a_verifier() -> None:
    """`--no-role-passwords` is a flag, and a flag can be dropped.

    Both directions, on the detector the script actually uses rather than on a
    paraphrase of it: a clean capture is admitted and a verifier-bearing one is
    refused. A check only ever seen refusing might refuse everything.
    """
    deploy = _text("scripts/deploy_production.sh")
    pattern = re.compile(r"SCRAM-SHA-256\$|PASSWORD '(md5|SCRAM)")

    assert "SCRAM-SHA-256" in deploy, "the script no longer looks for a verifier"

    clean = "CREATE ROLE app_admin;\nALTER ROLE app_admin WITH LOGIN BYPASSRLS;\n"
    scram = (
        "CREATE ROLE app_admin;\n"
        "ALTER ROLE app_admin WITH LOGIN PASSWORD 'SCRAM-SHA-256$4096:a$b:c';\n"
    )
    md5 = "CREATE ROLE app_admin;\nALTER ROLE app_admin WITH PASSWORD 'md5beef';\n"

    assert not pattern.search(clean)
    assert pattern.search(scram)
    assert pattern.search(md5)


def test_the_five_declared_roles_are_the_ones_the_bundle_checks_for() -> None:
    """The script's role list is not a literal somebody kept in step by hand.

    It is checked against `deploy/product.toml`'s own `[[database.roles]]`, so a
    role added to the cluster contract and forgotten in the capture check fails
    here rather than at a restore nobody runs.
    """
    deploy = _text("scripts/deploy_production.sh")
    declared = {
        str(role["name"])
        for role in tomllib.loads(_text("deploy/product.toml"))["database"]["roles"]
    }
    assert declared, "the descriptor declares no database roles"
    for name in declared:
        assert name in deploy, f"the bundle check does not name role {name}"


def test_the_preflight_never_prints_a_secret_value() -> None:
    """The one check that reads secrets is the one that must not echo them.

    Lengths and equality only: `${#csrf_secret}` and `!=`. A bare `$csrf_secret`
    inside a message would put a production credential into a deploy log.
    """
    deploy = _text("scripts/deploy_production.sh")
    preflight = deploy[
        deploy.index("readonly CSRF_REMEDY") : deploy.index("HOST_ID_FILE is missing")
    ]

    assert "${#csrf_secret}" in preflight
    for message in re.findall(r'die "([^"]*)"', preflight):
        assert "$csrf_secret" not in message, message
    assert "unset csrf_secret" in preflight


def test_the_remediation_names_the_record_the_field_and_the_constraint() -> None:
    """One action for the operator, not a discovery.

    `seed` only CREATES absent records, so naming it alone would send the reader
    to the command that cannot repair an existing one — which is exactly the
    case here.
    """
    deploy = _text("scripts/deploy_production.sh")
    remedy = deploy[deploy.index("readonly CSRF_REMEDY") :].split('"')[1]

    assert "secret/dotmac/vendor-control-plane/production/runtime" in remedy
    assert "csrf_secret" in remedy
    assert "32 bytes" in remedy
    assert "distinct from jwt_secret and session_hash_secret" in remedy
    assert "will not repair one that already exists" in remedy


def test_the_console_login_claim_matches_the_measured_artifact() -> None:
    """Canonical prose may not outlive the phase it describes.

    Three documents and one profile rationale said the assembly declares no
    form-parsing library and `POST /platform/login` cannot read its own form.
    `python-multipart` is a main dependency and the acceptance battery drives
    that login to a console session inside the built artifact, so the claim is
    false wherever it is still stated as present tense.

    Gated on the FACT, not on a banned phrase: while the dependency is declared
    and the battery drives the login, the claim is forbidden; if either ever
    stops holding, this test stops requiring its absence.
    """
    declares_form_parser = "python-multipart" in _text("pyproject.toml")
    battery = _text(".github/candidate/acceptance.sh")
    drives_the_login = (
        "/platform/login" in battery and "form login yields a session" in battery
    )
    assert (
        declares_form_parser and drives_the_login
    ), "the premise changed; revisit the claim rather than this assertion"

    present_tense = (
        "the assembly declares no form-parsing library",
        "cannot read its own form",
    )
    for relative in (
        "src/vendor_cp/deployment_profile.py",
        "docs/ARCHITECTURE.md",
    ):
        text = _text(relative)
        for claim in present_tense:
            assert claim not in text, f"{relative} still states: {claim}"


def test_the_ordering_guard_reads_the_script_and_not_its_explanation() -> None:
    """SENSITIVITY. A helper that stripped nothing would pass every test above.

    `_commands` earns its place only if the unstripped text actually differs —
    and it does: the preflight paragraph explains the order by quoting the very
    command whose position the guard measures.
    """
    deploy = _text("scripts/deploy_production.sh")

    assert _commands(deploy) != deploy
    command = "compose up -d --no-deps app --wait"
    assert deploy.index(command) < _commands(deploy).index(command), (
        "no comment mentions the command the ordering guard probes for, so this "
        "helper is currently inert — keep it, but the sensitivity claim is stale"
    )


# ── the long-running app holds no owner credential ───────────────────────────


def _compose_service_block(compose: str, name: str) -> str:
    """The lines of one top-level service, by its two-space-indented header."""
    start = compose.index(f"\n  {name}:")
    tail = compose[start + 1 :]
    end = len(tail)
    for line_start in _service_headers(tail):
        if line_start > 0:
            end = line_start
            break
    return tail[:end]


def _service_headers(text: str) -> list[int]:
    offsets, position = [], 0
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip("\n")
        if (
            stripped.startswith("  ")
            and not stripped.startswith("   ")
            and stripped.endswith(":")
        ):
            offsets.append(position)
        position += len(line)
    return offsets


def test_the_app_container_does_not_hold_the_migration_dsn() -> None:
    """The application never migrates, so it never holds `app_admin`.

    `dotmac-platform admin migrate` runs in the one-shot `ops` container; the
    accepted descriptor's app role declares exactly two materials. Handing the
    long-running app the migration DSN gave every process in that container a
    standing BYPASSRLS owner credential with no code path that uses it, and a
    third derived alias of the admin password in the exposure surface the
    2026-09-01 incident measured.
    """
    compose = _text("docker-compose.production.yml")
    app = _compose_service_block(compose, "app")
    active_app = "\n".join(
        line for line in app.splitlines() if not line.lstrip().startswith("#")
    )

    assert "MIGRATION_DATABASE_URL:" not in active_app
    assert (
        "app_admin" not in active_app
    ), "no alias of the owner credential may reach the long-running app"
    # SENSITIVITY: the app still declares its two runtime materials, so an
    # empty or mis-sliced block cannot satisfy the absences above vacuously.
    assert "DATABASE_URL:" in active_app
    assert "PLATFORM_DATABASE_URL:" in active_app

    # The other direction: the migration RUNNER keeps its owner material —
    # `owner_material = "MIGRATION_DATABASE_URL"` names it in the descriptor.
    ops = _compose_service_block(compose, "ops")
    assert "MIGRATION_DATABASE_URL:" in ops
    assert (
        tomllib.loads(_text("deploy/product.toml"))["migration"]["owner_material"]
        == "MIGRATION_DATABASE_URL"
    )


def _active(block: str) -> str:
    """A compose block with comment lines removed.

    The comment explaining why a material is absent necessarily NAMES it, so a
    detector that reads raw text forbids the explanation instead of the
    behaviour — and the cheapest way to satisfy it is to delete the reasoning.
    """
    return "\n".join(
        line for line in block.splitlines() if not line.lstrip().startswith("#")
    )


def _materials_in(block: str) -> set[str]:
    """Which DECLARED materials a compose block actually sets.

    Bounded by `runtime_materials.names` rather than matching any assignment,
    so this answers a question about the declared vocabulary instead of
    grepping for a concept.
    """
    declared = tomllib.loads(_text("deploy/product.toml"))["runtime_materials"]
    active = _active(block)
    # Anchored to the start of a mapping entry, NOT a substring search:
    # `DATABASE_URL:` occurs inside both `PLATFORM_DATABASE_URL:` and
    # `MIGRATION_DATABASE_URL:`, so a substring test reports a material the
    # block never set and would let one name vouch for another.
    return {
        name
        for name in declared["names"]
        if re.search(rf"^\s*{re.escape(name)}:", active, re.MULTILINE)
    }


def test_no_declared_long_running_role_may_hold_the_owner_material() -> None:
    """Derived from the descriptor, so a role added tomorrow is covered today.

    `test_the_app_container_does_not_hold_the_migration_dsn` above pins the
    `app` service BY NAME. That is the service that had the defect, and naming
    it keeps the regression legible — but a hand-named service cannot see the
    worker, sidecar or second web role somebody adds next, and an integration
    branch that predates the removal rebasing over this file is exactly how the
    owner credential comes back.

    So this one enumerates the ROLES the accepted descriptor declares. Every one
    of them is long-running by construction — a role has replicas, a stop grace
    period and a health probe — and none of them may hold the material the
    descriptor names as the migration runner's.
    """
    product = tomllib.loads(_text("deploy/product.toml"))
    owner_material = product["migration"]["owner_material"]
    roles = product["roles"]
    assert roles, "no declared roles: this guard would pass over an empty set"

    compose = _text("docker-compose.production.yml")
    for role in roles:
        block = _compose_service_block(compose, role["code"])
        held = _materials_in(block)

        assert owner_material not in held, (
            f"the long-running {role['code']!r} role holds {owner_material}, a "
            "standing owner credential in every process of that container"
        )
        assert "app_admin" not in _active(
            block
        ), f"no alias of the owner credential may reach {role['code']!r}"
        # SENSITIVITY, per role: the block really was found and really was read.
        # Without this, a renamed service would yield an empty block and satisfy
        # every absence above by finding nothing at all.
        assert held == set(role["materials"]), (
            f"{role['code']!r} sets {sorted(held)} but its role declares "
            f"{sorted(role['materials'])}"
        )


def test_the_migration_runner_still_holds_what_the_descriptor_names() -> None:
    """POSITIVE CONTROL for the absences above. If the material vanished from
    the compose file entirely, every refusal would pass for the wrong reason."""
    product = tomllib.loads(_text("deploy/product.toml"))
    owner_material = product["migration"]["owner_material"]
    ops = _compose_service_block(_text("docker-compose.production.yml"), "ops")
    assert owner_material in _materials_in(ops)

    role_codes = {role["code"] for role in product["roles"]}
    assert "ops" not in role_codes, (
        "the migration runner is a one-shot container, not a declared role; if "
        "it became one, the guard above would forbid the material it needs"
    )


def test_the_owner_material_detector_bites_and_ignores_prose() -> None:
    """SENSITIVITY. A guard never observed failing is not evidence.

    Both directions: it must fire on a real reintroduction, and it must stay
    silent on the comment that explains the absence — which is the exact text
    sitting in `docker-compose.production.yml` today.
    """
    reintroduced = (
        "    environment:\n"
        "      DATABASE_URL: postgresql+psycopg://app@db:5432/x\n"
        "      MIGRATION_DATABASE_URL: postgresql+psycopg://app_admin@db:5432/x\n"
    )
    assert "MIGRATION_DATABASE_URL" in _materials_in(reintroduced)

    explained = (
        "    environment:\n"
        "      # No MIGRATION_DATABASE_URL, deliberately. The long-running\n"
        "      # application never migrates.\n"
        "      DATABASE_URL: postgresql+psycopg://app@db:5432/x\n"
    )
    assert _materials_in(explained) == {"DATABASE_URL"}


def test_one_material_name_cannot_vouch_for_another() -> None:
    """SENSITIVITY for the anchoring. `DATABASE_URL` is a substring of both
    other names, so a substring test would report a block as holding a material
    it never set — and, worse, would report the app as holding `DATABASE_URL`
    on the strength of the migration DSN alone."""
    platform_only = "    environment:\n      PLATFORM_DATABASE_URL: x\n"
    assert _materials_in(platform_only) == {"PLATFORM_DATABASE_URL"}

    migration_only = "    environment:\n      MIGRATION_DATABASE_URL: x\n"
    assert _materials_in(migration_only) == {"MIGRATION_DATABASE_URL"}


# ── the legacy path is HARDENED: canonical lock, typed reference, no early mutation ──


_REFERENCE_ALLOWLIST = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"


def test_lock_validation_and_trap_precede_every_mutation() -> None:
    """No host mutation before the authorization boundary.

    The reference is validated and the canonical lock held before anything is
    touched — no pull, no compose, no backup, no migration. The successor's
    admit check lands at the marked point; nothing here pretends to be it.
    """
    deploy = _text("scripts/deploy_production.sh")
    commands = _commands(deploy)

    validation = commands.index('"$AUTHORIZATION_REF" =~')
    lock = commands.index("flock --nonblock")
    trap = commands.index("trap cleanup_effector")
    first_mutations = [
        commands.index("docker pull"),
        commands.index("--format custom"),
        commands.index("dotmac-platform admin migrate"),
        commands.index("up -d --no-deps app"),
    ]
    boundary = min(first_mutations)
    assert validation < boundary
    assert trap < lock < boundary


def test_nothing_pretends_to_be_the_admit_check() -> None:
    """A gate shaped like the successor but unable to admit wedges the path;
    a gate that quietly admits preserves the bypass. Neither may exist here —
    the reference is carried, not consulted, until the successor lands."""
    deploy = _text("scripts/deploy_production.sh")
    assert "require-authorization" not in deploy
    assert "authorized_images" not in _commands(deploy)


def test_the_lock_is_the_foundation_convention_derived_from_the_descriptor() -> None:
    """Same inode or it serialises nothing.

    `engine/lock.py: lock_path()` names the file `dotmac_{product}_deploy.lock`
    under /var/lock, and the Foundation takes it with fcntl.flock() — which is
    flock(2), the same primitive as flock(1) here. A different file name, or an
    fcntl-style lockf, would let each side hold "the lock" while the other
    proceeds. Derived from the descriptor's own `product`, not spelled twice.
    """
    product = tomllib.loads(_text("deploy/product.toml"))["product"]
    expected = f"/var/lock/dotmac_{product}_deploy.lock"
    deploy = _text("scripts/deploy_production.sh")
    assert expected in deploy
    assert "flock --nonblock" in deploy
    # The symlink and regular-file refusals are the honest shell approximation
    # of the Python owner's O_NOFOLLOW + fstat; their absence would take the
    # lock on a file of someone else's choosing.
    assert '[[ -L "$LOCK_FILE" ]]' in deploy


def test_the_reference_allowlist_is_enforced_at_every_layer() -> None:
    """Each layer is separately invokable, so each validates for itself. The
    allowlist IS the injection defence: nothing that can pass it can become
    shell on the far side of an ssh boundary."""
    pattern = "[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
    for path in (
        ".github/workflows/production-deploy.yml",
        "scripts/deploy_production_with_registry_token.sh",
        "scripts/deploy_production.sh",
    ):
        assert pattern in _text(path), f"{path} does not validate the reference"


@pytest.mark.parametrize(
    "hostile",
    (
        "a'; rm -rf /tmp; echo '",
        "a$(reboot)",
        "a`id`",
        "a b",
        'a"b',
        "",
        "-leading-dash",
        "a" * 129,
    ),
)
def test_the_allowlist_refuses_shell_shaped_references(hostile: str) -> None:
    """SENSITIVITY, refusing half."""
    assert re.fullmatch(_REFERENCE_ALLOWLIST, hostile) is None


@pytest.mark.parametrize(
    "benign", ("rollout-1", "CHG-PCP-2026-09-03.01", "a", "x" * 128)
)
def test_the_allowlist_admits_real_references(benign: str) -> None:
    """SENSITIVITY, admitting half — an allowlist admitting nothing would pass
    every refusal test while making the path unusable."""
    assert re.fullmatch(_REFERENCE_ALLOWLIST, benign) is not None


def test_the_workflow_validates_before_the_ssh_boundary() -> None:
    workflow = _text(".github/workflows/production-deploy.yml")
    validate = workflow.index('"$AUTHORIZATION_REF" =~')
    boundary = workflow.index("Install the production SSH identity")
    remote = workflow.index("'$AUTHORIZATION_REF'\"")
    assert validate < boundary < remote


def test_the_relay_runs_as_its_own_service_with_its_own_credential() -> None:
    """The drain is a SECOND process role, not a thread inside the API.

    Three properties, each of which the composition would be wrong without. It
    holds the dispatcher credential and the API does not, so that credential is
    absent from every request-serving process. It publishes no port, because it
    serves nothing. And it reaches the installed console script directly, like
    every other production entry point — no interpreter in front of it and no
    `src` in the image for a path to resolve against.
    """
    compose = _text("docker-compose.production.yml")
    relay = compose.split("  relay:" + chr(10), 1)[1].split("  ops:" + chr(10), 1)[0]

    assert "image: ${VENDOR_APP_IMAGE:?" in relay
    assert "entrypoint:" not in relay
    assert '"dotmac-platform", "relay", "run"' in relay
    assert "scripts/" not in relay
    assert "ports:" not in relay, "the relay serves nothing and must publish nothing"
    assert "networks: [vendor_backend]" in relay
    assert "read_only: true" in relay
    assert "no-new-privileges:true" in relay
    assert "cap_drop:" in relay
    # The dispatcher DSN is composed from an env reference, never a literal, and
    # `:?` makes a host inventory that forgot it fail closed.
    assert (
        "VENDOR_RELAY_DISPATCHER_DATABASE_URL: postgresql+psycopg://"
        "platform_outbox_dispatcher:${VENDOR_DB_DISPATCHER_PASSWORD:?" in relay
    )
    # The relay never migrates. Handing a long-running process the `app_admin`
    # BYPASSRLS credential gives it a standing owner credential it has no code
    # path to use — the defect the `app` service's own comment records.
    #
    # Checked as an ASSIGNMENT rather than as a substring: the compose file
    # explains in a comment why the variable is absent, and the first version of
    # this assertion was failed by that explanation.
    assert "MIGRATION_DATABASE_URL:" not in relay


def test_only_the_relay_holds_the_dispatcher_credential() -> None:
    """NON-VACUITY for the assertion above, pointed the other way.

    A relay that has the credential proves nothing if the API has it too. The
    `app` and `ops` services must not carry it: co-hosting the dispatcher DSN
    would put a lease-and-settle credential in every process serving a request.
    """
    compose = _text("docker-compose.production.yml")
    app_block = compose.split("  app:" + chr(10), 1)[1].split("  relay:" + chr(10), 1)[
        0
    ]
    ops_block = compose.split("  ops:" + chr(10), 1)[1]

    assert "VENDOR_RELAY_DISPATCHER_DATABASE_URL" not in app_block
    assert "VENDOR_RELAY_DISPATCHER_DATABASE_URL" not in ops_block


def test_the_dispatcher_password_reaches_the_initializer_through_getenv() -> None:
    """Same contract as the other three roles: through `\\getenv`, never argv,
    SQL text or a log line.

    FIRST CLUSTER INITIALISATION ONLY, and the initializer says so. On a host
    whose data directory already exists this line has never run and never will,
    which is why the credential is an operator act there rather than a
    re-run — `docs/operations/production-deployment.md` carries that sequence.
    """
    initializer = _text("deploy/postgres/init-roles.sh")

    assert "\\getenv dispatcher_password VENDOR_DB_DISPATCHER_PASSWORD" in initializer
    assert (
        "ALTER ROLE platform_outbox_dispatcher PASSWORD :'dispatcher_password'"
        in initializer
    )
    assert "VENDOR_DB_DISPATCHER_PASSWORD:?" in initializer


def test_no_dispatcher_material_is_committed_anywhere() -> None:
    """The pointer is in the tree; the value never is.

    Scoped to the files this slice authored rather than to the whole repository,
    because a repository-wide secret scan is a different tool with a different
    failure mode. What this asserts is that every place the dispatcher password
    is NAMED, it is named as an environment reference or an OpenBao path.
    """
    for relative in (
        "docker-compose.production.yml",
        ".env.production.example",
        "deploy/product.toml",
        "deploy/candidates/2026-09-04-activation-relay-service.toml",
        "deploy/descriptor-promotions.json",
    ):
        text = _text(relative)
        for number, line in enumerate(text.splitlines(), 1):
            if "VENDOR_DB_DISPATCHER_PASSWORD" not in line:
                continue
            stripped = line.strip()
            assigned = stripped.partition("=")[2] if stripped.count("=") else ""
            assert (
                assigned == "" or "${" in line or stripped.startswith("#")
            ), f"{relative}:{number} assigns a value to the dispatcher password"
