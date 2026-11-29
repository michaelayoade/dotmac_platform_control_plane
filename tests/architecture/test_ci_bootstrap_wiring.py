"""Source-only contracts for finite CI inputs and the publication hold.

These checks read source; they never import the application or fetch artifacts.
The later production caller remains unreachable and is not release-qualified.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _text(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _commands(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def _jobs(text: str) -> dict[str, str]:
    body = text.split("\njobs:\n", 1)[1]
    starts = list(re.finditer(r"^  ([a-z][a-z-]*):\n", body, re.MULTILINE))
    return {
        match[1]: body[
            match.end() : starts[i + 1].start() if i + 1 < len(starts) else len(body)
        ]
        for i, match in enumerate(starts)
    }


def _steps(job: str) -> list[str]:
    body = job.split("    steps:\n", 1)[1]
    return re.split(r"^      - ", body, flags=re.MULTILINE)[1:]


def test_normal_ci_has_no_secret_mapping_or_private_registry_route() -> None:
    workflows = {
        "ci.yml": {"check", "postgres", "kernel-pin", "image"},
        "gate0-sshd-conformance.yml": {"installed-sshd"},
        "rehearsal-issuer-harness.yml": {"rehearsal-issuer-harness"},
    }
    for filename, expected_jobs in workflows.items():
        ci = _commands(_text(".github/workflows/" + filename))
        # Include renamed env mappings and bracket syntax, but not Python's
        # standard-library secrets module for disposable fixture randomness.
        assert not re.search(r"\$\{\{[^}\n]*\bsecrets\s*(?:\.|\[)", ci, re.IGNORECASE)
        assert not re.search(r"(?:^|\s)[&*][A-Za-z_]", ci)
        for forbidden in (
            "FORGEJO",
            "registry.dotmac.io",
            ".netrc",
            "--extra-index-url",
            "--index-url",
        ):
            assert forbidden not in ci
        # The issuer's disposable OpenBao health probe remains loopback-only.
        for line in ci.splitlines():
            if "curl " in line:
                assert "curl -fsS http://127.0.0.1:18200/v1/sys/health " in line
        jobs = _jobs(ci)
        assert set(jobs) == expected_jobs
        for job in jobs.values():
            assert (
                "CI_BOOTSTRAP_APPROVED_HEAD: ${{ vars.CI_BOOTSTRAP_APPROVED_HEAD }}"
                in job
            )
            steps = _steps(job)
            fetch = [
                step for step in steps if "normal_private_inputs.py fetch " in step
            ]
            assert len(fetch) == 1
            assert "GITHUB_TOKEN: ${{ github.token }}" in fetch[0]
            assert (
                "CP_PRIVATE_INPUTS_PROFILE: ${{ vars.CP_PRIVATE_INPUTS_PROFILE }}"
                in job
            )
            assert "  actions: read" in ci
            assert "if:" not in fetch[0] and "continue-on-error:" not in fetch[0]
            own_checkouts = [
                step
                for step in steps
                if "uses: actions/checkout@" in step and "repository:" not in step
            ]
            assert len(own_checkouts) == 1
            assert steps.index(own_checkouts[0]) < steps.index(fetch[0])
            for step in own_checkouts:
                assert "fetch-depth: 0" in step
                assert "persist-credentials: false" in step
    jobs = _jobs(_commands(_text(".github/workflows/ci.yml")))
    for name in ("check", "postgres", "kernel-pin"):
        install = [
            step
            for step in _steps(jobs[name])
            if "normal_private_inputs.py install " in step
        ]
        assert len(install) == 1
        assert '"$RUNNER_TEMP/poetry-bootstrap/bin/python"' in install[0]
        assert "--only-main" not in install[0]
        assert "if:" not in install[0] and "continue-on-error:" not in install[0]


def test_companion_workflows_keep_installed_boundaries_and_exact_wheelset() -> None:
    gate = _commands(_text(".github/workflows/gate0-sshd-conformance.yml"))
    for command in (
        'runtime_root="$(mktemp -d /tmp/gate0-installed-runtime.XXXXXXXX)"',
        "export POETRY_VIRTUALENVS_IN_PROJECT=false",
        'export POETRY_VIRTUALENVS_PATH="$runtime_root"',
        'echo "POETRY_VIRTUALENVS_IN_PROJECT=false" >> "$GITHUB_ENV"',
        'echo "POETRY_VIRTUALENVS_PATH=$runtime_root" >> "$GITHUB_ENV"',
        '"$RUNNER_TEMP/poetry-bootstrap/bin/python" scripts/'
        "normal_private_inputs.py install --inputs ",
        "poetry build --format wheel",
        "poetry run python -m pip install --force-reinstall --no-deps dist/*.whl",
        'sudo chown -R root:root "$runtime_root"',
        'sudo chmod -R go-w "$runtime_root"',
        'cd "$task_dir"',
        "sudo --preserve-env=GITHUB_ACTIONS,GATE0_SSHD_QUALIFICATION_JSON ",
        '"$python_path" -m pytest -c /dev/null -q test_gate0_real_sshd.py',
    ):
        assert command in gate
    assert gate.index("normal_private_inputs.py fetch ") < gate.index(
        "normal_private_inputs.py install "
    )
    assert gate.index("normal_private_inputs.py install ") < gate.index(
        "poetry build --format wheel"
    )
    issuer = _commands(_text(".github/workflows/rehearsal-issuer-harness.yml"))
    steps = _steps(_jobs(issuer)["rehearsal-issuer-harness"])
    copied = next(step for step in steps if step.startswith("name: Copy the locked"))
    assert issuer.index("normal_private_inputs.py fetch ") < issuer.index(copied)
    for command in (
        'lock["artifacts"].values()',
        'filename = spec["filename"]',
        "pathlib.Path(filename).name == filename",
        "not inputs.is_symlink()",
        "not files.is_symlink()",
        "source.is_file() and not source.is_symlink()",
        "destination.mkdir(mode=0o700)",
        "shutil.copyfile(source, destination / filename)",
        'assert set(wheels) == {spec["filename"]',
        "hashlib.sha256(approval_wheel.read_bytes()).hexdigest() == expected",
        'digest != spec["sha256"]',
    ):
        assert command in copied
    assert "pip download" not in copied
    assert "files.glob(" not in copied and "inputs.glob(" not in copied
    for command in (
        "poetry build",
        'pip install --no-deps "$wheel"',
        "--require-hashes",
        "rehearsal_issuer_harness/public-requirements.lock",
        "--control-wheel",
        "--kernel-wheel",
        "--public-wheelhouse",
        "conformance/test_host_admission_conformance.py",
        "assert len(cases) == len(expected) == 35",
        '"skipped", "failure", "error"',
    ):
        assert command in issuer


def test_normal_ci_retains_test_gates_and_local_kernel_mutation() -> None:
    jobs = _jobs(_commands(_text(".github/workflows/ci.yml")))
    for command in (
        "ruff check .",
        "ruff format --check .",
        "poetry run mypy",
        "poetry run pytest -q --junitxml=",
        "conformance/test_d16_source_verifier_real_foundation.py",
    ):
        assert command in jobs["check"]
    for command in (
        "poetry run pytest tests/migration -q -rs",
        "tests/migration/test_recovery_bundle_producer.py",
        "tests/migration/test_dump_evidence.py",
        "scripts/check_d16_bundle_junit.py",
    ):
        assert command in jobs["postgres"]
    kernel = jobs["kernel-pin"]
    assert (
        'cp "$RUNNER_TEMP/cp-ci-inputs/upstream-pages/dotmac-kernel.html" '
        "kernel-index.html" in kernel
    )
    for verb in (
        "pinned",
        "floors",
        "binding",
        "excluded --index-html kernel-index.html",
        "missing-from",
        "assembly-needs",
        "assembly-floor",
        "assembly-satisfied",
    ):
        assert f"kernel_floor.py {verb}" in kernel
    assert "dotmac_kernel-${EXCLUDED}-py3-none-any.whl" in kernel
    assert 'test -f "$EXCLUDED_WHEEL"' in kernel
    assert '--no-index --no-deps --force-reinstall "$EXCLUDED_WHEEL"' in kernel
    assert '"$PIN_WHEEL" "$EXCLUDED_WHEEL" > resolver.log 2>&1' in kernel
    assert "conflict|ResolutionImpossible|Cannot install" in kernel
    assert "import vendor_cp.main" in kernel
    assert "done < missing.txt" in kernel
    for command in (
        "record_identity.py",
        "Boot-smoke the built bytes",
        "Clean-install acceptance",
        "Rehearse production manifest-volume ownership",
        ".github/candidate/acceptance.sh",
    ):
        assert command in jobs["image"]


def test_container_uses_readonly_inputs_and_restores_canonical_pair() -> None:
    docker = _commands(_text("Dockerfile"))
    assert "--mount=type=bind,from=cp_private,target=/run/cp-private,readonly" in docker
    assert (
        "/opt/poetry/bin/python "
        "/tmp/cp-bootstrap-tools/normal_private_inputs.py" in docker
    )
    assert "install --inputs /run/cp-private --only-main" in docker
    assert "type=secret" not in docker and "FORGEJO" not in docker
    assert not re.search(r"COPY\s+--from=cp_private", docker)
    ci = _text(".github/workflows/ci.yml")
    assert '--build-context cp_private="$RUNNER_TEMP/cp-ci-inputs"' in ci
    assert "CP_BOOTSTRAP_INPUTS: ${{ runner.temp }}/cp-ci-inputs" in ci
    tree = ast.parse(_text("scripts/warm_reviewed_private_artifacts.py"))
    functions = {
        node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)
    }
    restore = functions["bootstrap_restored_pair"]
    final = next(node.finalbody for node in restore.body if isinstance(node, ast.Try))
    calls = [
        node
        for node in ast.walk(ast.Module(body=final, type_ignores=[]))
        if isinstance(node, ast.Call)
    ]
    writes = {
        ast.unparse(node)
        for node in calls
        if isinstance(node.func, ast.Attribute) and node.func.attr == "write_bytes"
    }
    assert writes == {
        "manifest.write_bytes(original[0])",
        "lock.write_bytes(original[1])",
    }
    assert any(
        isinstance(node, ast.Compare)
        and ast.unparse(node)
        == "(manifest.read_bytes(), lock.read_bytes()) == original"
        for node in ast.walk(restore)
    )
    assert any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "bootstrap_restored_pair"
        for node in ast.walk(functions["shared_install"])
    )


def test_production_candidate_hold_precedes_both_trigger_paths_and_secrets() -> None:
    image = _commands(_text(".github/workflows/production-image.yml"))
    assert "  workflow_dispatch:" in image and "  workflow_run:" in image
    jobs = _jobs(image)
    assert set(jobs) == {"candidate"}
    candidate = jobs["candidate"]
    header = candidate.split("    steps:\n", 1)[0]
    assert "    environment: production" in header
    assert "github.event_name == 'workflow_dispatch'" in header
    assert "github.event.workflow_run.conclusion == 'success'" in header
    assert not re.search(r"\bsecrets\s*(?:\.|\[)", header)
    first, *later = _steps(candidate)
    assert first.startswith("name: Hold publication during the finite CI bootstrap\n")
    assert "if:" not in first and "continue-on-error:" not in first
    commands = first.split("        run: |\n", 1)[1]
    assert [line.strip() for line in commands.splitlines() if line.strip()] == [
        "echo '::error::Publication held: qualify normal producer inputs and "
        "obtain exact release approval before removing this hold.'",
        "exit 1",
    ]
    assert "uses:" not in first and "secrets" not in first
    # Failure propagation must keep later legacy caller steps unreachable.
    allowed_cleanup = {
        "Retain native artifact acceptance evidence",
        "Remove the disposable historical test image",
    }
    for step in later:
        if re.search(r"^        if:", step, re.MULTILINE):
            assert step.splitlines()[0].removeprefix("name: ") in allowed_cleanup
            assert "secrets" not in step and "checkout@" not in step
            assert "docker build" not in step and "docker push" not in step
    rest = "\n".join(later)
    assert "uses: actions/checkout@" in rest
    assert "FORGEJO_READ_TOKEN: ${{ secrets.FORGEJO_READ_TOKEN }}" in rest
    assert "docker buildx build" in rest
