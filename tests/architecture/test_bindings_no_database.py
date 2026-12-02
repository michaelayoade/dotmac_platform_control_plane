"""No database is reachable from the target-side bindings (P-CP1 AB12-T, AB-7).

The bindings run on the host being deployed. Since AB12-T they reach the CP over
one channel, the signed target API, and hold no DSN, no engine and no driver.
This is the ratchet for that: it measures the static import closure of the
declared entry point with the same implementation the wheel job records
(`scripts/bindings_wheel.py`), so a module that starts importing SQLAlchemy, a
driver, the Kernel or a web framework anywhere in the closure fails here, in
review, rather than on a target.

The closure is held to an exact allow-list. Growing it is a deliberate act: a
new module reachable from `bindings()` must be named here, with the reason.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

REPO = Path(__file__).resolve().parent.parent.parent
SRC = REPO / "src"


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "bindings_wheel", REPO / "scripts" / "bindings_wheel.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool = _tool()
SOURCES = tool.sources_from_tree(SRC)
CLOSURE = tool.import_closure(SOURCES)

#: Every `vendor_cp` module reachable from `bindings()`, and why.
EXPECTED_CLOSURE = {
    "vendor_cp",  # the package root (an `__init__` runs on any import)
    "vendor_cp.deployment",  # ditto
    "vendor_cp.deployment.clock_skew",  # the skew bound, free of any database
    "vendor_cp.deployment.control_security",  # the pinned identities
    "vendor_cp.deployment.deploy_unit_effects",  # 5a: params.env / legacy checks
    "vendor_cp.deployment.foundation_bindings",  # the entry point
    "vendor_cp.deployment.release_evidence_policy",  # the evidence trust policy
    "vendor_cp.deployment.signers",  # the evidence purpose constant
    "vendor_cp.deployment.target_api",  # the package root of the client
    "vendor_cp.deployment.target_api.client",  # the one channel
    "vendor_cp.deployment.target_effects",  # Foundation's exposure effects
    "vendor_cp.deployment.target_providers",  # the providers (composed on first use)
    "vendor_cp.deployment.target_refusals",  # the typed refusals
    "vendor_cp.deployment.verification_identities",  # the pinned public identities
}

#: Modules the Gate 2 database path lived in. None may come back into the closure.
RETIRED_FROM_THE_TARGET = {
    "vendor_cp.deployment.consumption_scope",
    "vendor_cp.deployment.consumption_watchdog",
    "vendor_cp.deployment.consumption_role_check",
    "vendor_cp.deployment.consumption_role_spec",
    "vendor_cp.deployment.database_clock",
    "vendor_cp.deployment.host_admission_adapter",
    "vendor_cp.deployment.foundation_execution_approval",
    "vendor_cp.deployment.materials_producer",
    "vendor_cp.deployment.lane3_e10",
    "vendor_cp.deployment.lease_role_check",
}


def test_the_closure_is_measured_over_something() -> None:
    """SENSITIVITY: an empty tree would make every assertion below pass."""
    assert "vendor_cp.deployment.foundation_bindings" in SOURCES
    assert len(CLOSURE["internal"]) >= 10


def test_no_database_driver_orm_kernel_or_web_framework_is_in_the_closure() -> None:
    assert tool.forbidden_reached(CLOSURE) == {}, tool.forbidden_reached(CLOSURE)


def test_the_closure_is_exactly_the_reviewed_set() -> None:
    assert set(CLOSURE["internal"]) == EXPECTED_CLOSURE, {
        "unreviewed": sorted(set(CLOSURE["internal"]) - EXPECTED_CLOSURE),
        "gone": sorted(EXPECTED_CLOSURE - set(CLOSURE["internal"])),
    }


def test_the_gate2_database_modules_are_not_reachable() -> None:
    assert not set(CLOSURE["internal"]) & RETIRED_FROM_THE_TARGET


def test_the_only_external_dependencies_are_the_three_allowed() -> None:
    assert set(CLOSURE["external"]) == {
        "cryptography",
        "dotmac_deployment_control",  # with the client; loads SQLAlchemy/Kernel/FastAPI
        "dotmac_deployment_foundation",  # imported on use: F2, effects
    }, CLOSURE["external"]


def test_the_sensitivity_of_the_closure_measure() -> None:
    """The measure must see a function-body import and a transitive one."""
    sources = {
        "vendor_cp": "",
        "vendor_cp.deployment": "",
        "vendor_cp.deployment.foundation_bindings": (
            "from vendor_cp.deployment import a\n"
        ),
        "vendor_cp.deployment.a": "def f():\n    import sqlalchemy\n",
    }
    found = tool.forbidden_reached(tool.import_closure(sources))
    assert found == {"sqlalchemy": ["vendor_cp.deployment.a"]}


def _string_constants(source: str) -> list[str]:
    return [
        node.value
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


def test_no_module_in_the_closure_reads_a_dsn_setting_except_to_refuse_it() -> None:
    """The client's tripwire list is the one place a database setting is NAMED."""
    offenders = []
    for module in CLOSURE["internal"]:
        if module == "vendor_cp.deployment.target_api.client":
            continue
        for text in _string_constants(SOURCES[module]):
            if "DATABASE_URL" in text and "\n" not in text and len(text) < 80:
                offenders.append((module, text))
    assert not offenders, offenders


_PROBE = """
import json, sys, types
sys.path.insert(0, {src!r})
from vendor_cp.deployment import foundation_bindings as fb
fb.release_evidence_trust = lambda env, owner_uid=0: ("policy", "verifier")
fb.load_control_identities = lambda env, owner_uid=0: "ids"
package = types.ModuleType("dotmac_deployment_foundation")
sub = types.ModuleType("dotmac_deployment_foundation.execution_bindings")
class ExecutionBindings:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
sub.ExecutionBindings = ExecutionBindings
sys.modules["dotmac_deployment_foundation"] = package
sys.modules["dotmac_deployment_foundation.execution_bindings"] = sub
result = fb.bindings(environ={env!r})
assert sorted(result.kwargs) == [
    "authorization_v3_provider", "build_effects", "build_exposure_effects",
    "deployment_admission_provider", "evidence_policy", "evidence_verifier",
    "provider",
]
roots = sorted(
    {{m.split(".")[0] for m in sys.modules
     if m.split(".")[0] not in sys.stdlib_module_names and not m.startswith("_")}}
)
print(json.dumps({{"roots": roots, "modules": sorted(sys.modules)}}))
"""


#: The third-party roots a clean `bindings()` may load, exactly. Importing Control
#: (the contract module, with the client) loads SQLAlchemy, the Kernel and FastAPI
#: as LIBRARIES; that is the accepted widening of W-WP10a-7 ("no database driver,
#: DSN, engine or connection on the target"). A root not listed here is a new
#: dependency of the target and needs a review, not just an update of this set.
ALLOWED_LOADED_ROOTS = {
    "annotated_types",
    "anyio",
    "argon2",
    "cryptography",
    "cython_runtime",
    "dotenv",
    "dotmac_deployment_control",
    "dotmac_deployment_foundation",  # the stub the probe installs
    "dotmac_kernel",
    "email_validator",
    "fastapi",
    "greenlet",
    "idna",
    "jinja2",
    "markupsafe",
    "pydantic",
    "pydantic_core",
    "pydantic_settings",
    "python_multipart",
    "sniffio",
    "sqlalchemy",
    "starlette",
    "typing_extensions",
    "typing_inspection",
    "vendor_cp",
}
#: Never loaded by `bindings()`, whatever else is: drivers, migrations, the
#: server, and the Kernel's engine and session modules.
FORBIDDEN_ROOTS = {
    "psycopg",
    "psycopg2",
    "psycopg_pool",
    "psycopg_binary",
    "asyncpg",
    "alembic",
    "uvicorn",
    "pg8000",
    "aiosqlite",
}
FORBIDDEN_MODULES = {
    "dotmac_kernel.db",
    "dotmac_kernel.session_runtime",
    "vendor_cp.deployment.database_clock",
    "vendor_cp.deployment.consumption_scope",
    "vendor_cp.deployment.consumption_watchdog",
    "vendor_cp.deployment.host_admission_adapter",
    "vendor_cp.deployment.foundation_execution_approval",
}


def test_bindings_loads_exactly_the_reviewed_modules_and_no_database_driver() -> None:
    env = {
        "HOST_ADMISSION_MATERIALS": "/nonexistent/a.json",
        "EXECUTION_CONTEXT_MATERIALS": "/nonexistent/b.json",
        "AUTHORIZATION_VERIFICATION_IDENTITY": "/nonexistent/c.json",
        "DISPATCH_VERIFICATION_IDENTITY": "/nonexistent/d.json",
        "RELEASE_EVIDENCE_VERIFICATION_IDENTITY": "/nonexistent/e.json",
        "RELEASE_EVIDENCE_REPOSITORY": "example-org/example-repo",
    }
    done = subprocess.run(  # noqa: S603 - the interpreter running this test
        [sys.executable, "-I", "-c", _PROBE.format(src=str(SRC), env=env)],
        capture_output=True,
        text=True,
        check=False,
        # no DATABASE_URL, no PG*: a target's environment
        env={"PATH": "/usr/bin:/bin"},
    )
    assert done.returncode == 0, done.stderr[-2000:]
    loaded = json.loads(done.stdout.strip().splitlines()[-1])
    roots, modules = set(loaded["roots"]), set(loaded["modules"])
    assert not roots & FORBIDDEN_ROOTS, sorted(roots & FORBIDDEN_ROOTS)
    assert not modules & FORBIDDEN_MODULES, sorted(modules & FORBIDDEN_MODULES)
    assert roots <= ALLOWED_LOADED_ROOTS, sorted(roots - ALLOWED_LOADED_ROOTS)
    # SENSITIVITY: Control really is loaded, so the allow-list is measuring the
    # widening it describes rather than an empty import.
    assert {"dotmac_deployment_control", "sqlalchemy", "dotmac_kernel"} <= roots
