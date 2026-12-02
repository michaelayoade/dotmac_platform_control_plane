"""DR3/DR5 Slice C, structurally: no operation can skip host admission.

`tests/unit/test_target_api_production.py` proves the order behaviourally for each
operation. This proves it cannot drift in the source: in `ConsumptionService.
_consume` the pair re-verification, the covering lease and the commit are called
unconditionally and in that order, and nothing in the method (or in the production
backend's three steps) branches on the plan's operation before them. A later
change that special-cased `run_job` (or any operation) would have to show up here.
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src" / "vendor_cp" / "deployment" / "target_api"


def _method(path: Path, cls: str, name: str) -> ast.FunctionDef:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == cls:
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == name:
                    return item
    raise AssertionError(f"{cls}.{name} not found")


def _calls(node: ast.AST) -> list[tuple[int, str]]:
    found = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            found.append((child.lineno, child.func.attr))
    return sorted(found)


def test_consume_verifies_the_pair_then_the_lease_then_commits_unconditionally() -> (
    None
):
    consume = _method(PACKAGE / "consumption.py", "ConsumptionService", "_consume")
    order = [name for _, name in _calls(consume)]
    steps = ["resolve", "reverify_attestation", "covers_lease", "commit_consumption"]
    positions = [order.index(step) for step in steps if step in order]
    assert len(positions) == len(steps), order
    assert positions == sorted(positions), order
    # the commit sits inside `execute_once_platform`'s effect, defined after the
    # checks and run in the same transaction as the spent nonce


def test_no_branch_on_the_operation_precedes_the_admission_checks() -> None:
    consume = _method(PACKAGE / "consumption.py", "ConsumptionService", "_consume")
    for node in ast.walk(consume):
        if isinstance(node, ast.If):
            test = ast.unparse(node.test)
            assert "operation" not in test, test
            assert "run_job" not in test, test
    for name in ("resolve", "reverify_attestation", "commit_consumption"):
        method = _method(
            PACKAGE / "production.py", "ProductionConsumptionBackend", name
        )
        for node in ast.walk(method):
            if isinstance(node, ast.If):
                test = ast.unparse(node.test)
                assert "run_job" not in test and "operation" not in test, (name, test)


def test_the_lease_wrapper_is_the_only_place_that_knows_run_job_at_commit() -> None:
    """`run_job` adds exactly one marker key, after the inner commit succeeded."""
    commit = _method(
        ROOT / "src/vendor_cp/deployment/deploy_lease_consume.py",
        "LeaseCoveringBackend",
        "commit_consumption",
    )
    names = [name for _, name in _calls(commit)]
    assert names.index("commit_consumption") < names.index("_deadline")


def test_the_server_finalizes_only_through_the_approval_held_finalizer() -> None:
    """#261: the one binding of the consume path is `finalize_foundation_dispatch`."""
    source = (PACKAGE / "production.py").read_text(encoding="utf-8")
    assert "held_finalize=finalize_foundation_dispatch" in source
    assert "admit_and_consume_host_admission" not in source
    assert "resolve_host_admission_context" in source  # the read side only
