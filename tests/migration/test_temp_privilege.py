"""Hardening tests: temporary-object privilege for new and restored databases.

`TEMPORARY` on a database is granted to `PUBLIC` by default, so a new database
and a database restored from older bytes both start with it. The deploy
migration enforces its absence for the online roles and reads it back; these
tests drive that against a real server, including the restored-copy case.

Requires the test Postgres cluster; skips when `TEST_DATABASE_URL` is unset.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import pytest
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.exc import DBAPIError

from vendor_cp.data_governance import DataGovernanceRefusal
from vendor_cp.deployment.transition_fence import (
    FenceProof,
    fence_writers,
    restore_writers,
)
from vendor_cp.temp_privilege import (
    OPTIONAL_TEMP_ROLES,
    TEMP_ROLES,
    enforce_temp_privilege,
)

ONLINE = (*TEMP_ROLES, *OPTIONAL_TEMP_ROLES)


@contextmanager
def _connect(url: str) -> Iterator[Connection]:
    engine = create_engine(url, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            yield conn
    finally:
        engine.dispose()


def _database(url: str) -> str:
    return url.rpartition("/")[2]


def _present(conn: Connection) -> list[str]:
    return [
        str(r[0])
        for r in conn.execute(
            text("SELECT rolname FROM pg_roles WHERE rolname = ANY(:n)"),
            {"n": list(ONLINE)},
        )
    ]


def _holds(conn: Connection, role: str) -> bool:
    return bool(
        conn.execute(
            text(
                "SELECT has_database_privilege(CAST(:r AS name), "
                "current_database(), 'TEMPORARY')"
            ),
            {"r": role},
        ).scalar_one()
    )


def _can_create_temp_table(superuser: Connection, role: str) -> bool:
    """Drive the actual denial rather than reading the catalogue alone."""
    superuser.execute(text(f"SET ROLE {role}"))
    try:
        superuser.execute(text("CREATE TEMP TABLE hardening_probe (x int)"))
        superuser.execute(text("DROP TABLE hardening_probe"))
        return True
    except DBAPIError:
        return False
    finally:
        superuser.execute(text("RESET ROLE"))


@pytest.fixture
def owned_by_migrator(scratch_db: str, postgres_url: str) -> str:
    """The deploy shape: the database is owned by the migrator."""
    with _connect(postgres_url) as conn:
        conn.execute(
            text(f'ALTER DATABASE "{_database(scratch_db)}" OWNER TO app_admin')
        )
    return scratch_db


def _enforce(url: str) -> object:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            with conn.begin():
                return enforce_temp_privilege(conn)
    finally:
        engine.dispose()


def test_a_new_database_starts_with_the_default_and_loses_it(
    owned_by_migrator: str, postgres_url: str, url_for: Callable[..., str]
) -> None:
    target = url_for(postgres_url, _database(owned_by_migrator))
    with _connect(target) as conn:
        # Positive control: the default really does let an online role create one.
        assert _can_create_temp_table(conn, "platform_api") is True
    _enforce(owned_by_migrator)
    with _connect(target) as conn:
        for role in _present(conn):
            assert _holds(conn, role) is False, role
            assert _can_create_temp_table(conn, role) is False, role


def test_a_restored_copy_with_the_default_is_brought_back(
    owned_by_migrator: str, postgres_url: str, url_for: Callable[..., str]
) -> None:
    """A dump taken before the withdrawal restores the grant; a deploy removes it
    again, including a grant made to a role by name."""
    target = url_for(postgres_url, _database(owned_by_migrator))
    _enforce(owned_by_migrator)
    with _connect(target) as conn:
        quoted = f'"{_database(owned_by_migrator)}"'
        conn.execute(text(f"GRANT TEMPORARY ON DATABASE {quoted} TO PUBLIC"))
        conn.execute(text(f"GRANT TEMPORARY ON DATABASE {quoted} TO app_user"))
        assert _holds(conn, "platform_api") is True
        assert _holds(conn, "app_user") is True
    _enforce(owned_by_migrator)
    with _connect(target) as conn:
        for role in _present(conn):
            assert _holds(conn, role) is False, role
        assert _can_create_temp_table(conn, "app_user") is False


def test_enforcement_is_idempotent(owned_by_migrator: str) -> None:
    assert _enforce(owned_by_migrator) == _enforce(owned_by_migrator)


def test_a_migrator_that_does_not_own_the_database_is_refused(
    scratch_db: str, postgres_url: str
) -> None:
    """Not the owner, so the revoke changes nothing and the read-back says so.
    Without the read-back this would pass silently."""
    with _connect(postgres_url) as conn:
        conn.execute(
            text(f'ALTER DATABASE "{_database(scratch_db)}" OWNER TO postgres')
        )
    with pytest.raises(DataGovernanceRefusal) as refused:
        _enforce(scratch_db)
    assert "TEMPORARY" in str(refused.value)


# ── the real deploy path ────────────────────────────────────────────────────
FENCE_ID = "temp-privilege-test"


def _deploy(
    owned: str, postgres_url: str, url_for: Callable[..., str]
) -> subprocess.CompletedProcess[str]:
    """`dotmac-platform admin migrate` in a subprocess with an explicit
    environment, as the fenced-migration test does."""
    name = _database(owned)
    binary = shutil.which("dotmac-platform")
    assert binary is not None, "the project's virtualenv must be active"
    return subprocess.run(  # noqa: S603 -- fixed console-script argv, no shell
        [binary, "admin", "migrate"],
        env={
            "PATH": os.environ.get("PATH", ""),
            "DATABASE_URL": url_for(postgres_url, name, user="app_user"),
            "PLATFORM_DATABASE_URL": url_for(postgres_url, name, user="platform_api"),
            "MIGRATION_DATABASE_URL": owned,
        },
        capture_output=True,
        text=True,
        timeout=120,
    )


def _fence(owned: str) -> FenceProof:
    with _connect(owned) as conn:
        return fence_writers(
            conn,
            database=_database(owned),
            fence_id=FENCE_ID,
            session_wait_seconds=3.0,
        )


def _restore(owned: str, proof: FenceProof) -> None:
    with _connect(owned) as conn:
        restore_writers(
            conn,
            proof,
            database=_database(owned),
            expected_fence_id=FENCE_ID,
            session_wait_seconds=3.0,
        )


def _online_can_connect(conn: Connection) -> bool:
    return all(
        bool(
            conn.execute(
                text(
                    "SELECT has_database_privilege(CAST(:r AS name), "
                    "current_database(), 'CONNECT')"
                ),
                {"r": role},
            ).scalar_one()
        )
        for role in TEMP_ROLES
    )


def test_the_deploy_migration_withdraws_the_privilege_and_reads_it_back(
    owned_by_migrator: str, postgres_url: str, url_for: Callable[..., str]
) -> None:
    result = _deploy(owned_by_migrator, postgres_url, url_for)
    assert result.returncode == 0, result.stderr
    target = url_for(postgres_url, _database(owned_by_migrator))
    with _connect(target) as conn:
        for role in _present(conn):
            assert _holds(conn, role) is False, role


def test_a_fenced_deploy_with_the_privilege_present_refuses_and_the_fence_restores(
    owned_by_migrator: str, postgres_url: str, url_for: Callable[..., str]
) -> None:
    """The fence records the privilege list and the restore accepts only that
    list, so the deploy must refuse rather than change it."""
    proof = _fence(owned_by_migrator)
    result = _deploy(owned_by_migrator, postgres_url, url_for)
    assert result.returncode != 0
    assert "TEMPORARY" in result.stderr + result.stdout
    _restore(owned_by_migrator, proof)
    with _connect(owned_by_migrator) as conn:
        assert _online_can_connect(conn)


def test_a_fenced_deploy_with_the_privilege_withdrawn_passes_and_the_fence_restores(
    owned_by_migrator: str, postgres_url: str, url_for: Callable[..., str]
) -> None:
    with _connect(postgres_url) as conn:
        conn.execute(
            text(
                f'REVOKE TEMPORARY ON DATABASE "{_database(owned_by_migrator)}" '
                "FROM PUBLIC"
            )
        )
    proof = _fence(owned_by_migrator)
    result = _deploy(owned_by_migrator, postgres_url, url_for)
    assert result.returncode == 0, result.stderr
    _restore(owned_by_migrator, proof)
    with _connect(owned_by_migrator) as conn:
        assert _online_can_connect(conn)
