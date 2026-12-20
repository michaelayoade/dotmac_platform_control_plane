# ruff: noqa: S608 -- every interpolated name is a module constant or a quoted catalogue name
"""Hardening tests: the approvals function-setting revision on real PostgreSQL.

Every state here is derived from this repository's own migration lineage. The
"before" state is the lineage one revision down (the revision's own downgrade,
used on a disposable scratch database only), and the "after" state is the
composed upgrade. Nothing names a live revision or a live database.

Proofs, in the order they are numbered in the adoption plan:

1. A database at the previous revision, holding rows, is dumped, restored and
   upgraded: only the one revision runs and every row is unchanged.
2. Every function in the module schema is read back (owner, ACL, definer flag,
   language, exact stored setting) before and after; only the setting differs,
   and only to the pinned value.
3. A session temporary table named like a type the withdrawal function
   declares changes how the previous form resolves it, and does not change how
   the pinned form resolves it.
4. Refusals: an extra function, or a function with the wrong owner, makes the
   upgrade refuse and leaves rows, settings and the version row unchanged.
5. Temporary-object privilege on a restored copy is withdrawn by the deploy
   enforcement (see `test_temp_privilege.py` for the privilege itself).
6. The previous caller's SQL (read the rows, call the write path with the
   unchanged signature) still works against the upgraded database. This does
   not start a previous image; that is not covered here.

Scope note for proof 1: the starting state is this repository's lineage one
revision down, produced by that revision's own downgrade on a scratch database.
It is not a database built by the previous module code.

Requires the test Postgres cluster and the PostgreSQL 16 client tools.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import pytest
from alembic import command
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from vendor_cp.migrations import make_alembic_config

PREVIOUS = "ap_0003_withdrawals"
REVISION = "ap_0004_definer_pg_temp"
SCHEMA = "mod_approvals"
PINNED = ["search_path=pg_catalog, pg_temp"]
PREVIOUS_DEFINER = ["search_path=pg_catalog"]
WRITE_PATH = "record_platform_withdrawal"

_FUNCTIONS = text(
    "SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', "
    "pg_get_userbyid(p.proowner), p.proacl::text, p.prosecdef, l.lanname, "
    "p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
    "JOIN pg_language l ON l.oid = p.prolang WHERE n.nspname = :s ORDER BY 1"
)


@contextmanager
def _connect(url: str) -> Iterator[Connection]:
    engine = create_engine(url, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            yield conn
    finally:
        engine.dispose()


def _upgrade(url: str, target: str = "heads") -> None:
    command.upgrade(make_alembic_config(url), target)


def _downgrade_one(url: str) -> None:
    command.downgrade(make_alembic_config(url), f"{REVISION}-1")


def _functions(url: str) -> dict[str, tuple[object, ...]]:
    with _connect(url) as conn:
        return {
            str(r[0]): tuple(r[1:]) for r in conn.execute(_FUNCTIONS, {"s": SCHEMA})
        }


def _without_config(
    rows: dict[str, tuple[object, ...]],
) -> dict[str, tuple[object, ...]]:
    return {name: row[:-1] for name, row in rows.items()}


def _version_rows(url: str) -> set[str]:
    with _connect(url) as conn:
        return {
            str(r[0])
            for r in conn.execute(text("SELECT version_num FROM alembic_version"))
        }


def _tables(url: str) -> list[str]:
    with _connect(url) as conn:
        return [
            str(r[0])
            for r in conn.execute(
                text(
                    "SELECT format('%I.%I', schemaname, tablename) FROM pg_tables "
                    "WHERE schemaname = :s ORDER BY 1"
                ),
                {"s": SCHEMA},
            )
        ]


def _fingerprint(url: str) -> dict[str, tuple[int, str]]:
    """Row count and a digest of every row of every table in the module schema."""
    out: dict[str, tuple[int, str]] = {}
    with _connect(url) as conn:
        for table in _tables(url):
            row = conn.execute(
                text(
                    f"SELECT count(*), COALESCE(md5(string_agg(t::text, '|' "
                    f"ORDER BY t::text)), '') FROM {table} AS t"
                )
            ).one()
            out[table] = (int(row[0]), str(row[1]))
    return out


def _seed(url: str) -> dict[str, uuid.UUID]:
    """Rows in the platform-plane tables, inserted as the migrator."""
    ids = {name: uuid.uuid4() for name in ("policy", "request", "approved", "decision")}
    digest = "sha256:" + "0" * 64
    with _connect(url) as conn:
        conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.platform_approval_policies "
                "(id, policy_code, version, levels, document_digest) "
                "VALUES (:id, 'hardening.policy', 1, '[]', :d)"
            ),
            {"id": ids["policy"], "d": digest},
        )
        for key, state in (("request", "open"), ("approved", "approved")):
            conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.platform_approval_requests "
                    "(id, policy_code, policy_version, subject_type, subject_id, "
                    "content_digest, requested_by, state, current_level, "
                    "idempotency_key, completed_at) VALUES (:id, 'hardening.policy', "
                    "1, 'hardening', :sid, :d, :who, :state, 0, :idem, "
                    + ("now()" if state == "approved" else "NULL")
                    + ")"
                ),
                {
                    "id": ids[key],
                    "sid": str(ids[key]),
                    "d": digest,
                    "who": uuid.uuid4(),
                    "state": state,
                    "idem": f"hardening-{ids[key]}",
                },
            )
        conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.platform_approval_decisions "
                "(id, request_id, level, actor_id, action, decided_at) "
                "VALUES (:id, :r, 0, :a, 'approve', now())"
            ),
            {"id": ids["decision"], "r": ids["request"], "a": uuid.uuid4()},
        )
    return ids


def _tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        if os.getenv("REQUIRE_POSTGRES_TESTS") == "1":
            pytest.fail(f"{name} is required under REQUIRE_POSTGRES_TESTS=1")
        pytest.skip(f"{name} is not installed")
    return found


@pytest.fixture
def previous_state(scratch_db: str) -> tuple[str, dict[str, uuid.UUID]]:
    """Composed upgrade, rows seeded, then one revision down: the lineage's own
    description of the state before the revision."""
    _upgrade(scratch_db)
    ids = _seed(scratch_db)
    _downgrade_one(scratch_db)
    assert PREVIOUS in _version_rows(scratch_db)
    assert REVISION not in _version_rows(scratch_db)
    return scratch_db, ids


# 2 ─ before and after, function by function ─────────────────────────────────
def test_only_the_setting_changes_and_only_to_the_pinned_value(
    previous_state: tuple[str, dict[str, uuid.UUID]],
) -> None:
    url, _ = previous_state
    before = _functions(url)
    assert before, "the module schema must hold functions"
    # The previous form: the one write path pinned to the catalogue only, every
    # trigger function carrying no setting at all.
    for name, row in before.items():
        expected = PREVIOUS_DEFINER if row[2] else None
        assert (list(row[-1]) if row[-1] else None) == expected, name
    _upgrade(url)
    after = _functions(url)
    assert set(after) == set(before)
    assert _without_config(after) == _without_config(before)
    for name, row in after.items():
        assert list(row[-1]) == PINNED, name
    assert REVISION in _version_rows(url)


# 1 ─ dump, restore, upgrade ──────────────────────────────────────────────────
def test_a_restored_copy_upgrades_with_only_this_revision_and_rows_unchanged(
    previous_state: tuple[str, dict[str, uuid.UUID]],
    postgres_url: str,
    url_for: Callable[..., str],
    tmp_path,
) -> None:
    source, _ = previous_state
    rows_before = _fingerprint(source)
    assert any(count for count, _ in rows_before.values()), "seed must not be vacuous"
    versions_before = _version_rows(source)
    parsed = make_url(postgres_url)
    env = {
        **os.environ,
        "PGHOST": str(parsed.host),
        "PGPORT": str(parsed.port),
        "PGUSER": str(parsed.username),
        "PGPASSWORD": str(parsed.password or ""),
    }
    dump = tmp_path / "copy.dump"
    source_name = source.rpartition("/")[2]
    subprocess.run(  # noqa: S603 -- fixed argv, test-owned names
        [_tool("pg_dump"), "--format=custom", f"--file={dump}", source_name],
        check=True,
        env=env,
    )
    target = f"vcp_restored_{uuid.uuid4().hex[:12]}"
    with _connect(postgres_url) as conn:
        conn.execute(text(f'CREATE DATABASE "{target}" OWNER app_admin'))
    try:
        subprocess.run(  # noqa: S603 -- fixed argv, test-owned names
            [
                _tool("pg_restore"),
                "--exit-on-error",
                "--clean",
                "--if-exists",
                "--no-owner",
                "--role=app_admin",
                f"--dbname={target}",
                str(dump),
            ],
            check=True,
            env=env,
        )
        restored = url_for(postgres_url, target, user="app_admin")
        assert _version_rows(restored) == versions_before
        assert _fingerprint(restored) == rows_before
        _upgrade(restored)
        assert _version_rows(restored) == (versions_before - {PREVIOUS}) | {REVISION}
        assert _fingerprint(restored) == rows_before
    finally:
        with _connect(postgres_url) as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{target}" WITH (FORCE)'))


# 3 ─ a session temporary table named like a declared type ────────────────
def _withdraw(url: str, request_id: uuid.UUID, postgres_url: str) -> str | None:
    """Call the write path as the online role, with a temporary table named like
    a type the function declares. Returns the error text, or None on success."""
    name = url.rpartition("/")[2]
    target = postgres_url.rpartition("/")[0] + "/" + name
    engine = create_engine(target, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            conn.execute(text("SET ROLE platform_api"))
            conn.execute(text("CREATE TEMP TABLE timestamptz (x int)"))
            try:
                conn.execute(
                    text(
                        f"SELECT {SCHEMA}.{WRITE_PATH}(CAST(:r AS uuid), "
                        "CAST(:w AS uuid), CAST(:a AS uuid), 'authority', "
                        "'reason', 'external')"
                    ),
                    {"r": request_id, "w": uuid.uuid4(), "a": uuid.uuid4()},
                )
                return None
            except DBAPIError as error:
                return str(error)
    finally:
        engine.dispose()


def test_a_session_temporary_object_does_not_change_name_resolution_once_pinned(
    previous_state: tuple[str, dict[str, uuid.UUID]], postgres_url: str
) -> None:
    url, ids = previous_state
    before = _withdraw(url, ids["approved"], postgres_url)
    assert before is not None, "the probe must detect a change on the previous form"
    _upgrade(url)
    assert _withdraw(url, ids["approved"], postgres_url) is None


# 4 ─ refusals ───────────────────────────────────────────────────────────────
def _assert_unchanged_after_refusal(url: str, reason: str) -> None:
    rows = _fingerprint(url)
    functions = _functions(url)
    versions = _version_rows(url)
    with pytest.raises(Exception, match=reason):
        _upgrade(url)
    assert _fingerprint(url) == rows
    assert _functions(url) == functions
    assert _version_rows(url) == versions
    assert REVISION not in versions


def test_an_unexpected_function_makes_the_upgrade_refuse_and_change_nothing(
    previous_state: tuple[str, dict[str, uuid.UUID]],
) -> None:
    url, _ = previous_state
    with _connect(url) as conn:
        conn.execute(
            text(
                f"CREATE FUNCTION {SCHEMA}.unexpected_extra() RETURNS int "
                "LANGUAGE sql AS 'SELECT 1'"
            )
        )
    _assert_unchanged_after_refusal(url, "unexpected functions")


def test_a_function_with_the_wrong_owner_makes_the_upgrade_refuse(
    previous_state: tuple[str, dict[str, uuid.UUID]], postgres_url: str
) -> None:
    url, _ = previous_state
    # The owner change is made as the superuser; the upgrade still runs as the
    # migrator, which is the role that must refuse.
    superuser_target = postgres_url.rpartition("/")[0] + "/" + url.rpartition("/")[2]
    with _connect(superuser_target) as conn:
        conn.execute(
            text(
                f"ALTER FUNCTION {SCHEMA}.{WRITE_PATH}(uuid, uuid, uuid, text, text, "
                "text) OWNER TO platform_api"
            )
        )
    _assert_unchanged_after_refusal(url, "does not own")


# 6 ─ the previous caller's SQL on the upgraded database ──────────────────────
def test_the_previous_callers_sql_still_works_after_the_upgrade(
    previous_state: tuple[str, dict[str, uuid.UUID]], postgres_url: str
) -> None:
    url, ids = previous_state
    _upgrade(url)
    name = url.rpartition("/")[2]
    target = postgres_url.rpartition("/")[0] + "/" + name
    engine = create_engine(target, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            conn.execute(text("SET ROLE platform_api"))
            count = conn.execute(
                text(f"SELECT count(*) FROM {SCHEMA}.platform_approval_requests")
            ).scalar_one()
            assert count == 2
            conn.execute(
                text(
                    f"SELECT {SCHEMA}.{WRITE_PATH}(CAST(:r AS uuid), CAST(:w AS uuid), "
                    "CAST(:a AS uuid), 'authority', 'reason', 'external')"
                ),
                {"r": ids["approved"], "w": uuid.uuid4(), "a": uuid.uuid4()},
            )
            state = conn.execute(
                text(
                    f"SELECT state FROM {SCHEMA}.platform_approval_requests "
                    "WHERE id = :r"
                ),
                {"r": ids["approved"]},
            ).scalar_one()
            assert state == "withdrawn"
    finally:
        engine.dispose()
