"""Temporary-object privilege: withheld from every online role, every deploy.

PostgreSQL grants `TEMPORARY` on a new database to `PUBLIC`. A database created
fresh gets that default, and so does one restored from a dump taken before it
was withdrawn. The state is therefore checked and read back wherever a
database can arrive.

This module owns two things:

* :func:`enforce_temp_privilege` reads first and changes nothing when
  `TEMPORARY` is already withdrawn. Otherwise it revokes `TEMPORARY` on the
  current database
  from `PUBLIC` and from each online role by name, then reads back whether each
  role still holds it (through any path, inherited or granted) and refuses if
  one does. It receives a connection inside the caller's transaction and
  neither opens nor commits one, so a refusal rolls the whole composed upgrade
  back. `alembic/env.py` calls it on the deploy path only, beside
  `enforce_retention`.
* :data:`TEMP_ROLES`, the roles it speaks for.

It is idempotent: a second run revokes what is already revoked and reads back
the same answer.

The migrator owns the database, which is what makes the revoke legal. The
migrator is not an online role and keeps its own implicit rights.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from sqlalchemy import text

from vendor_cp.data_governance import ONLINE_ROLES, DataGovernanceRefusal

__all__ = [
    "OPTIONAL_TEMP_ROLES",
    "TEMP_ROLES",
    "TempOutcome",
    "enforce_temp_privilege",
]

#: Roles that must exist; a missing one would make "does not hold" true for the
#: wrong reason, so its absence is a refusal.
TEMP_ROLES: Final[tuple[str, ...]] = ONLINE_ROLES

#: Relay login roles. They are covered when the cluster has them.
OPTIONAL_TEMP_ROLES: Final[tuple[str, ...]] = (
    "outbox_dispatcher",
    "platform_outbox_dispatcher",
)

_ROLES_PRESENT_SQL: Final = "SELECT rolname FROM pg_catalog.pg_roles ORDER BY rolname"
_DATABASE_SQL: Final = "SELECT pg_catalog.quote_ident(pg_catalog.current_database())"
_HOLDS_SQL: Final = (
    "SELECT pg_catalog.has_database_privilege("
    "CAST(:role AS name), pg_catalog.current_database(), 'TEMPORARY')"
)
_CONNECTS_SQL: Final = (
    "SELECT pg_catalog.has_database_privilege("
    "CAST(:role AS name), pg_catalog.current_database(), 'CONNECT')"
)
_PUBLIC_HOLDS_SQL: Final = (
    "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_database AS d, "
    "LATERAL pg_catalog.aclexplode(COALESCE(d.datacl, "
    "pg_catalog.acldefault('d', d.datdba))) AS a "
    "WHERE d.datname = pg_catalog.current_database() AND a.grantee = 0 "
    "AND a.privilege_type = 'TEMPORARY')"
)
_REVOKE_SQL: Final = "REVOKE TEMPORARY ON DATABASE {database} FROM PUBLIC, {roles}"


class _Result(Protocol):
    def __iter__(self) -> object: ...


class _Connection(Protocol):
    def execute(
        self, statement: object, parameters: Mapping[str, object] | None = None
    ) -> _Result: ...


@dataclass(frozen=True)
class TempOutcome:
    """What the read-back saw after the revoke."""

    roles_examined: tuple[str, ...]
    public_holds: bool


def _first(result: _Result) -> object:
    rows: Sequence[Sequence[object]] = [tuple(row) for row in result]  # type: ignore[attr-defined]
    return rows[0][0]


def _still_held(
    connection: _Connection, roles: tuple[str, ...]
) -> tuple[list[str], bool]:
    held = [
        role
        for role in roles
        if _first(connection.execute(text(_HOLDS_SQL), {"role": role})) is not False
    ]
    return held, bool(_first(connection.execute(text(_PUBLIC_HOLDS_SQL))))


def enforce_temp_privilege(connection: _Connection) -> TempOutcome:
    """Withdraw `TEMPORARY` from `PUBLIC` and the online roles, then prove it."""
    present = {
        str(row[0])
        for row in (tuple(r) for r in connection.execute(text(_ROLES_PRESENT_SQL)))  # type: ignore[attr-defined]
    }
    absent = [role for role in TEMP_ROLES if role not in present]
    if absent:
        raise DataGovernanceRefusal(
            f"temporary-object privilege: the online role(s) {absent} do not "
            "exist in this cluster, so reading their privilege back would "
            "answer 'does not hold' for the wrong reason"
        )
    roles = tuple(
        role for role in (*TEMP_ROLES, *OPTIONAL_TEMP_ROLES) if role in present
    )
    held, public_holds = _still_held(connection, roles)
    if not held and not public_holds:
        return TempOutcome(roles_examined=roles, public_holds=False)
    if not any(
        _first(connection.execute(text(_CONNECTS_SQL), {"role": role}))
        for role in TEMP_ROLES
    ):
        raise DataGovernanceRefusal(
            "temporary-object privilege: TEMPORARY is still granted while the "
            "writers are fenced. The fence must restore the privilege list it "
            "recorded, so it may not change here; withdraw TEMPORARY before "
            "taking the fence. Nothing was committed"
        )
    database = str(_first(connection.execute(text(_DATABASE_SQL))))
    connection.execute(
        text(_REVOKE_SQL.format(database=database, roles=", ".join(roles)))
    )
    held, public_holds = _still_held(connection, roles)
    if held or public_holds:
        raise DataGovernanceRefusal(
            "temporary-object privilege: after the revoke "
            f"{'PUBLIC and ' if public_holds else ''}{held or 'no named role'} "
            "still hold TEMPORARY on this database. The migrator must own the "
            "database for the revoke to take effect; nothing was committed"
        )
    return TempOutcome(roles_examined=roles, public_holds=False)
