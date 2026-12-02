"""The skew limit and the skew check, free of any database dependency.

Moved out of `database_clock` unchanged so that the target-side bindings, which
hold no database path, can bound their clock against CP-signed time with the
same code that bounds it against database time. `database_clock` re-exports every
name, so existing callers and tests are unaffected.

See `database_clock` for the reasoning behind the limit (5 s default, 60 s
ceiling, never clamped) and for the `|skew| + round_trip/2` rule.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Final

from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)

__all__ = [
    "DEFAULT_SKEW_LIMIT",
    "MAX_SKEW_LIMIT",
    "SKEW_LIMIT_ENV",
    "measure_clock_skew",
    "parse_skew_limit",
    "require_clock_skew_within",
]

SKEW_LIMIT_ENV: Final = "DISPATCH_CLOCK_SKEW_LIMIT_SECONDS"
DEFAULT_SKEW_LIMIT: Final = timedelta(seconds=5)
MAX_SKEW_LIMIT: Final = timedelta(seconds=60)


def _refuse(message: str, code: TargetRefusal) -> FoundationBindingsUnavailable:
    return FoundationBindingsUnavailable(message, code=code)


def parse_skew_limit(raw: str | None) -> timedelta:
    """The configured skew limit; the default when unset; refuse the rest."""
    if raw is None or not raw.strip():
        return DEFAULT_SKEW_LIMIT
    try:
        seconds = float(raw.strip())
    except ValueError:
        seconds = float("nan")
    limit = (
        timedelta(seconds=seconds)
        if math.isfinite(seconds) and abs(seconds) < 1e6
        else None
    )
    if limit is None or limit <= timedelta(0) or limit > MAX_SKEW_LIMIT:
        raise _refuse(
            f"{SKEW_LIMIT_ENV} must be a positive number of seconds no greater "
            f"than {int(MAX_SKEW_LIMIT.total_seconds())}",
            TargetRefusal.CLOCK_SKEW_LIMIT_INVALID,
        )
    return limit


def measure_clock_skew(
    clock: Callable[[], datetime],
    *,
    local_now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> tuple[timedelta, timedelta]:
    """`(skew, round_trip)`: local midpoint minus database time, and the bracket."""
    before = local_now()
    database = clock()
    after = local_now()
    round_trip = after - before
    return (before + round_trip / 2) - database, round_trip


def require_clock_skew_within(
    clock: Callable[[], datetime],
    *,
    limit: timedelta = DEFAULT_SKEW_LIMIT,
    local_now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> timedelta:
    """Return the measured skew, or refuse when it can exceed `limit`."""
    if limit <= timedelta(0) or limit > MAX_SKEW_LIMIT:
        raise _refuse(
            "the skew limit is outside its bounds",
            TargetRefusal.CLOCK_SKEW_LIMIT_INVALID,
        )
    skew, round_trip = measure_clock_skew(clock, local_now=local_now)
    if round_trip < timedelta(0) or abs(skew) + round_trip / 2 > limit:
        raise _refuse(
            "this host's clock disagrees with CP database time by more than "
            "the permitted limit",
            TargetRefusal.CLOCK_SKEW_EXCEEDED,
        )
    return skew
