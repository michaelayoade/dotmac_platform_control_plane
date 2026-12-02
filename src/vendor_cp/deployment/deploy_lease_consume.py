"""Covers-in-consume (WP5c, DESIGN-rev3 2.6.1 step 3 / 2.6.2).

5b's atomic consume asks its `ConsumptionBackend.covers_lease` port whether a live
lease held by THIS dispatch run covers the consumption, on store time, in the same
transaction as the spent nonce and the effect. `LeaseCoveringBackend` fills that one
port with `cp_deploy_lease.deploy_covers` and delegates the other three (resolve,
attestation re-verification, the approval-guarded finalizer) to the backend it
wraps, so consumption is impossible without a covering lease and the wrapped
backend never needs to know a lease exists.

The call runs on the DEDICATED lease role's own transaction (`stores`), not the
request's: `platform_api` holds nothing in the lease schema. A refusal
(`lease-expired`: released or past its store-time expiry, `lease-foreign-run`,
`lease-role-unbound`: no such lease, `lease-superseded`: the host pointer moved)
answers `False`, which consume turns into `no_covering_lease`; the request's own
transaction is untouched, so the nonce still commits. A store fault (unreachable,
error) is raised: the request rolls back and the caller retries. A lease id that
is not a UUID is not a covering lease.

The run is `deploy_lease.dispatch_run(target_ref, dispatch_id)`, built from the
dispatch's own target, never from the request.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from datetime import datetime
from typing import Any, Final

from sqlalchemy.orm import Session

from vendor_cp.deployment.deploy_lease import (
    RUN_JOB_OPERATION,
    DeployLeaseRefused,
    dispatch_run,
)
from vendor_cp.deployment.target_api.consumption import (
    ConsumptionBackend,
    ConsumptionRefused,
    Resolution,
)

__all__ = ["COVERING_REFUSALS", "LeaseCoveringBackend"]

#: The store refusals that mean "no lease covers this run" (everything else a
#: `covers` can say is a store fault and is raised).
COVERING_REFUSALS: Final = frozenset(
    {
        "lease-expired",
        "lease-foreign-run",
        "lease-role-unbound",
        "lease-superseded",
    }
)
_UUID: Final = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)


class LeaseCoveringBackend:
    def __init__(
        self,
        inner: ConsumptionBackend,
        *,
        stores: Callable[[Any], AbstractContextManager[Any]],
    ) -> None:
        self._inner = inner
        self._stores = stores

    def resolve(
        self, db: Session, *, request: Mapping[str, object], store_now: datetime
    ) -> Resolution:
        return self._inner.resolve(db, request=request, store_now=store_now)

    def reverify_attestation(
        self, db: Session, *, resolution: Resolution, request: Mapping[str, object]
    ) -> None:
        self._inner.reverify_attestation(db, resolution=resolution, request=request)

    def covers_lease(
        self,
        db: Session,
        *,
        target_ref: str,
        dispatch_id: str,
        lease_id: str,
        store_now: datetime,
    ) -> bool:
        if _UUID.fullmatch(lease_id) is None:
            return False
        try:
            with self._stores(db) as store:
                store.covers(
                    lease_id=lease_id,
                    dispatch_run=dispatch_run(target_ref, dispatch_id),
                )
        except DeployLeaseRefused as refusal:
            if refusal.code in COVERING_REFUSALS:
                return False
            raise
        return True

    def commit_consumption(
        self,
        db: Session,
        *,
        resolution: Resolution,
        request: Mapping[str, object],
        store_now: datetime,
    ) -> Mapping[str, object]:
        marker = dict(
            self._inner.commit_consumption(
                db, resolution=resolution, request=request, store_now=store_now
            )
        )
        if resolution.operation == RUN_JOB_OPERATION:
            # Foundation's operator-job entry point REQUIRES the lease deadline
            # (epoch seconds) learned at consume and refuses a job without it
            # (`job_deadline_invalid`). It is the held lease's own expiry, read on
            # store time from the lease role; a lease that is not the held one
            # covers nothing.
            marker["lease_expires_at"] = self._deadline(
                db,
                resolution.target_ref,
                resolution.dispatch_id,
                str(request.get("lease_id")),
            )
        return marker

    def _deadline(
        self, db: Any, target_ref: str, dispatch_id: str, lease_id: str
    ) -> int:
        host_id = target_ref.split("/")[2]
        with self._stores(db) as store:
            standing = store.standing(host_id)
        if (
            standing.standing != "held"
            or str(standing.lease_id) != lease_id
            # the lease's own coordinate: the standing must be THIS run's lease
            or standing.dispatch_run != dispatch_run(target_ref, dispatch_id)
        ):
            raise ConsumptionRefused("no_covering_lease")
        return int(standing.expires_at.timestamp())
