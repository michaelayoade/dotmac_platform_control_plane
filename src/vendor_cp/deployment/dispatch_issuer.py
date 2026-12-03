"""The issuance half of the former `materials_producer` (AB-11, Q-W8).

Only CP holds the Control database and the authorization / dispatch signing
custody, so only CP can issue a genuine Control authorization envelope and a
genuine dispatch envelope. This module is that capability and nothing else:

1. `Custody`, `install_custody`: signing custody as PUBLIC identities plus the
   callables that sign. The key is wherever the ceremony put it; this module
   never sees one.
2. `issue_authorization`: through CP's own held-approval lifecycle
   (`foundation_execution_approval`) request the rollout, so Control signs the
   authorization envelope through custody.
3. `issue_dispatch`: through the same lifecycle dispatch the attempt, so Control
   signs the dispatch envelope through custody.

Each stage commits in its own transaction, because the held-approval lifecycle
requires it (a transaction already holding Control locks must never acquire a
later Approvals hold).

Q-W8 (2026-12-01) amended 5b ruling 2(b): the issuance half is kept as the
operator surface core, under this name. What stays in `materials_producer` is
what the target-side rewire (AB12-T) deletes or what #272's recovery owns: the
file export of the two documents, the execution-context export, the E10 receipt
read and the recovery half. Nothing here exports a document to a file and
nothing here touches a target database.

What it never does: generate, store, read or print a key. With no custody
installed it refuses (typed, `custody_not_configured`). Every signature is
verified against the PUBLIC pinned identity before it is returned to Control, so
a custody that signs with the wrong key, or returns garbage, cannot get an
envelope issued. Signatures are UNPADDED base64url (Control a19's wire spelling).
A pinned identity whose public key is one of the published test keys of the
Control a19 vectors is refused (`verification_identities`).
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib import import_module
from threading import Lock
from typing import Any, Final
from uuid import UUID

from vendor_cp.deployment.target_refusals import (
    FoundationBindingsUnavailable,
    TargetRefusal,
)
from vendor_cp.deployment.verification_identities import (
    AuthorizationEd25519Verifier,
    PinnedVerificationIdentity,
)

__all__ = [
    "MAX_AUTHORIZATION_WINDOW",
    "Custody",
    "CustodyAuthorizationSigner",
    "CustodyDispatchSigner",
    "check_expiry",
    "install_custody",
    "open_custody",
    "open_evidence_signer",
    "issue_authorization",
    "issue_dispatch",
    "require_custody",
]


def refuse(message: str, code: TargetRefusal) -> FoundationBindingsUnavailable:
    return FoundationBindingsUnavailable(message, code=code)


@dataclass(frozen=True, slots=True)
class Custody:
    """Signing custody: PUBLIC identities plus the callables that sign.

    The callables are supplied by the custody ceremony's adapter and hold the key
    where it lives; this module never sees one. Each returns raw Ed25519
    signature bytes over exactly the bytes it is given.
    """

    authorization_identity: PinnedVerificationIdentity
    dispatch_identity: PinnedVerificationIdentity
    authorization_sign: Callable[[bytes], bytes]
    dispatch_sign: Callable[[bytes], bytes]


_LOCK = Lock()
_CUSTODY: Custody | None = None


def install_custody(custody: Custody) -> None:
    """Install the custody adapter exactly once, at process startup."""
    global _CUSTODY
    with _LOCK:
        if _CUSTODY is not None:
            raise refuse(
                "signing custody is already installed",
                TargetRefusal.CUSTODY_NOT_CONFIGURED,
            )
        _CUSTODY = custody


def require_custody() -> Custody:
    if _CUSTODY is None:
        raise refuse(
            "signing custody is not configured; no pair can be issued",
            TargetRefusal.CUSTODY_NOT_CONFIGURED,
        )
    return _CUSTODY


def open_custody(config_path: str, stdin: Any = None, *, owner_uid: int = 0) -> Custody:
    """Transit custody for ONE operator command (token piped on stdin).

    The CLI's `deployment authorize` / `deployment dispatch` reach
    `transit_custody` through here. It is imported lazily, so the module stays
    out of every online entrypoint (ADR-0009, architecture-tested); the allowed
    importer set is `materials_producer` plus this issuance module. Contacts
    nothing: the first sign call does.
    """
    from vendor_cp.deployment import transit_custody

    config = transit_custody.load_config(config_path)
    token = transit_custody.read_token(stdin)
    return transit_custody.build_custody(config, token, owner_uid=owner_uid)


def open_evidence_signer(
    config_path: str, stdin: Any = None, *, owner_uid: int = 0
) -> tuple[PinnedVerificationIdentity, Callable[[bytes], bytes]]:
    """Transit custody for release evidence (R3 H3): the pinned public identity
    and a one-signature callable. Token on stdin. Lazy import, as `open_custody`."""
    from vendor_cp.deployment import transit_custody

    config = transit_custody.load_evidence_config(config_path)
    token = transit_custody.read_token(stdin)
    return transit_custody.build_evidence_signer(config, token, owner_uid=owner_uid)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _signed(
    identity: PinnedVerificationIdentity, sign: Callable[[bytes], bytes], message: bytes
) -> str:
    """Custody signature, proven against the PUBLIC identity before use."""
    try:
        raw = sign(message)
    except Exception:
        raise refuse(
            "signing custody refused to sign", TargetRefusal.CUSTODY_NOT_CONFIGURED
        ) from None
    if not isinstance(raw, bytes) or not raw:
        raise refuse(
            "signing custody returned no signature",
            TargetRefusal.CUSTODY_NOT_CONFIGURED,
        )
    signature = _b64url(raw)
    if not identity.verify_signature(message, signature):
        raise refuse(
            "signing custody produced a signature that does not verify against "
            "the pinned identity",
            TargetRefusal.CUSTODY_NOT_CONFIGURED,
        )
    return signature


class CustodyAuthorizationSigner:
    """Control's `AuthorizationSigner` port over custody."""

    def __init__(self, custody: Custody) -> None:
        self._custody = custody

    @property
    def identity(self) -> Any:
        control = import_module("dotmac_deployment_control")
        pinned = self._custody.authorization_identity
        return control.AuthorizationSignerIdentity(
            pinned.key_id, pinned.algorithm, pinned.public_key_fingerprint
        )

    def sign(self, canonical_bytes: bytes) -> Any:
        control = import_module("dotmac_deployment_control")
        pinned = self._custody.authorization_identity
        return control.AuthorizationSignature(
            pinned.key_id,
            pinned.algorithm,
            pinned.public_key_fingerprint,
            _signed(pinned, self._custody.authorization_sign, canonical_bytes),
        )


class CustodyDispatchSigner:
    """Control's `DispatchSigner` port over custody."""

    def __init__(self, custody: Custody) -> None:
        self._custody = custody

    @property
    def dispatch_identity(self) -> Any:
        control = import_module("dotmac_deployment_control")
        pinned = self._custody.dispatch_identity
        return control.DispatchSignerIdentity(
            pinned.key_id, pinned.algorithm, pinned.public_key_fingerprint
        )

    def sign_dispatch(self, canonical_bytes: bytes) -> Any:
        control = import_module("dotmac_deployment_control")
        pinned = self._custody.dispatch_identity
        return control.DispatchSignature(
            pinned.key_id,
            pinned.algorithm,
            pinned.purpose,
            pinned.public_key_fingerprint,
            _signed(pinned, self._custody.dispatch_sign, canonical_bytes),
        )


#: The role window; an authorization may not outlive it (hard cap, 4 hours).
MAX_AUTHORIZATION_WINDOW: Final = timedelta(hours=4)


def check_expiry(expires_at: datetime, *, now: datetime | None = None) -> None:
    if expires_at.tzinfo is None:
        raise refuse(
            "the authorization expiry must be timezone-aware",
            TargetRefusal.MATERIALS_REFUSED,
        )
    reference = now or datetime.now(UTC)
    if not reference < expires_at <= reference + MAX_AUTHORIZATION_WINDOW:
        raise refuse(
            "the authorization expiry must fall within the 4 hour role window",
            TargetRefusal.MATERIALS_REFUSED,
        )


def issue_authorization(
    db: Any,
    *,
    command_id: str,
    plan_id: UUID,
    rollout_ref: str,
    authorization_expires_at: datetime,
    custody: Custody | None = None,
) -> Any:
    """Request the rollout; Control signs the authorization through custody.

    The caller owns `db`; this commits after the stage. Refuses (typed) with no
    custody, before anything is read or signed. Any Control or Approvals
    refusal propagates unchanged. Returns Control's rollout view, which carries
    the signed authorization envelope.
    """
    held_custody = custody or require_custody()
    check_expiry(authorization_expires_at)
    if not isinstance(rollout_ref, str) or not rollout_ref.strip():
        raise refuse("a rollout ref is required", TargetRefusal.MATERIALS_REFUSED)
    approval = import_module("vendor_cp.deployment.foundation_execution_approval")
    rollout = approval.request_foundation_rollout(
        db,
        command_id=command_id,
        plan_id=plan_id,
        rollout_ref=rollout_ref,
        authorization_expires_at=authorization_expires_at,
        signer=CustodyAuthorizationSigner(held_custody),
    )
    db.commit()
    return rollout


def issue_dispatch(
    db: Any,
    *,
    command_id: str,
    rollout_id: UUID,
    custody: Custody | None = None,
) -> Any:
    """Dispatch the attempt; Control signs the dispatch through custody.

    The authorization already issued is verified under the PUBLIC pinned
    authorization identity first; the dispatch statement joins to it. Commits
    after the stage. Returns Control's delivery intent.
    """
    held_custody = custody or require_custody()
    approval = import_module("vendor_cp.deployment.foundation_execution_approval")
    intent = approval.dispatch_foundation_attempt(
        db,
        command_id=command_id,
        rollout_id=rollout_id,
        verifier=AuthorizationEd25519Verifier(held_custody.authorization_identity),
        dispatch_signer=CustodyDispatchSigner(held_custody),
    )
    db.commit()
    return intent
