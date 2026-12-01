"""AB-10 (CP side): the enrol surface for a persistent host's admission keys.

Sweep design 2.3. A persistent agent host is deployed to again and again, so the
Gate-2 single-use incarnation ceremony does not fit. The host holds two keys:

* **K-att**, the per-host installed-host attester key, non-exportable in OpenBao
  transit. It is enrolled here as the host's ROOT in Control's attestation trust
  registry (custody `host_attester`, purpose `dotmac.foundation.installed-host.v2`).
  Rotation is two-key: enrolling a second key while the first is current rotates
  it through Control's `rotate_root`; enrolling the same key twice is refused.
* **K-pres**, the host-presentation key (separate from the PoP key, Q-W3), enrolled
  with Control's `enrol_host_admission_credential`.

Then the target is bound to its host and given its admission policy.

Every function is an adapter over Control: it decides nothing about trust, and
writes `mod_deploy` only through Control's own commands. It reads, prints and
stores no private key, token or DSN; results are ids, key ids and fingerprints.

The proof of possession for K-att reuses the Gate-2 PoP message and the transit
read-back checks of `lane3_e10` (`incarnation_pop_message`, `parse_transit_key`,
`verify_pop`), so there is one definition of "this key lives non-exportable in
transit and signs for the host it claims". Whether a persistent key should have
its own PoP domain string is an open question for the architect.

This module is deliberately NOT `host_admission_adapter`, which is a
boundary-tested leaf (stdlib and SQLAlchemy only).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from uuid import UUID

__all__ = [
    "HostEnrolmentRefused",
    "NOT_AFTER_CAP",
    "bind_host",
    "enrol_host_attester",
    "enrol_presentation_key",
    "new_attester_challenge",
    "set_admission_policy",
]

AUTHORITY: Final = "cp-host-enrolment"
#: K-att is rotated every 90 days (design 2.3.1); a longer root is refused.
NOT_AFTER_CAP: Final = timedelta(days=90)
_POINTER: Final = re.compile(
    r"bao://[a-z0-9][a-z0-9._-]{0,62}/keys/[a-z0-9][a-z0-9._-]{0,62}"
)
_REQUEST_KEYS: Final = frozenset(
    {
        "host_id",
        "transit_key",
        "pop_signature",
        "nonce",
        "pointer",
        "issuer",
        "attestation_key_id",
        "not_after",
    }
)


class HostEnrolmentRefused(Exception):
    """A typed refusal. `code` is a stable identifier; never database text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def new_attester_challenge() -> str:
    """A fresh 32-byte nonce for the K-att proof of possession (not persisted)."""
    from vendor_cp.deployment import lane3_e10

    return lane3_e10._b64url(os.urandom(lane3_e10.NONCE_BYTES))


def _lane3() -> Any:
    from vendor_cp.deployment import lane3_e10

    return lane3_e10


def enrol_host_attester(
    db: Any,
    request: Mapping[str, Any],
    *,
    registry: Any = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Enrol K-att as the host's installed root. The caller commits."""
    lane3 = _lane3()
    if not isinstance(request, Mapping) or set(request) != _REQUEST_KEYS:
        raise HostEnrolmentRefused("request-malformed")
    moment = now or datetime.now(UTC)
    try:
        host_id = lane3._text(request["host_id"], lane3._HOST, "host-id-invalid")
        issuer = lane3._text(request["issuer"], lane3._TOKEN, "issuer-invalid")
        key_id = lane3._text(
            request["attestation_key_id"], lane3._KEY_ID, "key-id-invalid"
        )
        pointer = request["pointer"]
        if not isinstance(pointer, str) or not _POINTER.fullmatch(pointer):
            raise lane3.E10Refused("pointer-invalid")
        not_after = lane3._instant(request["not_after"], "not-after-invalid")
        if not_after <= moment:
            raise lane3.E10Refused("not-after-expired")
        if not_after > moment + NOT_AFTER_CAP:
            raise lane3.E10Refused("not-after-too-far")
        raw = lane3.parse_transit_key(request["transit_key"])
        lane3.verify_pop(
            raw,
            request["pop_signature"],
            lane3.incarnation_pop_message(host_id, lane3._nonce(request["nonce"])),
        )
        public = lane3._b64url(raw)
        fingerprint = lane3.fingerprint_of(raw)
        from vendor_cp.deployment.verification_identities import is_denied_test_key

        if is_denied_test_key(raw):
            raise lane3.E10Refused("published-test-key")
        active = registry or lane3.ControlRegistry()
        from dotmac_deployment_control.attestation_trust_registry import (
            resolve_current_root,
        )

        current = resolve_current_root(
            db, custody_domain=lane3.ATTESTER_DOMAIN, subject=host_id
        )
        if current.root is not None and current.root.public_key_fingerprint == (
            fingerprint
        ):
            raise lane3.E10Refused("duplicate-root")
        enrolment = active.enrol(
            db,
            custody_domain=lane3.ATTESTER_DOMAIN,
            subject=host_id,
            public_key_b64url=public,
            pointer=pointer,
            issuer=issuer,
            attestation_key_id=key_id,
            evidence_purpose=lane3.INSTALLED_PURPOSE,
            not_after=not_after,
            enrolled_at=moment,
        )
    except lane3.E10Refused as refusal:
        raise HostEnrolmentRefused(str(refusal.code)) from None
    return {
        "host_id": host_id,
        "enrolment_uuid": enrolment.enrolment_uuid,
        "fingerprint": enrolment.fingerprint,
        "rotated": str(current.root is not None).lower(),
    }


def _control() -> Any:
    import dotmac_deployment_control as control

    return control


def enrol_presentation_key(
    db: Any,
    *,
    command_id: str,
    target_id: UUID,
    key_id: str,
    public_key_b64url: str,
) -> dict[str, str]:
    """Enrol K-pres for host-admission presentations only. The caller commits.

    The credential stays PENDING until possession is proven and Control
    activates it; this command never activates.
    """
    from vendor_cp.deployment.verification_identities import (
        decode_b64url,
        is_denied_test_key,
    )

    control = _control()
    raw = decode_b64url(public_key_b64url, length=32)
    if raw is None:
        raise HostEnrolmentRefused("public-key-invalid")
    if is_denied_test_key(raw):
        raise HostEnrolmentRefused("published-test-key")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}", key_id):
        raise HostEnrolmentRefused("key-id-invalid")
    try:
        credential = control.enrol_host_admission_credential(
            db,
            control.EnrolHostAdmissionCredentialCommand(
                command_id=command_id,
                target_id=target_id,
                key_id=key_id,
                algorithm="ed25519",
                public_key_b64=public_key_b64url,
                enrollment_authority=AUTHORITY,
                actor_ref=AUTHORITY,
            ),
        )
        fingerprint = control.PublicKeyFingerprintV1.from_public_key_b64(
            public_key_b64url
        ).canonical
    except Exception as error:  # noqa: BLE001 - Control's typed refusal, by name
        raise HostEnrolmentRefused(_code(error, "control-credential-refused")) from None
    return {"credential_id": str(credential), "fingerprint": fingerprint}


def _code(error: Exception, default: str) -> str:
    code = getattr(error, "code", None)
    value = getattr(code, "value", code)
    return f"control-{value}" if isinstance(value, str) else default


def bind_host(db: Any, *, target_id: UUID, host_id: str) -> dict[str, str]:
    lane3 = _lane3()
    control = _control()
    try:
        lane3._text(host_id, lane3._HOST, "host-id-invalid")
        association = control.bind_target_host(
            db,
            control.BindTargetHostCommand(
                target_id=target_id, host_id=host_id, authority=AUTHORITY
            ),
        )
    except lane3.E10Refused as refusal:
        raise HostEnrolmentRefused(str(refusal.code)) from None
    except Exception as error:  # noqa: BLE001
        raise HostEnrolmentRefused(_code(error, "control-bind-refused")) from None
    return {"association_id": str(association), "host_id": host_id}


def set_admission_policy(
    db: Any,
    *,
    target_id: UUID,
    candidate_root_subject: str,
    candidate_audience: str,
    installed_audience: str,
    expected_foundation_package: str,
    revise: bool = False,
) -> dict[str, str]:
    """Set (or, with `revise`, revise) the target's admission policy.

    Refuses unless the target's bound host currently has a VALID installed root:
    an absent, superseded, revoked or expired root cannot back a policy.
    """
    control = _control()
    from dotmac_deployment_control.attestation_trust_registry import (
        resolve_current_root,
    )

    lane3 = _lane3()
    try:
        host = control.resolve_current_target_host(db, target_id=target_id)
        root = resolve_current_root(
            db, custody_domain=lane3.ATTESTER_DOMAIN, subject=host.host_id
        ).root
        if root is None or str(root.standing) != "valid":
            raise HostEnrolmentRefused("host-root-not-valid")
        command = control.SetTargetAdmissionPolicyCommand(
            target_id=target_id,
            candidate_root_subject=candidate_root_subject,
            candidate_audience=candidate_audience,
            installed_audience=installed_audience,
            expected_foundation_package=expected_foundation_package,
            authority=AUTHORITY,
        )
        apply = (
            control.revise_target_admission_policy
            if revise
            else control.set_target_admission_policy
        )
        policy = apply(db, command)
    except HostEnrolmentRefused:
        raise
    except Exception as error:  # noqa: BLE001
        raise HostEnrolmentRefused(_code(error, "control-policy-refused")) from None
    return {"policy_id": str(policy), "host_id": host.host_id}
