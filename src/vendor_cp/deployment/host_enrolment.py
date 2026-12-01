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

The proof of possession for K-att uses the Gate-2 PoP message and the same transit
read-back rules as `lane3_e10`, restated here because `lane3_e10` (which holds
`revoke_root`) may be imported by operator commands only (hard-deletion ratchet);
a test pins equality with it. Whether a persistent key should have its own PoP
domain string is an open question for the architect.

This module is deliberately NOT `host_admission_adapter`, which is a
boundary-tested leaf (stdlib and SQLAlchemy only).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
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
ATTESTER_DOMAIN: Final = "host_attester"
INSTALLED_PURPOSE: Final = "dotmac.foundation.installed-host.v2"
INCARNATION_POP_PREFIX: Final = b"dotmac.lane3.incarnation-pop.v1\x00"
NONCE_BYTES: Final = 32
_HOST: Final = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_TOKEN: Final = re.compile(r"[\x21-\x7e]{1,120}")
_KEY_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}")
_SIGNATURE: Final = re.compile(r"vault:v1:([A-Za-z0-9+/]+={0,2})")
_FLAGS_OFF: Final = (
    "exportable",
    "allow_plaintext_backup",
    "derived",
    "deletion_allowed",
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


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def fingerprint_of(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def pop_message(host_id: str, nonce: bytes) -> bytes:
    """The Gate-2 incarnation PoP message, byte for byte (domain-separated, not
    JSON). A test pins equality with `lane3_e10.incarnation_pop_message`."""
    return INCARNATION_POP_PREFIX + host_id.encode("ascii") + b"\x00" + nonce


def new_attester_challenge() -> str:
    """A fresh 32-byte nonce for the K-att proof of possession (not persisted)."""
    return _b64url(os.urandom(NONCE_BYTES))


def _text(value: object, pattern: re.Pattern[str], code: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise HostEnrolmentRefused(code)
    return value


def _instant(value: object) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise HostEnrolmentRefused("not-after-invalid")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00").astimezone(UTC)
    except ValueError:
        raise HostEnrolmentRefused("not-after-invalid") from None


def _nonce(value: object) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(str(value) + "=" * (-len(str(value)) % 4))
    except (binascii.Error, ValueError):
        raise HostEnrolmentRefused("nonce-invalid") from None
    if len(raw) != NONCE_BYTES:
        raise HostEnrolmentRefused("nonce-invalid")
    return raw


def parse_transit_key(document: Mapping[str, Any]) -> bytes:
    """The raw public key from a transit read-back, or a refusal: ed25519, one
    version, every export/backup/derivation/deletion flag OFF."""
    data = document.get("data", document) if isinstance(document, Mapping) else None
    if not isinstance(data, Mapping) or data.get("type") != "ed25519":
        raise HostEnrolmentRefused("transit-key-malformed")
    for flag in _FLAGS_OFF:
        if data.get(flag) is not False:
            raise HostEnrolmentRefused("transit-key-flag")
    keys = data.get("keys")
    if not isinstance(keys, Mapping) or set(keys) != {"1"}:
        raise HostEnrolmentRefused("transit-key-versions")
    entry = keys["1"]
    material = entry.get("public_key") if isinstance(entry, Mapping) else None
    try:
        raw = base64.b64decode(material, validate=True) if material else b""
    except (binascii.Error, ValueError, TypeError):
        raw = b""
    if len(raw) != 32:
        raise HostEnrolmentRefused("public-key-invalid")
    return raw


def verify_pop(raw_public: bytes, signature: object, message: bytes) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    match = _SIGNATURE.fullmatch(signature) if isinstance(signature, str) else None
    if match is None:
        raise HostEnrolmentRefused("pop-malformed")
    try:
        raw_sig = base64.b64decode(match.group(1), validate=True)
        if len(raw_sig) != 64:
            raise ValueError("length")
        Ed25519PublicKey.from_public_bytes(raw_public).verify(raw_sig, message)
    except (InvalidSignature, ValueError, binascii.Error):
        raise HostEnrolmentRefused("pop-invalid") from None


def _enrol_root(
    db: Any,
    *,
    host_id: str,
    public_key_b64url: str,
    pointer: str,
    issuer: str,
    attestation_key_id: str,
    not_after: datetime,
    enrolled_at: datetime,
) -> tuple[str, str, bool]:
    """`rotate_root` while a current root exists, else `enrol_root`. Never
    revokes. Returns (enrolment uuid, fingerprint, rotated)."""
    from dotmac_deployment_control.attestation_trust_registry import (
        AttestationRefusedError,
        AttestationRootDescriptorTerms,
        AttestationRootRefusal,
        enrol_root,
        resolve_current_root,
        rotate_root,
    )

    terms = AttestationRootDescriptorTerms(
        issuer=issuer,
        attestation_key_id=attestation_key_id,
        evidence_purpose=INSTALLED_PURPOSE,
        not_after=not_after,
    )
    resolution = resolve_current_root(
        db, custody_domain=ATTESTER_DOMAIN, subject=host_id
    )
    common: dict[str, Any] = {
        "custody_domain": ATTESTER_DOMAIN,
        "subject": host_id,
        "public_key_b64": public_key_b64url,
        "algorithm": "ed25519",
        "key_custody_pointer": pointer,
        "enrolment_authority": AUTHORITY,
        "descriptor": terms,
        "enrolled_at": enrolled_at,
    }
    try:
        if resolution.root is not None:
            if resolution.root.public_key_fingerprint == fingerprint_of(
                base64.urlsafe_b64decode(public_key_b64url + "==")
            ):
                raise HostEnrolmentRefused("duplicate-root")
            view = rotate_root(
                db,
                supersedes_fingerprint=resolution.root.public_key_fingerprint,
                **common,
            )
            rotated = True
        elif resolution.refusal is AttestationRootRefusal.ABSENT:
            view = enrol_root(db, **common)
            rotated = False
        else:
            raise HostEnrolmentRefused("registry-not-clean")
    except AttestationRefusedError as refusal:
        raise HostEnrolmentRefused(f"control-{refusal.code.value}") from None
    from sqlalchemy import text

    row = db.execute(
        text(
            "SELECT id::text FROM mod_deploy.attestation_enrolments "
            "WHERE public_key_fingerprint = :fp"
        ),
        {"fp": view.public_key_fingerprint},
    ).scalar_one()
    return str(row), view.public_key_fingerprint, rotated


def enrol_host_attester(
    db: Any, request: Mapping[str, Any], *, now: datetime | None = None
) -> dict[str, str]:
    """Enrol K-att as the host's installed root. The caller commits."""
    if not isinstance(request, Mapping) or set(request) != _REQUEST_KEYS:
        raise HostEnrolmentRefused("request-malformed")
    moment = now or datetime.now(UTC)
    host_id = _text(request["host_id"], _HOST, "host-id-invalid")
    issuer = _text(request["issuer"], _TOKEN, "issuer-invalid")
    key_id = _text(request["attestation_key_id"], _KEY_ID, "key-id-invalid")
    pointer = request["pointer"]
    if not isinstance(pointer, str) or not _POINTER.fullmatch(pointer):
        raise HostEnrolmentRefused("pointer-invalid")
    not_after = _instant(request["not_after"])
    if not_after <= moment:
        raise HostEnrolmentRefused("not-after-expired")
    if not_after > moment + NOT_AFTER_CAP:
        raise HostEnrolmentRefused("not-after-too-far")
    raw = parse_transit_key(request["transit_key"])
    verify_pop(
        raw,
        request["pop_signature"],
        pop_message(host_id, _nonce(request["nonce"])),
    )
    from vendor_cp.deployment.verification_identities import is_denied_test_key

    if is_denied_test_key(raw):
        raise HostEnrolmentRefused("published-test-key")
    uuid_text, fingerprint, rotated = _enrol_root(
        db,
        host_id=host_id,
        public_key_b64url=_b64url(raw),
        pointer=pointer,
        issuer=issuer,
        attestation_key_id=key_id,
        not_after=not_after,
        enrolled_at=moment,
    )
    return {
        "host_id": host_id,
        "enrolment_uuid": uuid_text,
        "fingerprint": fingerprint,
        "rotated": str(rotated).lower(),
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
    control = _control()
    try:
        _text(host_id, _HOST, "host-id-invalid")
        association = control.bind_target_host(
            db,
            control.BindTargetHostCommand(
                target_id=target_id, host_id=host_id, authority=AUTHORITY
            ),
        )
    except HostEnrolmentRefused:
        raise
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

    try:
        host = control.resolve_current_target_host(db, target_id=target_id)
        root = resolve_current_root(
            db, custody_domain=ATTESTER_DOMAIN, subject=host.host_id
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
