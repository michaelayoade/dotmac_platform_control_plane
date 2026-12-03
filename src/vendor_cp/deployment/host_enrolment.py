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

The proof of possession for K-att has its OWN domain (`dotmac.cp.host-attester-pop.v1`,
R3 M7), never the Gate-2 incarnation prefix, and binds the host id, the key's
fingerprint, the requested `not_after` and a CP-issued, single-use, expiring
challenge (`ChallengeStore`). The transit read-back rules are those of
`lane3_e10`, restated here because `lane3_e10` (which holds `revoke_root`) may be
imported by operator commands only (hard-deletion ratchet).

A persistent host also needs its keys ACTIVE (R3 H1): the presentation key and the
target-API (execution-observation) credential are enrolled PENDING, then activated
after a CP-issued Kernel possession challenge is answered. Control's own
`enrol_credential` / `activate_credential` do the writes.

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
    "ChallengeStore",
    "activate_credential_by_possession",
    "activate_presentation_key",
    "activate_target_credential",
    "issue_presentation_challenge",
    "issue_target_challenge",
    "bind_host",
    "enrol_host_attester",
    "enrol_presentation_key",
    "enrol_target_credential",
    "issue_attester_challenge",
    "issue_possession_challenge",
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
#: Its own domain, NOT the Gate-2 incarnation prefix and never JSON.
HOST_ATTESTER_POP_PREFIX: Final = b"dotmac.cp.host-attester-pop.v1\x00"
CHALLENGE_TTL: Final = timedelta(minutes=10)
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
        "challenge_id",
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


def pop_message(
    host_id: str, key_fingerprint: str, not_after: str, nonce: bytes
) -> bytes:
    """What the host key signs: domain, host, the key's own fingerprint, the
    requested expiry (exactly as submitted) and the CP-issued nonce."""
    return b"\x00".join(
        (
            HOST_ATTESTER_POP_PREFIX.rstrip(b"\x00"),
            host_id.encode("ascii"),
            key_fingerprint.encode("ascii"),
            not_after.encode("ascii"),
            nonce,
        )
    )


_STORE_ID: Final = re.compile(r"[0-9a-f]{32}")


class ChallengeStore:
    """CP-side, single-use, expiring challenges as owner-only files.

    No database and no key: the operator command that issues a challenge and the
    one that consumes it run on the CP host as the same user. `take` renames the
    file before judging it, so a challenge is spent even when the answer is wrong
    (a wrong answer needs a fresh challenge) and can never be replayed.
    """

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        import stat

        self._dir = os.fspath(directory)
        try:
            info = os.lstat(self._dir)
        except OSError:
            raise HostEnrolmentRefused("challenge-dir-missing") from None
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
        ):
            raise HostEnrolmentRefused("challenge-dir-unsafe")

    def _path(self, kind: str, challenge_id: str) -> str:
        if not _STORE_ID.fullmatch(challenge_id):
            raise HostEnrolmentRefused("challenge-id-invalid")
        return os.path.join(self._dir, f"{kind}-{challenge_id}.json")

    def _sweep(self, now: datetime) -> None:
        """Remove spent (`.used`) and long-expired challenge files (R3b N9).

        Anything older than an hour is useless: a live challenge lives 10 minutes.
        Only names this store writes are touched.
        """
        cutoff = now.timestamp() - 3600
        pattern = re.compile(r"[a-z-]+-[0-9a-f]{32}\.json(\.used)?")
        for name in os.listdir(self._dir):
            path = os.path.join(self._dir, name)
            try:
                if pattern.fullmatch(name) and os.lstat(path).st_mtime < cutoff:
                    os.unlink(path)
            except OSError:
                continue

    def issue(
        self, kind: str, document: Mapping[str, Any], *, now: datetime | None = None
    ) -> tuple[str, datetime]:
        import json

        moment = now or datetime.now(UTC)
        self._sweep(moment)
        challenge_id = os.urandom(16).hex()
        expires = moment + CHALLENGE_TTL
        body = dict(document) | {
            "kind": kind,
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        try:
            fd = os.open(
                self._path(kind, challenge_id),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
        except OSError:
            raise HostEnrolmentRefused("challenge-not-writable") from None
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(body, handle, sort_keys=True)
        return challenge_id, expires

    def take(
        self, kind: str, challenge_id: str, *, now: datetime | None = None
    ) -> dict[str, Any]:
        import json

        path = self._path(kind, challenge_id)
        spent = path + ".used"
        try:
            os.rename(path, spent)
        except OSError:
            raise HostEnrolmentRefused("challenge-unknown-or-spent") from None
        try:
            with open(spent, encoding="utf-8") as handle:
                document = json.load(handle)
            expires = _instant(document["expires_at"])
        except (OSError, ValueError, KeyError, HostEnrolmentRefused):
            raise HostEnrolmentRefused("challenge-unreadable") from None
        if document.get("kind") != kind:
            raise HostEnrolmentRefused("challenge-kind-mismatch")
        if (now or datetime.now(UTC)) >= expires:
            raise HostEnrolmentRefused("challenge-expired")
        result: dict[str, Any] = document
        return result


def issue_attester_challenge(
    store: ChallengeStore, *, host_id: str, now: datetime | None = None
) -> dict[str, str]:
    """A fresh single-use challenge for one host's K-att possession proof."""
    _text(host_id, _HOST, "host-id-invalid")
    nonce = os.urandom(NONCE_BYTES)
    challenge_id, expires = store.issue(
        "attester", {"host_id": host_id, "nonce": _b64url(nonce)}, now=now
    )
    return {
        "challenge_id": challenge_id,
        "nonce": _b64url(nonce),
        "host_id": host_id,
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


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
    db: Any,
    request: Mapping[str, Any],
    *,
    store: ChallengeStore,
    now: datetime | None = None,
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
    challenge_id = request["challenge_id"]
    if not isinstance(challenge_id, str):
        raise HostEnrolmentRefused("challenge-id-invalid")
    # Spent here, before the signature is judged: a wrong answer needs a new one.
    challenge = store.take("attester", challenge_id, now=moment)
    if challenge.get("host_id") != host_id:
        raise HostEnrolmentRefused("challenge-host-mismatch")
    verify_pop(
        raw,
        request["pop_signature"],
        pop_message(
            host_id,
            fingerprint_of(raw),
            str(request["not_after"]),
            _nonce(challenge.get("nonce")),
        ),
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


def enrol_target_credential(
    db: Any,
    *,
    command_id: str,
    target_id: UUID,
    key_id: str,
    public_key_b64url: str,
) -> dict[str, str]:
    """Enrol the target-API (execution-observation) public key through Control's
    `enrol_credential`. It stays PENDING until `activate_credential_by_possession`."""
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
    if not _KEY_ID.fullmatch(key_id):
        raise HostEnrolmentRefused("key-id-invalid")
    try:
        credential = control.enrol_credential(
            db,
            control.EnrolCredentialCommand(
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
    except Exception as error:  # noqa: BLE001
        raise HostEnrolmentRefused(_code(error, "control-credential-refused")) from None
    return {"credential_id": str(credential), "fingerprint": fingerprint}


def _expected_purpose(kind: str) -> str:
    control = _control()
    purposes = {
        "presentation": control.HOST_ADMISSION_PRESENTATION_PURPOSE,
        "target": control.EXECUTION_OBSERVATION_PURPOSE,
    }
    return str(purposes[kind])


def _pending_credential(db: Any, credential_id: UUID, kind: str) -> Any:
    control = _control()
    row = db.get(control.TargetCredential, credential_id)
    if row is None or row.status != "pending":
        raise HostEnrolmentRefused("credential-not-pending")
    if row.purpose != _expected_purpose(kind):
        raise HostEnrolmentRefused("credential-purpose-mismatch")
    return row


def issue_possession_challenge(
    db: Any,
    store: ChallengeStore,
    *,
    credential_id: UUID,
    kind: str,
    now: datetime | None = None,
) -> dict[str, str]:
    """A CP-issued Kernel possession challenge for one PENDING credential.

    The challenge is stored by CP and is the only copy `activate` will believe.
    """
    from dotmac_kernel.licensing import DeploymentPossessionChallenge

    control = _control()
    row = _pending_credential(db, credential_id, kind)
    target = control.get_target(db, row.target_id)
    if target is None:
        raise HostEnrolmentRefused("target-unknown")
    moment = now or datetime.now(UTC)
    challenge_id = os.urandom(16).hex()
    challenge = DeploymentPossessionChallenge(
        challenge_id=challenge_id,
        key_id=row.key_id,
        deployment_ref=target.target_ref,
        nonce=os.urandom(NONCE_BYTES),
        expires_at=moment + CHALLENGE_TTL,
    )
    wire = challenge.to_wire()
    store_id, _ = store.issue(
        f"possession-{kind}",
        {"credential_id": str(credential_id), "wire": wire},
        now=moment,
    )
    return {
        "challenge_id": store_id,
        "key_id": row.key_id,
        "credential_id": str(credential_id),
        "wire_challenge_id": challenge_id,
        "nonce": wire.get("nonce", ""),
        "expires_at": challenge.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def activate_credential_by_possession(
    db: Any,
    store: ChallengeStore,
    *,
    command_id: str,
    credential_id: UUID,
    kind: str,
    challenge_id: str,
    response: Mapping[str, Any],
    now: datetime | None = None,
) -> dict[str, str]:
    """Verify possession against CP's OWN stored challenge, then activate."""
    from dotmac_kernel.licensing import (
        DeploymentPossessionChallenge,
        DeploymentVerificationKey,
        verify_possession,
    )

    control = _control()
    moment = now or datetime.now(UTC)
    stored = store.take(f"possession-{kind}", challenge_id, now=moment)
    if stored.get("credential_id") != str(credential_id):
        raise HostEnrolmentRefused("challenge-credential-mismatch")
    row = _pending_credential(db, credential_id, kind)
    try:
        challenge = DeploymentPossessionChallenge.from_wire(dict(stored["wire"]))
        verify_possession(
            challenge,
            dict(response),
            key=DeploymentVerificationKey(
                key_id=row.key_id,
                public_key_b64=row.public_key_b64,
                deployment_ref=challenge.deployment_ref,
            ),
            now=moment,
        )
    except Exception:  # noqa: BLE001 - every failure is the same refusal
        raise HostEnrolmentRefused("possession-not-proven") from None
    try:
        control.activate_credential(
            db,
            control.CredentialTransitionCommand(
                command_id=command_id, credential_id=credential_id, actor_ref=AUTHORITY
            ),
        )
    except Exception as error:  # noqa: BLE001
        raise HostEnrolmentRefused(_code(error, "control-credential-refused")) from None
    return {
        "credential_id": str(credential_id),
        "key_id": row.key_id,
        "fingerprint": row.public_key_fingerprint,
        "status": "active",
    }


# One named owner per CLI verb (the owner table forbids two verbs sharing a
# mutating symbol); each fixes the credential kind it may touch.


def issue_presentation_challenge(
    db: Any, store: ChallengeStore, **kw: Any
) -> dict[str, str]:
    return issue_possession_challenge(db, store, kind="presentation", **kw)


def issue_target_challenge(db: Any, store: ChallengeStore, **kw: Any) -> dict[str, str]:
    return issue_possession_challenge(db, store, kind="target", **kw)


def activate_presentation_key(
    db: Any, store: ChallengeStore, **kw: Any
) -> dict[str, str]:
    return activate_credential_by_possession(db, store, kind="presentation", **kw)


def activate_target_credential(
    db: Any, store: ChallengeStore, **kw: Any
) -> dict[str, str]:
    return activate_credential_by_possession(db, store, kind="target", **kw)
