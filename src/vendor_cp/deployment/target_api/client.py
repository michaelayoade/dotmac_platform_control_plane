"""`ControlConsumptionClient`: the target-side client of the one target API.

It replaces the target's database reach. The target holds NO database credential,
no `pg_hba` entry and no route to the CP host: it signs each request with the
enrolled PoP key and talks HTTPS to the one target API (DESIGN-rev3 sections 2.6
and 3), pinning the CA at enrolment and a distinct CP response key.

Pure stdlib plus `cryptography`; it imports the contract, never SQLAlchemy or the
kernel, because it runs on the target.

Every response is judged by the contract's `check_response` BEFORE anything in it
is believed: exactly one canonical signature, a request-bound message, a valid
signature under the pinned response key. An unsigned 413/429/5xx is a retryable
transport fault; any other unsigned answer is a forged one. The host clock is
checked against the signed CP time on every response.

`refuse_database_environment` is the inverted tripwire: a target that carries any
database setting refuses to start, because a database path is exactly what this
client exists to remove.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import secrets
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Protocol
from urllib.parse import urlparse

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dotmac_deployment_control import target_api as c

__all__ = [
    "DATABASE_ENV_NAMES",
    "AlreadyConsumedError",
    "ConsumptionClientError",
    "ControlConsumptionClient",
    "ControlRefusedError",
    "DatabaseReachRefused",
    "Transport",
    "TransportResponse",
    "spki_sha256",
    "PinnedHttpsTransport",
    "load_pop_seed",
    "refuse_database_environment",
]

#: Settings that name a database. Any of them, or any `PG*`, refuses.
DATABASE_ENV_NAMES: Final = (
    "DISPATCH_CONSUMPTION_DATABASE_URL",
    "DATABASE_URL",
    "PLATFORM_DATABASE_URL",
    "LANE3_LEASE_DATABASE_URL",
)
POP_KEY_CREDENTIAL: Final = "pop-key"
_CREDENTIALS_DIRECTORY: Final = "CREDENTIALS_DIRECTORY"


class DatabaseReachRefused(RuntimeError):
    """A target carries a database setting. Names only, never values."""


def refuse_database_environment(environ: Mapping[str, str]) -> None:
    present = sorted(
        name for name in environ if name in DATABASE_ENV_NAMES or name.startswith("PG")
    )
    if present:
        raise DatabaseReachRefused(
            "a target holds no database credential; remove: " + ", ".join(present)
        )


class ConsumptionClientError(Exception):
    """A closed client-side failure. `code` never carries a value."""

    def __init__(self, code: str, *, retryable: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


class ControlRefusedError(ConsumptionClientError):
    """A SIGNED refusal from CP."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(code, retryable=status in (500, 503))
        self.status = status


class AlreadyConsumedError(ConsumptionClientError):
    """`409 already_consumed`: the dispatch committed; take `lookup_committed`."""

    def __init__(self, marker: object) -> None:
        super().__init__("already_consumed")
        self.marker = marker


@dataclass(frozen=True, slots=True)
class TransportResponse:
    status: int
    headers: Sequence[tuple[str, str]]
    body: bytes


class Transport(Protocol):
    def request(
        self,
        method: str,
        path: str,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> TransportResponse: ...


_MAX_RESPONSE: Final = 4 * 1024 * 1024
_SPKI_PIN: Final = re.compile(r"[0-9a-f]{64}")


def spki_sha256(der_certificate: bytes) -> str:
    """sha256 of the certificate's SubjectPublicKeyInfo, lowercase hex (the agent's)."""
    certificate = x509.load_der_x509_certificate(der_certificate)
    spki = certificate.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()


class PinnedHttpsTransport:
    """HTTPS to the one CP origin: CA verified, SPKI PINNED, no redirects.

    The same pins the deploy agent reads from the same root-owned config
    (`cp_spki_sha256`) are mandatory here: the dispatch materials (parameter
    values) and the host's presented documents cross this channel, so it gets the
    transport protection the agent's channel has, not just the signed answers.
    The pin is checked on the connected socket BEFORE a byte of the request is
    sent; a mismatch is `cp_unreachable`, never a retry on another path.
    `http.client` follows no redirects, so a 3xx is an unsigned answer and is
    judged (and refused) by the contract.
    """

    def __init__(
        self,
        base_url: str,
        *,
        spki_pins: Sequence[str],
        ca_file: str | None,
        timeout: float = 30.0,
    ) -> None:
        parsed = urlparse(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or base_url.endswith("/")
            or parsed.path
            or parsed.query
        ):
            raise ValueError("the target API is reached over https, no trailing slash")
        pins = frozenset(spki_pins)
        if not pins or not all(_SPKI_PIN.fullmatch(pin) for pin in pins):
            raise ValueError("the target API needs at least one sha256 SPKI pin")
        self._host = parsed.hostname
        self._port = parsed.port or 443
        self._pins = pins
        self._timeout = timeout
        self._context = ssl.create_default_context(cafile=ca_file)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(
        self,
        method: str,
        path: str,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> TransportResponse:
        connection = http.client.HTTPSConnection(
            self._host, self._port, timeout=self._timeout, context=self._context
        )
        try:
            connection.connect()
            sock = connection.sock
            der = (
                sock.getpeercert(binary_form=True)
                if isinstance(sock, ssl.SSLSocket)
                else None
            )
            if der is None or spki_sha256(der) not in self._pins:
                raise OSError("the CP's key is not the pinned key")
            connection.request(
                method,
                path,
                body=body if method == "POST" else None,
                headers=dict(headers),
            )
            answer = connection.getresponse()
            data = answer.read(_MAX_RESPONSE + 1)
            if len(data) > _MAX_RESPONSE:
                raise OSError("the answer exceeds the size bound")
            return TransportResponse(answer.status, list(answer.getheaders()), data)
        except http.client.HTTPException as error:
            raise OSError("the CP answered malformed HTTP") from error
        finally:
            connection.close()


def load_pop_seed(environ: Mapping[str, str]) -> bytes:
    """The PoP key's seed: `pop-key` in the systemd credentials directory."""
    directory = environ.get(_CREDENTIALS_DIRECTORY, "").strip()
    if not directory:
        raise ConsumptionClientError("pop_key_unavailable")
    path = Path(directory) / POP_KEY_CREDENTIAL
    try:
        if path.is_symlink():
            raise ConsumptionClientError("pop_key_unavailable")
        seed = c.b64u_decode(path.read_text(encoding="ascii").strip())
    except (OSError, UnicodeError, c.TargetApiError):
        raise ConsumptionClientError("pop_key_unavailable") from None
    if len(seed) != 32:
        raise ConsumptionClientError("pop_key_unavailable")
    return seed


class ControlConsumptionClient:
    def __init__(
        self,
        *,
        transport: Transport,
        target_ref: str,
        credential_id: str,
        pop_seed: bytes,
        response_public_key_b64u: str,
        additional_response_public_keys_b64u: Sequence[str] = (),
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        nonce: Callable[[], str] = lambda: secrets.token_hex(16),
    ) -> None:
        # Rotation overlap (5b ruling 3): at most two pinned response keys; a
        # response is believed if exactly one of them verifies it.
        pinned = (response_public_key_b64u, *additional_response_public_keys_b64u)
        if len(pinned) > 2 or any(c.is_denied_public_key(key) for key in pinned):
            raise ConsumptionClientError("response_key_denied")
        try:
            self._response_keys = tuple(
                Ed25519PublicKey.from_public_bytes(c.b64u_decode(key)) for key in pinned
            )
            self._pop_key = Ed25519PrivateKey.from_private_bytes(pop_seed)
        except (c.TargetApiError, ValueError):
            raise ConsumptionClientError("key_material_invalid") from None
        self._transport = transport
        self._target_ref = target_ref
        self._credential_id = credential_id
        self._clock = clock
        self._nonce = nonce
        #: The last `store_now` of a response that passed signature and skew
        #: checks, with the monotonic reading taken at that moment. The
        #: bindings' freshness clock is built on these two and on nothing local.
        self._last_signed: tuple[datetime, float] | None = None
        self._monotonic = time.monotonic

    # -- the endpoints the bindings call ------------------------------------

    def materials(self) -> Mapping[str, Any]:
        """`GET materials`: the signed pending-dispatch document for this target.

        Returned as the CP signed it. The caller verifies the dispatch envelope
        under the enrolment-pinned identity and the plan binding; this client
        only guarantees the answer came from the pinned response key.
        """
        return self._call("GET", "materials", None)

    def signed_time(self) -> tuple[datetime, float] | None:
        """`(store_now, monotonic_reading)` of the last verified response."""
        return self._last_signed

    def probe_signed_time(self, dispatch_id: str) -> datetime:
        """Take a fresh signed `store_now`. A `404 not_committed` carries one."""
        self.lookup_committed(dispatch_id)
        if self._last_signed is None:  # pragma: no cover - _judge always sets it
            raise ConsumptionClientError("response_malformed")
        return self._last_signed[0]

    def resolve(self, request: Mapping[str, object]) -> Mapping[str, Any]:
        return self._call("POST", "resolve", request)

    def consume(self, request: Mapping[str, object]) -> Mapping[str, Any]:
        """The committed marker. `AlreadyConsumedError` carries the existing one."""
        return self._call("POST", "consume", request)

    def lookup_committed(self, dispatch_id: str) -> Mapping[str, Any] | None:
        try:
            return self._call("GET", "committed", None, dispatch_id=dispatch_id)
        except ControlRefusedError as refusal:
            if refusal.status == 404 and refusal.code == "not_committed":
                return None
            raise

    # -- the one exchange ------------------------------------------------------

    def _call(
        self,
        method: str,
        route: str,
        payload: Mapping[str, object] | None,
        *,
        dispatch_id: str | None = None,
    ) -> Mapping[str, Any]:
        path = c.target_path(self._target_ref, route, dispatch_id=dispatch_id)
        body = (
            b""
            if payload is None
            else json.dumps(
                dict(payload), sort_keys=True, separators=(",", ":")
            ).encode()
        )
        nonce = c.check_nonce(self._nonce())
        issued_at = c.format_stamp(self._clock())
        message = c.request_message(
            method=method,
            path=path,
            body=body,
            credential_id=self._credential_id,
            target_ref=self._target_ref,
            issued_at=issued_at,
            nonce=nonce,
        )
        headers = c.request_headers(
            credential_id=self._credential_id,
            target_ref=self._target_ref,
            issued_at=issued_at,
            nonce=nonce,
            signature_b64u=c.b64u_encode(self._pop_key.sign(message)),
        )
        try:
            answer = self._transport.request(method, path, list(headers.items()), body)
        except OSError:
            raise ConsumptionClientError("cp_unreachable", retryable=True) from None
        return self._judge(method, path, nonce, answer)

    @staticmethod
    def _verifies(key: Ed25519PublicKey, check: c.ResponseCheck) -> bool:
        try:
            key.verify(check.signature, check.message)
        except InvalidSignature:
            return False
        return True

    def _judge(
        self, method: str, path: str, nonce: str, answer: TransportResponse
    ) -> Mapping[str, Any]:
        try:
            check = c.check_response(
                method=method,
                path=path,
                request_nonce=nonce,
                status=answer.status,
                body=answer.body,
                headers=list(answer.headers),
            )
        except c.TargetApiError as exc:
            raise ConsumptionClientError(
                exc.code, retryable=exc.code == "cp_unreachable"
            ) from None
        if not any(self._verifies(key, check) for key in self._response_keys):
            raise ConsumptionClientError("response_signature_invalid")
        try:
            document = c.parse_json_body(answer.body)
        except c.TargetApiError:
            raise ConsumptionClientError("response_malformed") from None
        if not isinstance(document, dict):
            raise ConsumptionClientError("response_malformed")
        try:
            c.check_skew(c.format_stamp(self._clock()), str(document.get("store_now")))
            signed_now = c.parse_stamp(str(document["store_now"]))
        except c.TargetApiError:
            # The host clock disagrees with SIGNED CP time: nothing is believed.
            raise ConsumptionClientError("clock_skew") from None
        self._last_signed = (signed_now, self._monotonic())
        error = document.get("error")
        if answer.status == 200:
            return document
        if answer.status == 409 and error == "already_consumed":
            raise AlreadyConsumedError(document.get("committed"))
        raise ControlRefusedError(answer.status, str(error))
