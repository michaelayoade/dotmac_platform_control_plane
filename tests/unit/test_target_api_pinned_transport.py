"""The bindings' transport pins the CP's key, as the agent's does (P-CP1 M3).

A real TLS server on the loopback interface with a throwaway self-signed
certificate: the CA is verified AND the SPKI pin is checked before a byte of the
request is sent.
"""

from __future__ import annotations

import datetime
import http.server
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import NameOID

from vendor_cp.deployment.target_api.client import PinnedHttpsTransport, spki_sha256


class _Handler(http.server.BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
        type(self).seen.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_a: object) -> None:
        return


def _certificate(tmp_path: Path) -> tuple[Path, Path, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return cert_path, key_path, cert.public_bytes(Encoding.DER)


@pytest.fixture
def server(tmp_path: Path) -> Iterator[tuple[int, Path, str]]:
    cert_path, key_path, der = _certificate(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    _Handler.seen = []
    try:
        yield httpd.server_address[1], cert_path, spki_sha256(der)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_the_pinned_key_is_served_and_the_request_goes_through(
    server: tuple[int, Path, str],
) -> None:
    port, ca, pin = server
    transport = PinnedHttpsTransport(
        f"https://localhost:{port}", spki_pins=[pin], ca_file=str(ca)
    )
    answer = transport.request("GET", "/x", [("X-Test", "1")], b"")
    assert (answer.status, answer.body) == (200, b"ok")
    assert _Handler.seen == ["/x"]


def test_a_certificate_that_is_not_the_pinned_key_gets_no_request(
    server: tuple[int, Path, str],
) -> None:
    port, ca, _ = server
    transport = PinnedHttpsTransport(
        f"https://localhost:{port}", spki_pins=["0" * 64], ca_file=str(ca)
    )
    with pytest.raises(OSError, match="pinned"):
        transport.request("GET", "/never", [], b"")
    assert _Handler.seen == []


def test_the_ca_is_still_verified_besides_the_pin(
    server: tuple[int, Path, str],
) -> None:
    port, _, pin = server
    transport = PinnedHttpsTransport(
        f"https://localhost:{port}", spki_pins=[pin], ca_file=None
    )
    with pytest.raises(OSError):
        transport.request("GET", "/never", [], b"")
    assert _Handler.seen == []


@pytest.mark.parametrize(
    ("url", "pins"),
    [
        ("http://cp.example.test", ["a" * 64]),
        ("https://cp.example.test/", ["a" * 64]),
        ("https://cp.example.test/base", ["a" * 64]),
        ("https://cp.example.test", []),
        ("https://cp.example.test", ["A" * 64]),
        ("https://cp.example.test", ["short"]),
    ],
)
def test_a_transport_without_a_pin_or_off_https_cannot_be_built(
    url: str, pins: list[str]
) -> None:
    with pytest.raises(ValueError):
        PinnedHttpsTransport(url, spki_pins=pins, ca_file=None)
