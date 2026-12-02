"""Foundation execution-bindings: the pure parts of the entry-point module.

The verifier and the trust-policy derivation are real production code paths.
The lazy composition, the providers and the refusals are in
`test_target_bindings.py`; Foundation itself is not a CP dependency, so its
types are stubbed at the import boundary there.
"""

from __future__ import annotations

import base64
import json
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from vendor_cp.deployment.foundation_bindings import (
    ENTRY_POINT_NAME,
    Ed25519AttestationVerifier,
    FoundationBindingsUnavailable,
    execution_context_source,
    trust_policy_from_resolved_context,
)


def _raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def test_ed25519_verifier_accepts_a_real_signature() -> None:
    key = Ed25519PrivateKey.generate()
    message = b"envelope signed bytes"
    signature = base64.b64encode(key.sign(message)).decode("ascii")
    verifier = Ed25519AttestationVerifier()
    assert verifier.verify(
        public_key=_raw_public(key),
        algorithm="ed25519",
        message=message,
        signature=signature,
    )


def test_ed25519_verifier_refuses_tampering_and_wrong_shapes() -> None:
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    message = b"envelope signed bytes"
    signature = base64.b64encode(key.sign(message)).decode("ascii")
    verifier = Ed25519AttestationVerifier()
    assert not verifier.verify(
        public_key=_raw_public(key),
        algorithm="ed25519",
        message=b"tampered",
        signature=signature,
    )
    assert not verifier.verify(
        public_key=_raw_public(other),
        algorithm="ed25519",
        message=message,
        signature=signature,
    )
    assert not verifier.verify(
        public_key=_raw_public(key),
        algorithm="hmac-sha256",
        message=message,
        signature=signature,
    )
    assert not verifier.verify(
        public_key=b"short",
        algorithm="ed25519",
        message=message,
        signature=signature,
    )
    assert not verifier.verify(
        public_key=_raw_public(key),
        algorithm="ed25519",
        message=message,
        signature="not base64!!",
    )


def test_trust_policy_derivation_maps_resolved_context_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded: dict[str, Any] = {}

    class _Root:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    class _Policy:
        def __init__(self, **kwargs: Any) -> None:
            recorded.update(kwargs)

    fake = ModuleType("dotmac_deployment_foundation")
    fake.AttestationTrustRootV2 = _Root  # type: ignore[attr-defined]
    fake.AttestationTrustPolicy = _Policy  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "dotmac_deployment_foundation", fake)

    instant = datetime(2026, 11, 7, tzinfo=UTC)

    def _root(version: str) -> SimpleNamespace:
        return SimpleNamespace(
            public_key_fingerprint="a" * 16,
            public_key_base64="a2V5",
            purpose="candidate",
            custody_domain="ci",
            issuer="cp",
            key_id="k1",
            algorithm="ed25519",
            root_version=version,
            not_before=instant,
            not_after=instant,
            revoked=False,
        )

    resolved = SimpleNamespace(
        candidate_root=_root("v1"),
        installed_root=_root("v2"),
        candidate_audience="aud-c",
        installed_audience="aud-i",
    )
    trust_policy_from_resolved_context(resolved)
    candidate = recorded["candidate_roots"][0]
    assert candidate.kwargs["trust_root_version"] == "v1"
    assert candidate.kwargs["not_before"] == "2026-11-07T00:00:00Z"
    assert recorded["installed_roots"][0].kwargs["trust_root_version"] == "v2"
    assert recorded["candidate_audience"] == "aud-c"
    assert recorded["installed_audience"] == "aud-i"


def test_execution_context_source_constructs_exact_type_and_refuses_extra_keys(
    tmp_path: Path,
) -> None:
    import dataclasses

    @dataclasses.dataclass(frozen=True)
    class _Context:
        target_id: str
        target_ref: str
        host_id: str

    path = tmp_path / "context.json"
    document = {"target_id": "7", "target_ref": "lane3-target", "host_id": "host-1"}
    path.write_text(json.dumps(document), encoding="utf-8")
    source = execution_context_source(str(path), _Context)
    assert source() == _Context(**document)

    path.write_text(json.dumps({**document, "surprise": "x"}), encoding="utf-8")
    with pytest.raises(FoundationBindingsUnavailable):
        source()


# ── target-side composition order and wiring ────────────────────────────────


def test_entry_point_declared_exactly_once_with_matching_name() -> None:
    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    document = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    plugins = document["tool"]["poetry"]["plugins"][
        "dotmac_deployment_foundation.execution_bindings"
    ]
    assert plugins == {
        ENTRY_POINT_NAME: "vendor_cp.deployment.foundation_bindings:bindings"
    }
    assert ENTRY_POINT_NAME != "compose-host"
