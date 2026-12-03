"""R3 H3/M2: release evidence is signed through a dedicated transit key, and the
repository, workflow and revision come from the catalogue, never from flags."""

# ruff: noqa: F811, S108
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_target_transit_custody import (  # noqa: F401  (stub fixture)
    _identity_file,  # noqa: F401  (shared helper)
    _Stub,
    stub,
)

from vendor_cp.cli import commands
from vendor_cp.cli.exits import Refusal
from vendor_cp.deployment import transit_custody as transit
from vendor_cp.deployment.target_refusals import FoundationBindingsUnavailable
from vendor_cp.release_evidence import evidence_signing as ev

REVISION = "c" * 40


@pytest.fixture
def control(monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    class _Fp:
        def __init__(self, canonical: str) -> None:
            self.canonical = canonical

        @classmethod
        def from_public_key_b64(cls, value: str) -> _Fp:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            return cls("sha256:" + hashlib.sha256(raw).hexdigest())

    module = ModuleType("dotmac_deployment_control")
    module.PublicKeyFingerprintV1 = _Fp  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "dotmac_deployment_control", module)


def _config(tmp_path: Path, stub: Any, **over: Any) -> str:
    key = Ed25519PrivateKey.generate()
    stub.keys["ev-key"] = key
    identity = _identity_file(tmp_path, key, "platform_release_evidence", "ev-1")
    document: dict[str, Any] = {
        "mount": "transit-test",
        "release_evidence_key": "ev-key",
        "key_version": 1,
        "identity": str(identity),
        "socket": stub.path,
    }
    document.update(over)
    path = tmp_path / "evidence-config.json"
    path.write_text(json.dumps(document))
    return str(path)


def test_evidence_is_signed_by_the_dedicated_key_once(
    tmp_path: Path, stub: Any, control: None
) -> None:
    config = transit.load_evidence_config(_config(tmp_path, stub))
    identity, sign = transit.build_evidence_signer(
        config, b"s.TESTONLYtoken1234567890", owner_uid=os.getuid()
    )
    raw = sign(b"canonical-document")
    assert identity.verify_signature(
        b"canonical-document", base64.urlsafe_b64encode(raw).decode().rstrip("=")
    )
    assert stub.requests[0]["path"].endswith("/sign/ev-key")
    assert stub.requests[0]["body"]["key_version"] == 1
    with pytest.raises(FoundationBindingsUnavailable):
        sign(b"second")


@pytest.mark.parametrize(
    "over",
    [
        {"extra": "x"},
        {"key_version": 2},
        {"release_evidence_key": "licensing-key"},
        {"mount": "secret-x"},
        {"socket": "relative.sock"},
    ],
)
def test_the_evidence_config_is_closed_and_strict(
    tmp_path: Path, stub: Any, control: None, over: dict[str, Any]
) -> None:
    with pytest.raises(FoundationBindingsUnavailable):
        transit.load_evidence_config(_config(tmp_path, stub, **over))


def test_the_evidence_policy_names_one_key_and_not_the_others(
    tmp_path: Path, stub: Any, control: None
) -> None:
    config = transit.load_evidence_config(_config(tmp_path, stub))
    policy = transit.render_evidence_policy(config)
    assert policy.count("path ") == 1 and "transit-test/sign/ev-key" in policy
    assert "auth-key" not in policy and "disp-key" not in policy
    role = transit.render_evidence_token_role("192.0.2.9/32")
    assert role["token_num_uses"] == 1
    assert role["allowed_policies"] == [transit.EVIDENCE_POLICY_NAME]
    # the two existing policies do not name the evidence key
    two = transit.TransitCustodyConfig(
        "transit-test", "auth-key", "disp-key", 1, "/a", "/b", "/s"
    )
    assert "ev-key" not in transit.render_policy(two)


def test_the_evidence_client_refuses_any_other_key(
    tmp_path: Path, stub: Any, control: None
) -> None:
    config = transit.load_evidence_config(_config(tmp_path, stub))
    client = transit.EvidenceTransitClient(config, b"s.TESTONLYtoken1234567890")  # type: ignore[arg-type]
    with pytest.raises(FoundationBindingsUnavailable):
        client.sign("auth-key", b"x")
    assert stub.requests == []


# ── M2: the expectation comes from the catalogue ────────────────────────────


class _Db:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self, _query: Any) -> list[Any]:
        return self._rows


def _artifact(**over: Any) -> Any:
    values = {
        "artifact_ref": "ghcr.io/example-org/example-product@sha256:" + "a" * 64,
        "source_revision": REVISION,
    }
    values.update(over)
    return SimpleNamespace(**values)


def test_the_expectation_is_derived_from_the_catalogued_release() -> None:
    expected = ev.registered_expectation(
        _Db([_artifact()]), product_code="p", product_version="1", run_id="9"
    )
    assert expected.repository == "example-org/example-product"
    assert expected.workflow_path == ev.IMAGE_WORKFLOW_PATH
    assert expected.source_revision == REVISION


@pytest.mark.parametrize(
    ("rows", "code"),
    [
        ([], "release-not-exactly-one-image"),
        ([_artifact(), _artifact()], "release-not-exactly-one-image"),
        (
            [_artifact(artifact_ref="registry.example/x/y@sha256:" + "a" * 64)],
            "release-image-not-ghcr",
        ),
        ([_artifact(source_revision=None)], "release-has-no-source-revision"),
    ],
)
def test_an_unregistered_or_unusable_release_is_refused(
    rows: list[Any], code: str
) -> None:
    with pytest.raises(ev.GhRunRefused) as caught:
        ev.registered_expectation(
            _Db(rows), product_code="p", product_version="1", run_id="9"
        )
    assert caught.value.code == code


def test_the_verb_has_no_repository_workflow_or_revision_flag() -> None:
    from vendor_cp.cli import build_parser

    text = build_parser().format_help()
    parser = build_parser()
    release = next(
        a
        for a in parser._subparsers._group_actions[0]
        .choices["release"]
        ._subparsers._group_actions[0]
        .choices.items()
        if a[0] == "sign-evidence"
    )[1]
    options = {o for a in release._actions for o in a.option_strings}
    assert not options & {"--repository", "--workflow-path", "--source-revision"}
    assert {
        "--product-code",
        "--product-version",
        "--custody",
        "--custody-config",
    } <= options
    assert text


def test_the_verb_refuses_without_custody_before_the_database_or_gh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        commands, "platform_db", lambda: pytest.fail("the database was touched")
    )
    args = argparse.Namespace(
        product_code="p",
        product_version="1",
        run_id="9",
        gh_path="/x",
        gh_sha256="sha256:0",
        out_dir="/tmp",
        custody=None,
        custody_config=None,
    )
    with pytest.raises(Refusal) as caught:
        commands.release_sign_evidence(args)
    assert "custody_not_configured" in caught.value.message


def test_a_signature_from_another_key_is_refused_before_it_leaves_custody(
    tmp_path: Path, stub: Any, control: None
) -> None:
    """N4: the config names a key whose signature the pinned identity does not
    verify (here the stub's dispatch key, as when an a2-role token is piped)."""
    path = _config(tmp_path, stub, release_evidence_key="disp-key")
    config = transit.load_evidence_config(path)
    _, sign = transit.build_evidence_signer(
        config, b"s.TESTONLYtoken1234567890", owner_uid=os.getuid()
    )
    with pytest.raises(FoundationBindingsUnavailable) as caught:
        sign(b"canonical-document")
    assert "does not verify" in str(caught.value)
    assert len(stub.requests) == 1  # it signed, and the result was refused


def test_a_signature_that_verifies_is_returned_unchanged(
    tmp_path: Path, stub: Any, control: None
) -> None:
    config = transit.load_evidence_config(_config(tmp_path, stub))
    _, sign = transit.build_evidence_signer(
        config, b"s.TESTONLYtoken1234567890", owner_uid=os.getuid()
    )
    raw = sign(b"another-document")
    assert len(raw) == 64
    stub.keys["ev-key"].public_key().verify(raw, b"another-document")
