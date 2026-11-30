"""Synthetic normal input admission; no live API, credential or package execution."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import urllib.request
import warnings
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import ANY, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import normal_private_inputs as consumer  # noqa: E402


class NormalInputsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.profile = {
            "run_id": "123",
            "run_attempt": "2",
            "producer_sha": "a" * 40,
            "workflow_sha256": "b" * 64,
        }
        self.binding = {
            "repository": consumer.REPOSITORY,
            "reviewed-pr": "275",
            "reviewed-head": "c" * 40,
            "tooling-revision": consumer.baseline.TOOLING_REVISION,
            "tooling-sha256": consumer.baseline.BINDER_SHA256,
            "github_run_id": "123",
            "github_run_attempt": "2",
            "trusted-main-sha": "a" * 40,
            "workflow-ref": (
                f"{consumer.REPOSITORY}/{consumer.WORKFLOW}@refs/heads/main"
            ),
            "workflow-sha": "a" * 40,
            "workflow-file-sha256": "b" * 64,
            "manifest-sha256": consumer.baseline.BOOTSTRAP_PAIR_HASHES[
                "bootstrap-main"
            ],
            "lock-sha256": consumer.baseline.LOCK_SHA256,
        }
        self.payloads = {
            name: ("synthetic:" + name).encode() for name in consumer.data_names()
        }
        # Test archive/container mechanics using synthetic bytes, never real
        # package contents. Production's reviewed tuple is independently checked.
        self.real_fixed = consumer.fixed_files
        fixed = {
            name: (
                hashlib.sha256(self.payloads[name]).hexdigest(),
                len(self.payloads[name]),
            )
            for name in consumer.fixed_files()
        }
        mocked = patch.object(consumer, "fixed_files", return_value=fixed)
        mocked.start()
        self.addCleanup(mocked.stop)
        self.document = {
            "schema": consumer.SCHEMA,
            "binding": self.binding,
            "excluded_kernel": "0.1.0a99",
            "files": {
                name: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
                for name, data in self.payloads.items()
            },
        }
        repo = {
            "id": consumer.REPOSITORY_ID,
            "full_name": consumer.REPOSITORY,
            "private": False,
        }
        self.run = {
            "id": 123,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": "a" * 40,
            "path": consumer.WORKFLOW,
            "repository": repo,
            "head_repository": repo,
        }
        self.artifact = {
            "id": 456,
            "name": "cp-private-artifacts-123-2",
            "expired": False,
            "expires_at": "2099-01-01T00:00:00Z",
            "workflow_run": {
                "id": 123,
                "repository_id": consumer.REPOSITORY_ID,
                "head_repository_id": consumer.REPOSITORY_ID,
                "head_branch": "main",
                "head_sha": "a" * 40,
            },
        }
        self.archive()

    def archive(self, *, payloads=None, document=None, extra=None, mode=None) -> bytes:
        members = dict(self.payloads if payloads is None else payloads)
        members["normal-inputs.json"] = json.dumps(
            self.document if document is None else document
        ).encode()
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in list(members.items()) + (extra or []):
                item = zipfile.ZipInfo(name)
                item.create_system = 3
                item.external_attr = (mode or (stat.S_IFREG | 0o644)) << 16
                archive.writestr(item, data)
        data = stream.getvalue()
        self.artifact.update(
            size_in_bytes=len(data), digest="sha256:" + hashlib.sha256(data).hexdigest()
        )
        return data

    def admitted(self) -> tuple[Path, dict]:
        data = self.archive()
        consumer.admit_metadata(self.run, self.artifact, self.profile)
        members = consumer.archive_members(data, self.artifact, self.profile)
        out = self.root / "inputs"
        out.mkdir()
        for name, payload in members.items():
            path = out / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        origin = {
            "schema": consumer.ORIGIN_SCHEMA,
            "profile": self.profile,
            "repository": consumer.REPOSITORY,
            "checkout_head": "d" * 40,
            "reviewed_head": "c" * 40,
            "archive_sha256": self.artifact["digest"][7:],
            "normal_producer_admission": True,
        }
        (out / "normal-origin.json").write_text(json.dumps(origin))
        return out, origin

    def test_synthetic_normal_bundle_admits_and_rechecks_without_host_env(self):
        out, origin = self.admitted()
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(consumer.verify_inputs(out), origin)
        self.assertEqual(
            len(list(path for path in out.rglob("*") if path.is_file())), 29
        )

    def test_production_reviewed_tuple_is_exact_and_never_pins_old_pages(self):
        records = self.real_fixed()
        self.assertEqual(len(records), 20)
        self.assertEqual(sum(name.startswith("files/") for name in records), 16)
        self.assertEqual(sum(name.startswith("pairs/") for name in records), 4)
        self.assertFalse(any(name.startswith("upstream-pages/") for name in records))
        document = copy.deepcopy(self.document)
        with patch.object(consumer, "fixed_files", side_effect=self.real_fixed):
            with self.assertRaises(consumer.Refusal):
                consumer.manifest_document(document, self.profile)
            for name, (digest, size) in records.items():
                document["files"][name] = {"sha256": digest, "size": size}
            consumer.manifest_document(document, self.profile)

    def v2_fixture(self):
        selected = consumer.baseline.NORMAL_A18_ID
        fixed = self.real_fixed(selected)
        payloads = {
            name: ("synthetic v2:" + name).encode()
            for name in set(fixed)
            | {f"upstream-pages/{name}.html" for name in consumer.baseline.PRIVATE}
        }
        document = copy.deepcopy(self.document)
        document.update(schema=consumer.SCHEMA_V2, baseline_id=selected)
        document["binding"].update(
            {
                "manifest-sha256": consumer.baseline.NORMAL_A18_MANIFEST,
                "lock-sha256": consumer.baseline.NORMAL_A18_LOCK,
            }
        )
        document["files"] = {
            name: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            for name, data in payloads.items()
        }
        synthetic_fixed = {
            name: (document["files"][name]["sha256"], document["files"][name]["size"])
            for name in fixed
        }
        return payloads, document, synthetic_fixed

    def test_v2_trusted_union_and_schema_are_exact(self):
        selected = consumer.baseline.NORMAL_A18_ID
        records = self.real_fixed(selected)
        self.assertEqual(len(records), 22)
        self.assertEqual(sum(name.startswith("files/") for name in records), 18)
        self.assertEqual(
            records["pairs/historical/poetry.lock"],
            self.real_fixed()["pairs/historical/poetry.lock"],
        )
        payloads, document, fixed = self.v2_fixture()
        with patch.object(consumer, "fixed_files", return_value=fixed):
            data = self.archive(payloads=payloads, document=document)
            self.assertEqual(
                len(consumer.archive_members(data, self.artifact, self.profile)), 30
            )
            for key, value in (
                ("schema", "dotmac.cp-private-inputs/3"),
                ("schema", []),
                ("baseline_id", "unknown"),
                ("baseline_id", None),
            ):
                changed = dict(document, **{key: value})
                with (
                    self.subTest(key=key, value=value),
                    self.assertRaises(consumer.Refusal),
                ):
                    consumer.manifest_document(changed, self.profile)
            v1 = dict(document, schema=consumer.SCHEMA)
            with self.assertRaises(consumer.Refusal):
                consumer.manifest_document(v1, self.profile)

    def test_v2_mounted_closure_rechecks_and_index_offers_both_control_versions(self):
        payloads, document, fixed = self.v2_fixture()
        self.payloads, self.document = payloads, document
        with patch.object(consumer, "fixed_files", return_value=fixed):
            out, origin = self.admitted()
            self.assertEqual(consumer.verify_inputs(out), origin)
            index = self.root / "index"
            consumer.install_index(out, index)
            page = (
                index / "baseline/simple/dotmac-deployment-control/index.html"
            ).read_text()
            self.assertIn("0.1.0a17-py3-none-any.whl", page)
            self.assertIn("0.1.0a18-py3-none-any.whl", page)
            self.assertEqual(len(list((index / "baseline/files").iterdir())), 18)
            (out / "pairs/historical/poetry.lock").write_bytes(b"changed")
            with self.assertRaises(consumer.Refusal):
                consumer.verify_inputs(out)

    def test_v2_refuses_cross_baseline_missing_historical_extra_and_tampering(self):
        payloads, document, fixed = self.v2_fixture()
        with patch.object(consumer, "fixed_files", return_value=fixed):
            for key, value in (
                ("manifest-sha256", self.binding["manifest-sha256"]),
                ("lock-sha256", self.binding["lock-sha256"]),
            ):
                changed = copy.deepcopy(document)
                changed["binding"][key] = value
                with self.subTest(key=key), self.assertRaises(consumer.Refusal):
                    consumer.manifest_document(changed, self.profile)
            historical = "files/dotmac_deployment_control-0.1.0a17.tar.gz"
            missing = dict(payloads)
            missing.pop(historical)
            changed_bytes = dict(payloads, **{historical: b"tampered"})
            for values, extra in (
                (missing, None),
                (changed_bytes, None),
                (payloads, [("../escape", b"unsafe")]),
                (payloads, [("files/extra", b"extra")]),
            ):
                with self.assertRaises(consumer.Refusal):
                    consumer.archive_members(
                        self.archive(payloads=values, document=document, extra=extra),
                        self.artifact,
                        self.profile,
                    )
            changed = copy.deepcopy(document)
            names = ["pairs/bootstrap-main/poetry.lock", "pairs/historical/poetry.lock"]
            changed["files"][names[0]], changed["files"][names[1]] = (
                changed["files"][names[1]],
                changed["files"][names[0]],
            )
            with self.assertRaises(consumer.Refusal):
                consumer.manifest_document(changed, self.profile)

    def test_v2_zip_rejects_duplicate_manifest_and_oversized_json(self):
        payloads, document, fixed = self.v2_fixture()
        with patch.object(consumer, "fixed_files", return_value=fixed):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                data = self.archive(
                    payloads=payloads,
                    document=document,
                    extra=[("normal-inputs.json", json.dumps(document).encode())],
                )
            with self.assertRaises(consumer.Refusal):
                consumer.archive_members(data, self.artifact, self.profile)
            oversized = dict(document, padding="x" * consumer.MAX_JSON)
            with self.assertRaises(consumer.Refusal):
                consumer.archive_members(
                    self.archive(payloads=payloads, document=oversized),
                    self.artifact,
                    self.profile,
                )
            duplicate = (
                json.dumps(document)
                .replace(
                    '"schema":', '"schema": "dotmac.cp-private-inputs/2", "schema":', 1
                )
                .encode()
            )
            with self.assertRaises(consumer.Refusal):
                consumer.json_document(duplicate)

    def test_v2_exact_tuple_cannot_be_redefined_by_manifest(self):
        _, document, _ = self.v2_fixture()
        with patch.object(consumer, "fixed_files", side_effect=self.real_fixed):
            for name, (digest, size) in self.real_fixed(
                consumer.baseline.NORMAL_A18_ID
            ).items():
                document["files"][name] = {"sha256": digest, "size": size}
            consumer.manifest_document(document, self.profile)
            name = "files/dotmac_deployment_control-0.1.0a18.tar.gz"
            document["files"][name]["sha256"] = "f" * 64
            with self.assertRaises(consumer.Refusal):
                consumer.manifest_document(document, self.profile)

    def test_profile_is_closed_and_typed(self):
        self.assertEqual(consumer.profile_document(self.profile), self.profile)
        for key in self.profile:
            for value in (None, True, 123, "", "latest", "0", "A" * 64):
                changed = dict(self.profile, **{key: value})
                with (
                    self.subTest(key=key, value=value),
                    self.assertRaises(consumer.Refusal),
                ):
                    consumer.profile_document(changed)
        with self.assertRaises(consumer.Refusal):
            consumer.profile_document(dict(self.profile, fallback=True))

    def test_json_rejects_invalid_utf8_duplicate_and_nonobject(self):
        for data in (
            b"\xff",
            b'{"x":1,"x":2}',
            b'{"x":{"y":1,"y":2}}',
            b"[]",
            b"{}" * 100000,
        ):
            with self.subTest(data=data[:40]), self.assertRaises(consumer.Refusal):
                consumer.json_document(data)

    def test_metadata_refuses_wrong_run_fields(self):
        for key, value in {
            "id": 124,
            "run_attempt": 3,
            "status": "in_progress",
            "conclusion": "failure",
            "event": "pull_request",
            "head_branch": "other",
            "head_sha": "e" * 40,
            "path": ".github/workflows/other.yml",
            "repository": {},
            "head_repository": {},
        }.items():
            with self.subTest(key=key), self.assertRaises(consumer.Refusal):
                consumer.admit_metadata(
                    dict(self.run, **{key: value}), self.artifact, self.profile
                )

    def test_metadata_refuses_wrong_repository_identity_or_private_state(self):
        for field in ("repository", "head_repository"):
            for key, value in (
                ("id", True),
                ("id", 1),
                ("full_name", "attacker/cp"),
                ("private", True),
            ):
                run = copy.deepcopy(self.run)
                run[field][key] = value
                with (
                    self.subTest(field=field, key=key),
                    self.assertRaises(consumer.Refusal),
                ):
                    consumer.admit_metadata(run, self.artifact, self.profile)

    def test_metadata_refuses_artifact_identity_digest_size_and_expiry(self):
        for key, value in {
            "id": False,
            "name": "cp-private-artifacts-123-1",
            "expired": True,
            "digest": "md5:" + "f" * 32,
            "size_in_bytes": consumer.MAX_ARCHIVE + 1,
            "expires_at": "2020-01-01T00:00:00Z",
        }.items():
            with self.subTest(key=key), self.assertRaises(consumer.Refusal):
                consumer.admit_metadata(
                    self.run, dict(self.artifact, **{key: value}), self.profile
                )
        for expiry in (None, 123, "invalid", "2099-01-01T00:00:00"):
            with self.subTest(expiry=expiry), self.assertRaises(consumer.Refusal):
                consumer.admit_metadata(
                    self.run, dict(self.artifact, expires_at=expiry), self.profile
                )
        with self.assertRaises(consumer.Refusal):
            consumer.admit_metadata(
                self.run, self.artifact, self.profile, datetime(2100, 1, 1, tzinfo=UTC)
            )

    def test_artifact_parent_must_match_run_repository_and_head(self):
        for key, value in (
            ("id", 999),
            ("repository_id", 1),
            ("head_repository_id", 1),
            ("head_branch", "other"),
            ("head_sha", "e" * 40),
        ):
            changed = copy.deepcopy(self.artifact)
            changed["workflow_run"][key] = value
            with self.subTest(key=key), self.assertRaises(consumer.Refusal):
                consumer.admit_metadata(self.run, changed, self.profile)

    def test_every_receipt_coordinate_is_bound(self):
        for key in self.binding:
            document = copy.deepcopy(self.document)
            document["binding"][key] = "wrong"
            with self.subTest(key=key), self.assertRaises(consumer.Refusal):
                consumer.manifest_document(document, self.profile)
        for key in ("schema", "excluded_kernel", "files", "binding"):
            document = copy.deepcopy(self.document)
            document.pop(key)
            with self.subTest(key=key), self.assertRaises(consumer.Refusal):
                consumer.manifest_document(document, self.profile)

    def test_new_upstream_page_hash_is_accepted_but_reviewed_file_change_is_not(self):
        document = copy.deepcopy(self.document)
        document["files"]["upstream-pages/dotmac-kernel.html"] = {
            "sha256": "f" * 64,
            "size": 123,
        }
        consumer.manifest_document(document, self.profile)
        name = next(iter(consumer.fixed_files()))
        document["files"][name]["sha256"] = "f" * 64
        with self.assertRaises(consumer.Refusal):
            consumer.manifest_document(document, self.profile)

    def test_archive_rejects_missing_extra_duplicate_and_unsafe_paths(self):
        name = next(iter(self.payloads))
        missing = dict(self.payloads)
        missing.pop(name)
        cases = [self.archive(payloads=missing)]
        for extra in ("../escape", "/absolute", "files/extra.whl", name):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                cases.append(self.archive(extra=[(extra, b"extra")]))
        for data in cases:
            metadata = dict(
                self.artifact,
                size_in_bytes=len(data),
                digest="sha256:" + hashlib.sha256(data).hexdigest(),
            )
            with self.assertRaises(consumer.Refusal):
                consumer.archive_members(data, metadata, self.profile)
        for mode in (
            stat.S_IFLNK | 0o777,
            stat.S_IFREG | 0o755,
            stat.S_IFDIR | 0o755,
            stat.S_IFIFO | 0o600,
        ):
            with self.subTest(mode=mode), self.assertRaises(consumer.Refusal):
                consumer.archive_members(
                    self.archive(mode=mode), self.artifact, self.profile
                )

    def test_archive_rejects_api_or_manifest_byte_substitution(self):
        data = self.archive()
        for metadata in (
            dict(self.artifact, digest="sha256:" + "f" * 64),
            dict(self.artifact, size_in_bytes=len(data) + 1),
        ):
            with self.assertRaises(consumer.Refusal):
                consumer.archive_members(data, metadata, self.profile)
        changed = dict(self.payloads)
        name = next(iter(changed))
        changed[name] = b"x" * len(changed[name])
        with self.assertRaises(consumer.Refusal):
            consumer.archive_members(
                self.archive(payloads=changed), self.artifact, self.profile
            )
        with self.assertRaises(consumer.Refusal):
            consumer.archive_members(
                b"not a zip",
                dict(
                    self.artifact,
                    size_in_bytes=9,
                    digest="sha256:" + hashlib.sha256(b"not a zip").hexdigest(),
                ),
                self.profile,
            )

    def test_manifest_refuses_invalid_records_and_oversized_pages(self):
        for value in (
            {"sha256": "f" * 64, "size": True},
            {"sha256": "f" * 64, "size": consumer.MAX_PAGE + 1},
            {"sha256": "f" * 64, "size": 0},
            {"sha256": "f" * 64, "size": 1, "extra": 1},
        ):
            document = copy.deepcopy(self.document)
            document["files"]["upstream-pages/dotmac-kernel.html"] = value
            with self.subTest(value=value), self.assertRaises(consumer.Refusal):
                consumer.manifest_document(document, self.profile)

    def test_verify_rejects_changed_origin_fields(self):
        out, origin = self.admitted()
        for key, value in (
            ("schema", "FINITE_PUBLIC_OPERATOR_BOOTSTRAP"),
            ("repository", "other/repo"),
            ("reviewed_head", "e" * 40),
            ("archive_sha256", "bad"),
            ("normal_producer_admission", False),
            ("extra", True),
        ):
            (out / "normal-origin.json").write_text(
                json.dumps(dict(origin, **{key: value}))
            )
            with self.subTest(key=key), self.assertRaises(consumer.Refusal):
                consumer.verify_inputs(out)
        changed = copy.deepcopy(origin)
        changed["profile"]["run_attempt"] = "3"
        (out / "normal-origin.json").write_text(json.dumps(changed))
        with self.assertRaises(consumer.Refusal):
            consumer.verify_inputs(out)

    def test_verify_rejects_extra_missing_symlink_and_replacement(self):
        out, _ = self.admitted()
        extra = out / "extra"
        extra.write_bytes(b"extra")
        with self.assertRaises(consumer.Refusal):
            consumer.verify_inputs(out)
        extra.unlink()
        extra.mkdir()
        with self.assertRaises(consumer.Refusal):
            consumer.verify_inputs(out)
        extra.rmdir()
        path = out / next(iter(self.payloads))
        original = path.read_bytes()
        path.unlink()
        with self.assertRaises(consumer.Refusal):
            consumer.verify_inputs(out)
        target = self.root / "other"
        target.write_bytes(original)
        path.symlink_to(target)
        with self.assertRaises(consumer.Refusal):
            consumer.verify_inputs(out)
        path.unlink()
        path.write_bytes(b"x" * len(original))
        with self.assertRaises(consumer.Refusal):
            consumer.verify_inputs(out)

    def test_redirect_strips_auth_and_refuses_unapproved_origins(self):
        request = urllib.request.Request(
            "https://api.github.com/example",
            headers={"Authorization": "Bearer synthetic"},
        )
        redirect = consumer.DownloadRedirect()
        for url in (
            "https://example.blob.core.windows.net/path",
            "https://example.actions.githubusercontent.com/path",
        ):
            result = redirect.redirect_request(request, None, 302, "", {}, url)
            self.assertIsNone(result.get_header("Authorization"))
        for url in (
            "http://x.blob.core.windows.net/path",
            "https://api.github.com/path",
            "https://x.blob.core.windows.net.evil/path",
            "https://user@x.blob.core.windows.net/path",
            "https://x.actions.githubusercontent.com:444/path",
        ):
            with self.subTest(url=url), self.assertRaises(consumer.Refusal):
                redirect.redirect_request(request, None, 302, "", {}, url)

    def test_fetch_fallback_only_when_profile_absent(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(consumer.baseline, "bootstrap_fetch") as fallback,
        ):
            consumer.fetch(self.root / "absent")
            fallback.assert_called_once()
        for value in ("{}", "malformed", " "):
            with (
                patch.dict(
                    os.environ, {"CP_PRIVATE_INPUTS_PROFILE": value}, clear=True
                ),
                patch.object(consumer.baseline, "bootstrap_fetch") as fallback,
            ):
                with self.assertRaises(consumer.Refusal):
                    consumer.fetch(self.root / "invalid")
                fallback.assert_not_called()

    def test_synthetic_fetch_verifies_external_metadata_then_actual_checkout(self):
        data = self.archive()
        responses = [
            json.dumps(self.run).encode(),
            json.dumps({"total_count": 1, "artifacts": [self.artifact]}).encode(),
            data,
        ]
        identity = {"checkout_head": "d" * 40}
        env = {
            "CP_PRIVATE_INPUTS_PROFILE": json.dumps(self.profile),
            "GITHUB_TOKEN": "synthetic",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(consumer, "api_read", side_effect=responses) as api,
            patch.object(
                consumer, "checkout_identity", return_value=identity
            ) as checkout,
        ):
            out = self.root / "fetched"
            consumer.fetch(out)
        self.assertEqual(api.call_count, 3)
        checkout.assert_called_once_with(self.binding)
        self.assertTrue(consumer.verify_inputs(out)["normal_producer_admission"])
        self.assertNotIn(b"synthetic", (out / "normal-origin.json").read_bytes())

    def test_invalid_run_never_downloads_or_falls_back(self):
        run = dict(self.run, conclusion="failure")
        responses = [
            json.dumps(run).encode(),
            json.dumps({"total_count": 1, "artifacts": [self.artifact]}).encode(),
        ]
        env = {
            "CP_PRIVATE_INPUTS_PROFILE": json.dumps(self.profile),
            "GITHUB_TOKEN": "synthetic",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(consumer, "api_read", side_effect=responses) as api,
            patch.object(consumer.baseline, "bootstrap_fetch") as fallback,
        ):
            with self.assertRaises(consumer.Refusal):
                consumer.fetch(self.root / "refused")
            self.assertEqual(api.call_count, 2)
            fallback.assert_not_called()
        self.assertFalse((self.root / "refused").exists())

    def test_install_selects_shared_owner_without_changing_globals(self):
        out, _ = self.admitted()
        with patch.object(consumer.baseline, "shared_install", create=True) as shared:
            consumer.install(out, True)
            shared.assert_called_once_with(
                out,
                True,
                verify_inputs=consumer.verify_inputs,
                origin="PROTECTED_MAIN_PRIVATE_INPUTS",
                pair_validator=ANY,
                index_builder=ANY,
            )
        with patch.object(consumer.baseline, "bootstrap_install") as finite:
            consumer.install(self.root / "finite")
            finite.assert_called_once_with(self.root / "finite", False)

    def test_streamed_api_download_hash_cap_and_fixed_origin(self):
        payload = b"synthetic zip bytes"
        for cap, digest, admitted in (
            (len(payload), hashlib.sha256(payload).hexdigest(), True),
            (len(payload) - 1, hashlib.sha256(payload).hexdigest(), False),
            (len(payload), "f" * 64, False),
        ):
            opener = unittest.mock.MagicMock()
            opener.open.return_value.__enter__.return_value = io.BytesIO(payload)
            with patch.object(
                consumer.urllib.request, "build_opener", return_value=opener
            ):
                if admitted:
                    result = consumer.api_read(
                        f"/repos/{consumer.REPOSITORY}/actions/artifacts/456/zip",
                        "synthetic",
                        cap,
                        download=True,
                        expected_sha256=digest,
                    )
                    self.assertEqual(result, payload)
                    request = opener.open.call_args.args[0]
                    self.assertTrue(
                        request.full_url.startswith("https://api.github.com/")
                    )
                    self.assertEqual(opener.open.call_args.kwargs["timeout"], 60)
                else:
                    with self.assertRaises(consumer.Refusal):
                        consumer.api_read(
                            f"/repos/{consumer.REPOSITORY}/actions/artifacts/456/zip",
                            "synthetic",
                            cap,
                            download=True,
                            expected_sha256=digest,
                        )
        with self.assertRaises(consumer.Refusal):
            consumer.api_read("https://attacker.invalid/path", "synthetic", 10)
        with self.assertRaises(consumer.Refusal):
            consumer.NoRedirect().redirect_request(None)

    def test_zip_duplicate_manifest_json_and_encrypted_flag_refuse(self):
        duplicate = b'{"schema":"x","schema":"y"}'
        payloads = dict(self.payloads)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            data = self.archive(extra=[("normal-inputs.json", duplicate)])
        with self.assertRaises(consumer.Refusal):
            consumer.archive_members(data, self.artifact, self.profile)
        data = bytearray(self.archive())
        # Flip encryption flags in the first local and central entries. The
        # consumer rejects the flag before trying to decrypt any package bytes.
        data[6] |= 1
        central = data.index(b"PK\x01\x02")
        data[central + 8] |= 1
        encrypted = bytes(data)
        metadata = dict(
            self.artifact, digest="sha256:" + hashlib.sha256(encrypted).hexdigest()
        )
        with self.assertRaises(consumer.Refusal):
            consumer.archive_members(encrypted, metadata, self.profile)
        self.assertEqual(len(payloads), 27)

    def test_invalid_profile_or_duplicate_artifact_never_falls_back(self):
        env = {
            "CP_PRIVATE_INPUTS_PROFILE": json.dumps(self.profile),
            "GITHUB_TOKEN": "synthetic",
        }
        for artifacts, total in (
            ([], 0),
            ([self.artifact, self.artifact], 2),
            ([self.artifact], 101),
        ):
            responses = [
                json.dumps(self.run).encode(),
                json.dumps({"total_count": total, "artifacts": artifacts}).encode(),
            ]
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(consumer, "api_read", side_effect=responses),
                patch.object(consumer.baseline, "bootstrap_fetch") as fallback,
            ):
                with self.assertRaises(consumer.Refusal):
                    consumer.fetch(self.root / "refused-listing")
                fallback.assert_not_called()

    def test_invalid_normal_origin_never_delegates_to_finite_install(self):
        out, origin = self.admitted()
        origin["normal_producer_admission"] = False
        (out / "normal-origin.json").write_text(json.dumps(origin))
        with patch.object(consumer.baseline, "bootstrap_install") as finite:
            with self.assertRaises(consumer.Refusal):
                consumer.install(out)
            finite.assert_not_called()

    def test_checkout_rejection_happens_before_output_extraction(self):
        data = self.archive()
        responses = [
            json.dumps(self.run).encode(),
            json.dumps({"total_count": 1, "artifacts": [self.artifact]}).encode(),
            data,
        ]
        env = {
            "CP_PRIVATE_INPUTS_PROFILE": json.dumps(self.profile),
            "GITHUB_TOKEN": "synthetic",
        }
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(consumer, "api_read", side_effect=responses),
            patch.object(
                consumer,
                "checkout_identity",
                side_effect=consumer.Refusal("wrong checkout"),
            ),
        ):
            with self.assertRaises(consumer.Refusal):
                consumer.fetch(self.root / "wrong-checkout")
        self.assertFalse((self.root / "wrong-checkout").exists())

    def test_late_write_and_final_validation_failures_leave_no_output(self):
        data = self.archive()
        env = {
            "CP_PRIVATE_INPUTS_PROFILE": json.dumps(self.profile),
            "GITHUB_TOKEN": "synthetic",
        }
        original_write = Path.write_text
        for failure in ("late-write", "final-verify"):
            responses = [
                json.dumps(self.run).encode(),
                json.dumps({"total_count": 1, "artifacts": [self.artifact]}).encode(),
                data,
            ]
            out = self.root / failure

            def write(path, *args, **kwargs):
                if path.name == "normal-origin.json":
                    raise OSError("injected late origin write failure")
                return original_write(path, *args, **kwargs)

            injected = (
                patch.object(Path, "write_text", write)
                if failure == "late-write"
                else patch.object(
                    consumer,
                    "verify_inputs",
                    side_effect=consumer.Refusal("injected final validation failure"),
                )
            )
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(consumer, "api_read", side_effect=responses),
                patch.object(
                    consumer,
                    "checkout_identity",
                    return_value={"checkout_head": "d" * 40},
                ),
                injected,
            ):
                with self.assertRaises((consumer.Refusal, OSError)):
                    consumer.fetch(out)
            self.assertFalse(out.exists())
            self.assertEqual(list(self.root.glob(".cp-private-inputs-*")), [])

    def test_existing_output_is_preserved_before_and_during_admission(self):
        env = {
            "CP_PRIVATE_INPUTS_PROFILE": json.dumps(self.profile),
            "GITHUB_TOKEN": "synthetic",
        }
        out = self.root / "existing"
        out.mkdir()
        sentinel = out / "sentinel"
        sentinel.write_bytes(b"existing owner")
        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(consumer, "api_read") as api,
        ):
            with self.assertRaises(consumer.Refusal):
                consumer.fetch(out)
            api.assert_not_called()
        self.assertEqual(sentinel.read_bytes(), b"existing owner")
        data = self.archive()
        destination = self.root / "appeared"
        responses = [
            json.dumps(self.run).encode(),
            json.dumps({"total_count": 1, "artifacts": [self.artifact]}).encode(),
            data,
        ]
        original_verify = consumer.verify_inputs

        def verify(staged):
            result = original_verify(staged)
            destination.mkdir()
            (destination / "sentinel").write_bytes(b"concurrent owner")
            return result

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(consumer, "api_read", side_effect=responses),
            patch.object(
                consumer, "checkout_identity", return_value={"checkout_head": "d" * 40}
            ),
            patch.object(consumer, "verify_inputs", side_effect=verify),
        ):
            with self.assertRaises(consumer.Refusal):
                consumer.fetch(destination)
        self.assertEqual((destination / "sentinel").read_bytes(), b"concurrent owner")
        self.assertEqual(list(self.root.glob(".cp-private-inputs-*")), [])

    def test_actual_event_checked_against_receipt_and_git(self):
        repo = {"id": consumer.REPOSITORY_ID, "full_name": consumer.REPOSITORY}
        event = {
            "repository": repo,
            "number": 275,
            "pull_request": {
                "head": {"sha": "c" * 40, "repo": repo},
                "base": {"ref": "main", "repo": repo},
            },
        }
        path = self.root / "event.json"
        path.write_text(json.dumps(event))
        env = {
            "GITHUB_EVENT_PATH": str(path),
            "GITHUB_ACTIONS": "true",
            "GITHUB_REPOSITORY": consumer.REPOSITORY,
            "GITHUB_REPOSITORY_ID": str(consumer.REPOSITORY_ID),
            "GITHUB_SHA": "d" * 40,
            "GITHUB_REF": "refs/pull/275/merge",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_RUN_ID": "1000",
            "GITHUB_RUN_ATTEMPT": "1",
        }

        def git_result(*args, **kwargs):
            import subprocess

            stdout = (
                "d" * 40
                if args[0][1] == "rev-parse"
                else " ".join(("d" * 40, "e" * 40, "c" * 40))
            )
            return subprocess.CompletedProcess(args[0], 0, stdout=stdout)

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(consumer.subprocess, "run", side_effect=git_result),
        ):
            self.assertEqual(
                consumer.checkout_identity(self.binding)["approved_head"], "c" * 40
            )
            for key, value in (
                ("GITHUB_SHA", "f" * 40),
                ("GITHUB_REF", "refs/pull/276/merge"),
                ("GITHUB_REPOSITORY_ID", "1"),
                ("GITHUB_EVENT_NAME", "pull_request_target"),
            ):
                with (
                    self.subTest(key=key),
                    patch.dict(os.environ, {key: value}),
                    self.assertRaises(consumer.Refusal),
                ):
                    consumer.checkout_identity(self.binding)
            with self.assertRaises(consumer.Refusal):
                consumer.checkout_identity(dict(self.binding, **{"reviewed-pr": "276"}))


if __name__ == "__main__":
    unittest.main()


class NormalPairSelectionTests(unittest.TestCase):
    def test_v1_rejects_a18_before_install_and_v2_retains_main17(self):
        with tempfile.TemporaryDirectory() as temporary:
            inputs = Path(temporary)
            (inputs / "normal-inputs.json").write_text(
                json.dumps({"schema": consumer.SCHEMA})
            )
            with self.assertRaises(consumer.Refusal):
                consumer.install_pair(
                    inputs, b"synthetic a18 manifest", b"synthetic a18 lock"
                )
            (inputs / "normal-inputs.json").write_text(
                json.dumps(
                    {
                        "schema": consumer.SCHEMA_V2,
                        "baseline_id": consumer.baseline.NORMAL_A18_ID,
                    }
                )
            )
            manifest = (ROOT / "pyproject.toml").read_bytes()
            lock = (ROOT / "poetry.lock").read_bytes()
            parsed = consumer.install_pair(inputs, manifest, lock)
            private = {
                row["name"]: row["version"]
                for row in parsed["package"]
                if row["name"] in consumer.baseline.PRIVATE
            }
            self.assertEqual(private, consumer.baseline.PRIVATE)
            with self.assertRaises(consumer.Refusal):
                consumer.install_pair(inputs, manifest, b"cross-baseline lock")

    def test_v2_pair_selector_uses_exact_candidate_and_historical_validators(self):
        with tempfile.TemporaryDirectory() as temporary:
            inputs = Path(temporary)
            (inputs / "normal-inputs.json").write_text(
                json.dumps(
                    {
                        "schema": consumer.SCHEMA_V2,
                        "baseline_id": consumer.baseline.NORMAL_A18_ID,
                    }
                )
            )
            candidate = (b"synthetic candidate", b"[metadata]\n")
            with (
                patch.object(
                    consumer.baseline,
                    "NORMAL_A18_MANIFEST",
                    hashlib.sha256(candidate[0]).hexdigest(),
                ),
                patch.object(
                    consumer.baseline,
                    "NORMAL_A18_LOCK",
                    hashlib.sha256(candidate[1]).hexdigest(),
                ),
                patch.object(consumer.baseline, "closed_plan") as validate,
            ):
                consumer.install_pair(inputs, *candidate)
                validate.assert_called_once_with(
                    *candidate, baseline_id=consumer.baseline.NORMAL_A18_ID
                )
            historical = (b"synthetic historical", b"synthetic old lock")
            with patch.object(
                consumer.baseline, "bootstrap_pair", return_value={}
            ) as validate:
                consumer.install_pair(inputs, *historical)
                validate.assert_called_once_with(*historical)
