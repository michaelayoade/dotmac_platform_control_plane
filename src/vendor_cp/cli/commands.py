"""The command handlers: validate, authorise, delegate, render.

Every function here does the same four things and nothing else. It reads the
parsed arguments, opens the kernel's platform session, calls exactly one owner
named in `vendor_cp.cli.owners`, and turns the answer into a `Result`. There is
no business rule in this file, and `tests/architecture/test_installed_cli.py`
holds it to that: the owner table is compared against the parser in both
directions, and no mutating owner may live inside `vendor_cp.cli`.

Hard rule 6 applies to a console script exactly as it does to a route. These are
the same thin wrappers `router.py` files are, entered from a terminal instead of
from HTTP — which is why they call the SAME services, and why a screen, an API
client and an operator at a shell cannot reach three different answers.

## Imports are local to the handlers

`dotmac_kernel.db` builds its engine from `DATABASE_URL` at import time, so a
module-level import here would make `--help` require a configured database. The
clean-install acceptance runs `--help` in an environment that has none, and it
should keep working.
"""

from __future__ import annotations

import argparse
import json
import tomllib
from dataclasses import asdict, is_dataclass
from typing import TYPE_CHECKING, TextIO
from uuid import UUID

from vendor_cp.cli.exits import ExitCode, refuse
from vendor_cp.cli.io import Result, read_bytes, read_secret
from vendor_cp.cli.runtime import platform_db

if TYPE_CHECKING:
    from collections.abc import Callable

    from sqlalchemy.orm import Session

    from vendor_cp.deployment.candidate_materials import CandidateMaterialProbeResult


def _fields(value: object) -> dict[str, object]:
    """A frozen view object as a plain mapping the renderer can walk."""
    if is_dataclass(value) and not isinstance(value, type):
        return {key: item for key, item in asdict(value).items()}
    if isinstance(value, dict):
        return {str(key): item for key, item in value.items()}
    return {"value": value}


def deployment_candidate_material_probe(
    args: argparse.Namespace,
) -> CandidateMaterialProbeResult:
    """Delegate configuration and file acceptance to the product owner."""
    from vendor_cp.deployment.candidate_materials import probe

    return probe(role=args.role)


# ── admin ───────────────────────────────────────────────────────────────────


def admin_create(args: argparse.Namespace) -> Result:
    """Create or rotate a platform administrator.

    The password arrives from a held file or stdin. There is no flag that takes
    it: `/proc/<pid>/cmdline` is world-readable for as long as the process
    lives, and a registration token leaked into a transcript on this fleet
    exactly that way.
    """
    from vendor_cp.platform_admin import upsert_platform_admin

    password = read_secret(
        from_file=args.password_file,
        from_stdin=args.password_stdin,
        prompt="platform admin password",
    )
    with platform_db() as db:
        outcome = upsert_platform_admin(
            db,
            email=args.email,
            password=password,
            is_active=not args.inactive,
        )
        return Result(
            command="admin create",
            data={
                "email": args.email,
                "created": outcome.created,
                "is_active": not args.inactive,
            },
            references={"platform_admin_id": str(outcome.admin.id)},
        )


def admin_migrate(args: argparse.Namespace) -> Result:
    """Apply the composed lineage to its declared heads, and nothing else.

    The refusal for any other target is `vendor_cp.migrations`' decision, not
    this command's: `alembic upgrade ap_0001_approvals` stops after the module's
    own migration and COMMITS a DML grant that vendor `v012` exists to remove.
    Nothing about that command looks dangerous, which is why the deploy path
    refuses it rather than documenting it.
    """
    import os

    from alembic import command as alembic_command

    from vendor_cp.migrations import (
        COMPOSED_TARGET,
        MigrationTransitionRefused,
        deploy_config,
        deploy_target_refusal,
    )

    url = os.environ.get("MIGRATION_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if not url:
        raise refuse(
            "config.missing",
            "set MIGRATION_DATABASE_URL (or DATABASE_URL) before migrating",
        )
    refusal = deploy_target_refusal(args.target)
    if refusal is not None:
        raise refuse("owner.migration_target_refused", refusal)
    os.environ.setdefault("DATABASE_URL", url)
    try:
        alembic_command.upgrade(deploy_config(url), COMPOSED_TARGET)
    except MigrationTransitionRefused as error:
        raise refuse("owner.migration_transition_refused", str(error)) from error
    return Result(
        command="admin migrate",
        data={"target": COMPOSED_TARGET},
        message="composed lineages advanced to heads",
    )


def admin_cp_transition(args: argparse.Namespace) -> Result:
    """Delegate the protected installation and finite transition to its owner."""
    from pathlib import Path

    from vendor_cp.deployment.transition_operator import (
        CandidateReadinessPhase,
        RuntimeReadinessPhase,
        TransitionOperatorRefused,
        run_transition,
    )

    try:
        receipt = run_transition(
            config_file=Path(args.config_file),
            request_file=Path(args.request_file),
            bundle_file=Path(args.bundle_file) if args.bundle_file else None,
        )
    except TransitionOperatorRefused as error:
        message = "CP_TRANSITION_REFUSED"
        phase = error.candidate_phase
        if type(phase) is CandidateReadinessPhase:
            message += f" candidate_phase={phase.value}"
        runtime_phase = error.runtime_phase
        if type(runtime_phase) is RuntimeReadinessPhase:
            message += f" runtime_phase={runtime_phase.value}"
        raise refuse("owner.cp_transition_refused", message) from None
    return Result(command="admin cp-transition", data={"receipt_digest": receipt})


def admin_descriptor_drift(args: argparse.Namespace) -> Result:
    """Compare the accepted descriptor with a catalogue capture from a target.

    THIS COMMAND CONNECTS TO NOTHING, and that is a property rather than a
    limitation. The target-side read is `dotmac-platform recovery capture-sql`
    fed to `psql`; a checker that could read the database it validates could
    also arrange for its own check to pass, and deny case D1 keeps the
    connecting-entrypoint allowlist empty for exactly that reason.

    Exit `6`, not `3`: a disagreement between a declaration and a database is
    something not matching what it claimed to be, and nobody refused anything.
    """
    from vendor_cp.descriptor import IncompleteCapture, compare

    descriptor_bytes = read_bytes(args.descriptor, what="product descriptor")
    capture_bytes = read_bytes(args.capture, what="catalogue capture", limit=64_000_000)
    try:
        descriptor = tomllib.loads(descriptor_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise refuse(
            "usage.invalid_argument",
            f"{args.descriptor} is not readable TOML ({error})",
        ) from error
    try:
        capture = json.loads(capture_bytes)
    except json.JSONDecodeError as error:
        raise refuse(
            "evidence.not_found",
            f"{args.capture} is not a readable catalogue capture ({error})",
        ) from error
    if not isinstance(capture, dict):
        raise refuse(
            "evidence.not_found",
            f"{args.capture} is not a catalogue capture: it holds no object",
        )
    try:
        report = compare(descriptor, capture)
    except IncompleteCapture as error:
        raise refuse("evidence.capability_absent", str(error)) from error

    data = report.as_dict()
    if report.clean:
        return Result(
            command="admin descriptor-drift",
            data=data,
            message="the descriptor and the capture agree in both directions",
        )
    raise refuse(
        "integrity.declaration_mismatch",
        f"{len(report.findings)} disagreement(s) between the descriptor and the "
        "target: "
        + "; ".join(
            f"{finding.direction} {finding.subject} {finding.identity}"
            for finding in sorted(report.findings)
        ),
    )


def admin_github_auth_renew(args: argparse.Namespace) -> Result:
    from vendor_cp.github_app_credentials import (
        GitHubCredentialError,
        renew_host_credentials,
    )

    try:
        result = renew_host_credentials()
    except GitHubCredentialError as error:
        raise refuse("execution.failed", str(error)) from None
    return Result(command="admin github-auth-renew", data=result)


def admin_deploy_ledger_rebuild(args: argparse.Namespace) -> Result:
    from vendor_cp.deploy_agent.runtime import install_runtime, ledger_rebuild

    install_runtime()
    with platform_db() as db:
        result = ledger_rebuild(db)
    return Result(command="admin deploy-ledger-rebuild", data=result)


def admin_accounts(args: argparse.Namespace) -> Result:
    from vendor_cp.accounts.service import list_accounts

    with platform_db() as db:
        accounts = list_accounts(db)
    return Result(
        command="admin accounts",
        data={"count": len(accounts), "accounts": [_fields(a) for a in accounts]},
    )


def admin_account_create(args: argparse.Namespace) -> Result:
    from vendor_cp.accounts.service import CreateAccountCommand, create_account

    with platform_db() as db:
        outcome = create_account(
            db,
            CreateAccountCommand(
                command_id=args.command_id,
                external_ref=args.external_ref,
                display_name=args.display_name,
            ),
        )
        return Result(
            command="admin account-create",
            data={
                "account": _fields(outcome.account),
                "was_duplicate": outcome.was_duplicate,
            },
            references={"account_id": str(outcome.account.id)},
        )


def _read_stdin_json_line(stream: TextIO, *, what: str) -> dict[str, object]:
    """The proof/prior document: one JSON object, the FIRST line of `stream`.

    Never a file path — the document is stdin-piped precisely because it must
    never be re-read from something a document itself could name."""
    raw = stream.readline()
    if raw == "":
        raise refuse("usage.missing_input", f"{what}: stdin closed with no line")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as error:
        raise refuse(
            "usage.invalid_argument", f"{what}: the stdin line is not valid JSON"
        ) from error
    if not isinstance(value, dict):
        raise refuse(
            "usage.invalid_argument", f"{what}: the stdin line must be a JSON object"
        )
    return value


def transition_fence_close(args: argparse.Namespace) -> Result:
    """Fence every writer role, brokering termination over stdin/stdout.

    `--prior-expected-digest` and `--expected-prior-fence-id` must be given
    together; when they are, the prior proof document is read as the FIRST
    stdin line, before the broker protocol lines that follow it.

    The `fence_id` this returns — both `data["fence_id"]` and
    `references["fence_id"]` — is read back from `data["proof"]["fence_id"]`
    (`close_fence` sources both from the PROOF, never from `--fence-id`
    echoed). The HOST must check THAT value against the `fence_id` it itself
    generated, per this module's own "digest/fence_id channel" ruling — a
    value this command merely echoed back would not catch a defect that
    silently dropped the argument on its way into the fence.
    """
    import sys

    from vendor_cp.deployment.fence_commands import close_fence

    if bool(args.prior_expected_digest) != bool(args.expected_prior_fence_id):
        raise refuse(
            "usage.invalid_argument",
            "--prior-expected-digest and --expected-prior-fence-id must be "
            "given together",
        )
    prior_document = None
    if args.prior_expected_digest:
        prior_document = _read_stdin_json_line(sys.stdin, what="prior proof document")
    result = close_fence(
        database=args.database,
        fence_id=args.fence_id,
        session_wait_seconds=args.session_wait_seconds,
        stdin=sys.stdin,
        stdout=sys.stdout,
        prior_document=prior_document,
        prior_expected_digest=args.prior_expected_digest,
        expected_prior_fence_id=args.expected_prior_fence_id,
    )
    return Result(
        command="admin transition-fence-close",
        data=result,
        references={"fence_id": result["fence_id"], "digest": result["digest"]},
    )


def transition_fence_holding(args: argparse.Namespace) -> Result:
    """Read-only: does a previously closed fence still hold, right now?

    `--database` and `--expected-fence-id` bind the proof document to the
    HOST's own coordinates for which fence is being asked about — a document
    that decodes and digest-checks but names a different database or a
    superseded run is `holding: false`, not evidence about the fence this
    invocation means.
    """
    import sys

    from vendor_cp.deployment.fence_commands import fence_holding

    proof_document = _read_stdin_json_line(sys.stdin, what="fence proof document")
    result = fence_holding(
        database=args.database,
        proof_document=proof_document,
        expected_digest=args.expected_digest,
        expected_fence_id=args.expected_fence_id,
    )
    return Result(command="admin transition-fence-holding", data=result)


def transition_fence_restore(args: argparse.Namespace) -> Result:
    """Restore the fenced ACL to exactly what the proof document recorded."""
    import sys

    from vendor_cp.deployment.fence_commands import restore_fence

    proof_document = _read_stdin_json_line(sys.stdin, what="fence proof document")
    result = restore_fence(
        database=args.database,
        proof_document=proof_document,
        expected_digest=args.expected_digest,
        expected_fence_id=args.expected_fence_id,
        session_wait_seconds=args.session_wait_seconds,
        stdin=sys.stdin,
        stdout=sys.stdout,
    )
    return Result(command="admin transition-fence-restore", data=result)


# ── release ─────────────────────────────────────────────────────────────────


def release_record(args: argparse.Namespace) -> Result:
    """Catalogue exact release evidence for one product version."""
    from vendor_cp.config import vendor_settings
    from vendor_cp.release_evidence.service import (
        DirectoryProductManifestStore,
        ProductReleaseEvidenceCommand,
        ingest_product_release_evidence,
    )

    manifest = read_bytes(args.product_manifest_path, what="product manifest")
    with platform_db() as db:
        outcome = ingest_product_release_evidence(
            db,
            ProductReleaseEvidenceCommand(
                command_id=args.command_id,
                product_code=args.product_code,
                product_version=args.product_version,
                artifact_digest=args.artifact_digest,
                artifact_ref=args.artifact_ref,
                source_revision=args.source_revision,
                product_manifest_digest=args.product_manifest_digest,
                product_manifest=manifest,
                actor_admin_id=None,
                operator_ref=args.operator_ref,
            ),
            document_store=DirectoryProductManifestStore(
                root=vendor_settings.product_manifest_directory
            ),
        )
        return Result(
            command="release record",
            data={"replayed": outcome.replayed},
            references={
                "artifact_id": str(outcome.artifact_id),
                "attestation_id": str(outcome.attestation_id),
                "product_manifest_uri": outcome.product_manifest_uri,
            },
        )


def release_record_deploy_unit(args: argparse.Namespace) -> Result:
    """Catalogue one release's descriptor and its product.toml (attended write)."""
    from vendor_cp.config import vendor_settings
    from vendor_cp.release_evidence.deploy_unit import (
        DeployUnitEvidenceCommand,
        HeldDocuments,
        record_deploy_unit_evidence,
    )

    if bool(args.product_spec_path) != bool(args.product_spec_digest):
        raise refuse(
            "usage.invalid_argument",
            "--product-spec-path and --product-spec-digest come together",
        )
    deploy_unit = read_bytes(args.deploy_unit_path, what="deploy-unit descriptor")
    product_spec = (
        read_bytes(args.product_spec_path, what="product.toml")
        if args.product_spec_path
        else None
    )
    with platform_db() as db:
        outcome = record_deploy_unit_evidence(
            db,
            DeployUnitEvidenceCommand(
                command_id=args.command_id,
                product_code=args.product_code,
                product_version=args.product_version,
                artifact_digest=args.artifact_digest,
                artifact_ref=args.artifact_ref,
                source_revision=args.source_revision,
                descriptor_path=args.descriptor_path,
                deploy_unit_digest=args.deploy_unit_digest,
                deploy_unit=deploy_unit,
                actor_admin_id=None,
                operator_ref=args.operator_ref,
                product_spec=product_spec,
                product_spec_digest=args.product_spec_digest or None,
            ),
            held=HeldDocuments.under(vendor_settings.held_documents_directory),
        )
        references = {
            "artifact_id": str(outcome.artifact_id),
            "attestation_id": str(outcome.attestation_id),
            "deploy_unit_uri": outcome.deploy_unit_uri,
        }
        if outcome.product_spec_attestation_id is not None:
            references["product_spec_attestation_id"] = str(
                outcome.product_spec_attestation_id
            )
        return Result(
            command="release record-deploy-unit",
            data={"replayed": outcome.replayed},
            references=references,
        )


def release_sign_evidence(args: argparse.Namespace) -> Result:
    """Sign release evidence for one checked CI run (attended, per release).

    The repository, workflow and source revision come from the catalogue's own
    record of the release, never from flags. Signing is through a dedicated
    transit key (token on stdin); with no `--custody transit --custody-config`
    the verb refuses `custody_not_configured` before the database or `gh` is
    touched. Prints the evidence file name and its sha256 only.
    """
    import hashlib
    import os
    import sys
    from pathlib import Path

    from vendor_cp.deployment.dispatch_issuer import open_evidence_signer
    from vendor_cp.deployment.evidence_producer import EvidenceRefused
    from vendor_cp.deployment.signers import ReleaseEvidenceSignerPointer
    from vendor_cp.deployment.target_refusals import FoundationBindingsUnavailable
    from vendor_cp.release_evidence import evidence_signing as ev

    if args.custody != "transit" or not args.custody_config:
        raise refuse(
            "config.missing",
            "custody_not_configured: --custody transit and --custody-config are "
            "required (the token is piped on stdin)",
        )
    try:
        identity, sign = open_evidence_signer(args.custody_config, sys.stdin.buffer)
        custody = ev.EvidenceCustody(
            ReleaseEvidenceSignerPointer(ev.EVIDENCE_POINTER, identity.key_id), sign
        )
        with platform_db() as db:
            expected = ev.registered_expectation(
                db,
                product_code=args.product_code,
                product_version=args.product_version,
                run_id=args.run_id,
            )
        envelope = ev.sign_checked_run(
            ev.PinnedGh(args.gh_path, args.gh_sha256), expected, custody=custody
        )
    except ev.GhRunRefused as error:
        raise refuse("owner.plan_refused", f"refused: {error.code}") from None
    except FoundationBindingsUnavailable as error:
        raise refuse("config.invalid", f"{error.code}: {error}") from None
    except EvidenceRefused as error:
        raise refuse("owner.plan_refused", f"refused: {error.refusal}") from None
    raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    name = f"release-evidence-{expected.source_revision}.json"
    fd = os.open(
        Path(args.out_dir) / name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
    return Result(
        command="release sign-evidence",
        references={
            "evidence_file": name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "revision": expected.source_revision,
        },
    )


def release_verify_held_documents(args: argparse.Namespace) -> Result:
    """Restore read-back: every document attestation resolves to matching bytes."""
    from vendor_cp.config import vendor_settings
    from vendor_cp.release_evidence.deploy_unit import (
        HeldDocuments,
        verify_held_documents,
    )

    with platform_db() as db:
        problems = verify_held_documents(
            db, HeldDocuments.under(vendor_settings.held_documents_directory)
        )
    if problems:
        raise refuse(
            "integrity.declaration_mismatch",
            "; ".join(problems),
        )
    return Result(
        command="release verify-held-documents",
        data={"problems": 0},
        message="every document attestation has matching held bytes",
    )


def release_pins(args: argparse.Namespace) -> Result:
    from vendor_cp.config import load_vendor_settings

    settings = load_vendor_settings()
    return Result(
        command="release pins",
        data={
            "product_manifest_directory": str(settings.product_manifest_directory),
            "pins": {code: _fields(pin) for code, pin in settings.product_release_pins},
        },
    )


def release_catalogue(args: argparse.Namespace) -> Result:
    from vendor_cp.offers.catalog import configured_product_capability_catalogues

    with platform_db() as db:
        catalogues = configured_product_capability_catalogues(db)
    return Result(
        command="release catalogue",
        data={"resolved": True, "catalogues": repr(catalogues)},
        message="the pinned products' capability catalogues resolved",
    )


# ── agreement ───────────────────────────────────────────────────────────────


def agreement_list(args: argparse.Namespace) -> Result:
    from vendor_cp.contracts.adapter import list_agreements

    with platform_db() as db:
        page = list_agreements(
            db,
            after=UUID(args.after) if args.after else None,
            limit=args.limit,
        )
    return Result(
        command="agreement list",
        data={"items": [_fields(item) for item in page.items]},
        references={"next_after": str(page.next_after) if page.next_after else None},
    )


def agreement_show(args: argparse.Namespace) -> Result:
    from vendor_cp.contracts.adapter import get

    with platform_db() as db:
        view = get(db, UUID(args.agreement_id))
    if view is None:
        raise refuse(
            "evidence.not_found", f"commercial agreement {args.agreement_id} not found"
        )
    return Result(command="agreement show", data=_fields(view))


# ── approval ────────────────────────────────────────────────────────────────


def approval_publish_policy(args: argparse.Namespace) -> Result:
    from vendor_cp.approvals.adapter import PublishPolicyCommand, publish_policy_version

    with platform_db() as db:
        view = publish_policy_version(
            db,
            PublishPolicyCommand(
                command_id=args.command_id,
                policy_code=args.policy_code,
                version=args.policy_version,
                quorum=args.quorum,
                allow_self_approval=args.allow_self_approval,
            ),
        )
        return Result(command="approval publish-policy", data=_fields(view))


def approval_open(args: argparse.Namespace) -> Result:
    from vendor_cp.approvals.adapter import OpenRequestCommand, open_request

    with platform_db() as db:
        view = open_request(
            db,
            OpenRequestCommand(
                command_id=args.command_id,
                policy_code=args.policy_code,
                policy_version=args.policy_version,
                subject_type=args.subject_type,
                subject_id=args.subject_id,
                content_hash=args.content_hash,
                requested_by=UUID(args.requested_by),
            ),
        )
        return Result(
            command="approval open",
            data=_fields(view),
            references={"approval_request_id": str(view.request_id)},
        )


def approval_decide(args: argparse.Namespace) -> Result:
    from vendor_cp.approvals.adapter import RecordDecisionCommand, record_decision

    with platform_db() as db:
        view = record_decision(
            db,
            RecordDecisionCommand(
                command_id=args.command_id,
                request_id=UUID(args.request_id),
                approver_id=UUID(args.approver_id),
                content_hash=args.content_hash,
                approve=not args.reject,
            ),
        )
        return Result(command="approval decide", data=_fields(view))


def approval_show(args: argparse.Namespace) -> Result:
    from vendor_cp.approvals.adapter import evaluate_request

    with platform_db() as db:
        view = evaluate_request(db, request_id=UUID(args.request_id))
    return Result(command="approval show", data=_fields(view))


# ── allocation ──────────────────────────────────────────────────────────────


def allocation_show(args: argparse.Namespace) -> Result:
    from vendor_cp.allocations.adapter import read_allocation

    with platform_db() as db:
        view = read_allocation(db, UUID(args.allocation_id))
    if view is None:
        raise refuse("evidence.not_found", f"allocation {args.allocation_id} not found")
    return Result(command="allocation show", data=_fields(view))


def allocation_list(args: argparse.Namespace) -> Result:
    from vendor_cp.allocations.adapter import list_for_contract

    with platform_db() as db:
        views = list_for_contract(db, UUID(args.contract_id))
    return Result(
        command="allocation list",
        data={"count": len(views), "allocations": [_fields(v) for v in views]},
    )


# ── licence ─────────────────────────────────────────────────────────────────


def licence_issue(args: argparse.Namespace) -> Result:
    from vendor_cp.licensing.adapter import IssueLicenceCommand, issue_licence

    with platform_db() as db:
        view = issue_licence(
            db,
            IssueLicenceCommand(
                allocation_id=UUID(args.allocation_id),
                edition=args.edition,
                deployment_id=args.deployment_id,
                command_id=args.command_id,
            ),
        )
        return Result(
            command="licence issue",
            data={
                "licence_id": str(view.licence_id),
                "version": view.version,
                "status": view.status,
                "key_id": view.key_id,
            },
            references={"issuance_id": str(view.id), "digest": view.digest},
        )


def licence_revoke(args: argparse.Namespace) -> Result:
    from vendor_cp.licensing.adapter import RevokeLicenceCommand, revoke_licence

    with platform_db() as db:
        view = revoke_licence(
            db,
            RevokeLicenceCommand(
                licence_id=UUID(args.licence_id),
                reason=args.reason,
                command_id=args.command_id,
            ),
        )
        return Result(command="licence revoke", data=_fields(view))


def licence_publish_revocations(args: argparse.Namespace) -> Result:
    from vendor_cp.licensing.adapter import publish_revocation_list

    with platform_db() as db:
        view = publish_revocation_list(db, command_id=args.command_id)
        return Result(
            command="licence publish-revocations",
            data={
                "list_version": view.list_version,
                "entry_count": view.entry_count,
                "key_id": view.key_id,
            },
            references={"digest": view.digest},
        )


def licence_issuances(args: argparse.Namespace) -> Result:
    from vendor_cp.licensing.adapter import list_issuances

    with platform_db() as db:
        views = list_issuances(db, UUID(args.licence_id))
    return Result(
        command="licence issuances",
        data={
            "count": len(views),
            "issuances": [
                {
                    "id": str(v.id),
                    "version": v.version,
                    "status": v.status,
                    "digest": v.digest,
                    "key_id": v.key_id,
                }
                for v in views
            ],
        },
    )


def licence_keys(args: argparse.Namespace) -> Result:
    """List registered signing keys. Identifiers and standing only.

    A signing key's PRIVATE half never reaches this process and its public half
    is not what an operator is triaging, so neither is printed: the question
    this answers is which key ids exist and which of them may sign.
    """
    from vendor_cp.licensing.adapter import list_signing_keys

    with platform_db() as db:
        keys = list_signing_keys(db)
        rows = [{"key_id": key.key_id, "status": str(key.status)} for key in keys]
    return Result(command="licence keys", data={"count": len(rows), "keys": rows})


def licence_dispatch(args: argparse.Namespace) -> Result:
    from vendor_cp.licensing.transport import dispatch_pending

    with platform_db() as db:
        report = dispatch_pending(db, limit=args.limit, simulate=args.simulate)
        return Result(command="licence dispatch", data=_fields(report))


def licence_health(args: argparse.Namespace) -> Result:
    from datetime import UTC, datetime

    from vendor_cp.licensing.delivery_ops import pipeline_health

    with platform_db() as db:
        health = pipeline_health(db, now=datetime.now(UTC))
        return Result(command="licence health", data=_fields(health))


# ── relay ───────────────────────────────────────────────────────────────────


def relay_drain(args: argparse.Namespace) -> Result:
    """One drain pass.

    No `platform_db()` here, deliberately: this command needs the DISPATCHER
    credential as well as the delivery one, and `vendor_cp.relay.runner` owns
    both connections because the kernel worker owns the transaction boundary
    between them. An unconfigured relay raises `RelayNotConfiguredError`, which
    `translate` carries out as a refusal — never as a pass that drained
    nothing.
    """
    from vendor_cp.relay.runner import drain_once

    report = drain_once(worker_id=args.worker_id)
    return Result(command="relay drain", data=_fields(report))


def relay_run(args: argparse.Namespace) -> Result:
    """The long-running service. Returns only when a signal asks it to stop.

    The signal handlers are installed HERE rather than in the runner: the runner
    receives a `threading.Event` and knows nothing about process signals, which
    is what lets a test drive it without a process. `SIGTERM` is the one Docker
    sends on `stop`, and handling it is the difference between a clean shutdown
    that settles its current batch and a kill that leaves a lease behind.
    """
    import signal
    import threading

    from vendor_cp.relay.runner import run

    stop = threading.Event()

    def _request_stop(_signum: int, _frame: object) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)
    run(
        worker_id=args.worker_id,
        stop=stop,
        poll_interval=args.poll_interval,
    )
    return Result(
        command="relay run", data={"worker_id": args.worker_id, "stopped": True}
    )


def relay_preflight(args: argparse.Namespace) -> Result:
    """Every relay-enablement precondition this repository can decide.

    No `platform_db()` and no host contact: the packet is derived from files, so
    an operator can run it before anything is dispatched and before any
    credential exists. It cannot say the deployment will succeed; it can say
    which preconditions are already false, which is the useful half before a
    signed plan goes out.

    A REFUSED verdict exits non-zero. A preflight that reported a problem and
    still returned success would be a check whose result nothing acts on.
    """
    from vendor_cp.deployment.relay_preflight import Verdict as PreflightVerdict
    from vendor_cp.deployment.relay_preflight import build_preflight_packet

    packet = build_preflight_packet()
    if packet.verdict is PreflightVerdict.REFUSED:
        raise refuse(
            "owner.readiness_refused",
            "; ".join(
                f"{result.precondition.value}: {result.detail}"
                for result in packet.refused
            ),
        )
    return Result(
        command="relay preflight",
        data={
            "verdict": packet.verdict.value,
            "results": [
                {
                    "precondition": result.precondition.value,
                    "finding": result.finding.value,
                    "detail": result.detail,
                }
                for result in packet.results
            ],
        },
    )


def relay_health(args: argparse.Namespace) -> Result:
    """The full observation: counts, ages, dead letters and what is unmeasured.

    The unauthenticated `/health/ready` probe publishes the verdict alone. This
    is the authenticated peer, and it is where the numbers belong.
    """
    from datetime import UTC, datetime, timedelta

    from vendor_cp.config import vendor_settings
    from vendor_cp.relay.health import relay_health as observe

    with platform_db() as db:
        health = observe(
            db,
            now=datetime.now(UTC),
            overdue_after=timedelta(seconds=vendor_settings.relay_overdue_seconds),
            stale_lease_after=timedelta(
                seconds=vendor_settings.relay_stale_lease_seconds
            ),
            heartbeat_stale_after=timedelta(
                seconds=vendor_settings.relay_heartbeat_stale_seconds
            ),
            settled_within=timedelta(
                seconds=vendor_settings.relay_settled_within_seconds
            ),
            relay_expected=vendor_settings.relay_expected,
        )
    return Result(command="relay health", data=_fields(health))


def withdrawal_conflicts_list(args: argparse.Namespace) -> Result:
    """Every unresolved `security_conflict` withdrawal outcome, oldest first.

    Read-only. Prints identity only (`id`, `event_id`, `reason_code`,
    `recorded_at`) — never the `evidence` payload a conflict outcome carries.

    There is deliberately no `withdrawal-conflicts resolve` command here yet:
    the design calls for the actor to come from an authenticated platform
    admin, never a free-text flag, and this CLI has no authenticated-admin
    session pattern to draw that actor from — every existing mutating command
    (`deployment register-target`, `deployment set-desired-state`, ...) takes
    `--actor-ref` as plain text instead. Inventing an auth path here was
    explicitly out of scope; see the S4-C packet.
    """
    from vendor_cp.relay.withdrawal_outcomes import list_unresolved_conflicts

    with platform_db() as db:
        outcomes = list_unresolved_conflicts(db)
    return Result(
        command="withdrawal-conflicts list",
        data={
            "count": len(outcomes),
            "outcomes": [
                {
                    "id": str(outcome.id),
                    "event_id": str(outcome.event_id),
                    "reason_code": outcome.reason_code,
                    "recorded_at": outcome.recorded_at.isoformat(),
                }
                for outcome in outcomes
            ],
        },
    )


# ── deployment ──────────────────────────────────────────────────────────────


def deployment_register_target(args: argparse.Namespace) -> Result:
    """Name a deployment this control plane becomes responsible for.

    The first step of the operator journey, and until it existed the rest of
    that journey had nothing to act on: `deployment propose` freezes a target's
    desired state, and no command could bring a target into existence to have
    one. A CLI whose later steps are unreachable reads as built and is not.
    """
    from vendor_cp.deployment.adapter import (
        TargetRegistrationRequest,
        register_deployment_target,
    )

    with platform_db() as db:
        view = register_deployment_target(
            db,
            TargetRegistrationRequest(
                command_id=args.command_id,
                target_ref=args.target_ref,
                subject_ref=args.subject_ref,
                product_code=args.product_code,
                environment=args.environment,
                actor_ref=args.actor_ref,
            ),
        )
        return Result(
            command="deployment register-target",
            data=_fields(view),
            references={
                "target_id": str(view.id),
                "target_ref": view.target_ref,
                "record_version": view.record_version,
            },
            message=(
                "registered, and registration is not authorisation: a target "
                "with no desired state converges on nothing. Declare one with "
                "`deployment set-desired-state`, then `deployment propose`"
            ),
        )


def deployment_set_desired_state(args: argparse.Namespace) -> Result:
    """Declare what a registered target should converge on.

    `--spec` names a file holding a JSON object. It is REQUIRED rather than
    defaulted: an omitted spec would freeze an empty specification into an
    immutable plan digest, and the operator would approve it without ever seeing
    that it was empty. Refusing to guess is a transport decision about this
    surface; what a spec MEANS is read by nobody here and nobody upstream.
    """
    from vendor_cp.deployment.adapter import (
        DesiredStateRequest,
        set_target_desired_state,
    )

    params: dict[str, object] | None = None
    if getattr(args, "descriptor_path", None) is None and getattr(args, "param", None):
        raise refuse("usage.invalid_argument", "--param needs --descriptor-path")
    if getattr(args, "descriptor_path", None) is not None:
        params = {}
        for item in args.param:
            name, sep, value = item.partition("=")
            if not sep or not name or name in params:
                raise refuse(
                    "usage.invalid_argument", "--param is NAME=VALUE, once per name"
                )
            params[name] = value
    raw = read_bytes(args.spec, what="desired deployment spec")
    try:
        spec = json.loads(raw)
    except json.JSONDecodeError as error:
        raise refuse(
            "usage.invalid_argument",
            f"{args.spec} is not readable JSON ({error})",
        ) from error
    if not isinstance(spec, dict):
        raise refuse(
            "usage.invalid_argument",
            f"{args.spec} does not hold a JSON object, so there is no spec to declare",
        )

    with platform_db() as db:
        view = set_target_desired_state(
            db,
            DesiredStateRequest(
                command_id=args.command_id,
                target_id=UUID(args.target_id),
                release_ref=args.release_ref,
                spec=spec,
                licence_ref=args.licence_ref,
                expected_version=args.expect_record_version,
                actor_ref=args.actor_ref,
                descriptor_path=getattr(args, "descriptor_path", None),
                params=params,
            ),
        )
        return Result(
            command="deployment set-desired-state",
            data=_fields(view),
            references={
                "target_id": str(view.id),
                "desired_revision": view.desired_revision,
                "record_version": view.record_version,
                "status": view.status,
            },
            message=(
                "the desired state is declared; `deployment propose` freezes "
                "this exact revision into a plan an approval can bind to"
            ),
        )


def deployment_targets(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.adapter import read_target

    with platform_db() as db:
        view = read_target(db, UUID(args.target_id))
    return Result(command="deployment targets", data=_fields(view))


def deployment_propose(args: argparse.Namespace) -> Result:
    """Freeze the target's desired state, and print what an approval must bind to."""
    from vendor_cp.deployment import descriptor_plans
    from vendor_cp.deployment.adapter import (
        ProposePlanRequest,
        propose_deployment_plan,
        read_target,
    )

    descriptor_flags = (
        args.operation,
        args.descriptor_digest,
        args.execution_plan_digest,
        args.lease_ttl,
        args.loopback_port,
    )
    with platform_db() as db:
        # The one read before the refusal: only the target's own `deploy_unit`
        # marker (derived by Control from a verified descriptor) selects the
        # descriptor path. Every other target refuses exactly as before.
        if descriptor_plans.is_descriptor_backed(read_target(db, UUID(args.target_id))):
            return _descriptor_propose(db, args)
        if any(value is not None for value in descriptor_flags):
            raise refuse(
                "usage.invalid_argument",
                "--operation/--descriptor-digest/--execution-plan-digest/"
                "--lease-ttl/--loopback-port apply only to a descriptor-backed "
                "target",
            )
        plan = propose_deployment_plan(
            db,
            ProposePlanRequest(
                command_id=args.command_id,
                target_id=UUID(args.target_id),
                approval_policy_code=args.policy_code,
                approval_policy_version=args.policy_version,
                actor_ref=args.actor_ref,
            ),
        )
        return Result(
            command="deployment propose",
            data=_fields(plan),
            references={
                "plan_id": str(plan.plan_id),
                "plan_digest": plan.plan_digest,
                "approval_subject_type": plan.subject_type,
                "approval_subject_id": str(plan.plan_id),
                "approval_content_hash": plan.approval_content_hash,
            },
            message=(
                "open an approval request against approval_subject_type / "
                "approval_subject_id / approval_content_hash, have it decided, "
                "then run `deployment authorize`"
            ),
        )


def _descriptor_propose(db: Session, args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.descriptor_plans import (
        ProposeDescriptorPlan,
        propose_descriptor_plan,
    )
    from vendor_cp.deployment.release_descriptor_source import (
        CatalogueReleaseDescriptorSource,
    )

    missing = [
        flag
        for flag, value in (
            ("--operation", args.operation),
            ("--descriptor-digest", args.descriptor_digest),
            ("--execution-plan-digest", args.execution_plan_digest),
            ("--lease-ttl", args.lease_ttl),
        )
        if value is None
    ]
    if missing:
        raise refuse(
            "usage.missing_input",
            "a descriptor-backed plan needs " + ", ".join(missing),
        )
    plan = propose_descriptor_plan(
        db,
        ProposeDescriptorPlan(
            command_id=args.command_id,
            target_id=UUID(args.target_id),
            operation=args.operation,
            descriptor_digest=args.descriptor_digest,
            execution_plan_digest=args.execution_plan_digest,
            approval_policy_code=args.policy_code,
            approval_policy_version=args.policy_version,
            lease_ttl_seconds=args.lease_ttl,
            loopback_port=args.loopback_port,
            actor_ref=args.actor_ref,
        ),
        release_source=CatalogueReleaseDescriptorSource(),
    )
    return Result(
        command="deployment propose",
        data=_fields(plan),
        references={
            "plan_id": str(plan.plan_id),
            "plan_digest": plan.plan_digest,
            "approval_subject_type": plan.approval_subject_type,
            "approval_subject_id": plan.approval_subject_id,
            "approval_content_hash": plan.approval_content_hash,
        },
        message=(
            "open an approval request against approval_subject_type / "
            "approval_subject_id / approval_content_hash, have it decided, "
            "then run `deployment authorize`"
        ),
    )


def _open_custody(args: argparse.Namespace) -> object:
    """Transit custody for this one act, or the refusal that names it."""
    import sys

    from vendor_cp.deployment.dispatch_issuer import open_custody
    from vendor_cp.deployment.target_refusals import FoundationBindingsUnavailable

    if args.custody != "transit" or not args.custody_config:
        raise refuse(
            "config.missing",
            "custody_not_configured: --custody transit and --custody-config "
            "are required (the token is piped on stdin)",
        )
    try:
        return open_custody(args.custody_config, sys.stdin.buffer)
    except FoundationBindingsUnavailable as error:
        raise refuse("config.invalid", f"custody refused: {error.code}") from None


def _custody_refusal(error: Exception) -> Exception:
    from vendor_cp.deployment.target_refusals import FoundationBindingsUnavailable

    if isinstance(error, FoundationBindingsUnavailable):
        return refuse("owner.provider_not_permitted", f"{error.code}: {error}")
    return error


def deployment_authorize(args: argparse.Namespace) -> Result:
    """Carry the approval into the frozen plan and request the rollout.

    The `authorization_ref` this prints is the fleet's authorization run
    identity — the middle term a deployment foundation binds between the
    canonical descriptor and its own execution report. It is the reason this
    command exists.
    """
    from vendor_cp.deployment import descriptor_plans
    from vendor_cp.deployment.adapter import (
        AuthorizeRequest,
        authorize_deployment,
        read_plan,
        read_target,
    )

    descriptor_flags = (
        args.expires_at,
        args.custody,
        args.custody_config,
        args.envelope_out,
    )
    with platform_db() as db:
        plan_view = read_plan(db, UUID(args.plan_id))
        if descriptor_plans.is_descriptor_backed(read_target(db, plan_view.target_id)):
            return _descriptor_authorize(db, args)
        if any(value is not None for value in descriptor_flags):
            raise refuse(
                "usage.invalid_argument",
                "--expires-at/--custody/--custody-config/--envelope-out apply "
                "only to a descriptor-backed target",
            )
        receipt = authorize_deployment(
            db,
            AuthorizeRequest(
                command_id=args.command_id,
                plan_id=UUID(args.plan_id),
                approval_request_id=UUID(args.approval_request_id),
                rollout_ref=args.rollout_ref,
                reason=args.reason,
                actor_ref=args.actor_ref,
                expected_plan_digest=args.expect_plan_digest,
                expected_plan_version=args.expect_plan_version,
            ),
        )
        return Result(
            command="deployment authorize",
            data=_fields(receipt),
            references={
                "authorization_ref": receipt.authorization_ref,
                "rollout_ref": receipt.rollout_ref,
                "plan_digest": receipt.plan_digest,
                "approval_decision_ref": receipt.approval_decision_ref,
            },
        )


def _descriptor_authorize(db: Session, args: argparse.Namespace) -> Result:
    from datetime import datetime

    from vendor_cp.deployment import descriptor_plans

    if not args.expires_at or not args.envelope_out:
        raise refuse(
            "usage.missing_input",
            "a descriptor-backed authorization needs --expires-at and --envelope-out",
        )
    try:
        expires = datetime.fromisoformat(args.expires_at)
    except ValueError:
        raise refuse("usage.invalid_argument", "--expires-at is not ISO-8601") from None
    custody = _open_custody(args)
    try:
        outcome = descriptor_plans.authorize_descriptor_plan(
            db,
            command_id=args.command_id,
            plan_id=UUID(args.plan_id),
            approval_request_id=UUID(args.approval_request_id),
            rollout_ref=args.rollout_ref,
            authorization_expires_at=expires,
            custody=custody,  # type: ignore[arg-type]
        )
        path = descriptor_plans.write_envelope(
            args.envelope_out, outcome.envelope_bytes
        )
    except Exception as error:  # noqa: BLE001 - re-raised, possibly translated
        raise _custody_refusal(error) from None
    return Result(
        command="deployment authorize",
        data={"envelope_file": str(path)},
        references={
            "rollout_id": str(outcome.rollout_id),
            "rollout_ref": outcome.rollout_ref,
            "envelope_digest": outcome.envelope_digest,
        },
        message="the signed envelope is public; the file is 0600 and create-only",
    )


def deployment_dispatch(args: argparse.Namespace) -> Result:
    """Dispatch an authorized rollout of a descriptor-backed target."""
    from vendor_cp.deployment import descriptor_plans
    from vendor_cp.deployment.adapter import read_target

    with platform_db() as db:
        target = read_target(db, UUID(args.target_id))
        if not descriptor_plans.is_descriptor_backed(target):
            raise refuse(
                "owner.plan_refused",
                "deployment dispatch applies only to a descriptor-backed target",
            )
        custody = _open_custody(args)
        try:
            attempt = descriptor_plans.dispatch_descriptor_rollout(
                db,
                command_id=args.command_id,
                target_id=target.id,
                rollout_ref=args.rollout_ref,
                custody=custody,  # type: ignore[arg-type]
            )
        except Exception as error:  # noqa: BLE001
            raise _custody_refusal(error) from None
    return Result(
        command="deployment dispatch",
        data={"attempt_no": attempt.attempt_no},
        references={
            "dispatch_id": attempt.dispatch_id,
            "rollout_id": str(attempt.rollout_id),
        },
    )


def _enrolment(call: Callable[[], dict[str, str]]) -> dict[str, str]:
    from vendor_cp.deployment.host_enrolment import HostEnrolmentRefused

    try:
        return call()
    except HostEnrolmentRefused as error:
        raise refuse("owner.transition_refused", f"refused: {error.code}") from None


def deployment_host_attester_challenge(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.host_enrolment import (
        ChallengeStore,
        issue_attester_challenge,
    )

    data = _enrolment(
        lambda: issue_attester_challenge(
            ChallengeStore(args.challenge_dir), host_id=args.host_id
        )
    )
    return Result(
        command="deployment host-attester-challenge",
        references=data,
        message="single-use, expires in 10 minutes; sign the bound PoP message",
    )


def deployment_enrol_host_attester(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.host_enrolment import ChallengeStore, enrol_host_attester

    raw = read_bytes(args.request_file, what="host attester enrolment request")
    try:
        request = json.loads(raw)
    except json.JSONDecodeError:
        raise refuse("usage.invalid_argument", "the request is not JSON") from None
    with platform_db() as db:
        data = _enrolment(
            lambda: enrol_host_attester(
                db, request, store=ChallengeStore(args.challenge_dir)
            )
        )
        db.commit()
    return Result(
        command="deployment enrol-host-attester",
        references={
            "host_id": data["host_id"],
            "enrolment_uuid": data["enrolment_uuid"],
            "fingerprint": data["fingerprint"],
        },
        data={"rotated": data["rotated"]},
    )


def deployment_enrol_presentation_key(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.host_enrolment import enrol_presentation_key

    with platform_db() as db:
        data = _enrolment(
            lambda: enrol_presentation_key(
                db,
                command_id=args.command_id,
                target_id=UUID(args.target_id),
                key_id=args.key_id,
                public_key_b64url=args.public_key_b64url,
            )
        )
        db.commit()
    return Result(
        command="deployment enrol-presentation-key",
        references=data,
        message="enrolled PENDING: activate it only after possession is proven",
    )


def deployment_enrol_target_credential(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.host_enrolment import enrol_target_credential

    with platform_db() as db:
        data = _enrolment(
            lambda: enrol_target_credential(
                db,
                command_id=args.command_id,
                target_id=UUID(args.target_id),
                key_id=args.key_id,
                public_key_b64url=args.public_key_b64url,
            )
        )
        db.commit()
    return Result(
        command="deployment enrol-target-credential",
        references=data,
        message="enrolled PENDING: activate it only after possession is proven",
    )


def deployment_possession_challenge(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment import host_enrolment as he

    # The named wrapper the owner table declares for this verb.
    issue = {
        "presentation": he.issue_presentation_challenge,
        "target": he.issue_target_challenge,
    }[args.kind]
    with platform_db() as db:
        data = _enrolment(
            lambda: issue(
                db,
                he.ChallengeStore(args.challenge_dir),
                credential_id=UUID(args.enrolment_id),
            )
        )
    return Result(
        command=args.command,
        references=data,
        message="single-use, expires in 10 minutes; the key's holder signs it",
    )


def deployment_activate_by_possession(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment import host_enrolment as he

    # The named wrapper the owner table declares for this verb.
    activate = {
        "presentation": he.activate_presentation_key,
        "target": he.activate_target_credential,
    }[args.kind]
    try:
        response = json.loads(
            read_bytes(args.response_file, what="possession response")
        )
    except json.JSONDecodeError:
        raise refuse("usage.invalid_argument", "the response is not JSON") from None
    with platform_db() as db:
        data = _enrolment(
            lambda: activate(
                db,
                he.ChallengeStore(args.challenge_dir),
                command_id=args.command_id,
                credential_id=UUID(args.enrolment_id),
                challenge_id=args.challenge_id,
                response=response,
            )
        )
        db.commit()
    return Result(command=args.command, references=data)


def deployment_bind_target_host(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.host_enrolment import bind_host

    with platform_db() as db:
        data = _enrolment(
            lambda: bind_host(db, target_id=UUID(args.target_id), host_id=args.host_id)
        )
        db.commit()
    return Result(command="deployment bind-target-host", references=data)


def deployment_set_admission_policy(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.host_enrolment import set_admission_policy

    with platform_db() as db:
        data = _enrolment(
            lambda: set_admission_policy(
                db,
                target_id=UUID(args.target_id),
                candidate_root_subject=args.candidate_root_subject,
                candidate_audience=args.candidate_audience,
                installed_audience=args.installed_audience,
                expected_foundation_package=args.expected_foundation_package,
                revise=args.revise,
            )
        )
        db.commit()
    return Result(command="deployment set-admission-policy", references=data)


def deployment_plan(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.adapter import read_plan

    with platform_db() as db:
        view = read_plan(db, UUID(args.plan_id))
    return Result(command="deployment plan", data=_fields(view))


def deployment_rollout(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.adapter import read_rollout

    with platform_db() as db:
        view = read_rollout(db, UUID(args.rollout_id))
    return Result(command="deployment rollout", data=_fields(view))


def deployment_drift(args: argparse.Namespace) -> Result:
    from vendor_cp.deployment.adapter import read_drift

    with platform_db() as db:
        report = read_drift(db, UUID(args.target_id))
    return Result(command="deployment drift", data=_fields(report))


def deployment_readiness_packet(args: argparse.Namespace) -> Result:
    """Refuse a packet that cannot yet justify naming a window, and name why.

    Touches no database: the packet is a document, and whether its terms are
    present is a question about the document. The refusal is returned as a
    structured `Result` rather than raised, because the terms an operator has
    to go and get are the whole answer — putting them only in a message would
    make the next step a reading exercise.
    """
    from vendor_cp.deployment.readiness_packet import (
        HELD_PENDING_MINT,
        PacketRefused,
        validate_readiness_packet,
    )

    raw = read_bytes(args.packet, what="readiness packet")
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise refuse(
            "usage.invalid_argument",
            f"{args.packet} is not readable JSON ({error})",
        ) from error
    if not isinstance(document, dict):
        raise refuse(
            "usage.invalid_argument",
            f"{args.packet} does not hold a JSON object, so there is no packet "
            "to validate",
        )

    try:
        packet = validate_readiness_packet(document)
    except PacketRefused as refused:
        return Result(
            command="deployment readiness-packet",
            data={
                "refusal": str(refused.refusal),
                "terms": [str(term) for term in refused.terms],
                "awaiting_mint": sorted(
                    str(term) for term in refused.terms if term in HELD_PENDING_MINT
                ),
            },
            exit_code=ExitCode.REFUSED,
            refusal_code="owner.readiness_refused",
            message=str(refused),
        )

    return Result(
        command="deployment readiness-packet",
        data={"terms": sorted(str(term) for term in packet.terms)},
    )


# ── recovery ────────────────────────────────────────────────────────────────


def recovery_capture_sql(args: argparse.Namespace) -> Result:
    """Emit the capture query. This command connects to nothing."""
    from vendor_cp.recovery.capture import capture_sql

    return Result(
        command="recovery capture-sql",
        data={"sql": capture_sql()},
        message="feed this to `psql -tA -f -` against the database being captured",
    )


def recovery_bundle(args: argparse.Namespace) -> Result:
    from vendor_cp.recovery.bundle import build_bundle

    raw = json.loads(
        read_bytes(args.capture, what="catalogue capture", limit=64_000_000)
    )
    try:
        outcome = build_bundle(
            raw,
            dump_digest=args.dump_digest,
            product=args.product,
            environment=args.environment,
            postgres_major=args.postgres_major,
            source_revision=args.source_revision,
            captured_at_epoch=args.captured_at,
        )
    except ModuleNotFoundError as error:
        raise refuse(
            "evidence.tool_absent",
            "dotmac-deployment-foundation is not installed, so the recovery "
            "facility that owns every bundle decision cannot be reached "
            f"({error}). This assembly does not pin it and must not "
            "re-implement it.",
        ) from error
    if args.out:
        from pathlib import Path

        Path(args.out).write_text(outcome.manifest_json, encoding="utf-8")
    return Result(
        command="recovery bundle",
        data={
            "excluded_superusers": list(outcome.excluded_superusers),
            "role_closure": [
                {"role": name, "reason": reason}
                for name, reason in outcome.role_closure
            ],
            "written_to": args.out,
        },
        references={"manifest_digest": outcome.manifest_digest},
        message=(
            f"excluded {len(outcome.excluded_superusers)} SUPERUSER role(s): a "
            "bundle refuses to carry one, because restoring a superuser turns "
            "possession of the artefact into possession of the cluster. A "
            "PRODUCT role in that list is a finding to fix at the source."
        ),
    )


__all__ = [
    "admin_account_create",
    "admin_accounts",
    "admin_create",
    "admin_cp_transition",
    "admin_descriptor_drift",
    "admin_migrate",
    "agreement_list",
    "agreement_show",
    "allocation_list",
    "allocation_show",
    "approval_decide",
    "approval_open",
    "approval_publish_policy",
    "approval_show",
    "deployment_authorize",
    "deployment_drift",
    "deployment_plan",
    "deployment_propose",
    "deployment_register_target",
    "deployment_rollout",
    "deployment_set_desired_state",
    "deployment_targets",
    "licence_dispatch",
    "licence_health",
    "licence_issuances",
    "licence_issue",
    "licence_keys",
    "licence_publish_revocations",
    "licence_revoke",
    "recovery_bundle",
    "recovery_capture_sql",
    "release_catalogue",
    "release_pins",
    "release_record",
    "release_record_deploy_unit",
    "release_verify_held_documents",
    "withdrawal_conflicts_list",
]
