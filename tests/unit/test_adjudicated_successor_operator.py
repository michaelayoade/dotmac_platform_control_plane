"""Protected successor loader: path, result V2, digest binding and dispatch.

The Nov-4 chain loader and Installation parser are boundary fixtures (their own
suites cover them); the new decisions run through the real owners over a real
failed adjudicated attempt signed by a distinct workflow revision.
"""

# ruff: noqa: F811 - fixtures are composed from the existing owner suites
from __future__ import annotations

import copy
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_cp_adjudicated_post_acl_recovery import adjudicated  # noqa: F401
from test_cp_adjudicated_successor_execution import SuccessorHost
from test_cp_adjudicated_successor_recovery import (
    ruling_for,
    successor_distinct,  # noqa: F401
)
from test_cp_committed_continuation import committed, fresh_store  # noqa: F401
from test_cp_failed_candidate_recovery import failed, failed_v1  # noqa: F401
from test_cp_post_acl_recovery import post_acl, sign  # noqa: F401
from test_cp_transition import request, store, trust  # noqa: F401
from test_transition_operator import document, load  # noqa: F401

from vendor_cp.deploy_agent.contracts import ContractError, canonical_json, digest
from vendor_cp.deployment import cp_transition as cp
from vendor_cp.deployment import transition_operator as op

CONFIG = "config-0123456789abcdef"


@pytest.fixture
def protected_successor(successor_distinct, trust, monkeypatch):
    context, _, now, verifier, request_path = successor_distinct
    files = trust[4]

    class FixtureClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setattr(op, "datetime", FixtureClock)
    prior = context.request
    revision_root = cp.POST_ACL_INSTALLATION_ROOT / prior["operator_revision"][:8]
    failed_path = revision_root / CONFIG / "installation.json"
    work = revision_root / (
        f"native-attempt-{prior['authorization_run_id']}-"
        f"{prior['authorization_run_attempt']}"
    )
    policy = context.historical_authorization.policy
    installation_document = document()
    installation_document["adjudicated_post_acl_recovery_context"] = {
        "path": "/opt/original/adjudicated.json",
        "digest": context.predecessor.context_digest,
    }
    installation_document["operator_revision"] = prior["operator_revision"]
    installation_document["artifact_directory"] = str(context.prior_store.root)
    trust_document = installation_document["trust"]
    for key in trust_document:
        item = getattr(policy, key)
        trust_document[key] = str(item) if isinstance(item, Path) else item
    installation_document["identity"] = {
        name: getattr(policy.identity, name)
        for name in installation_document["identity"]
    }
    failed_installation = op.Installation(
        policy,
        SimpleNamespace(),
        context.prior_store,
        (),
        adjudicated_post_acl_recovery_context=installation_document[
            "adjudicated_post_acl_recovery_context"
        ],
        operator_revision=prior["operator_revision"],
    )
    stdout, stderr = b'{"owner":"refused"}', b"private diagnostics"
    invocation = {
        "status": "ONE_ATTEMPT_STARTED",
        "run_id": prior["authorization_run_id"],
        "started_unix": int(now.timestamp()),
        "request_sha256": cp.request_digest(prior)[7:],
        "bundle_sha256": cp.raw_digest(b"synthetic bundle")[7:],
    }
    result = {
        "status": "OWNER_RETURNED",
        "exit": 3,
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "stdout_sha256": cp.raw_digest(stdout)[7:],
        "stderr_sha256": cp.raw_digest(stderr)[7:],
        "stderr_class": "UNATTRIBUTED",
        "work": str(work),
        "completed_unix": int(now.timestamp()),
    }
    authority_path = Path("/opt/current/authority.json")
    context_path = Path("/opt/current/successor-context.json")
    state = SimpleNamespace(
        context=context,
        trust=trust,
        files=files,
        now=now,
        verifier=verifier,
        request_path=request_path,
        failed_path=failed_path,
        work=work,
        revision_root=revision_root,
        installation_document=installation_document,
        failed_installation=failed_installation,
        invocation=invocation,
        result=result,
        stdout=stdout,
        stderr=stderr,
        trust_document=trust_document,
        authority_path=authority_path,
        context_path=context_path,
        document=None,
        historical_document=None,
        ruling=None,
    )

    def materialize():
        """Write every protected file from the current mutable state."""
        files[failed_path] = canonical_json(state.installation_document)
        files[work / "invocation.json"] = canonical_json(state.invocation)
        files[work / "result.json"] = canonical_json(state.result)
        files[work / "request.json"] = canonical_json(prior)
        files[work / "bundle.json"] = b"synthetic bundle"
        files[work / "stdout.json"] = state.stdout
        files[work / "stderr.log"] = state.stderr
        state.historical_document = {
            "schema": "dotmac.cp_historical_authorization_context/1",
            "trust": copy.deepcopy(state.trust_document),
            "request_name": "request.json",
            "invocation_file": str(work / "invocation.json"),
            "invocation_digest": cp.raw_digest(files[work / "invocation.json"]),
            "result_file": str(work / "result.json"),
            "result_digest": cp.raw_digest(files[work / "result.json"]),
        }
        files[authority_path] = canonical_json(state.historical_document)
        reservation = cp.read_json(
            context.prior_store.read(cp.request_digest(prior), kind="reservation")
        )
        state.ruling = ruling_for(
            context.measurement,
            context.present_measurement,
            acl_restored=context.evidence["acl-restored"],
            failure=context.evidence["failure"],
            result=cp.raw_digest(files[work / "result.json"]),
        )
        state.document = {
            "schema": "dotmac.cp_adjudicated_successor_recovery_context/1",
            "failed_installation": {
                "path": str(failed_path),
                "digest": cp.raw_digest(files[failed_path]),
            },
            "request": prior,
            "host_nonce": context.host_nonce,
            "reservation_digest": cp.raw_digest(
                context.prior_store.read(cp.request_digest(prior), kind="reservation")
            ),
            "authorization_verification_digest": reservation["verification_digest"],
            "authorization_context": {
                "path": str(authority_path),
                "digest": cp.raw_digest(files[authority_path]),
            },
            "predecessor_context_digest": context.predecessor.context_digest,
            "predecessor_frontier_claim_digest": (
                context.predecessor_frontier_claim_digest
            ),
            "current_fence_digest": context.proof.digest(),
            "current_fence_id": context.proof.fence_id,
            "evidence": dict(context.evidence),
            "quiescence_digest": context.quiescence_digest,
            "inventory": dict(context.inventory),
            "pre_routing_receipt_digest": context.pre_routing_receipt_digest,
            "adjudication": state.ruling,
            "present_measurement": context.present_measurement,
        }
        return repin()

    def repin():
        files[context_path] = canonical_json(state.document)
        return replace(
            state.active,
            adjudicated_successor_recovery_context={
                "path": str(context_path),
                "digest": cp.raw_digest(files[context_path]),
            },
        )

    state.materialize, state.repin = materialize, repin
    state.active = op.Installation(
        verifier.policy,
        SimpleNamespace(),
        fresh_store(context.original, "operator-current"),
        (),
        operator_revision=verifier.policy.workflow_revision,
    )
    state.active = materialize()
    original_load = op.load_installation
    monkeypatch.setattr(
        op,
        "load_installation",
        lambda path: state.failed_installation
        if path == failed_path
        else state.active
        if path == Path("/opt/current/installation.json")
        else original_load(path),
    )
    monkeypatch.setattr(
        op,
        "_load_adjudicated_post_acl_recovery_context",
        lambda installed, pins=None: context.predecessor,
    )
    return state


def refresh(state):
    state.active = state.repin()
    return state.active


def load_context(state):
    return op._load_adjudicated_successor_recovery_context(state.active)


def successor_request(state, loaded):
    value = copy.deepcopy(state.context.request)
    value.update(
        schema="dotmac.cp_adjudicated_successor_request/1",
        authorization_run_id=902,
        operator_revision=state.verifier.policy.workflow_revision,
        basis=cp.adjudicated_successor_basis(loaded),
        adjudication=loaded.adjudication,
    )
    value["plan_digest"] = cp.transition_plan_digest(value)
    sign(value, state.trust, state.request_path)
    return value


def test_real_loader_binds_the_failed_attempt_and_its_result(protected_successor):
    p = protected_successor
    loaded = load_context(p)
    assert type(loaded) is cp.AdjudicatedSuccessorRecoveryContext
    assert loaded.context_digest == cp.raw_digest(p.files[p.context_path])
    assert loaded.prior_store is p.failed_installation.store
    assert loaded.request == p.context.request
    assert loaded.adjudication["interval"]["failed_result_digest"] == cp.raw_digest(
        p.files[p.work / "result.json"]
    )
    loaded.historical_authorization.verify(loaded.request)
    assert loaded.historical_authorization.execution_window_start == p.now
    assert loaded.prior_store.root == cp._adjudicated_successor_store_path(
        loaded.request
    )


def refused(state, code=None, *, repin=True):
    if repin:
        refresh(state)
    if code is None:
        with pytest.raises((ContractError, FileNotFoundError)):
            load_context(state)
        return
    with pytest.raises(ContractError) as error:
        load_context(state)
    assert error.value.code == code


# ---- W5: the failed installation path ---------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "{root}/config-0123456789abcde/installation.json",
        "{root}/config-0123456789abcdeg/installation.json",
        "{root}/config-0123456789ABCDEF/installation.json",
        "{root}/config-0123456789abcdef0/installation.json",
        "{root}/other-0123456789abcdef/installation.json",
        "{root}/installation.json",
        "{root}/config-0123456789abcdef/nested/installation.json",
        "{root}/config-0123456789abcdef/other.json",
        "{base}/ffffffff/config-0123456789abcdef/installation.json",
    ],
)
def test_failed_installation_path_is_closed(protected_successor, path):
    p = protected_successor
    chosen = path.format(root=p.revision_root, base=cp.POST_ACL_INSTALLATION_ROOT)
    p.files[Path(chosen)] = p.files[p.failed_path]
    p.document["failed_installation"] = {
        "path": chosen,
        "digest": cp.raw_digest(p.files[p.failed_path]),
    }
    refused(p, "adjudicated_successor_failed_owner_path_mismatch")


def test_failed_installation_path_refuses_a_symlinked_config_directory(
    protected_successor, tmp_path
):
    p = protected_successor
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = p.revision_root / "config-aaaaaaaaaaaaaaaa"
    link.symlink_to(target)
    chosen = link / "installation.json"
    p.files[chosen] = p.files[p.failed_path]
    p.document["failed_installation"] = {
        "path": str(chosen),
        "digest": cp.raw_digest(p.files[p.failed_path]),
    }
    refused(p, "adjudicated_successor_failed_owner_path_mismatch")


def test_failed_installation_pin_and_content_must_match(protected_successor):
    p = protected_successor
    p.document["failed_installation"]["digest"] = "sha256:" + "f" * 64
    refused(p, "failed_installation_digest_mismatch")


@pytest.mark.parametrize(
    "key",
    [
        "committed_migration_context",
        "failed_candidate_context",
        "post_acl_recovery_context",
        "adjudicated_successor_recovery_context",
    ],
)
def test_failed_installation_must_hold_only_the_adjudicated_context(
    protected_successor, key
):
    p = protected_successor
    pins = {"path": "/opt/original/x.json", "digest": "sha256:" + "a" * 64}
    p.installation_document[key] = pins
    p.files[p.failed_path] = canonical_json(p.installation_document)
    p.document["failed_installation"]["digest"] = cp.raw_digest(p.files[p.failed_path])
    refused(p, "adjudicated_successor_predecessor_kind")


def test_failed_installation_store_must_be_the_derived_one(
    protected_successor, tmp_path
):
    p = protected_successor
    p.failed_installation = replace(
        p.failed_installation, store=cp.ArtifactStore(tmp_path / "other")
    )
    refused(p, "adjudicated_successor_canonical_store_mismatch")


# ---- W4 and C2B-3: the Nov-28 result, bound by raw digest --------------------


def test_ruling_must_name_the_raw_digest_of_the_failed_result(protected_successor):
    p = protected_successor
    p.document["adjudication"] = copy.deepcopy(p.document["adjudication"])
    p.document["adjudication"]["interval"]["failed_result_digest"] = digest(
        {"result": "other"}
    )
    refused(p, "adjudicated_successor_result_digest_mismatch")


def test_result_bytes_cannot_change_without_the_pinned_digest(protected_successor):
    p = protected_successor
    p.result["stderr_class"] = "EXACT_ATTRIBUTED_REPEAT"
    p.files[p.work / "result.json"] = canonical_json(p.result)
    refused(p, "historical_execution_records_mismatch", repin=False)


def test_repinned_result_changes_the_digest_the_ruling_must_name(protected_successor):
    p = protected_successor
    p.result["stderr_class"] = "EXACT_ATTRIBUTED_REPEAT"
    refresh(p)
    p.active = p.materialize()
    # materialize recomputes the ruling from the new result bytes: admitted.
    assert load_context(p).adjudication["interval"][
        "failed_result_digest"
    ] == cp.raw_digest(p.files[p.work / "result.json"])


@pytest.mark.parametrize(
    "mutation",
    [
        "missing-class",
        "unknown-class",
        "empty-with-bytes",
        "unattributed-without-bytes",
        "stdout-hash",
        "stderr-hash",
        "stdout-length",
        "stderr-length",
        "stdout-bytes",
        "stderr-bytes",
        "work-in-config",
        "window",
        "run",
        "request-bytes",
        "bundle-bytes",
        "extra-key",
        "status",
    ],
)
def test_repinning_cannot_authorize_crossed_historical_inputs(
    protected_successor, mutation
):
    p = protected_successor
    if mutation == "missing-class":
        del p.result["stderr_class"]
    elif mutation == "unknown-class":
        p.result["stderr_class"] = "BENIGN"
    elif mutation == "empty-with-bytes":
        p.result["stderr_class"] = "EMPTY"
    elif mutation == "unattributed-without-bytes":
        p.result.update(stderr_bytes=0, stderr_sha256=cp.raw_digest(b"")[7:])
        p.stderr = b""
    elif mutation.endswith("-hash"):
        p.result[mutation.split("-")[0] + "_sha256"] = "f" * 64
    elif mutation.endswith("-length"):
        p.result[mutation.split("-")[0] + "_bytes"] += 1
    elif mutation.endswith("-bytes") and mutation.startswith("std"):
        if mutation.startswith("stdout"):
            p.stdout += b"changed"
        else:
            p.stderr += b"changed"
    elif mutation == "work-in-config":
        # Design V-e: the old derivation looked beside the config directory.
        p.result["work"] = str(p.failed_path.parent / p.work.name)
    elif mutation == "window":
        p.invocation["started_unix"] -= 25 * 3600
    elif mutation == "run":
        p.invocation["run_id"] += 1
    elif mutation == "request-bytes":
        p.files[p.work / "request.json"] += b" "
    elif mutation == "bundle-bytes":
        p.files[p.work / "bundle.json"] += b"changed"
    elif mutation == "extra-key":
        p.result["extra"] = 1
    else:
        p.result["status"] = "SOMETHING_ELSE"
    # Re-pin everything except what each mutation deliberately breaks.
    changed_request = mutation in {"request-bytes", "bundle-bytes"}
    before = (p.files[p.work / "request.json"], p.files[p.work / "bundle.json"])
    p.active = p.materialize()
    if changed_request:
        p.files[p.work / "request.json"], p.files[p.work / "bundle.json"] = before
    with pytest.raises(ContractError):
        load_context(p)


# ---- ancestry, identity, trust ----------------------------------------------


@pytest.mark.parametrize(
    "mutation",
    [
        "trust",
        "operator",
        "identity",
        "predecessor",
        "reservation",
        "authorization",
        "fence-id",
        "fence-digest",
        "schema",
        "unknown-field",
        "inventory-name",
        "claim",
    ],
)
def test_crossed_context_fields_refuse(protected_successor, mutation):
    p = protected_successor
    if mutation == "trust":
        p.trust_document["workflow_revision"] = "a" * 40
        p.historical_document = None
        p.files[p.authority_path] = canonical_json(
            {
                "schema": "dotmac.cp_historical_authorization_context/1",
                "trust": p.trust_document,
                "request_name": "request.json",
                "invocation_file": str(p.work / "invocation.json"),
                "invocation_digest": cp.raw_digest(p.files[p.work / "invocation.json"]),
                "result_file": str(p.work / "result.json"),
                "result_digest": cp.raw_digest(p.files[p.work / "result.json"]),
            }
        )
        p.document["authorization_context"]["digest"] = cp.raw_digest(
            p.files[p.authority_path]
        )
    elif mutation == "operator":
        p.document["request"] = {**p.document["request"], "operator_revision": "a" * 40}
    elif mutation == "identity":
        p.document["request"] = {**p.document["request"], "database_oid": 99999}
    elif mutation == "predecessor":
        p.document["predecessor_context_digest"] = digest({"other": 1})
    elif mutation == "reservation":
        p.document["reservation_digest"] = digest({"other": 2})
    elif mutation == "authorization":
        p.document["authorization_verification_digest"] = digest({"other": 3})
    elif mutation == "fence-id":
        p.document["current_fence_id"] = "e" * 64
    elif mutation == "fence-digest":
        p.document["current_fence_digest"] = digest({"other": 4})
    elif mutation == "schema":
        p.document["schema"] = "dotmac.cp_adjudicated_post_acl_recovery_context/1"
    elif mutation == "unknown-field":
        p.document["unknown"] = True
    elif mutation == "inventory-name":
        p.document["inventory"] = {**p.document["inventory"], "x.json": digest({})}
    else:
        # Carried through the loader; the core verifier is what refuses it.
        p.document["predecessor_frontier_claim_digest"] = digest({"other": 5})
        refresh(p)
        loaded = load_context(p)
        with pytest.raises(ContractError):
            cp.verify_adjudicated_successor_frontier(
                loaded, successor_request(p, loaded)
            )
        return
    refused(p)


def test_context_pin_must_match_its_bytes(protected_successor):
    p = protected_successor
    pins = {**p.active.adjudicated_successor_recovery_context}
    pins["digest"] = "sha256:" + "f" * 64
    with pytest.raises(ContractError) as error:
        op._load_adjudicated_successor_recovery_context(
            replace(p.active, adjudicated_successor_recovery_context=pins)
        )
    assert error.value.code == "adjudicated_successor_context_digest_mismatch"


def test_loader_without_pins_is_a_no_op(protected_successor):
    p = protected_successor
    assert (
        op._load_adjudicated_successor_recovery_context(
            replace(p.active, adjudicated_successor_recovery_context=None)
        )
        is None
    )


# ---- installation and dispatch ----------------------------------------------


@pytest.mark.parametrize(
    "other",
    [
        "post_acl_recovery_context",
        "adjudicated_post_acl_recovery_context",
        "failed_candidate_context",
        "committed_migration_context",
        "held_fence_context",
    ],
)
def test_active_installation_cannot_select_two_context_protocols(load, other):
    value = document()
    value["operator_revision"] = "f" * 40
    pins = {"path": "/opt/current/context.json", "digest": "sha256:" + "a" * 64}
    value["adjudicated_successor_recovery_context"] = pins
    value[other] = pins
    with pytest.raises(ContractError):
        load(value)


def test_successor_context_requires_an_operator_revision(load):
    value = document()
    value["adjudicated_successor_recovery_context"] = {
        "path": "/opt/current/context.json",
        "digest": "sha256:" + "a" * 64,
    }
    with pytest.raises(ContractError, match="committed_operator_revision_required"):
        load(value)


def test_only_the_dedicated_executor_receives_the_exact_context(
    protected_successor, monkeypatch
):
    p = protected_successor
    loaded = load_context(p)
    value = successor_request(p, loaded)
    p.files[p.request_path] = canonical_json(value)
    monkeypatch.setattr(op, "_load_recovery", lambda installed, **kwargs: {})
    calls = {}

    def host(config, **kwargs):
        calls["host"] = kwargs
        return SimpleNamespace()

    def execute(raw, **kwargs):
        assert cp.read_json(raw) == value
        calls["execute"] = kwargs
        return "sha256:" + "d" * 64

    def forbidden(*args, **kwargs):
        pytest.fail("crossed protocol executor")

    from vendor_cp.deployment import cp_transition_host

    monkeypatch.setattr(cp_transition_host, "ExistingCpTransitionHost", host)
    monkeypatch.setattr(cp, "execute_adjudicated_successor_recovery", execute)
    for name in (
        "execute_transition",
        "execute_post_acl_recovery",
        "execute_adjudicated_post_acl_recovery",
        "execute_committed_continuation",
        "execute_failed_candidate_recovery",
    ):
        monkeypatch.setattr(cp, name, forbidden)
    assert (
        op.run_transition(
            config_file=Path("/opt/current/installation.json"),
            request_file=p.request_path,
        )
        == "sha256:" + "d" * 64
    )
    context = calls["execute"]["context"]
    assert type(context) is cp.AdjudicatedSuccessorRecoveryContext
    assert calls["host"]["post_acl_recovery_context"] is context
    registry = calls["execute"]["post_acl_contexts"]
    assert registry[context.context_digest] is context
    assert registry[context.predecessor.context_digest] is context.predecessor
    assert calls["host"]["post_acl_contexts"] is registry


def test_operator_revision_of_the_request_must_match_the_installation(
    protected_successor, monkeypatch
):
    p = protected_successor
    loaded = load_context(p)
    value = successor_request(p, loaded)
    p.files[p.request_path] = canonical_json(value)
    p.active = replace(p.active, operator_revision="a" * 40)
    monkeypatch.setattr(op, "_load_recovery", lambda installed, **kwargs: {})
    monkeypatch.setattr(
        cp,
        "execute_adjudicated_successor_recovery",
        lambda *a, **k: pytest.fail("executed"),
    )
    with pytest.raises(op.TransitionOperatorRefused):
        op.run_transition(
            config_file=Path("/opt/current/installation.json"),
            request_file=p.request_path,
        )


def test_completed_receipt_reloads_through_the_historical_index(
    protected_successor, trust
):
    p = protected_successor
    loaded = load_context(p)
    value = successor_request(p, loaded)
    fresh = p.active.store
    host = SuccessorHost(loaded, fresh)
    result = cp.execute_adjudicated_successor_recovery(
        canonical_json(value),
        request_path=p.request_path,
        bundle_path=None,
        verifier=p.verifier,
        host=host,
        store=fresh,
        recovery={},
        context=loaded,
        clock=lambda: p.now,
    )
    index = Path("/opt/current/successor-historical-index.json")
    entry = {
        "schema": "dotmac.cp_adjudicated_successor_historical_recovery_context/1",
        "receipt_digest": result,
        "adjudicated_successor_recovery_context": dict(
            p.active.adjudicated_successor_recovery_context
        ),
    }
    p.files[index] = canonical_json(entry)
    future = replace(
        p.active,
        adjudicated_successor_recovery_context=None,
        historical_context_files=(index,),
    )
    contexts, failed_contexts, post_contexts = {}, {}, {}
    op._load_recovery(
        future,
        committed_contexts=contexts,
        failed_candidate_contexts=failed_contexts,
        post_acl_contexts=post_contexts,
    )
    registered = post_contexts[loaded.context_digest]
    assert type(registered) is cp.AdjudicatedSuccessorRecoveryContext
    assert post_contexts[loaded.predecessor.context_digest] is registered.predecessor
    receipt = cp.read_json(fresh.read(result, kind="receipt"))
    assert receipt["successor_context_digest"] == loaded.context_digest
    receipt["successor_context_digest"] = loaded.predecessor.context_digest
    crossed = fresh.put(canonical_json(receipt), kind="receipt")
    p.files[index] = canonical_json({**entry, "receipt_digest": crossed})
    with pytest.raises(
        ContractError, match="historical_adjudicated_successor_receipt_mismatch"
    ):
        op._load_recovery(future)


def test_registry_digest_cannot_alias_the_predecessor(protected_successor):
    p = protected_successor
    loaded = load_context(p)
    crossed = replace(loaded, context_digest=loaded.predecessor.context_digest)
    with pytest.raises(ContractError, match="duplicate_adjudicated_successor_context"):
        op._register_adjudicated_successor_context({}, {}, {}, {}, crossed)
