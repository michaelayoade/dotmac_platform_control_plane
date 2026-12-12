"""full_ready restores the compose-declared restart policy it suppressed.

stop_and_drain_writers sets restart=no; compose reuses the containers on
`up --no-deps app relay`, so without this the policy would stay "no".
Docker, compose and the DB are test boundaries; the operator logic is real.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from vendor_cp.deploy_agent.contracts import ContractError
from vendor_cp.deployment import cp_transition_host as module
from vendor_cp.deployment.cp_transition import ArtifactStore, TransitionRequest

IDS = {"app": "a" * 64, "relay": "b" * 64, "ops": "c" * 64}


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(
        module,
        "_protected_executable_digest",
        lambda path: (
            "sha256:" + ("5" * 64 if path == Path("/usr/bin/docker") else "6" * 64)
        ),
    )
    config = module.CpTransitionHostConfig(
        repository_root=tmp_path,
        deploy_directory=tmp_path,
        target_descriptor=tmp_path / "target.toml",
        source_image=f"{module.IMAGE_REPOSITORY}@sha256:{'1' * 64}",
        target_image=f"{module.IMAGE_REPOSITORY}@sha256:{'2' * 64}",
        postgres_image=f"postgres@sha256:{'3' * 64}",
        maintenance_helper=tmp_path / "maintenance",
        maintenance_helper_digest="sha256:" + "4" * 64,
        external_ready_url=module.EXTERNAL_READY_URL,
        candidate_port=18100,
        docker_binary_digest="sha256:" + "5" * 64,
        git_binary=Path("/usr/bin/git"),
        git_binary_digest="sha256:" + "6" * 64,
    )
    host = module.ExistingCpTransitionHost(
        config, store=ArtifactStore(tmp_path), recovery={}
    )
    request = cast(
        TransitionRequest,
        {"schema": "dotmac.cp_transition_request/1", "database": "cp", "target": {}},
    )
    state = SimpleNamespace(
        host=host,
        request=request,
        argv=[],
        policy={name: "unless-stopped" for name in IDS},
        declared="unless-stopped",
        readback_override=None,
        runtime_fails=False,
        stopped=set(),
    )
    containers = {
        name: {
            "Id": identifier,
            "Config": {"Labels": {"com.docker.compose.service": name}},
            "State": {"Running": True},
        }
        for name, identifier in IDS.items()
    }

    def view(name):
        info = dict(containers[name])
        info["State"] = {"Running": name not in state.stopped}
        shown = state.policy[name]
        if state.readback_override is not None and name != "ops":
            shown = state.readback_override
        info["HostConfig"] = {"RestartPolicy": {"Name": shown}}
        return info

    def fake_docker(*argv, stdin=None):
        state.argv.append(argv)
        if argv[0] == "update":
            policy = argv[1].removeprefix("--restart=")
            name = next(n for n, i in IDS.items() if i == argv[2])
            state.policy[name] = policy
            return argv[2]
        if argv[0] == "stop":
            state.stopped.add(next(n for n, i in IDS.items() if i == argv[-1]))
            return argv[-1]
        if argv[0] == "inspect":
            name = next(n for n, i in IDS.items() if i == argv[1])
            return json.dumps([view(name)])
        raise AssertionError(argv)

    monkeypatch.setattr(host, "_docker", fake_docker)
    monkeypatch.setattr(host, "_writers", lambda: [view(n) for n in IDS])
    monkeypatch.setattr(host, "_bound", lambda *a: None)
    monkeypatch.setattr(host, "_strict", lambda *a: None)
    monkeypatch.setattr(host, "_evidence", lambda *a: b"{}")
    state.up_calls = []
    monkeypatch.setattr(host, "_run", lambda *a, **k: state.up_calls.append(a) or "")

    def specification():
        return {
            "services": {
                "app": {"restart": state.declared},
                "relay": {"restart": state.declared},
            }
        }

    monkeypatch.setattr(host, "_runtime_specification", specification)

    def full_runtime(request):
        if state.runtime_fails:
            raise ContractError("full_runtime_unhealthy")

    monkeypatch.setattr(host, "_full_runtime", full_runtime)
    return state


def updates(state):
    return [a for a in state.argv if a[0] == "update"]


def drain(state):
    state.host.stop_and_drain_writers(state.request, "n" * 64)
    state.argv.clear()


def test_drain_records_what_it_set_to_no(world):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    assert world.host._restart_suppressed == set(IDS.values())


def test_full_ready_restores_declared_policy_with_fixed_argv(world):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    assert world.policy == dict.fromkeys(IDS, "no")
    world.argv.clear()
    world.host.full_ready(world.request, "n" * 64)
    assert world.policy["app"] == "unless-stopped"
    assert world.policy["relay"] == "unless-stopped"
    restores = [a for a in updates(world) if a[1] != "--restart=no"]
    assert ("update", "--restart=unless-stopped", IDS["app"]) in restores
    assert ("update", "--restart=unless-stopped", IDS["relay"]) in restores
    # Read back with a plain inspect: no --format, no shell string.
    inspects = [a for a in world.argv if a[0] == "inspect"]
    assert inspects and all(len(a) == 2 for a in inspects)
    assert all(isinstance(part, str) for a in world.argv for part in a)
    assert not any("--format" in a or "-f" in a for a in world.argv)


def test_declared_value_comes_from_the_compose_specification(world):
    world.declared = "always"
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    world.host.full_ready(world.request, "n" * 64)
    assert world.policy["app"] == "always"


def test_only_containers_it_changed_are_touched(world):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    world.policy["relay"] = "unless-stopped"  # not ours to touch any more
    world.host._restart_suppressed.discard(IDS["relay"])
    world.argv.clear()
    world.host.full_ready(world.request, "n" * 64)
    touched = {a[2] for a in updates(world)}
    assert touched == {IDS["app"]}


def test_ops_container_is_never_restored_only_app_and_relay_are(world):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    world.argv.clear()
    world.host.full_ready(world.request, "n" * 64)
    assert IDS["ops"] not in {a[2] for a in updates(world) if a[1] != "--restart=no"}
    assert world.policy["ops"] == "no"


def test_no_restore_when_runtime_not_ready(world):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    world.argv.clear()
    world.runtime_fails = True
    with pytest.raises(ContractError, match="full_runtime_unhealthy"):
        world.host.full_ready(world.request, "n" * 64)
    assert updates(world) == []
    assert world.policy["app"] == "no"


def test_fail_closed_never_restores_the_policy(world, monkeypatch):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    world.argv.clear()
    calls = []
    monkeypatch.setattr(
        world.host, "_restore_restart_policy", lambda *a: calls.append(a)
    )
    monkeypatch.setattr(world.host, "_maintenance", lambda: None)

    def refuse(database):
        raise RuntimeError("db down")

    monkeypatch.setattr(world.host, "_connect", refuse)
    world.host.proof = object()
    with pytest.raises(RuntimeError):
        world.host.fail_closed(world.request, "n" * 64, acl_may_be_restored=False)
    assert calls == []
    assert updates(world) == []
    assert world.policy["app"] == "no"


def test_readback_mismatch_fails_loudly(world):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    world.readback_override = "no"
    with pytest.raises(ContractError, match="restart_policy_not_restored"):
        world.host.full_ready(world.request, "n" * 64)


def test_unsupported_declared_policy_is_refused(world):
    world.declared = "on-failure:3"
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    with pytest.raises(ContractError, match="restart_policy_unsupported"):
        world.host.full_ready(world.request, "n" * 64)


def test_non_hex_container_id_is_refused_before_any_restore(world, monkeypatch):
    bad = {
        "Id": "not-hex",
        "Config": {"Labels": {"com.docker.compose.service": "app"}},
        "State": {"Running": True},
        "HostConfig": {"RestartPolicy": {"Name": "no"}},
    }
    monkeypatch.setattr(world.host, "_writers", lambda: [bad])
    with pytest.raises(ContractError, match="writer_identity_invalid"):
        world.host.full_ready(world.request, "n" * 64)
    assert updates(world) == []


def test_continuation_flow_restores_containers_found_at_no(world):
    # Committed continuation / failed-candidate recovery
    # (_continuation_admission) never drains in this process: an earlier
    # process left the writers stopped at "no".
    world.policy.update(app="no", relay="no")
    world.host.full_ready(world.request, "n" * 64)
    assert world.policy["app"] == world.policy["relay"] == "unless-stopped"
    assert world.policy["ops"] == "unless-stopped"
    assert {a[2] for a in updates(world)} == {IDS["app"], IDS["relay"]}


def test_failed_restore_reports_the_restart_policy_phase(world):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    world.readback_override = "no"
    with pytest.raises(ContractError, match="restart_policy_not_restored"):
        world.host.full_ready(world.request, "n" * 64)
    assert world.host.runtime_phase is module.RuntimeReadinessPhase.RESTART_POLICY


def test_partial_restore_is_loud_and_leaves_the_rest_for_recovery(world, monkeypatch):
    world.host.stop_and_drain_writers(world.request, "n" * 64)
    real = world.host._docker

    def flaky(*argv, stdin=None):
        if (
            argv[0] == "update"
            and argv[2] == IDS["relay"]
            and argv[1] != "--restart=no"
        ):
            raise ContractError("transition_host_command_failed")
        return real(*argv, stdin=stdin)

    monkeypatch.setattr(world.host, "_docker", flaky)
    with pytest.raises(ContractError, match="transition_host_command_failed"):
        world.host.full_ready(world.request, "n" * 64)
    assert world.policy["app"] == "unless-stopped"
    assert world.policy["relay"] == "no"
    assert world.host.runtime_phase is module.RuntimeReadinessPhase.RESTART_POLICY


def test_unsupported_declared_policy_refuses_before_up_and_any_update(world):
    world.declared = "on-failure:3"
    world.policy.update(app="no", relay="no")
    with pytest.raises(ContractError, match="restart_policy_unsupported"):
        world.host.full_ready(world.request, "n" * 64)
    assert updates(world) == []
    assert world.up_calls == []


def test_multiple_non_hex_ids_refuse_before_the_first_update(world, monkeypatch):
    def bad(identifier):
        return {
            "Id": identifier,
            "Config": {"Labels": {"com.docker.compose.service": identifier}},
            "State": {"Running": True},
            "HostConfig": {"RestartPolicy": {"Name": "no"}},
        }

    good = {
        "Id": IDS["app"],
        "Config": {"Labels": {"com.docker.compose.service": "app"}},
        "State": {"Running": True},
        "HostConfig": {"RestartPolicy": {"Name": "no"}},
    }
    # relay is non-hex; app is valid: nothing may be flipped.
    relay = bad("relay")
    relay["Id"] = "xyz"
    monkeypatch.setattr(world.host, "_writers", lambda: [good, relay])
    with pytest.raises(ContractError, match="writer_identity_invalid"):
        world.host.full_ready(world.request, "n" * 64)
    assert updates(world) == []
    assert world.up_calls == []
