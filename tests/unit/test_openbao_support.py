"""Strict disposable-OpenBao cleanup proofs using synthetic responses only."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

_SUPPORT_PATH = Path(__file__).resolve().parents[2] / "conformance/openbao_support.py"
_SUPPORT_SPEC = importlib.util.spec_from_file_location(
    "_openbao_support_unit_fixture", _SUPPORT_PATH
)
assert _SUPPORT_SPEC is not None and _SUPPORT_SPEC.loader is not None
support = importlib.util.module_from_spec(_SUPPORT_SPEC)
_SUPPORT_SPEC.loader.exec_module(support)

ACCESSOR = "synthetic-accessor"
ABSENT = (400, {"errors": ["1 error occurred:\n\t* invalid accessor\n\n"]})


def metadata(uses: int = -1) -> tuple[int, dict[str, Any]]:
    return 200, {"data": {"accessor": ACCESSOR, "id": "", "num_uses": uses}}


class Bao:
    def __init__(self, responses: list[tuple[int, Any]]) -> None:
        self.responses = iter(responses)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def call(self, method: str, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        self.calls.append((method, path, body))
        return next(self.responses)

    def must(self, method: str, path: str, body: dict[str, Any]) -> None:
        status, _ = self.call(method, path, body)
        assert 200 <= status < 300, "synthetic strict request failed"


def kit(responses: list[tuple[int, Any]]) -> tuple[support._Kit, Bao]:
    bao = Bao(responses)
    return support._Kit(
        bao=bao,  # type: ignore[arg-type] - synthetic transport, no server
        mount="synthetic-mount",
        authorization_key="synthetic-authorization",
        dispatch_key="synthetic-dispatch",
        policy="synthetic-policy",
        role="synthetic-role",
    ), bao


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, duration: float) -> None:
        self.sleeps.append(duration)
        self.now += duration


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(support, "time", clock)
    return clock


@pytest.mark.parametrize("responses", [[ABSENT], [metadata(1), metadata(-1), ABSENT]])
def test_wait_proves_precise_absence_with_only_accessor_lookups(
    responses: list[tuple[int, Any]], clock: Clock
) -> None:
    fixture, bao = kit(responses)
    fixture.wait_accessor_gone(ACCESSOR)
    assert bao.calls == [
        ("POST", "auth/token/lookup-accessor", {"accessor": ACCESSOR})
    ] * len(responses)
    assert len(clock.sleeps) == len(responses) - 1


@pytest.mark.parametrize(
    "response",
    [
        (400, {"errors": ["invalid accessor"]}),
        (400, {"errors": ["1 error occurred:\n\t* permission denied\n\n"]}),
        (400, {"errors": ["1 error occurred:\n\t* token not found\n\n"]}),
        (400, {"errors": ["2 errors occurred:\n\t* invalid accessor\n\n"]}),
        (
            400,
            {
                "errors": [
                    "2 errors occurred:\n\t* invalid accessor\n\t* another error\n\n"
                ]
            },
        ),
        (400, {"errors": [ABSENT[1]["errors"][0], "permission denied"]}),
        (400, {"errors": ["0 errors occurred:\n\t* invalid accessor\n\n"]}),
        (400, {"errors": ["01 error occurred:\n\t* invalid accessor\n\n"]}),
        (400, {"errors": ["1 error occurred:\n\t* invalid accessor\n\ntrailing text"]}),
        (400, {"errors": ["1 error occurred:\n\t* invalid accessor\n"]}),
        (400, {"errors": ["1 error occurred:\n * invalid accessor\n\n"]}),
        (400, {**ABSENT[1], "data": {}}),
        (400, {**ABSENT[1], "warnings": []}),
        (403, ABSENT[1]),
        (500, ABSENT[1]),
        (400, {"errors": ["token not found"]}),
        (400, {"errors": ["missing accessor"]}),
        (400, {"errors": ["invalid accessor", "another error"]}),
        (400, {"errors": "invalid accessor"}),
        (400, {"errors": ["invalid accessor"], "data": {}}),
        (400, None),
        (403, {"errors": ["bad token"]}),
        (403, {"errors": ["invalid accessor"]}),
        (500, {"errors": ["invalid accessor"]}),
        (204, None),
        (200, None),
        (200, {}),
        (200, {"data": []}),
        (200, {"data": {"accessor": ACCESSOR, "num_uses": -1}}),
        (200, {"data": {"accessor": "different", "id": "", "num_uses": -1}}),
        (200, {"data": {"accessor": ACCESSOR, "id": "", "num_uses": True}}),
        (200, {"data": {"accessor": ACCESSOR, "id": "", "num_uses": "-1"}}),
        (200, {"data": {"accessor": ACCESSOR, "id": "", "num_uses": -2}}),
        (200, {"data": {"accessor": ACCESSOR, "id": "nonempty", "num_uses": -1}}),
        (200, {"errors": [], "data": metadata()[1]["data"]}),
    ],
)
def test_wait_refuses_unexpected_status_or_malformed_response_immediately(
    response: tuple[int, Any], clock: Clock
) -> None:
    fixture, bao = kit([response, ABSENT])
    with pytest.raises(AssertionError) as refusal:
        fixture.wait_accessor_gone(ACCESSOR)
    assert len(bao.calls) == 1
    assert not clock.sleeps
    assert ACCESSOR not in str(refusal.value)
    assert repr(response) not in str(refusal.value)


@pytest.mark.parametrize("uses", [-1, 0, 1, 2])
def test_active_or_pending_metadata_is_not_absence(uses: int) -> None:
    fixture, _ = kit([metadata(uses)])
    assert fixture.accessor_is_gone(ACCESSOR) is False


def test_wait_fails_when_accessor_remains_present_at_deadline(clock: Clock) -> None:
    fixture, bao = kit([metadata()] * 200)
    with pytest.raises(AssertionError, match="remained present"):
        fixture.wait_accessor_gone(ACCESSOR)
    assert clock.now == pytest.approx(5.0)
    assert 1 < len(bao.calls) <= 102
    assert all(call[1] == "auth/token/lookup-accessor" for call in bao.calls)
    assert all(0 < duration <= 0.05 for duration in clock.sleeps)


@pytest.mark.parametrize("error", ["token not found", "invalid accessor"])
def test_generic_revoke_still_refuses_exhaustion_race_response(error: str) -> None:
    fixture, bao = kit([(400, {"errors": [error]})])
    with pytest.raises(AssertionError):
        fixture.revoke_accessor(ACCESSOR)
    assert bao.calls == [("POST", "auth/token/revoke-accessor", {"accessor": ACCESSOR})]


def test_wait_propagates_transport_failure_without_polling(
    monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    fixture, bao = kit([])

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise OSError("synthetic transport failure")

    monkeypatch.setattr(bao, "call", fail)
    with pytest.raises(OSError, match="synthetic transport failure"):
        fixture.wait_accessor_gone(ACCESSOR)
    assert not clock.sleeps
