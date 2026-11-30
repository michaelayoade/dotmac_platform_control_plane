"""Exercise the exact workflow downloader offline, including extraction boundaries."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import textwrap
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/gate0-sshd-conformance.yml"


def downloader() -> str:
    text = WORKFLOW.read_text()
    start = "          python3 -I -B - <<'PYTHON'\n"
    finish = "\n          PYTHON"
    assert text.count(start) == 1
    source, separator, _ = text.split(start, 1)[1].partition(finish)
    assert separator
    return textwrap.dedent(source)


class Response:
    def __init__(self, url: str, data: bytes) -> None:
        self.url, self.data = url, data
        self.read_limits: list[int] = []
        self.closed = False

    def __enter__(self) -> Response:
        return self

    def __exit__(self, *unused: Any) -> None:
        self.closed = True

    def geturl(self) -> str:
        return self.url

    def read(self, limit: int) -> bytes:
        self.read_limits.append(limit)
        return self.data[:limit]


class Scenario:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        pins = json.loads(
            (ROOT / "conformance/openssh-ubuntu-artifacts.json").read_text()
        )
        self.item = next(
            item for item in pins["artifacts"] if item["package"] == "openssh-server"
        ).copy()
        self.data = b"synthetic pinned Ubuntu archive"
        self.binary = b"synthetic extracted binary"
        self.item.update(
            size=len(self.data), sha256=hashlib.sha256(self.data).hexdigest()
        )
        self.pins = {**pins, "artifacts": [self.item]}
        self.root = tmp_path
        self.runner = tmp_path / "runner"
        self.runner.mkdir()
        (tmp_path / "conformance").mkdir()
        self.environment = tmp_path / "github-env"
        self.calls: list[tuple[str, int]] = []
        self.sleeps: list[float] = []
        self.extractions: list[list[str]] = []
        self.events: list[Any] = []
        self.extraction_error: Exception | None = None
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("RUNNER_TEMP", str(self.runner))
        monkeypatch.setenv("GITHUB_ENV", str(self.environment))
        monkeypatch.setattr(urllib.request, "urlopen", self.urlopen)
        monkeypatch.setattr(time, "sleep", self.sleeps.append)
        monkeypatch.setattr(subprocess, "run", self.extract)

    def response(
        self, *, url: str | None = None, data: bytes | None = None
    ) -> Response:
        return Response(url or self.item["url"], self.data if data is None else data)

    def urlopen(self, url: str, *, timeout: int) -> Response:
        self.calls.append((url, timeout))
        event = self.events.pop(0)
        if isinstance(event, Exception):
            raise event
        assert isinstance(event, Response)
        return event

    def extract(self, command: list[str], *, check: bool, timeout: int) -> None:
        self.extractions.append(command)
        assert command[:2] == ["dpkg-deb", "--extract"]
        assert check is True and timeout == 20
        assert Path(command[2]).read_bytes() == self.data
        assert (
            Path(command[2]) == self.runner / "gate0-ssh-artifacts/openssh-server.deb"
        )
        assert Path(command[3]) == self.runner / "gate0-ssh-artifacts/openssh-server"
        if self.extraction_error is not None:
            raise self.extraction_error
        binary = Path(command[3]) / self.item["binary_path"]
        binary.parent.mkdir(parents=True)
        binary.write_bytes(self.binary)

    def execute(self, events: list[Any]) -> None:
        self.events = list(events)
        (self.root / "conformance/openssh-ubuntu-artifacts.json").write_text(
            json.dumps(self.pins)
        )
        # Execute the exact trusted heredoc with download/extraction replaced.
        exec(compile(downloader(), str(WORKFLOW), "exec"), {})  # noqa: S102

    def assert_failed_before_extraction(self, attempts: int) -> None:
        assert self.calls == [(self.item["url"], 60)] * attempts
        assert not self.extractions
        assert not self.environment.exists()
        assert not (
            self.runner / "gate0-ssh-artifacts/qualified-binaries.json"
        ).exists()


def http_error(scenario: Scenario, status: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        scenario.item["url"], status, "synthetic", None, io.BytesIO()
    )


@pytest.fixture
def scenario(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scenario:
    return Scenario(tmp_path, monkeypatch)


@pytest.mark.parametrize("status", [500, 502, 503, 504])
@pytest.mark.parametrize("failures", [1, 2])
def test_transient_status_retries_same_pin_then_qualifies(
    scenario: Scenario, status: int, failures: int
) -> None:
    response = scenario.response()
    errors = [http_error(scenario, status) for _ in range(failures)]
    scenario.execute([*errors, response])
    assert scenario.calls == [(scenario.item["url"], 60)] * (failures + 1)
    assert scenario.sleeps == [2, 4][:failures]
    assert response.read_limits == [scenario.item["size"] + 1]
    assert response.closed
    assert len(scenario.extractions) == 1
    assert not scenario.events
    descriptor = json.loads(
        (scenario.runner / "gate0-ssh-artifacts/qualified-binaries.json").read_text()
    )
    assert descriptor["server"]["archive_sha256"] == scenario.item["sha256"]
    assert (
        descriptor["server"]["binary_sha256"]
        == hashlib.sha256(scenario.binary).hexdigest()
    )
    assert descriptor["server"]["package_version"] == "1:9.6p1-3ubuntu13.19"
    assert scenario.environment.read_text().startswith("GATE0_SSHD_QUALIFICATION_JSON=")


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_transient_status_exhausts_exactly_three_attempts(
    scenario: Scenario, status: int
) -> None:
    errors = [http_error(scenario, status) for _ in range(3)]
    with pytest.raises(urllib.error.HTTPError) as failure:
        scenario.execute([*errors, scenario.response()])
    assert failure.value is errors[-1]
    scenario.assert_failed_before_extraction(3)
    assert scenario.sleeps == [2, 4]
    assert len(scenario.events) == 1


@pytest.mark.parametrize("status", [403, 404])
def test_permanent_http_status_is_not_retried(scenario: Scenario, status: int) -> None:
    with pytest.raises(urllib.error.HTTPError):
        scenario.execute([http_error(scenario, status), scenario.response()])
    scenario.assert_failed_before_extraction(1)
    assert not scenario.sleeps
    assert len(scenario.events) == 1


@pytest.mark.parametrize("failures", [1, 2, 3])
def test_existing_timeout_retry_remains_bounded(
    scenario: Scenario, failures: int
) -> None:
    events = [TimeoutError("synthetic") for _ in range(failures)] + [
        scenario.response()
    ]
    if failures == 3:
        with pytest.raises(TimeoutError):
            scenario.execute(events)
        scenario.assert_failed_before_extraction(3)
    else:
        scenario.execute(events)
        assert scenario.calls == [(scenario.item["url"], 60)] * (failures + 1)
        assert len(scenario.extractions) == 1
    assert scenario.sleeps == [2, 4][:failures]


@pytest.mark.parametrize("fault", ["too-short", "too-large", "hash", "redirect"])
def test_integrity_failure_never_retries_or_extracts(
    scenario: Scenario, fault: str
) -> None:
    data, url = scenario.data, scenario.item["url"]
    if fault == "too-short":
        data = data[:-1]
    elif fault == "too-large":
        data += b"extra beyond the bounded read"
    elif fault == "hash":
        data = b"x" * len(data)
    else:
        url += "?redirected"
    response = scenario.response(url=url, data=data)
    with pytest.raises(AssertionError):
        scenario.execute([response, scenario.response()])
    scenario.assert_failed_before_extraction(1)
    assert not scenario.sleeps
    assert response.closed
    assert response.read_limits == (
        [] if fault == "redirect" else [scenario.item["size"] + 1]
    )
    assert len(scenario.events) == 1


@pytest.mark.parametrize(
    "error",
    [
        subprocess.CalledProcessError(1, "dpkg-deb"),
        subprocess.TimeoutExpired("dpkg-deb", 20),
    ],
)
def test_extraction_failure_never_retries_download(
    scenario: Scenario, error: Exception
) -> None:
    scenario.extraction_error = error
    with pytest.raises(type(error)) as failure:
        scenario.execute([scenario.response(), scenario.response()])
    assert failure.value is error
    assert scenario.calls == [(scenario.item["url"], 60)]
    assert len(scenario.extractions) == 1
    assert not scenario.sleeps
    assert not scenario.environment.exists()
    assert not (
        scenario.runner / "gate0-ssh-artifacts/qualified-binaries.json"
    ).exists()
    assert len(scenario.events) == 1
