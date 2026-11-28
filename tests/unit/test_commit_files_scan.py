"""Lato nucleo della ricerca dei segreti sui file del commit (ADR-0036): qualunque uscita dubbia
non dà un risultato, e senza risultato il motore non riceve codice."""

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from ca_core.models import PackagedPluginManifest
from ca_core.ports import PluginRunRequest, PluginRunResult, RunOutcome, SourceError
from ca_plugins.commit_files import parse_commit_scan, scan_commit_files

ROOT = Path(__file__).resolve().parents[2]
GITLEAKS = ROOT / "packages/ca-plugins/src/ca_plugins/builtin/gitleaks"
RECORDED = (GITLEAKS / "fixtures/output/gitleaks.commit-files.sarif").read_bytes()
DIGEST = "sha256:" + "a" * 64


def output(files: Any = None, *uris: str, **listed: Any) -> bytes:
    commit_files = {"version": 1, "commit": "c" * 40, "files": files or {}, **listed}
    places = ({"physicalLocation": {"artifactLocation": {"uri": u}}} for u in uris)
    results = [{"locations": [place]} for place in places]
    run = {"results": results, "properties": {"ca_commit_files": commit_files}}
    return json.dumps({"version": "2.1.0", "runs": [run]}).encode()


def test_the_recorded_output_is_read_and_its_secrets_are_among_the_files() -> None:
    scan = parse_commit_scan(RECORDED)
    assert scan.secret_paths and scan.secret_paths <= set(scan.files)
    assert len(scan.commit) == 40


def test_paths_are_decoded_in_the_files_and_in_the_results() -> None:
    scan = parse_commit_scan(output({"a%20b/%C3%A8.py": DIGEST}, "a%20b/%C3%A8.py"))
    assert scan.files == {"a b/è.py": DIGEST} and scan.secret_paths == {"a b/è.py"}


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"[]",
        b'{"runs": []}',
        b'{"runs": [{"results": []}]}',  # un'immagine che ignora la richiesta
        output(version=2),
        output(altro=1),
        output(commit="HEAD"),
        output({"/assoluto": DIGEST}),
        output({"a": "sha256:corto"}),
        json.dumps(
            {"runs": [{"results": [{"locations": []}], "properties": {"ca_commit_files": {}}}]}
        ).encode(),
        b"[" * 100000,
    ],
)
def test_anything_else_is_an_error_not_a_clean_result(data: bytes) -> None:
    with pytest.raises(ValueError):
        parse_commit_scan(data)


class Executor:
    def __init__(self, outcome: RunOutcome, output_dir: str | None) -> None:
        self.outcome, self.output_dir = outcome, output_dir
        self.requests: list[tuple[PluginRunRequest, str]] = []

    def run(self, request: PluginRunRequest) -> PluginRunResult:
        assert request.config is not None
        self.requests.append((request, Path(request.config).read_text()))
        return PluginRunResult.model_construct(outcome=self.outcome, output_dir=self.output_dir)


class Reader:
    def __init__(self, data: bytes | None) -> None:
        self.data = data

    def read_file(self, root: str, path: str, max_bytes: int) -> bytes:
        assert (root, path) == ("/out-dir", "results.sarif")
        if self.data is None:
            raise SourceError("assente")
        return self.data


def packaged() -> PackagedPluginManifest:
    data = yaml.safe_load((GITLEAKS / "plugin.yaml").read_text())
    data["image"] = f"registry.invalid/ca-plugins/gitleaks:1.0.0@{DIGEST}"
    return PackagedPluginManifest.model_validate(data)


def test_the_request_asks_for_the_commit_files_and_is_removed_afterwards() -> None:
    executor = Executor(RunOutcome.OK, "/out-dir")
    scan = scan_commit_files(executor, Reader(RECORDED), packaged(), "/ws")  # type: ignore[arg-type]
    assert scan == parse_commit_scan(RECORDED)
    ((request, config),) = executor.requests
    assert json.loads(config) == {"mode": "commit-files"} and request.workspace == "/ws"
    assert request.config is not None and not Path(request.config).exists()


@pytest.mark.parametrize(
    "outcome,directory,data",
    [
        (RunOutcome.FAILED, None, RECORDED),
        (RunOutcome.TIMEOUT, "/out-dir", RECORDED),
        (RunOutcome.INVALID_OUTPUT, "/out-dir", RECORDED),
        (RunOutcome.OK, None, RECORDED),
        (RunOutcome.OK, "/out-dir", None),
        (RunOutcome.OK, "/out-dir", b"non json"),
    ],
)
def test_a_failed_run_or_unreadable_output_gives_nothing(
    outcome: RunOutcome, directory: str | None, data: bytes | None
) -> None:
    executor = Executor(outcome, directory)
    assert scan_commit_files(executor, Reader(data), packaged(), "/ws") is None  # type: ignore[arg-type]
