"""`commit-files`: ciò che il plugin gitleaks dice di aver letto dai file del commit (ADR-0036)."""

import json
from pathlib import Path

import pytest
from conftest import Json, errors_of, make_validator, mutated

ROOT = Path(__file__).resolve().parents[2]
RECORDED = (
    ROOT
    / "packages/ca-plugins/src/ca_plugins/builtin/gitleaks/fixtures/output"
    / "gitleaks.commit-files.sarif"
)
VALIDATOR = make_validator("commit-files")
DIGEST = "sha256:" + "a" * 64
VALID: Json = {"version": 1, "commit": "c" * 40, "files": {"app/db.py": DIGEST}}


def test_valid_and_recorded_documents_pass() -> None:
    recorded = json.loads(RECORDED.read_text())["runs"][0]["properties"]["ca_commit_files"]
    for document in (VALID, {**VALID, "commit": "c" * 64, "files": {}}, recorded):
        assert errors_of(VALIDATOR, document) == []


@pytest.mark.parametrize(
    "change",
    [
        lambda i: i.pop("version"),
        lambda i: i.update(version=2),
        lambda i: i.pop("commit"),
        lambda i: i.update(commit="HEAD"),
        lambda i: i.pop("files"),
        lambda i: i["files"].update({"a": "sha256:corto"}),
        lambda i: i["files"].update({"/assoluto": DIGEST}),
        lambda i: i.update(content="x = 1"),
    ],
)
def test_invalid_documents_are_refused(change) -> None:
    assert errors_of(VALIDATOR, mutated(VALID, change))
