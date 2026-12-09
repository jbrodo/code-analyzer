"""`ca_decision.triage` (DE-04): senza evidenza il motore non si interroga, un suo errore porta
all'umano senza riportarne il messaggio, e la soglia decide tra suggerimento e umano."""

import hashlib
from typing import Any

from builders import finding, plugin, report

from ca_core.models.commit_files import CommitScan
from ca_core.models.decision import Decision, DecisionThresholds
from ca_core.ports import DecisionError
from ca_decision.evidence import packaged_settings
from ca_decision.fake import FakeEngine
from ca_decision.triage import QUESTION, triage

COMMIT = "c" * 40
CODE = b"import db\n\nquery = 'select ' + name\n"
SETTINGS = packaged_settings()
NONE = DecisionThresholds(version=1, thresholds=[])


class Spy:
    def __init__(self, fail: Exception | None = None) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.fail = fail
        self.engine = FakeEngine()

    def decide(self, *args: Any) -> Decision:
        self.calls.append(args)
        if self.fail:
            raise self.fail
        return self.engine.decide(*args)


def scan(content: bytes = CODE, *secrets: str) -> CommitScan:
    digest = "sha256:" + hashlib.sha256(content).hexdigest()
    return CommitScan(commit=COMMIT, files={"app/run.py": digest}, secret_paths=frozenset(secrets))


def a_report() -> Any:
    return report(
        [finding("a")],
        plugins=[plugin(), plugin("gitleaks")],
        repository={"name": "repo", "history": "full", "commit": COMMIT},
    )


def run(engine: Any, commit_scan: CommitScan | None, thresholds: Any = NONE) -> Any:
    rep = a_report()
    return triage(
        rep.findings[0], CODE, rep, commit_scan, engine, settings=SETTINGS, thresholds=thresholds
    )


def test_without_evidence_the_engine_is_not_asked() -> None:
    spy = Spy()
    for commit_scan in (None, scan(CODE, "app/run.py"), scan(b"altro")):
        result = run(spy, commit_scan)
        assert result.selection.withheld and result.decision is None
        assert result.route == "umano"
    assert spy.calls == []


def test_the_engine_gets_the_question_and_the_evidence_only() -> None:
    spy = Spy()
    result = run(spy, scan())
    ((question_id, question, evidence, options, kind),) = spy.calls
    assert (question_id, question, options, kind) == ("is_true_positive", QUESTION, None, "boolean")
    assert evidence == result.selection.evidence.text and "select" in evidence
    assert result.decision is not None and result.route == "umano"  # nessuna soglia


def test_an_engine_error_goes_to_the_human_and_keeps_only_its_name() -> None:
    result = run(Spy(DecisionError("query = 'select ' + name")), scan())
    assert (result.decision, result.route, result.error) == (None, "umano", "DecisionError")


def test_the_threshold_decides_the_route() -> None:
    decided = run(Spy(), scan())
    assert decided.decision is not None
    weights = {"model": decided.decision.model, "model_version": decided.decision.model_version}
    low = {"question_id": "is_true_positive", **weights, "minimum_confidence": 0.0}
    high = {**low, "minimum_confidence": 1.0}
    assert run(Spy(), scan(), DecisionThresholds(version=1, thresholds=[low])).route == (
        "suggerimento"
    )
    if decided.decision.confidence < 1.0:
        assert run(Spy(), scan(), DecisionThresholds(version=1, thresholds=[high])).route == (
            "umano"
        )
