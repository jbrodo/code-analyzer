"""Un finding dal report al suggerimento (DE-04; ADR-0036): evidenza, motore, instradamento.

Nessun I/O e nessun log. Chi chiama legge i byte del file al commit e fa la ricerca dei segreti sui
file del commit; qui si decide solo cosa farne. Ogni via d'uscita porta a `umano`:

- senza evidenza (`Selection.withheld`) il motore non viene interrogato;
- se il motore non può rispondere (`DecisionError`) resta il nome dell'errore, mai il messaggio:
  l'interfaccia lo vuole senza evidenza, ma un motore vero potrebbe non rispettarla;
- con una decisione, l'esito è quello di `ca_decision.routing.route`.

Finché il Gate 3 non passa, l'esito lo usa solo la valutazione (`golden-set/eval/run.py`): non
entra nel report, in API, nel database o nell'interfaccia (ADR-0036, D3-05).
"""

from dataclasses import dataclass

from ca_core.models.commit_files import CommitScan
from ca_core.models.decision import Decision, DecisionThresholds, EvidenceSettings, Route
from ca_core.models.finding import Finding
from ca_core.models.scan_report import ScanReport
from ca_core.ports import DecisionEngine, DecisionError
from ca_decision.evidence import Selection, select_evidence
from ca_decision.routing import route

# ADR-0034, «La domanda». Un adattatore può riformularla per il suo modello: la formulazione usata
# va fissata prima di vedere i risultati e registrata con essi.
QUESTION = "Il rischio che la regola descrive c'è davvero in questo punto, al commit mostrato?"


@dataclass(frozen=True)
class Triage:
    selection: Selection
    decision: Decision | None = None
    error: str | None = None  # nome della classe di `DecisionError`
    route: Route = "umano"


def triage(
    finding: Finding,
    content: bytes,
    report: ScanReport,
    commit_scan: CommitScan | None,
    engine: DecisionEngine,
    *,
    settings: EvidenceSettings,
    thresholds: DecisionThresholds,
    question: str = QUESTION,
) -> Triage:
    """`content` sono i byte del file del finding al commit del report; `commit_scan` è `None`
    se la ricerca sui file del commit non è riuscita."""
    selection = select_evidence(finding, content, report, commit_scan, settings)
    if selection.evidence is None:
        return Triage(selection=selection)
    try:
        decision = engine.decide(
            "is_true_positive", question, selection.evidence.text, None, "boolean"
        )
    except DecisionError as error:
        return Triage(selection=selection, error=type(error).__name__)
    return Triage(selection=selection, decision=decision, route=route(decision, thresholds))
