"""Cosa può leggere il motore di un finding (DE-02; ADR-0036, emendamento del 2026-11-27).

Nel dubbio non si dà nulla e decide l'umano. Nell'ordine:

1. Solo finding SAST, e non quelli delle regole che segnalano segreti.
2. Se una delle due ricerche dei segreti non è riuscita (sulla storia, nella scansione; sui file del
   commit, `CommitScan`), **niente codice**.
3. Il commit letto dalla seconda ricerca è quello del report.
4. Se il file ha un segreto, secondo l'una o l'altra ricerca, niente codice di quel file. La storia
   dice dove un segreto è comparso, i file del commit dove sta adesso: dopo una rinomina solo la
   seconda conosce il percorso nuovo.
5. I byte letti sono quelli analizzati dalla seconda ricerca: un file diverso dal commit non dà
   evidenza.
6. In ciò che resta si oscura quel che somiglia a una credenziale (`ca_decision.redaction`).

Nessun I/O e nessun log qui.
"""

import hashlib
from dataclasses import dataclass
from importlib.resources import files
from typing import Literal

from ca_core.models.commit_files import CommitScan
from ca_core.models.decision import Evidence, EvidenceSettings
from ca_core.models.finding import Category, Finding
from ca_core.models.scan_report import Outcome, ScanReport
from ca_decision.redaction import MASK, redact

SECRET_SCANNER = "gitleaks"
CUT = " […]"

Withheld = Literal[
    "categoria",
    "regola-sui-segreti",
    "ricerca-segreti-non-disponibile",
    "commit-diverso",
    "segreto-nel-file",
    "file-diverso-dal-commit",
    "senza-posizione",
    "troppo-grande",
]


@dataclass(frozen=True)
class Selection:
    """L'evidenza, oppure il motivo per cui non c'è."""

    evidence: Evidence | None = None
    withheld: Withheld | None = None
    redactions: int = 0  # segni di oscuramento che il motore vede


def packaged_settings() -> EvidenceSettings:
    return EvidenceSettings.model_validate_json(
        files("ca_decision").joinpath("evidence.json").read_bytes()
    )


def secret_paths(report: ScanReport) -> set[str]:
    """I percorsi di tutti i finding di segreti, qualunque sia il loro stato, comprese le altre
    posizioni raccolte dalla deduplicazione."""
    paths = set()
    for finding in report.findings:
        if finding.category is not Category.SECRET:
            continue
        occurrences = finding.evidence.get("occurrences", [])
        for path in [finding.location.path, *(o.get("path") for o in occurrences)]:
            if path:
                paths.add(path)
    return paths


def blocked(
    finding: Finding,
    report: ScanReport,
    commit_scan: CommitScan | None,
    settings: EvidenceSettings,
) -> Withheld | None:
    """Le regole 1-4, senza leggere codice."""
    if finding.category is not Category.SAST:
        return "categoria"
    if finding.rule_id in settings.secret_rules:
        return "regola-sui-segreti"
    scanned = [p for p in report.plugins if p.name == SECRET_SCANNER]
    if not scanned or any(p.outcome is not Outcome.OK for p in scanned) or commit_scan is None:
        return "ricerca-segreti-non-disponibile"
    if finding.location.path is None or finding.location.start_line is None:
        return "senza-posizione"
    if report.repository.commit != commit_scan.commit:
        return "commit-diverso"
    if finding.location.path in secret_paths(report) | commit_scan.secret_paths:
        return "segreto-nel-file"
    return None


def _clip(line: str, limit: int) -> tuple[str, bool]:
    return (line[:limit] + CUT, True) if len(line) > limit else (line, False)


def _render(
    header: str, lines: list[str], first: int, last: int, marked: range, limit: int
) -> tuple[str, bool]:
    rows, cut = [], False
    for number in range(first, last + 1):
        line, clipped = _clip(lines[number - 1], limit)
        cut = cut or clipped
        rows.append(f"{'>' if number in marked else ' '} {number}: {line}")
    return header + "\n".join(rows), cut


def select_evidence(
    finding: Finding,
    content: bytes,
    report: ScanReport,
    commit_scan: CommitScan | None,
    settings: EvidenceSettings,
) -> Selection:
    """`content` sono i byte del file del finding letti ora; `commit_scan` il risultato della
    ricerca sui file del commit, `None` se non è riuscita."""
    reason = blocked(finding, report, commit_scan, settings)
    if reason:
        return Selection(withheld=reason)
    path, start = finding.location.path, finding.location.start_line
    assert path is not None and start is not None and commit_scan is not None
    if commit_scan.files.get(path) != "sha256:" + hashlib.sha256(content).hexdigest():
        return Selection(withheld="file-diverso-dal-commit")
    source = content.decode("utf-8", errors="replace")
    # Si oscura il file intero: un blocco che comincia fuori dalla finestra si riconosce lo stesso.
    text, _ = redact(source.replace("\r\n", "\n"), settings)
    message, _ = redact(finding.message, settings)
    lines = text.split("\n")
    if start > len(lines):
        return Selection(withheld="senza-posizione")
    end = min(max(finding.location.end_line or start, start), len(lines))
    message, message_cut = _clip(" ".join(message.split()), settings.max_line_characters)
    header = f"Regola: {finding.rule_id} ({finding.tool})\nMessaggio: {message}\nFile: {path}\n\n"
    for window in range(settings.window_lines, -1, -1):
        body, line_cut = _render(
            header,
            lines,
            max(1, start - window),
            min(len(lines), end + window),
            range(start, end + 1),
            settings.max_line_characters,
        )
        if len(body) <= settings.max_characters:
            reduced = message_cut or line_cut or window < settings.window_lines
            evidence = Evidence(text=body, reduced=reduced)
            return Selection(evidence=evidence, redactions=body.count(MASK))
    return Selection(withheld="troppo-grande")
