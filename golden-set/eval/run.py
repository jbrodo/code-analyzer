"""Applica il motore decisionale a un insieme del golden set (DE-04, DE-05; ADR-0034, ADR-0036).

    uv run python golden-set/eval/run.py evidenza --set calibrazione --reports CARTELLA
    uv run python golden-set/eval/run.py valuta --set calibrazione --reports CARTELLA \\
        --labels golden-set/calibrazione.labels.annotatore-1.g1.json \\
        --training-labels golden-set/addestramento.labels.annotatore-1.g1.json --engine finto

Per ogni voce: il finding nel report del suo commit (`CARTELLA/*/code-analyzer.report.json`, come
`scripts/golden/sample.py`), il file letto dalla copia locale con `git cat-file`, senza filtri
(`scripts/golden/annotate.py --fetch` la scarica), la ricerca dei segreti sui file del commit con il
plugin gitleaks, poi `ca_decision.triage`.

- `evidenza` non interroga motori e non legge risposte: conta per quante voci c'è evidenza e perché
  manca nelle altre.
- `valuta` aggiunge motore, instradamento e le misure di `metrics.py`. Il motore vero arriva con
  V3-06; oggi c'è solo `finto`, le cui risposte **non dicono nulla sui finding**: serve a provare il
  percorso, e i suoi numeri non sono una misura.

Cosa scrive, in `--materials` (fuori dal repository): il rapporto e l'elenco per voce con il solo
esito dell'evidenza. **Nessuna risposta del motore per voce**: non si mostrano a chi annota (D3-01).
Nessun codice, in nessun file e in nessun messaggio.

Il test (`--set test`) si valuta una volta sola, con `--gate`, con un motore vero e con le soglie
del prodotto: le soglie di `--thresholds` servono a calibrazione e prove. G3.d (rete disattivata)
lo garantisce chi esegue il comando, non il comando.

La ricerca dei segreti usa Docker, come `code-analyzer scan`, ed è la parte lenta (fino a qualche
minuto per repository, V-F3.16): il suo risultato si conserva in `--materials/commit-scans/` per
commit e si riusa. Un file diverso da quello analizzato non dà evidenza, quindi una copia locale
cambiata dopo la ricerca non passa.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from metrics import Record, Training, evaluate

from ca_core.models.commit_files import CommitScan
from ca_core.models.decision import DecisionThresholds
from ca_core.models.finding import Finding
from ca_core.models.golden_set import GoldenLabels, GoldenSample, Label, SampleItem
from ca_core.models.scan_report import ScanReport
from ca_core.ports import DecisionEngine
from ca_decision.evidence import packaged_settings, select_evidence
from ca_decision.fake import FakeEngine
from ca_decision.routing import packaged_thresholds
from ca_decision.triage import QUESTION, Triage, triage

EVAL = Path(__file__).resolve().parent
GOLDEN = EVAL.parent
ROOT = GOLDEN.parent
REPORT = "code-analyzer.report.json"
MAX_FILE = 2 * 1024 * 1024

CommitScanner = Callable[[Path, str], CommitScan | None]

# I motori che il comando sa costruire. Il motore vero si aggiunge dopo V3-06 (ADR-0035).
ENGINES: dict[str, Callable[[argparse.Namespace], DecisionEngine]] = {
    "finto": lambda args: FakeEngine(seed=args.seed),
}


class EvaluationError(Exception):
    """Dati incoerenti o mancanti: il comando esce con 2 senza rapporto."""


def clone_name(url: str) -> str:
    """Come `scripts/golden/annotate.py`: la stessa cartella delle copie locali."""
    owner, name = url.removeprefix("https://github.com/").split("/")
    return f"{owner}__{name}"


def read_blob(clone: Path, commit: str, path: str) -> bytes | None:
    """I byte del file al commit, senza filtri né conversioni: quelli che la ricerca dei segreti
    ha analizzato. `None` se il file non c'è o è troppo grande."""
    done = subprocess.run(
        ["git", "-C", str(clone), "cat-file", "blob", f"{commit}:{path}"],
        capture_output=True,
        check=False,
        timeout=30,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1"},
    )
    if done.returncode != 0 or len(done.stdout) > MAX_FILE:
        return None
    return done.stdout


def load_sample(name: str) -> tuple[GoldenSample, str]:
    path = GOLDEN / f"{name}.sample.json"
    if not path.is_file():
        raise EvaluationError(f"manca {path.name}")
    raw = path.read_bytes()
    return GoldenSample.model_validate_json(raw), "sha256:" + hashlib.sha256(raw).hexdigest()


def load_labels(path: Path, sample: GoldenSample, digest: str) -> dict[tuple[str, str], Label]:
    """Le risposte di un file consegnato, per (repository, fingerprint); devono essere del
    campione indicato, tutte."""
    labels = GoldenLabels.model_validate_json(path.read_bytes())
    if labels.set != sample.set or labels.sample_sha256 != digest:
        raise EvaluationError(f"{path.name} non è del campione {sample.set} attuale")
    answers = {(item.repository, item.fingerprint): item.label for item in labels.labels}
    missing = [i for i in sample.items if (i.repository, i.fingerprint) not in answers]
    if missing or len(answers) != len(sample.items):
        raise EvaluationError(f"{path.name} non risponde a tutte e sole le voci del campione")
    return answers


def training_examples(paths: Iterable[Path]) -> list[Training]:
    examples = []
    for path in paths:
        labels = GoldenLabels.model_validate_json(path.read_bytes())
        sample, digest = load_sample(labels.set)
        answers = load_labels(path, sample, digest)
        examples += [
            Training(item.repository, item.rule_id, answers[item.repository, item.fingerprint])
            for item in sample.items
        ]
    return examples


def load_reports(folders: Iterable[Path]) -> dict[str, ScanReport]:
    """I report per commit."""
    reports: dict[str, ScanReport] = {}
    for path in sorted(p for folder in folders for p in folder.glob(f"*/{REPORT}")):
        report = ScanReport.model_validate_json(path.read_bytes())
        reports[report.repository.commit] = report
    return reports


def find(report: ScanReport, item: SampleItem) -> Finding:
    for finding in report.findings:
        if finding.fingerprint == item.fingerprint:
            return finding
    raise EvaluationError(f"{item.repository}: finding {item.fingerprint} assente dal report")


def cached_scanner(scan: CommitScanner, cache: Path) -> CommitScanner:
    """Conserva per commit i risultati riusciti; un fallimento si ritenta la volta dopo. Nel file
    ci sono percorsi e digest, nessun valore."""

    def scanner(clone: Path, commit: str) -> CommitScan | None:
        target = cache / f"{clone.name}.{commit}.json"
        if target.is_file():
            data = json.loads(target.read_text(encoding="utf-8"))
            return CommitScan(
                commit=data["commit"],
                files=data["files"],
                secret_paths=frozenset(data["secret_paths"]),
            )
        result = scan(clone, commit)
        if result is not None:
            cache.mkdir(parents=True, exist_ok=True)
            data = {
                "commit": result.commit,
                "files": result.files,
                "secret_paths": sorted(result.secret_paths),
            }
            target.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        return result

    return scanner


@dataclass(frozen=True)
class Outcome:
    item: SampleItem
    triage: Triage


def run_set(
    sample: GoldenSample,
    reports: dict[str, ScanReport],
    clones: Path,
    scanner: CommitScanner,
    engine: DecisionEngine | None,
    thresholds: DecisionThresholds,
) -> list[Outcome]:
    """Ogni voce dell'insieme, nell'ordine del campione; senza `engine` solo l'evidenza. Una voce
    senza report, finding o copia locale ferma tutto: contarla come «senza evidenza» falserebbe
    la copertura."""
    settings = packaged_settings()
    scans: dict[tuple[str, str], CommitScan | None] = {}
    outcomes = []
    for item in sample.items:
        report = reports.get(item.commit)
        if report is None:
            raise EvaluationError(f"{item.repository}: manca il report del commit {item.commit}")
        finding = find(report, item)
        clone = clones / clone_name(item.repository)
        content = read_blob(clone, item.commit, item.path)
        if content is None:
            raise EvaluationError(
                f"{item.repository}: file non leggibile dalla copia locale; "
                "scaricarla con scripts/golden/annotate.py --fetch"
            )
        key = clone.name, item.commit
        if key not in scans:
            scans[key] = scanner(clone, item.commit)
        if engine is None:
            selection = select_evidence(finding, content, report, scans[key], settings)
            result = Triage(selection=selection)
        else:
            result = triage(
                finding,
                content,
                report,
                scans[key],
                engine,
                settings=settings,
                thresholds=thresholds,
            )
        outcomes.append(Outcome(item, result))
    return outcomes


def evidence_summary(outcomes: list[Outcome]) -> dict[str, Any]:
    given = [o for o in outcomes if o.triage.selection.evidence is not None]
    withheld = Counter(o.triage.selection.withheld for o in outcomes if o.triage.selection.withheld)
    by_repository: dict[str, Counter[str]] = {}
    for o in outcomes:
        state = o.triage.selection.withheld or "evidenza"
        by_repository.setdefault(o.item.repository, Counter())[state] += 1
    return {
        "items": len(outcomes),
        "with_evidence": len(given),
        "reduced": sum(
            o.triage.selection.evidence.reduced
            for o in given
            if o.triage.selection.evidence is not None
        ),
        "with_redactions": sum(o.triage.selection.redactions > 0 for o in given),
        "withheld": dict(sorted(withheld.items())),
        "by_repository": {k: dict(sorted(v.items())) for k, v in sorted(by_repository.items())},
    }


def per_item(outcomes: list[Outcome]) -> list[dict[str, Any]]:
    """Solo l'esito dell'evidenza e dell'interrogazione: niente probabilità né instradamento."""
    return [
        {
            "repository": o.item.repository,
            "fingerprint": o.item.fingerprint,
            "rule_id": o.item.rule_id,
            "withheld": o.triage.selection.withheld,
            "reduced": o.triage.selection.evidence.reduced if o.triage.selection.evidence else None,
            "redactions": o.triage.selection.redactions,
            "engine_error": o.triage.error,
        }
        for o in outcomes
    ]


def records(outcomes: list[Outcome], answers: dict[tuple[str, str], Label]) -> list[Record]:
    return [
        Record(
            repository=o.item.repository,
            rule_id=o.item.rule_id,
            label=answers[o.item.repository, o.item.fingerprint],
            decision=o.triage.decision,
            route=o.triage.route,
        )
        for o in outcomes
    ]


def check_request(args: argparse.Namespace) -> None:
    """Il test si usa una volta, per il gate, con un motore vero e le soglie del prodotto."""
    if args.set == "test" and not args.gate:
        raise EvaluationError("il test si valuta solo con --gate, una volta (ADR-0034)")
    if args.gate:
        if args.set != "test":
            raise EvaluationError("--gate vale solo per il test")
        if args.engine == "finto":
            raise EvaluationError("il motore finto non si misura sul test")
        if args.thresholds is not None:
            raise EvaluationError("al gate valgono le soglie del prodotto, non --thresholds")


def docker_scanner() -> tuple[CommitScanner, Callable[[], None]]:
    """La ricerca vera, con gli adattatori della CLI: importati qui, perché `evidenza` e
    `valuta` con una cache completa non hanno bisogno di Docker."""
    from ca_cli.composition import build_context
    from ca_plugins.commit_files import scan_commit_files

    context = build_context()
    manifest = next(m for m in context.manifests() if m.name == "gitleaks")

    def scan(clone: Path, commit: str) -> CommitScan | None:
        return scan_commit_files(context.executor, context.source, manifest, str(clone))

    return scan, context.close


def main(argv: list[str] | None = None, scan: CommitScanner | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("evidenza", "valuta"):
        command = commands.add_parser(name)
        command.add_argument("--set", required=True)
        command.add_argument("--reports", type=Path, action="append", required=True)
        command.add_argument("--materials", type=Path, default=Path.home() / "golden-material")
        command.add_argument("--output", type=Path, help="predefinito: in --materials")
    judge = commands.choices["valuta"]
    judge.add_argument("--labels", type=Path, required=True)
    judge.add_argument("--training-labels", type=Path, action="append", required=True)
    judge.add_argument("--engine", choices=sorted(ENGINES), required=True)
    judge.add_argument("--seed", default="0", help="solo per il motore finto")
    judge.add_argument("--thresholds", type=Path, help="soglie di prova, non al gate")
    judge.add_argument("--gate", action="store_true", help="la sola valutazione del test")
    args = parser.parse_args(argv)

    materials = args.materials.resolve()
    if materials.is_relative_to(ROOT):
        print("errore: il materiale sta fuori dal repository", file=sys.stderr)
        return 2
    close: Callable[[], None] | None = None
    try:
        if args.command == "valuta":
            check_request(args)
        sample, digest = load_sample(args.set)
        reports = load_reports(args.reports)
        if scan is None:
            scan, close = docker_scanner()
        scanner = cached_scanner(scan, materials / "commit-scans")
        if args.command == "evidenza":
            outcomes = run_set(
                sample, reports, materials / "repos", scanner, None, packaged_thresholds()
            )
            result: dict[str, Any] = {
                "set": sample.set,
                "sample_sha256": digest,
                "evidence": evidence_summary(outcomes),
            }
            target = args.output or materials / f"evidenza-{sample.set}.json"
        else:
            answers = load_labels(args.labels, sample, digest)
            training = training_examples(args.training_labels)
            engine = ENGINES[args.engine](args)
            thresholds = (
                DecisionThresholds.model_validate_json(args.thresholds.read_bytes())
                if args.thresholds
                else packaged_thresholds()
            )
            outcomes = run_set(sample, reports, materials / "repos", scanner, engine, thresholds)
            gate = json.loads((EVAL / "gate3.json").read_text(encoding="utf-8"))
            try:
                measures = evaluate(records(outcomes, answers), training, gate)
            except ValueError as error:
                raise EvaluationError(str(error)) from error
            result = {
                "set": sample.set,
                "sample_sha256": digest,
                "gate": args.gate,
                "engine": args.engine,
                "question": QUESTION,
                "thresholds": "--thresholds" if args.thresholds else "prodotto",
                "warning": "motore finto: i numeri non misurano nulla"
                if args.engine == "finto"
                else None,
                "evidence": evidence_summary(outcomes),
                "engine_errors": dict(Counter(o.triage.error for o in outcomes if o.triage.error)),
                "measures": measures,
            }
            target = args.output or materials / f"valutazione-{sample.set}-{args.engine}.json"
    except EvaluationError as error:
        print(f"errore: {error}", file=sys.stderr)
        return 2
    finally:
        if close is not None:
            close()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    items = target.with_name(target.stem + ".voci.json")
    items.write_text(json.dumps(per_item(outcomes), indent=1) + "\n", encoding="utf-8")
    summary = result["evidence"]
    print(f"{target}: {summary['with_evidence']} voci su {summary['items']} con evidenza")
    if args.command == "valuta":
        print(f"esito: {result['measures']['outcome']}")
        if result["warning"]:
            print(f"avviso: {result['warning']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
