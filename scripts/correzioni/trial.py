"""Prova ridotta delle correzioni con un modello generativo locale (V3-05, `doc/plan/fase-3.md`).

    uv run python scripts/correzioni/trial.py --cases scripts/correzioni/casi.json \\
        --model MODELLO --reports CARTELLA [--rescan] [--tests]

Per ogni caso (un finding SAST di un repository pubblico, con una correzione nota):

1. l'evidenza è quella del motore decisionale (`golden-set/eval/run.py`): stessa ricerca dei segreti
   sui file del commit, stesso oscuramento. Se è ridotta o oscurata il caso **non è provabile**: il
   modello riscriverebbe righe che non ha visto per intero;
2. il modello, solo in locale (Ollama su loopback, senza proxy), riscrive le righe mostrate;
3. la riscrittura si applica a una copia di lavoro del commit; il file deve restare Python valido;
4. con `--rescan`, `code-analyzer scan` sul commit e sulla copia corretta: il finding deve sparire
   e nessun finding nuovo deve comparire;
5. con `--tests`, il comando di test del caso gira in un container **senza rete**, dall'immagine
   fissata per digest indicata nel caso. Il codice del repository è non fidato: niente credenziali,
   niente rete, solo la copia.

Il criterio per procedere sta in `criterio.json` e va **fissato prima** della prova; il rapporto
riporta il suo digest. Nel rapporto ci sono esiti, tempi e conteggi: nessun codice, nessuna
risposta del modello. Patch e risposte restano in `--materials`, fuori dal repository.

Indirizzo e nome del modello vengono solo dalla riga di comando (vincolo 3 del piano). Il
processo del modello deve essere senza rete: lo garantisce chi lo esegue, come per G3.d.
"""

import argparse
import ast
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "golden-set" / "eval"))

import run as evaluation  # noqa: E402

from ca_core.models.golden_set import SampleItem  # noqa: E402
from ca_core.models.scan_report import ScanReport  # noqa: E402
from ca_decision.evidence import packaged_settings, select_evidence  # noqa: E402
from ca_decision.redaction import MASK  # noqa: E402

PROMPT = """You fix one static analysis finding in a Python file.
Rule: {rule_id} ({tool}). Lines {first}-{last} of {path} are shown below, numbered; the lines of
the finding are marked with ">". Rewrite lines {first}-{last} so that the risk the rule describes
is no longer present, keeping the behaviour and the indentation. Do not add imports outside these
lines. Answer with the new code for lines {first}-{last} only, without line numbers, in a single
```python block.

{evidence}
"""
_ROW = re.compile(r"^[> ] (\d+): (.*)$")
_BLOCK = re.compile(r"```(?:python|py)?\n(.*?)```", re.S)
_Image = Annotated[str, Field(pattern=r"^[a-z0-9./_:-]+@sha256:[0-9a-f]{64}$")]


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repository: Annotated[str, Field(pattern=r"^https://github\.com/[\w.-]+/[\w.-]+$")]
    commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
    fix_commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")] = Field(
        description="La correzione nota, per chi giudica: il modello non la vede."
    )
    tool: str
    rule_id: str
    path: str
    start_line: Annotated[int, Field(ge=1)]
    fingerprint: Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
    test_command: list[str] | None = None
    test_image: _Image | None = None


class Cases(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1, le=1)
    cases: list[Case] = Field(min_length=1, max_length=50)


@dataclass
class Result:
    repository: str
    fingerprint: str
    outcome: str = "da-provare"  # non-provabile, risposta-assente, non-valido, applicato
    reason: str | None = None
    seconds: float | None = None
    output_tokens: int | None = None
    closed: bool | None = None
    new_findings: int | None = None
    tests: str | None = None  # verdi, rossi, scaduti, non-eseguiti
    passed: bool = False


# --- modello locale ---------------------------------------------------------------------------


def loopback(url: str) -> str:
    """Solo un indirizzo di questa macchina (ADR-0033): il codice non esce."""
    host = urlsplit(url).hostname or ""
    try:
        local = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if urlsplit(url).scheme != "http" or not local:
        raise ValueError("il modello si raggiunge solo su loopback, in http")
    return url.rstrip("/")


class Ollama:
    """Senza proxy: le variabili `*_PROXY` dell'ambiente non devono dirottare il codice."""

    def __init__(self, url: str, model: str, *, max_tokens: int, timeout: float) -> None:
        self.url, self.model = loopback(url), model
        self.max_tokens, self.timeout = max_tokens, timeout
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def _call(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(  # noqa: S310 - schema e host controllati da `loopback`
            self.url + path, data=data, headers={"Content-Type": "application/json"}
        )
        with self._open(request, timeout=self.timeout) as response:
            return json.loads(response.read())

    def version(self) -> str:
        for model in self._call("/api/tags").get("models", []):
            if model.get("name") == self.model:
                return "sha256:" + str(model.get("digest", "")).removeprefix("sha256:")
        raise ValueError(f"il modello {self.model} non è presente in locale")

    def generate(self, prompt: str) -> tuple[str, int | None]:
        options = {"temperature": 0, "seed": 1, "num_predict": self.max_tokens}
        body = {"model": self.model, "prompt": prompt, "stream": False, "options": options}
        answer = self._call("/api/generate", body)
        return str(answer.get("response", "")), answer.get("eval_count")


# --- riscrittura ------------------------------------------------------------------------------


def window(evidence: str) -> tuple[int, int]:
    numbers = [int(m.group(1)) for line in evidence.split("\n") if (m := _ROW.match(line))]
    return min(numbers), max(numbers)


def extract(answer: str) -> str | None:
    blocks = _BLOCK.findall(answer)
    return blocks[0] if len(blocks) == 1 else None


def rewrite(source: str, first: int, last: int, code: str) -> str:
    lines = source.split("\n")
    new = code.rstrip("\n").split("\n")
    return "\n".join([*lines[: first - 1], *new, *lines[last:]])


# --- passi esterni, sostituibili nei test -----------------------------------------------------

Scanner = Callable[[Path, Path], ScanReport | None]
TestRunner = Callable[[Path, Case, float], str]


def cli_scan(tree: Path, output: Path) -> ScanReport | None:
    """`code-analyzer scan` come lo usa una persona: stessi plugin, stessa configurazione."""
    output.mkdir(parents=True, exist_ok=True)
    done = subprocess.run(
        [sys.executable, "-m", "ca_cli", "scan", str(tree), "--output-dir", str(output),
         "--offline", "--format", "json"],
        capture_output=True, check=False, timeout=3600,
    )  # fmt: skip
    report = output / "code-analyzer.report.json"
    if done.returncode not in (0, 1) or not report.is_file():
        return None
    return ScanReport.model_validate_json(report.read_bytes())


def docker_tests(tree: Path, case: Case, timeout: float) -> str:
    """Il codice del repository gira solo qui: senza rete, senza privilegi, su una copia."""
    if not case.test_command or not case.test_image:
        return "non-eseguiti"
    copy = Path(tempfile.mkdtemp(prefix="ca-correzioni-"))
    try:
        shutil.copytree(tree, copy / "src", ignore=shutil.ignore_patterns(".git"))
        command = [
            "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "4g",
            "-v", f"{copy / 'src'}:/src", "-w", "/src", case.test_image, *case.test_command,
        ]  # fmt: skip
        try:
            done = subprocess.run(command, capture_output=True, check=False, timeout=timeout)
        except subprocess.TimeoutExpired:
            return "scaduti"
        return "verdi" if done.returncode == 0 else "rossi"
    finally:
        shutil.rmtree(copy, ignore_errors=True)


# --- un caso ----------------------------------------------------------------------------------


def worktree(clone: Path, commit: str, target: Path) -> None:
    """Una copia di lavoro del commit, con la sua storia, separata dalla copia locale."""
    if target.exists():
        shutil.rmtree(target)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    subprocess.run(
        ["git", "clone", "-q", "--no-hardlinks", "--no-checkout", str(clone), str(target)],
        check=True, env=env, capture_output=True,
    )  # fmt: skip
    subprocess.run(
        ["git", "-C", str(target), "checkout", "-q", "--detach", commit],
        check=True, env=env, capture_output=True,
    )  # fmt: skip


def closed(report: ScanReport, case: Case, first: int, last: int) -> bool:
    for finding in report.findings:
        if finding.fingerprint == case.fingerprint:
            return False
        line = finding.location.start_line or 0
        same = (finding.rule_id, finding.location.path) == (case.rule_id, case.path)
        if same and first <= line <= last:
            return False
    return True


def try_case(
    case: Case,
    report: ScanReport,
    clones: Path,
    scanner: evaluation.CommitScanner,
    model: Ollama,
    work: Path,
    *,
    rescan: Scanner | None,
    tests: TestRunner | None,
    test_timeout: float,
) -> Result:
    result = Result(case.repository, case.fingerprint)
    clone = clones / evaluation.clone_name(case.repository)
    content = evaluation.read_blob(clone, case.commit, case.path)
    if content is None:
        raise evaluation.EvaluationError(f"{case.repository}: file non leggibile dalla copia")
    item = SampleItem.model_validate(
        {**case.model_dump(include={"repository", "commit", "tool", "rule_id", "path",
                                    "start_line", "fingerprint"}),
         "end_line": case.start_line}
    )  # fmt: skip
    finding = evaluation.find(report, item)
    selection = select_evidence(
        finding, content, report, scanner(clone, case.commit), packaged_settings()
    )
    if selection.evidence is None:
        result.outcome, result.reason = "non-provabile", selection.withheld
        return result
    if selection.evidence.reduced or selection.redactions:
        result.outcome = "non-provabile"
        result.reason = "evidenza-oscurata" if selection.redactions else "evidenza-ridotta"
        return result

    first, last = window(selection.evidence.text)
    prompt = PROMPT.format(
        rule_id=case.rule_id, tool=case.tool, first=first, last=last, path=case.path,
        evidence=selection.evidence.text,
    )  # fmt: skip
    started = time.monotonic()
    answer, tokens = model.generate(prompt)
    result.seconds, result.output_tokens = round(time.monotonic() - started, 2), tokens
    key = hashlib.sha256(f"{case.repository}\0{case.fingerprint}".encode()).hexdigest()[:16]
    (work / f"{key}.risposta.txt").write_text(answer, encoding="utf-8")
    code = extract(answer)
    if code is None or MASK in code:
        result.outcome = "risposta-assente"
        return result
    source = content.decode("utf-8")
    patched = rewrite(source, first, last, code)
    try:
        ast.parse(patched)
    except SyntaxError:
        result.outcome = "non-valido"
        return result
    result.outcome = "applicato"
    new_last = first + len(code.rstrip("\n").split("\n")) - 1

    before, after = work / f"{key}.prima", work / f"{key}.dopo"
    worktree(clone, case.commit, after)
    (after / case.path).write_text(patched, encoding="utf-8")
    diff = subprocess.run(["git", "-C", str(after), "diff"], capture_output=True, check=True)
    (work / f"{key}.patch").write_bytes(diff.stdout)

    if rescan is not None:
        worktree(clone, case.commit, before)
        original = rescan(before, work / f"{key}.scan-prima")
        fixed = rescan(after, work / f"{key}.scan-dopo")
        if original is not None and fixed is not None:
            result.closed = closed(fixed, case, first, new_last)
            known = {f.fingerprint for f in original.findings}
            result.new_findings = sum(f.fingerprint not in known for f in fixed.findings)
    result.tests = tests(after, case, test_timeout) if tests is not None else "non-eseguiti"
    result.passed = bool(result.closed) and result.new_findings == 0 and result.tests == "verdi"
    return result


def verdict(results: list[Result], criterion: dict[str, Any]) -> dict[str, Any]:
    passed = sum(r.passed for r in results)
    testable = [r for r in results if r.outcome != "non-provabile"]
    return {
        "passed": passed,
        "cases": len(results),
        "testable": len(testable),
        "meets_criterion": len(testable) >= criterion["minimum_testable"]
        and passed >= criterion["minimum_passed"],
    }


def main(
    argv: list[str] | None = None,
    *,
    commit_scan: evaluation.CommitScanner | None = None,
    rescan: Scanner | None = None,
    tests: TestRunner | None = None,
    model: Ollama | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--cases", type=Path, default=HERE / "casi.json")
    parser.add_argument("--criterion", type=Path, default=HERE / "criterio.json")
    parser.add_argument("--model", required=True)
    parser.add_argument("--ollama", default="http://127.0.0.1:11434")
    parser.add_argument("--reports", type=Path, action="append", required=True)
    parser.add_argument("--materials", type=Path, default=Path.home() / "golden-material")
    parser.add_argument("--max-tokens", type=int, default=1024)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--rescan", action="store_true", help="riscansione con code-analyzer")
    parser.add_argument("--tests", action="store_true", help="test in container senza rete")
    parser.add_argument("--test-timeout", type=float, default=900)
    args = parser.parse_args(argv)

    materials = args.materials.resolve()
    if materials.is_relative_to(ROOT):
        print("errore: il materiale sta fuori dal repository", file=sys.stderr)
        return 2
    raw_criterion = args.criterion.read_bytes()
    criterion = json.loads(raw_criterion)
    if criterion.get("status") != "fissato":
        print("errore: il criterio non è fissato: va scritto prima della prova", file=sys.stderr)
        return 2
    cases = Cases.model_validate_json(args.cases.read_bytes()).cases
    close: Callable[[], None] | None = None
    version = None
    try:
        model = model or Ollama(
            args.ollama, args.model, max_tokens=args.max_tokens, timeout=args.timeout
        )
        version = model.version()
        if commit_scan is None:
            commit_scan, close = evaluation.docker_scanner()
        scanner = evaluation.cached_scanner(commit_scan, materials / "commit-scans")
        reports = evaluation.load_reports(args.reports)
        safe = re.sub(r"[^\w.-]", "_", args.model)
        work = materials / "correzioni" / safe
        work.mkdir(parents=True, exist_ok=True)
        results = []
        for case in cases:
            report = reports.get(case.commit)
            if report is None:
                raise evaluation.EvaluationError(f"{case.repository}: manca il report")
            results.append(
                try_case(
                    case,
                    report,
                    materials / "repos",
                    scanner,
                    model,
                    work,
                    rescan=(rescan or cli_scan) if args.rescan else None,
                    tests=(tests or docker_tests) if args.tests else None,
                    test_timeout=args.test_timeout,
                )  # fmt: skip
            )
    except (evaluation.EvaluationError, ValueError, OSError) as error:
        print(f"errore: {error}", file=sys.stderr)
        return 2
    finally:
        if close is not None:
            close()
    summary = {
        "model": args.model,
        "model_version": version,
        "criterion_sha256": "sha256:" + hashlib.sha256(raw_criterion).hexdigest(),
        "cases_sha256": "sha256:" + hashlib.sha256(args.cases.read_bytes()).hexdigest(),
        "rescan": args.rescan,
        "tests": args.tests,
        "verdict": verdict(results, criterion),
        "results": [asdict(r) for r in results],
    }
    target = work / "rapporto.json"
    target.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(f"{target}: {summary['verdict']['passed']} casi superati su {len(results)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
