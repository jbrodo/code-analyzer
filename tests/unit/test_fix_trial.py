"""`scripts/correzioni/trial.py` (V3-05): il modello solo su loopback e senza proxy, il criterio
fissato prima, nessun codice nel rapporto, e gli esiti di un caso. Modello, ricerca dei segreti,
riscansione e test sono finti: niente Docker, rete o modelli."""

import hashlib
import importlib.util
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from builders import finding, fp_of, plugin, report

from ca_core.models.commit_files import CommitScan
from ca_core.models.scan_report import ScanReport

ROOT = Path(__file__).resolve().parents[2]
URL = "https://github.com/acme/app"
CODE = "import subprocess\n\n\ndef go(name):\n    subprocess.call(name, shell=True)\n"
FIXED = "```python\ndef go(name):\n    subprocess.call([name])\n```"


def load() -> Any:
    spec = importlib.util.spec_from_file_location(
        "correzioni_trial", ROOT / "scripts/correzioni/trial.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


trial = load()


def git(where: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "F", "GIT_AUTHOR_EMAIL": "f@example.invalid",
           "GIT_COMMITTER_NAME": "F", "GIT_COMMITTER_EMAIL": "f@example.invalid",
           "HOME": str(where), "GIT_CONFIG_NOSYSTEM": "1", "PATH": "/usr/bin:/bin"}  # fmt: skip
    command = ["git", "-C", str(where), *args]
    return subprocess.run(command, env=env, capture_output=True, check=True).stdout.decode().strip()


class Model:
    def __init__(self, answer: str = FIXED) -> None:
        self.answer, self.prompts = answer, []

    def version(self) -> str:
        return "sha256:" + "e" * 64

    def generate(self, prompt: str) -> tuple[str, int]:
        self.prompts.append(prompt)
        return self.answer, 12


class World:
    def __init__(self, base: Path, code: str = CODE) -> None:
        self.base, self.materials, self.reports = base, base / "mat", base / "rep"
        clone = self.materials / "repos" / "acme__app"
        clone.mkdir(parents=True)
        git(clone, "init", "-q", "-b", "main")
        (clone / "app").mkdir()
        (clone / "app" / "run.py").write_text(code)
        git(clone, "add", "-A")
        git(clone, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x")
        self.commit = git(clone, "rev-parse", "HEAD")
        self.code = code
        the = finding("a", path="app/run.py").model_copy(
            update={"location": finding("a").location.model_copy(
                update={"path": "app/run.py", "start_line": 5})}
        )  # fmt: skip
        self.report = report(
            [the],
            plugins=[plugin(), plugin("gitleaks")],
            repository={"name": "app", "history": "full", "commit": self.commit},
        )
        (self.reports / "app").mkdir(parents=True)
        (self.reports / "app" / "code-analyzer.report.json").write_text(
            self.report.model_dump_json()
        )
        self.cases = base / "casi.json"
        case = {"repository": URL, "commit": self.commit, "fix_commit": "f" * 40,
                "tool": "bandit", "rule_id": "r-a", "path": "app/run.py", "start_line": 5,
                "fingerprint": fp_of("a"), "test_command": ["pytest", "-q"],
                "test_image": "localhost/py@sha256:" + "a" * 64}  # fmt: skip
        self.cases.write_text(json.dumps({"version": 1, "cases": [case]}))
        self.criterion = base / "criterio.json"
        self.criterion.write_text(
            json.dumps({"status": "fissato", "minimum_testable": 1, "minimum_passed": 1})
        )
        self.scanned: list[Path] = []

    def commit_scan(self, clone: Path, commit: str) -> CommitScan:
        digest = "sha256:" + hashlib.sha256(self.code.encode()).hexdigest()
        return CommitScan(commit=commit, files={"app/run.py": digest}, secret_paths=frozenset())

    def rescan(self, tree: Path, output: Path) -> ScanReport:
        self.scanned.append(tree)
        if "shell=True" in (tree / "app" / "run.py").read_text():
            return self.report
        return self.report.model_copy(update={"findings": []})

    def main(self, model: Model, *extra: str, tests: str = "verdi") -> int:
        argv = ["--cases", str(self.cases), "--criterion", str(self.criterion), "--model",
                "m:1", "--reports", str(self.reports), "--materials", str(self.materials),
                *extra]  # fmt: skip
        return trial.main(
            argv,
            commit_scan=self.commit_scan,
            rescan=self.rescan,
            tests=lambda tree, case, timeout: tests,
            model=model,
        )

    def summary(self) -> dict[str, Any]:
        return json.loads((self.materials / "correzioni" / "m_1" / "rapporto.json").read_text())


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.5:11434",
        "https://127.0.0.1:11434",
        "http://ollama.example.org",
        "http://127.0.0.1.example.org",
    ],
)
def test_the_model_is_reached_only_on_loopback(url: str) -> None:
    with pytest.raises(ValueError):
        trial.Ollama(url, "m", max_tokens=1, timeout=1)


def test_the_environment_proxy_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    """Un finto Ollama su loopback risponde solo se la richiesta non passa dal proxy, che qui
    punta a una porta chiusa."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            body = json.dumps({"models": [{"name": "m", "digest": "d" * 64}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, "http://127.0.0.1:9")
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        model = trial.Ollama(f"http://127.0.0.1:{server.server_port}", "m", max_tokens=1, timeout=5)
        assert model.version() == "sha256:" + "d" * 64
    finally:
        server.shutdown()


def test_a_criterion_not_fixed_before_the_trial_stops_it(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.criterion.write_text(json.dumps({"status": "proposto"}))
    model = Model()
    assert world.main(model) == 2
    assert model.prompts == []


def test_the_proposed_criterion_is_not_yet_fixed() -> None:
    criterion = json.loads((ROOT / "scripts/correzioni/criterio.json").read_text())
    assert criterion["status"] == "proposto"


def test_a_fix_that_closes_the_finding_with_green_tests_passes_and_no_code_is_reported(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    model = Model()
    assert world.main(model, "--rescan", "--tests") == 0
    (prompt,) = model.prompts
    assert "shell=True" in prompt and "f" * 40 not in prompt  # la correzione nota non si vede
    summary = world.summary()
    (result,) = summary["results"]
    assert result["outcome"] == "applicato" and result["closed"] is True
    assert result["new_findings"] == 0 and result["passed"] is True
    assert summary["verdict"]["meets_criterion"] is True
    assert summary["criterion_sha256"].startswith("sha256:")
    text = json.dumps(summary)
    assert "subprocess" not in text and "shell" not in text
    patches = list((world.materials / "correzioni" / "m_1").glob("*.patch"))
    assert len(patches) == 1 and "-    subprocess.call(name, shell=True)" in patches[0].read_text()
    clone = world.materials / "repos" / "acme__app"
    assert "shell=True" in (clone / "app" / "run.py").read_text()  # la copia locale non cambia


def test_red_tests_or_an_open_finding_do_not_pass(tmp_path: Path) -> None:
    world = World(tmp_path)
    assert world.main(Model(), "--rescan", "--tests", tests="rossi") == 0
    assert world.summary()["results"][0]["passed"] is False
    world = World(tmp_path / "b")
    still = "```python\ndef go(name):\n    subprocess.call(name, shell=True)  # ok\n```"
    assert world.main(Model(still), "--rescan", "--tests") == 0
    (result,) = world.summary()["results"]
    assert result["closed"] is False and result["passed"] is False


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        ("nessun blocco", "risposta-assente"),
        ("```python\na\n```\n```python\nb\n```", "risposta-assente"),
        ("```python\ndef go(name:\n```", "non-valido"),
        ("```python\nx = '[oscurato]'\n```", "risposta-assente"),
    ],
)
def test_unusable_answers(tmp_path: Path, answer: str, outcome: str) -> None:
    world = World(tmp_path)
    assert world.main(Model(answer), "--rescan") == 0
    assert world.summary()["results"][0]["outcome"] == outcome
    assert world.scanned == []


def test_without_rescan_and_tests_nothing_passes(tmp_path: Path) -> None:
    world = World(tmp_path)
    assert world.main(Model()) == 0
    (result,) = world.summary()["results"]
    assert result["outcome"] == "applicato" and result["passed"] is False
    assert result["tests"] == "non-eseguiti" and result["closed"] is None


def test_redacted_evidence_makes_the_case_not_testable(tmp_path: Path) -> None:
    token = "".join(("q7Zp", "L2xV", "9mKd", "R4tB", "8wYc", "N1sF"))
    world = World(tmp_path, CODE.replace("import subprocess", f"import subprocess\nK = '{token}'"))
    model = Model()
    assert world.main(model) == 0
    (result,) = world.summary()["results"]
    assert (result["outcome"], result["reason"]) == ("non-provabile", "evidenza-oscurata")
    assert model.prompts == []
