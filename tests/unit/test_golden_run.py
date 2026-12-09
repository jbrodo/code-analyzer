"""`golden-set/eval/run.py` (DE-04, DE-05): dal campione alle misure, con repository git finti, la
ricerca dei segreti finta e il motore finto. Niente Docker, rete o modelli."""

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from builders import finding, fp_of, plugin, report

from ca_core.models.commit_files import CommitScan

EVAL = Path(__file__).resolve().parents[2] / "golden-set/eval"
SPECIAL = "query = 'select ' + nome_unico_del_test"
CODE = f"import db\n\n{SPECIAL}\n"
URLS = {"app": "https://github.com/acme/app", "lib": "https://github.com/acme/lib"}


def load() -> Any:
    sys.path.insert(0, str(EVAL))
    try:
        spec = importlib.util.spec_from_file_location("golden_run", EVAL / "run.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(EVAL))


run = load()


def git(where: Path, *args: str) -> str:
    env = {"GIT_AUTHOR_NAME": "F", "GIT_AUTHOR_EMAIL": "f@example.invalid",
           "GIT_COMMITTER_NAME": "F", "GIT_COMMITTER_EMAIL": "f@example.invalid",
           "HOME": str(where), "GIT_CONFIG_NOSYSTEM": "1", "PATH": "/usr/bin:/bin"}  # fmt: skip
    command = ["git", "-C", str(where), *args]
    done = subprocess.run(command, env=env, capture_output=True, check=True)
    return done.stdout.decode().strip()


class World:
    """Due repository, uno per l'insieme valutato e uno per l'addestramento: il test e
    l'addestramento non condividono repository."""

    def __init__(self, base: Path, monkeypatch: pytest.MonkeyPatch, names: int = 4) -> None:
        self.golden, self.materials, self.reports = base / "golden", base / "mat", base / "rep"
        self.golden.mkdir()
        monkeypatch.setattr(run, "GOLDEN", self.golden)
        self.scans: list[tuple[str, str]] = []
        self.secrets: dict[str, set[str]] = {"app": set(), "lib": set()}
        self.commits = {}
        self.names = [f"f{n}" for n in range(names)]
        for repo in URLS:
            clone = self.materials / "repos" / f"acme__{repo}"
            clone.mkdir(parents=True)
            git(clone, "init", "-q", "-b", "main")
            for name in self.names:
                (clone / "app").mkdir(exist_ok=True)
                (clone / "app" / f"{name}.py").write_text(CODE)
            git(clone, "add", "-A")
            git(clone, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x")
            self.commits[repo] = git(clone, "rev-parse", "HEAD")
            findings = [finding(n, path=f"app/{n}.py") for n in self.names]
            rep = report(
                findings,
                plugins=[plugin(), plugin("gitleaks")],
                repository={"name": repo, "history": "full", "commit": self.commits[repo]},
            )
            (self.reports / repo).mkdir(parents=True)
            (self.reports / repo / "code-analyzer.report.json").write_text(rep.model_dump_json())

    def scan(self, clone: Path, commit: str) -> CommitScan | None:
        self.scans.append((clone.name, commit))
        repo = clone.name.split("__")[1]
        digest = "sha256:" + hashlib.sha256(CODE.encode()).hexdigest()
        files = {f"app/{n}.py": digest for n in self.names}
        return CommitScan(commit=commit, files=files, secret_paths=frozenset(self.secrets[repo]))

    def sample(self, name: str, repo: str) -> str:
        items = [
            {
                "repository": URLS[repo],
                "commit": self.commits[repo],
                "tool": "bandit",
                "rule_id": f"r-{n}",
                "path": f"app/{n}.py",
                "start_line": 3,
                "end_line": 3,
                "fingerprint": fp_of(n),
            }  # fmt: skip
            for n in self.names
        ]
        sampling = {"seed": "s", "cap_per_repository_and_rule": 20, "excluded_rules": [],
                    "pool_size": len(items)}  # fmt: skip
        data = {"version": 1, "set": name, "language": "python", "sampling": sampling,
                "items": items}  # fmt: skip
        raw = json.dumps(data).encode()
        (self.golden / f"{name}.sample.json").write_bytes(raw)
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    def labels(self, name: str, repo: str, answers: list[str], digest: str | None = None) -> Path:
        digest = digest or self.sample(name, repo)
        data = {
            "version": 1, "set": name, "sample_sha256": digest, "annotator": "annotatore-1",
            "round": 1, "delivered_at": "2026-12-09T10:00:00Z",
            "labels": [
                {"repository": URLS[repo], "fingerprint": fp_of(n), "label": a, "seconds": 5}
                for n, a in zip(self.names, answers, strict=True)
            ],
        }  # fmt: skip
        path = self.golden / f"{name}.labels.annotatore-1.g1.json"
        path.write_text(json.dumps(data))
        return path

    def main(self, *argv: str) -> int:
        common = ["--reports", str(self.reports), "--materials", str(self.materials)]
        return run.main([*argv, *common], scan=self.scan)

    def judge(self, *extra: str, name: str = "pilota") -> int:
        labels = self.labels(name, "app", ["vero", "falso-positivo", "vero", "non-so"])
        training = self.labels("addestramento", "lib", ["vero", "vero", "falso-positivo", "vero"])
        return self.main(
            "valuta", "--set", name, "--labels", str(labels),
            "--training-labels", str(training), "--engine", "finto", *extra,
        )  # fmt: skip

    def written(self) -> str:
        return "".join(p.read_text() for p in self.materials.glob("*.json"))


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    return World(tmp_path, monkeypatch)


def test_evidence_counts_what_the_engine_would_read_and_why_the_rest_is_withheld(
    world: World,
) -> None:
    world.sample("pilota", "app")
    world.secrets["app"] = {"app/f1.py"}
    assert world.main("evidenza", "--set", "pilota") == 0
    result = json.loads((world.materials / "evidenza-pilota.json").read_text())
    assert result["evidence"]["with_evidence"] == 3
    assert result["evidence"]["withheld"] == {"segreto-nel-file": 1}
    items = json.loads((world.materials / "evidenza-pilota.voci.json").read_text())
    assert [i["withheld"] for i in items] == [None, "segreto-nel-file", None, None]
    assert SPECIAL not in world.written()


def test_the_commit_scan_runs_once_per_commit_and_is_reused(world: World) -> None:
    world.sample("pilota", "app")
    assert world.main("evidenza", "--set", "pilota") == 0
    assert world.main("evidenza", "--set", "pilota") == 0
    assert world.scans == [("acme__app", world.commits["app"])]


def test_a_failed_commit_scan_gives_no_code_and_is_not_cached(world: World) -> None:
    world.sample("pilota", "app")
    calls = []

    def failing(clone: Path, commit: str) -> None:
        calls.append(commit)

    common = ["--reports", str(world.reports), "--materials", str(world.materials)]
    for _ in range(2):
        assert run.main(["evidenza", "--set", "pilota", *common], scan=failing) == 0
    result = json.loads((world.materials / "evidenza-pilota.json").read_text())
    assert result["evidence"]["withheld"] == {"ricerca-segreti-non-disponibile": 4}
    assert len(calls) == 2


def test_the_file_is_read_at_the_commit_of_the_sample_not_from_the_copy(world: World) -> None:
    world.sample("pilota", "app")
    clone = world.materials / "repos" / "acme__app"
    (clone / "app" / "f0.py").write_text(CODE + "x = 1\n")
    git(clone, "-c", "commit.gpgsign=false", "commit", "-qam", "y")
    # il campione punta ancora al commit vecchio: il blob letto è quello del commit, non il file
    assert world.main("evidenza", "--set", "pilota") == 0
    result = json.loads((world.materials / "evidenza-pilota.json").read_text())
    assert result["evidence"]["with_evidence"] == 4


def test_the_fake_engine_runs_end_to_end_and_says_its_numbers_mean_nothing(
    world: World, tmp_path: Path
) -> None:
    thresholds = tmp_path / "soglie.json"
    version = run.FakeEngine(seed="0").version
    thresholds.write_text(json.dumps({"version": 1, "thresholds": [
        {"question_id": "is_true_positive", "model": "finto", "model_version": version,
         "minimum_confidence": 0.0}]}))  # fmt: skip
    assert world.judge("--thresholds", str(thresholds)) == 0
    result = json.loads((world.materials / "valutazione-pilota-finto.json").read_text())
    assert result["warning"] and result["thresholds"] == "--thresholds"
    measures = result["measures"]
    assert measures["outcome"] == "non valutabile"
    assert measures["coverage"]["successes"] == 3  # tre voci con risposta, tutte decise
    assert measures["counts"]["unsure"] == 1
    items = (world.materials / "valutazione-pilota-finto.voci.json").read_text()
    assert "probab" not in items and "route" not in items and "confidence" not in items
    assert SPECIAL not in world.written()


def test_without_calibrated_thresholds_everything_goes_to_the_human(world: World) -> None:
    assert world.judge() == 0
    result = json.loads((world.materials / "valutazione-pilota-finto.json").read_text())
    assert result["measures"]["coverage"]["successes"] == 0


@pytest.mark.parametrize(
    ("name", "extra"),
    [
        ("test", []),  # il test solo con --gate
        ("test", ["--gate"]),  # e mai col motore finto
        ("pilota", ["--gate"]),  # --gate solo per il test
    ],
)
def test_the_test_set_is_guarded(world: World, name: str, extra: list[str]) -> None:
    assert world.judge(*extra, name=name) == 2
    assert world.scans == []


def test_labels_of_another_sample_or_incomplete_are_refused(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    world.sample("pilota", "app")
    stale = world.labels("pilota", "app", ["vero"] * 4, digest="sha256:" + "0" * 64)
    training = world.labels("addestramento", "lib", ["vero"] * 4)
    argv = ["valuta", "--set", "pilota", "--labels", str(stale), "--training-labels",
            str(training), "--engine", "finto"]  # fmt: skip
    assert world.main(*argv) == 2
    assert "non è del campione" in capsys.readouterr().err


def test_a_missing_local_copy_stops_everything(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    world.sample("pilota", "app")
    (world.materials / "repos" / "acme__app").rename(world.materials / "altrove")
    assert world.main("evidenza", "--set", "pilota") == 2
    assert "--fetch" in capsys.readouterr().err


def test_test_and_training_from_the_same_repository_are_refused(world: World) -> None:
    labels = world.labels("pilota", "app", ["vero"] * 4)
    training = world.labels("addestramento", "app", ["vero"] * 4)
    argv = ["valuta", "--set", "pilota", "--labels", str(labels), "--training-labels",
            str(training), "--engine", "finto"]  # fmt: skip
    assert world.main(*argv) == 2


def test_materials_inside_the_repository_are_refused(world: World) -> None:
    world.sample("pilota", "app")
    argv = ["evidenza", "--set", "pilota", "--reports", str(world.reports), "--materials",
            str(EVAL / "x")]  # fmt: skip
    assert run.main(argv, scan=world.scan) == 2
