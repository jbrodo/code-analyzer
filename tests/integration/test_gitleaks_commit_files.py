"""DE-04, ricerca dei segreti sui file del commit (ADR-0036, emendamento), sull'immagine reale di
gitleaks con `OciExecutor` e il profilo completo (`CA_TEST_DOCKER=1`).

La parte che regge la rimozione della vecchia regola sui percorsi scomparsi: dopo una rinomina,
anche con il nome vecchio riusato, la ricerca sulla storia indica solo il percorso vecchio e la
selezione dell'evidenza deve comunque negare il codice del file che oggi contiene il segreto. Poi i
modi di far leggere alla ricerca qualcosa di diverso da ciò che verrà dato al motore.
"""

import json
import shutil
import subprocess
import zlib
from collections.abc import Iterator
from pathlib import Path

import pytest
from plugin_image_support import (
    BUILTIN,
    build_image,
    manifest,
    needs_docker,
    run_ok,
    run_plugin,
)
from plugin_image_support import secrets_history as sh

from ca_core.models.commit_files import CommitScan
from ca_core.models.finding import Finding
from ca_core.models.scan_report import PluginRun, Repository, ScanReport
from ca_core.ports import RunOutcome
from ca_decision.evidence import packaged_settings, select_evidence
from ca_plugins.commit_files import REQUEST, parse_commit_scan, scan_commit_files
from ca_plugins.runner import OciExecutor, OutputReader

PLUGIN = "gitleaks"
TAG = "localhost/ca-plugin-gitleaks:commit-files"
pytestmark = needs_docker
OLD, NEW, CLEAN = "config/old.py", "config/new.py", "app/db.py"
SECRET = sh.fake_secrets("commit-files")["PAT"]
SECRET_LINE = f'TOKEN = "{SECRET.value}"\n'
HARMLESS = 'LEVEL = "info"\n'


@pytest.fixture(scope="module")
def image_id() -> Iterator[str]:
    yield from build_image(PLUGIN, TAG)


def env(ws: Path) -> dict[str, str]:
    return {
        **sh._git_env(ws.parent),
        "GIT_AUTHOR_NAME": "F", "GIT_AUTHOR_EMAIL": "f@example.invalid",
        "GIT_COMMITTER_NAME": "F", "GIT_COMMITTER_EMAIL": "f@example.invalid",
    }  # fmt: skip


def commit(ws: Path, message: str) -> str:
    sh.git(ws, "add", "-A", env=env(ws))
    sh.git(ws, "-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", message,
           env=env(ws))  # fmt: skip
    return sh.git(ws, "rev-parse", "HEAD")


def new_repo(ws: Path, files: dict[str, str], *init: str) -> Path:
    ws.mkdir(parents=True)
    sh.git(ws, "init", "-q", "-b", "main", *init)
    for name, text in files.items():
        (ws / name).parent.mkdir(parents=True, exist_ok=True)
        (ws / name).write_text(text)
    commit(ws, "add")
    return ws


def request_file(folder: Path) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "request.json"
    path.write_text(REQUEST)
    return str(path)


def commit_scan(image_id: str, ws: Path, work: Path) -> CommitScan:
    files = run_ok(PLUGIN, TAG, image_id, ws, work / "w", config=request_file(work))
    raw = files["results.sarif"]
    assert SECRET.value not in raw.decode()
    return parse_commit_scan(raw)


def history_paths(image_id: str, ws: Path, work: Path) -> set[str]:
    raw = run_ok(PLUGIN, TAG, image_id, ws, work)["results.sarif"]
    return {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in json.loads(raw)["runs"][0]["results"]
    }


def finding(path: str, **over: object) -> Finding:
    location = {"repository": "r", "commit": "c" * 40, "path": path, "start_line": 1}
    return Finding.model_validate(
        {
            "id": "sha256:" + "1" * 64,
            "fingerprint": "sha256:" + "1" * 64,
            "category": "sast",
            "rule_id": "B608",
            "tool": "bandit",
            "tools": ["bandit"],
            "title": "B608",
            "message": "Possible SQL injection vector",
            "location": location,
            "status": "aperto",
            "first_seen": "2026-11-28T10:00:00Z",
            "last_seen": "2026-11-28T10:00:00Z",
            **over,
        }
    )


def report(commit_id: str, secret_paths: set[str]) -> ScanReport:
    """Quel che conta del report di una scansione: commit, esito di gitleaks, percorsi segnalati."""
    ran = PluginRun.model_validate(
        {
            "name": PLUGIN,
            "version": "1.0.0",
            "digest": "sha256:" + "d" * 64,
            "signature": "verified",
            "isolation": "hardened-container",
            "duration_seconds": 1.0,
            "outcome": "ok",
        }
    )
    return ScanReport.model_construct(
        findings=[
            finding(p, category="secret", tool="gitleaks", tools=["gitleaks"])
            for p in sorted(secret_paths)
        ],
        plugins=[ran],
        repository=Repository.model_construct(commit=commit_id),
    )


def evidence_of(ws: Path, path: str, rep: ScanReport, scan: CommitScan | None) -> str | None:
    """Il motivo per cui non c'è codice, o `None` se l'evidenza c'è."""
    chosen = select_evidence(
        finding(path), (ws / path).read_bytes(), rep, scan, packaged_settings()
    )
    assert chosen.evidence is None or SECRET.value not in chosen.evidence.text
    return chosen.withheld


@pytest.mark.parametrize("reuse_old_name", [False, True], ids=["rinomina", "nome-riusato"])
def test_a_renamed_file_with_a_secret_gets_no_code(
    image_id: str, tmp_path: Path, reuse_old_name: bool
) -> None:
    ws = new_repo(tmp_path / "ws", {OLD: SECRET_LINE, CLEAN: HARMLESS})
    (ws / OLD).rename(ws / NEW)
    head = commit(ws, "rename")
    if reuse_old_name:
        (ws / OLD).write_text(HARMLESS)
        head = commit(ws, "reuse the old name")
    history = history_paths(image_id, ws, tmp_path / "history")
    assert history == {OLD}  # la storia non conosce il percorso nuovo
    scan = commit_scan(image_id, ws, tmp_path / "files")
    assert scan.commit == head
    assert scan.secret_paths == {NEW}
    rep = report(head, history)
    assert evidence_of(ws, NEW, rep, scan) == "segreto-nel-file"
    assert evidence_of(ws, CLEAN, rep, scan) is None
    if reuse_old_name:  # prudenza: il nome vecchio resta bloccato dalla storia
        assert evidence_of(ws, OLD, rep, scan) == "segreto-nel-file"


def test_what_is_not_in_the_commit_gets_no_code(image_id: str, tmp_path: Path) -> None:
    ws = new_repo(tmp_path / "ws", {CLEAN: HARMLESS})
    head = sh.git(ws, "rev-parse", "HEAD")
    (ws / CLEAN).write_text(SECRET_LINE)  # modifica non registrata
    (ws / "app/nuovo.py").write_text(SECRET_LINE)
    (ws / ".gitleaksignore").write_text("x\n")  # non è nel commit: non conta
    scan = commit_scan(image_id, ws, tmp_path / "files")
    assert (scan.secret_paths, set(scan.files)) == (set(), {CLEAN})
    for path in (CLEAN, "app/nuovo.py"):
        assert evidence_of(ws, path, report(head, set()), scan) == "file-diverso-dal-commit"


def test_attributes_cannot_hide_or_rewrite_a_file(image_id: str, tmp_path: Path) -> None:
    attributes = f"{NEW} export-ignore export-subst filter=hide diff=hide eol=crlf\n"
    ws = new_repo(tmp_path / "ws", {".gitattributes": attributes, NEW: SECRET_LINE})
    sh.git(ws, "config", "filter.hide.smudge", "echo nulla")
    sh.git(ws, "config", "diff.hide.textconv", "echo nulla")
    assert commit_scan(image_id, ws, tmp_path / "files").secret_paths == {NEW}


def test_replace_refs_do_not_change_what_is_scanned(image_id: str, tmp_path: Path) -> None:
    ws = new_repo(tmp_path / "ws", {NEW: SECRET_LINE, CLEAN: HARMLESS})
    secret_blob = sh.git(ws, "rev-parse", f"HEAD:{NEW}")
    sh.git(ws, "replace", secret_blob, sh.git(ws, "rev-parse", f"HEAD:{CLEAN}"))
    # controllo positivo: git, per default, ora restituisce il contenuto innocuo
    assert sh.git(ws, "cat-file", "blob", secret_blob) == HARMLESS.strip()
    assert commit_scan(image_id, ws, tmp_path / "files").secret_paths == {NEW}


def test_an_object_with_another_content_fails_the_scan(image_id: str, tmp_path: Path) -> None:
    ws = new_repo(tmp_path / "ws", {CLEAN: SECRET_LINE})
    blob = sh.git(ws, "rev-parse", f"HEAD:{CLEAN}")
    stored = ws / ".git/objects" / blob[:2] / blob[2:]
    stored.chmod(0o644)
    stored.write_bytes(zlib.compress(b"blob %d\x00%s" % (len(HARMLESS), HARMLESS.encode())))
    result, files = run_plugin(
        PLUGIN, TAG, image_id, ws, tmp_path / "w", config=request_file(tmp_path)
    )
    assert (result.outcome, result.exit_code, files) == (RunOutcome.FAILED, 6, {})


def test_links_are_not_followed_and_are_not_listed(image_id: str, tmp_path: Path) -> None:
    ws = new_repo(tmp_path / "ws", {CLEAN: HARMLESS, "nome con spazio/è.py": HARMLESS})
    (ws / "fuori").symlink_to("/etc/passwd")
    (ws / "dentro.py").symlink_to(CLEAN)
    commit(ws, "links")
    scan = commit_scan(image_id, ws, tmp_path / "files")
    assert set(scan.files) == {CLEAN, "nome con spazio/è.py"}


@pytest.mark.parametrize("broken", ["gitleaksignore", "no-git"])
def test_when_the_scan_cannot_be_trusted_it_fails(
    image_id: str, tmp_path: Path, broken: str
) -> None:
    ws = new_repo(tmp_path / "ws", {CLEAN: HARMLESS})
    if broken == "gitleaksignore":
        (ws / ".gitleaksignore").write_text("x\n")
        commit(ws, "ignore")
    else:
        shutil.rmtree(ws / ".git")
    result, files = run_plugin(
        PLUGIN, TAG, image_id, ws, tmp_path / "w", config=request_file(tmp_path)
    )
    assert (result.outcome, result.exit_code, files) == (RunOutcome.FAILED, 6, {})


def test_a_shallow_clone_and_a_sha256_repository_work(image_id: str, tmp_path: Path) -> None:
    source = sh.build_history(tmp_path / "src")
    clone = sh.shallow_clone(source.path, tmp_path / "clone")
    assert commit_scan(image_id, clone, tmp_path / "a").commit == source.commits[-1]
    other = new_repo(tmp_path / "sha256", {NEW: SECRET_LINE}, "--object-format=sha256")
    scan = commit_scan(image_id, other, tmp_path / "b")
    assert len(scan.commit) == 64 and scan.secret_paths == {NEW}


def test_the_recorded_output_is_still_what_the_image_writes(image_id: str, tmp_path: Path) -> None:
    history = sh.build_history(tmp_path / "ws")  # commit e contenuti stabili
    recorded = BUILTIN / PLUGIN / "fixtures/output/gitleaks.commit-files.sarif"
    assert commit_scan(image_id, history.path, tmp_path) == parse_commit_scan(recorded.read_bytes())


def test_the_core_function_runs_the_plugin_and_reads_the_result(
    image_id: str, tmp_path: Path
) -> None:
    ws = new_repo(tmp_path / "ws", {NEW: SECRET_LINE})
    packaged = manifest(PLUGIN, f"{TAG}@{image_id}")
    work = tmp_path / "w"
    work.mkdir()
    with OciExecutor(work_dir=str(work), image_ref=lambda _: image_id) as executor:
        scan = scan_commit_files(executor, OutputReader(), packaged, str(ws))
        shutil.rmtree(ws / ".git")
        assert scan_commit_files(executor, OutputReader(), packaged, str(ws)) is None
    assert scan is not None and scan.secret_paths == {NEW}
    assert subprocess.run(  # noqa: S603
        ["docker", "ps", "-aq", "--filter", "label=code-analyzer.executor=1"],  # noqa: S607
        capture_output=True, check=True,
    ).stdout == b""  # fmt: skip


@pytest.mark.parametrize(
    "hidden", ["venv/lib/moved.py", "node_modules/p/moved.py", "lib/python3.12/moved.py"]
)
def test_a_file_moved_where_gitleaks_does_not_look_gets_no_code(
    image_id: str, tmp_path: Path, hidden: str
) -> None:
    ws = new_repo(tmp_path / "ws", {OLD: SECRET_LINE})
    (ws / hidden).parent.mkdir(parents=True)
    (ws / OLD).rename(ws / hidden)
    head = commit(ws, "move")
    history = history_paths(image_id, ws, tmp_path / "history")
    scan = commit_scan(image_id, ws, tmp_path / "files")
    assert (history, scan.secret_paths) == ({OLD}, set())  # nessuna delle due lo segnala lì
    assert hidden not in scan.files
    assert evidence_of(ws, hidden, report(head, history), scan) == "file-diverso-dal-commit"
