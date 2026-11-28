"""Adattatore del plugin gitleaks (P-07). Python standard: non importa `ca_core` (ADR-0007).

Gira nell'immagine con il profilo `hardened-container` (ADR-0004): `/workspace` in sola lettura,
`/out` scrivibile, `/tmp` tmpfs, nessuna rete. Segue ADR-0012 e il suo emendamento per P-07.

Il repository analizzato e' un dato non fidato e `.git/config` e' codice (textconv, programmi di
firma, promisor `ext::`): gitleaks non legge mai la git dir del workspace. L'adattatore costruisce
in `/tmp` una git dir ombra con una `config` scritta da lui, `HEAD` copiato e collegamenti simbolici
ai soli dati (`objects`, `refs`, `packed-refs`, `shallow`, `reftable`), e la passa a `gitleaks git`
con un ambiente `GIT_*` ridotto. Niente `safe.directory` e niente `--log-opts`. La configurazione di
gitleaks e' quella predefinita del tag, passata con `--config`, e `--gitleaks-ignore-path` punta a
una cartella vuota: `.gitleaks.toml` e, in modalita' `git`, `.gitleaksignore` del repository non
hanno effetto. Senza `.git` si scansionano i file con `gitleaks dir` (nessuna storia), ma `dir`
legge sempre `<target>/.gitleaksignore` e non ha un'opzione per evitarlo (N-07, 8.30.1): con quel
file presente il plugin fallisce (uscita 6), mai un risultato vuoto. Mai `--redact`: il valore serve
per l'hash di `properties.secret_sha256` (ADR-0008) e sta solo nel file grezzo in `/tmp`.

In `/out` esce un SARIF che contiene per ogni risultato `ruleId`, regione, `uri` relativo, il
`message` oscurato del modello di K-10 (`<regola> has detected secret for file <uri>[ at commit
<sha>].`) e `secret_sha256`. Mai `snippet`, `email`, `author`, `date`, `commitMessage`.

Con la configurazione del nucleo `{"mode": "commit-files"}` (ADR-0036, emendamento) non si legge
la storia: dalla git dir ombra si ricavano in `/tmp` i file di `HEAD`, byte per byte (`cat-file`,
quindi senza attributi ne' filtri), con le sostituzioni di `refs/replace` spente e l'identificativo
di ogni oggetto ricalcolato, e si analizzano con `gitleaks dir`. Il SARIF porta in
`runs[0].properties.ca_commit_files` il commit e il digest di ogni file regolare analizzato
(contratto `commit-files`). La configurazione predefinita di gitleaks salta alcuni percorsi (per
esempio `node_modules/` o le librerie di un virtualenv): quei file non entrano nell'elenco, perche'
nessuno li ha controllati. Un collegamento simbolico si analizza come file con il testo del
collegamento e non entra nell'elenco; i sottomoduli non fanno parte del commit.

Uscite: 0 ok; 3 gitleaks fallito, senza output o con un errore `[git]` o `dubious ownership` nel
log; 5 SARIF non conforme; 6 `.git` non ammesso (non e' una directory, `HEAD`, `config` o formato
non ammessi), `.gitleaksignore` nella radice scansionata senza storia, oppure, per i file del
commit, `.git` assente o commit che non si ricostruisce; 7 configurazione non riconosciuta.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import quote

GITLEAKS = "/usr/local/bin/gitleaks"
GIT = "/usr/bin/git"
CONFIG = "/opt/ca-plugin/gitleaks.toml"
WORKSPACE = "/workspace"
OUT_FILE = "/out/results.sarif"
CONFIG_FILE = "/inputs/config.json"
COMMIT_FILES = {"mode": "commit-files"}
TMP_DIR = "/tmp"  # noqa: S108 - tmpfs del profilo
EXIT_TOOL, EXIT_INVALID, EXIT_REPO, EXIT_CONFIG = 3, 5, 6, 7
SHALLOW_NOTE = "shallow clone: history coverage is reduced"
NO_HISTORY_NOTE = "no git history: only the files of the workspace were scanned"
# Il nucleo ne fa avvisi del report: `plugin-<id>` (K-19).
NOTE_IDS = {SHALLOW_NOTE: "history-coverage-reduced", NO_HISTORY_NOTE: "no-git-history"}

_HEAD = re.compile(r"(?:ref: refs/[A-Za-z0-9._/-]{1,200}|[0-9a-f]{40}|[0-9a-f]{64})\n?")
_COMMIT = re.compile(r"[0-9a-f]{7,64}")
_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_GIT_ERROR = re.compile(r"\b(?:ERR|FTL)\b.*\[git\]|\[git\].*\b(?:ERR|FTL)\b|dubious ownership")
_ALLOWED = {
    "core.repositoryformatversion": {"0", "1"},
    "extensions.objectformat": {"sha1", "sha256"},
    "extensions.refstorage": {"files", "reftable"},
}
_DATA = ("refs", "packed-refs", "shallow", "reftable")


class InvalidOutput(ValueError):
    """Il SARIF di gitleaks non e' conforme."""


class UnsupportedRepo(ValueError):
    """`.git` non e' una git dir che l'adattatore sappia replicare in sicurezza."""


def _uri(path: str) -> str:
    """Percorso codificato per l'`uri` del SARIF (ADR-0004): l'host rifiuta `?` e `#`, scambia
    `a:` per uno schema e decodifica `%XX`. `fsencode` conserva anche i nomi non UTF-8."""
    return quote(os.fsencode(path), safe="/")


def _git_env(tmp_dir: str) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": tmp_dir,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
    }


def _config_value(git: str, config: Path, key: str, tmp_dir: str) -> str | None:
    """`git config --file` non segue gli include e non esegue nulla."""
    done = subprocess.run(  # noqa: S603 - argv a lista, binario fissato, nessuna shell
        [git, "config", "--file", str(config), "--get", key],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=_git_env(tmp_dir),
        cwd=tmp_dir,
        check=False,
        timeout=30,
    )
    if done.returncode == 1:
        return None
    if done.returncode != 0:
        raise UnsupportedRepo("config illeggibile")
    return done.stdout.strip()


def build_shadow(git: str, git_dir: Path, shadow: Path, tmp_dir: str) -> bool:
    """Crea la git dir ombra in `shadow`; True se il clone e' superficiale."""
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise UnsupportedRepo(".git non e' una directory")
    lines = ["[core]", "\trepositoryformatversion = 0", "\tbare = true"]
    version = _config_value(git, git_dir / "config", "core.repositoryformatversion", tmp_dir)
    if version not in (None, *_ALLOWED["core.repositoryformatversion"]):
        raise UnsupportedRepo("repositoryformatversion non ammessa")
    extensions = []
    for key in ("extensions.objectformat", "extensions.refstorage"):
        value = _config_value(git, git_dir / "config", key, tmp_dir)
        if value is None:
            continue
        if value not in _ALLOWED[key]:
            raise UnsupportedRepo("estensione non ammessa")
        extensions.append(f"\t{key.split('.')[1]} = {value}")
    if extensions:
        lines[1] = "\trepositoryformatversion = 1"
        lines += ["[extensions]", *extensions]
    try:
        with (git_dir / "HEAD").open("rb") as handle:  # un HEAD symlink e' rifiutato dal controllo
            head = handle.read(1024).decode("ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise UnsupportedRepo("HEAD illeggibile") from exc
    if (git_dir / "HEAD").is_symlink() or not _HEAD.fullmatch(head):
        raise UnsupportedRepo("HEAD non ammesso")
    if not (git_dir / "objects").is_dir() or (git_dir / "objects").is_symlink():
        raise UnsupportedRepo("objects assente")
    shadow.mkdir(mode=0o700)
    (shadow / "config").write_text("\n".join(lines) + "\n")
    (shadow / "HEAD").write_text(head)
    (shadow / "objects").symlink_to(git_dir / "objects")
    for name in _DATA:
        if (git_dir / name).exists():
            if (git_dir / name).is_symlink():
                raise UnsupportedRepo("collegamento simbolico non ammesso")
            (shadow / name).symlink_to(git_dir / name)
    return (git_dir / "shallow").exists()


def _tree_entries(listing: bytes) -> list[tuple[bytes, str, list[bytes]]]:
    """`ls-tree -r -z`: (modo, identificativo, componenti del percorso) dei soli blob."""
    entries = []
    for record in listing.split(b"\x00"):
        if not record:
            continue
        header, _, path = record.partition(b"\t")
        try:
            mode, kind, oid = header.split()
        except ValueError as exc:
            raise UnsupportedRepo("albero illeggibile") from exc
        if kind != b"blob":  # sottomodulo
            continue
        parts = path.split(b"/")
        if any(p in (b"", b".", b"..") or p.lower() == b".git" for p in parts):
            raise UnsupportedRepo("percorso non ammesso nel commit")
        entries.append((mode, oid.decode("ascii"), parts))
    return entries


def _read_blob(batch: "subprocess.Popen[bytes]", oid: str) -> bytes:
    """Un oggetto da `cat-file --batch`, verificato: chi scrive `.git` puo' mettere un contenuto
    sotto l'identificativo di un altro."""
    assert batch.stdin is not None and batch.stdout is not None
    batch.stdin.write(oid.encode("ascii") + b"\n")
    batch.stdin.flush()
    header = batch.stdout.readline().split()
    if len(header) != 3 or header[1] != b"blob":
        raise UnsupportedRepo("oggetto mancante")
    size = int(header[2])
    data = batch.stdout.read(size)
    if len(data) != size or batch.stdout.read(1) != b"\n":
        raise UnsupportedRepo("oggetto troncato")
    digest = hashlib.new("sha1" if len(oid) == 40 else "sha256", usedforsecurity=False)
    digest.update(b"blob %d\x00" % size)
    digest.update(data)
    if digest.hexdigest() != oid:
        raise UnsupportedRepo("contenuto diverso dal suo identificativo")
    return data


def skipped_paths(config: str) -> list["re.Pattern[str]"]:
    """I percorsi che la configurazione di gitleaks salta per intero (lista globale). Se non si
    trova o non si capisce, errore: un elenco vuoto farebbe passare per controllato ogni file."""
    document = tomllib.loads(Path(config).read_text(encoding="utf-8"))
    lists = [document.get("allowlist"), *document.get("allowlists", [])]
    expressions = [e for entry in lists if entry for e in entry.get("paths", [])]
    if not expressions:
        raise ValueError("la configurazione non ha percorsi saltati riconoscibili")
    try:
        return [re.compile(expression) for expression in expressions]
    except re.error as exc:
        raise ValueError("percorso saltato non interpretabile") from exc


def export_commit(
    git: str, shadow: Path, dest: Path, tmp_dir: str, skipped: list["re.Pattern[str]"]
) -> tuple[str, dict[str, str]]:
    """Scrive in `dest` i file di `HEAD`. Restituisce il commit e, per i soli file regolari che
    gitleaks controlla, `uri` -> digest dei byte scritti. Non crea mai collegamenti."""
    env = {**_git_env(tmp_dir), "GIT_NO_REPLACE_OBJECTS": "1"}
    base = [git, f"--git-dir={shadow}"]

    def output(*arguments: str) -> bytes:
        done = subprocess.run(  # noqa: S603 - argv a lista, binario fissato, nessuna shell
            [*base, *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            cwd=tmp_dir,
            check=False,
        )
        if done.returncode != 0:
            raise UnsupportedRepo("commit illeggibile")
        return done.stdout

    commit = output("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    if not _OID.fullmatch(commit):
        raise UnsupportedRepo("commit non riconosciuto")
    entries = _tree_entries(output("ls-tree", "-r", "-z", "--full-tree", commit))
    dest.mkdir(mode=0o700)
    digests: dict[str, str] = {}
    with subprocess.Popen(  # noqa: S603 - argv a lista, binario fissato, nessuna shell
        [*base, "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        cwd=tmp_dir,
    ) as batch:
        for mode, oid, parts in entries:
            data = _read_blob(batch, oid)
            relative = os.fsdecode(b"/".join(parts))
            target = dest / relative
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as handle:  # mai due voci nello stesso file
                    handle.write(data)
            except (FileExistsError, NotADirectoryError, IsADirectoryError) as exc:
                raise UnsupportedRepo("percorsi in conflitto nel commit") from exc
            if mode in (b"100644", b"100755") and not any(p.search(relative) for p in skipped):
                digests[_uri(relative)] = "sha256:" + hashlib.sha256(data).hexdigest()
    return commit, digests


def commit_files_requested(config_file: str) -> bool:
    """Senza file, la ricerca ordinaria. Un file diverso da quello atteso non si ignora."""
    path = Path(config_file)
    if not os.path.lexists(path):
        return False
    try:
        requested = json.loads(path.read_bytes()[:1024])
    except (OSError, ValueError) as exc:
        raise ValueError("configurazione illeggibile") from exc
    if requested != COMMIT_FILES:
        raise ValueError("configurazione non riconosciuta")
    return True


def _relative_uri(uri: Any, workspace: str) -> str:
    if not isinstance(uri, str) or not uri or "\x00" in uri:
        raise InvalidOutput("uri assente")
    path = uri.removeprefix("file://").removeprefix(workspace + "/")
    if path.startswith("/") or ".." in path.split("/") or "://" in path:
        raise InvalidOutput("uri non relativo")
    return path


def adapt(
    raw: bytes,
    workspace: str = WORKSPACE,
    notes: tuple[str, ...] = (),
    properties: dict[str, Any] | None = None,
) -> bytes:
    """SARIF grezzo di gitleaks (con i valori) -> SARIF oscurato del contratto."""
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise InvalidOutput("non e' JSON") from exc
    runs = document.get("runs") if isinstance(document, dict) else None
    if not isinstance(runs, list) or len(runs) != 1 or document.get("version") != "2.1.0":
        raise InvalidOutput("non e' SARIF 2.1.0 con un solo run")
    results: list[dict[str, Any]] = []
    for result in runs[0].get("results") or []:
        try:
            rule = result["ruleId"]
            physical = result["locations"][0]["physicalLocation"]
            region = physical["region"]
            secret = region["snippet"]["text"]
            start, end = int(region["startLine"]), int(region.get("endLine", region["startLine"]))
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise InvalidOutput("risultato non conforme") from exc
        if not isinstance(rule, str) or not rule or not isinstance(secret, str) or not secret:
            raise InvalidOutput("risultato non conforme")
        # codificato, e lo stesso nel messaggio: l'host accetta solo il modello oscurato con l'`uri`
        # del risultato (ADR-0012)
        uri = _uri(_relative_uri(physical.get("artifactLocation", {}).get("uri"), workspace))
        commit = (result.get("partialFingerprints") or {}).get("commitSha")
        at = f" at commit {commit}" if isinstance(commit, str) and _COMMIT.fullmatch(commit) else ""
        results.append(
            {
                "ruleId": rule,
                "message": {"text": f"{rule} has detected secret for file {uri}{at}."},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start, "endLine": max(start, end)},
                        }
                    }
                ],
                "properties": {"secret_sha256": hashlib.sha256(secret.encode()).hexdigest()},
            }
        )
    results.sort(key=lambda r: json.dumps(r, sort_keys=True))
    rules = [{"id": i} for i in sorted({r["ruleId"] for r in results})]
    run: dict[str, Any] = {
        "tool": {"driver": {"name": "gitleaks", "rules": rules}},
        "results": results,
    }
    if properties:
        run["properties"] = properties
    if notes:
        run["invocations"] = [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {"level": "warning", "descriptor": {"id": NOTE_IDS[n]}, "message": {"text": n}}
                    for n in notes
                ],
            }
        ]
    return json.dumps(
        {"version": "2.1.0", "runs": [run]}, separators=(",", ":"), ensure_ascii=True
    ).encode()


def run(
    *,
    gitleaks: str = GITLEAKS,
    git: str = GIT,
    config: str = CONFIG,
    workspace: str = WORKSPACE,
    out_file: str = OUT_FILE,
    tmp_dir: str = TMP_DIR,
    config_file: str = CONFIG_FILE,
) -> int:
    scratch = Path(tmp_dir, "gitleaks-work")
    raw_file, log_file = scratch / "raw.sarif", scratch / "log.txt"
    notes: tuple[str, ...] = ()
    root, properties = workspace, None
    try:
        commit_files = commit_files_requested(config_file)
    except ValueError:
        return EXIT_CONFIG
    try:
        shutil.rmtree(scratch, ignore_errors=True)  # area nostra nel tmpfs: sempre da zero
        scratch.mkdir(mode=0o700)
        (scratch / "empty").mkdir()
        (scratch / "cwd").mkdir()
        git_dir = Path(workspace, ".git")
        if commit_files:
            if not os.path.lexists(git_dir):
                raise UnsupportedRepo("senza .git non c'e' un commit")
            shadow, tree = scratch / "shadow", scratch / "tree"
            build_shadow(git, git_dir, shadow, tmp_dir)
            skipped = skipped_paths(config)
            commit, digests = export_commit(git, shadow, tree, tmp_dir, skipped)
            if os.path.lexists(tree / ".gitleaksignore"):
                raise UnsupportedRepo(".gitleaksignore in modalita' dir")  # N-07
            mode, target, root = "dir", str(tree), str(tree)
            listed = {"version": 1, "commit": commit, "files": digests}
            properties = {"ca_commit_files": listed}
        elif os.path.lexists(git_dir):
            shadow = scratch / "shadow"
            shallow = build_shadow(git, git_dir, shadow, tmp_dir)
            mode, target = "git", str(shadow)
            notes = (SHALLOW_NOTE,) if shallow else ()
        else:
            if os.path.lexists(Path(workspace, ".gitleaksignore")):
                raise UnsupportedRepo(".gitleaksignore in modalita' dir")  # N-07
            mode, target, notes = "dir", workspace, (NO_HISTORY_NOTE,)
    except UnsupportedRepo:
        return EXIT_REPO
    except (OSError, ValueError, subprocess.SubprocessError):
        return EXIT_TOOL
    argv = [
        gitleaks, mode, target, "--config", config,
        "--gitleaks-ignore-path", str(scratch / "empty"),
        "--ignore-gitleaks-allow",
        "--report-format", "sarif", "--report-path", str(raw_file),
        "--no-banner", "--no-color", "--log-level", "info",
    ]  # fmt: skip
    try:
        with log_file.open("wb") as log:
            done = subprocess.run(  # noqa: S603 - argv a lista, binario fissato, nessuna shell
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log,
                cwd=scratch / "cwd",
                env=_git_env(tmp_dir),
                check=False,
            )
        if done.returncode not in (0, 1):  # 1 = trovati segreti
            return EXIT_TOOL
        if _GIT_ERROR.search(log_file.read_text(errors="replace")):
            return EXIT_TOOL
        raw = raw_file.read_bytes()
    except OSError:
        return EXIT_TOOL
    try:
        adapted = adapt(raw, root, notes, properties)
    except InvalidOutput:
        return EXIT_INVALID
    Path(out_file).write_bytes(adapted)
    return 0


if __name__ == "__main__":
    sys.exit(run())
