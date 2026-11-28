"""Ricerca dei segreti sui file del commit con il plugin gitleaks (DE-04; ADR-0036, emendamento).

Una esecuzione a sé, fuori dalla scansione: i suoi risultati non diventano finding. Qualunque cosa
vada storta dà `None`, e senza risultato il motore non riceve codice. `ScanAborted` (firma,
isolamento) si propaga come in una scansione.
"""

import json
import tempfile
from pathlib import Path
from urllib.parse import unquote

from ca_core.models.commit_files import CommitFiles, CommitScan
from ca_core.models.plugin_manifest import PackagedPluginManifest
from ca_core.pipeline.run_plugins import output_name
from ca_core.ports import PluginExecutor, PluginRunRequest, RunOutcome, SourceError, SourceReader

REQUEST = '{"mode": "commit-files"}'


def _decoded(uri: str) -> str:
    return unquote(uri, errors="surrogateescape")


def parse_commit_scan(data: bytes) -> CommitScan:
    """`ValueError` se non è l'uscita della ricerca sui file del commit. Un'immagine che ignora la
    richiesta produce il SARIF ordinario, senza l'elenco dei file: è un errore, non un risultato."""
    try:
        run = json.loads(data)["runs"][0]
        listed = CommitFiles.model_validate(run["properties"]["ca_commit_files"])
        secrets = frozenset(
            _decoded(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            for result in run["results"]
        )
    except (KeyError, IndexError, TypeError, RecursionError) as exc:
        raise ValueError("uscita non conforme") from exc
    files = {_decoded(uri): digest for uri, digest in listed.files.items()}
    return CommitScan(commit=listed.commit, files=files, secret_paths=secrets)


def scan_commit_files(
    executor: PluginExecutor,
    reader: SourceReader,
    manifest: PackagedPluginManifest,
    workspace: str,
) -> CommitScan | None:
    """`manifest` è quello di gitleaks. L'uscita resta dell'esecutore, che la elimina."""
    assert manifest.outputs.sarif is not None
    with tempfile.TemporaryDirectory(prefix="ca-commit-files-") as folder:
        config = Path(folder, "config.json")
        config.write_text(REQUEST, encoding="ascii")
        result = executor.run(
            PluginRunRequest(manifest=manifest, workspace=workspace, config=str(config))
        )
    if result.outcome is not RunOutcome.OK or result.output_dir is None:
        return None
    try:
        data = reader.read_file(
            result.output_dir, output_name(manifest.outputs.sarif), manifest.outputs.max_bytes
        )
        return parse_commit_scan(data)
    except SourceError, ValueError:
        return None
