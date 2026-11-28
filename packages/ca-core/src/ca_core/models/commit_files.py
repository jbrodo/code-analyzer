"""Ricerca dei segreti sui file del commit, senza storia (DE-04; ADR-0036, emendamento).

Il plugin gitleaks, quando il nucleo glielo chiede, ricava i file di `HEAD` dentro il container, li
analizza senza storia e dice quali byte ha letto. `commit-files` è ciò che scrive in
`runs[0].properties.ca_commit_files` del suo SARIF; i percorsi con segreti sono gli `uri` dei
risultati. Nel report della scansione non entra nulla.
"""

from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

_Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
_Uri = Annotated[str, Field(min_length=1, max_length=4096, pattern=r"^[^/\x00][^\x00]*$")]


class CommitFiles(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    commit: str = Field(pattern=r"^[0-9a-f]{40,64}$", description="Il commit di `HEAD` letto.")
    files: dict[_Uri, _Digest] = Field(
        # senza, lo schema accetterebbe anche le chiavi fuori dal modello
        json_schema_extra={"additionalProperties": False},
        description="Per ogni file regolare del commit, percorso codificato come gli `uri` del "
        "SARIF e digest dei byte analizzati. Collegamenti simbolici e sottomoduli non ci sono.",
    )


@dataclass(frozen=True)
class CommitScan:
    """Il risultato come lo usa il nucleo, con i percorsi decodificati."""

    commit: str
    files: dict[str, str]
    secret_paths: frozenset[str]
