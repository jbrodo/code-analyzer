"""Modelli dell'API v1 (C-08, ADR-0029). Solo dati.

I modelli del nucleo (`Finding`, `PluginRun`, `Gate`, `Graph`, ...) sono riusati, non copiati
(ADR-0017): un test di contratto confronta i componenti dell'OpenAPI con `schemas/`. Qui stanno solo
i modelli che esistono nell'API: pagine, riepiloghi, richieste di triage. Tutti `extra="forbid"`:
le richieste sono rigide; i client devono ignorare i campi di risposta che non conoscono.
"""

import re
from datetime import date
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StrictInt,
)

from ca_core.models.finding import Category, Finding, Level, LevelSource, Status, VariantScore
from ca_core.models.scan_report import (
    Baseline,
    EnrichmentSnapshot,
    Gate,
    PluginRun,
    ReportStatus,
    ScanKind,
    ScoringInfo,
    Warning_,
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _examples(*examples: JsonValue) -> ConfigDict:
    return ConfigDict(extra="forbid", json_schema_extra={"examples": list(examples)})


_UUID = "0192f3a2-7c1e-7b55-9d0a-3f6c8e2b4a10"
_UUID_2 = "0192f3a2-7c1e-7b55-9d0a-3f6c8e2b4a11"
_FP = "sha256:" + "a" * 64
_SHA = "b" * 40
_NOW = "2026-11-17T12:00:00Z"


class Role(StrEnum):
    """ADR-0019. Un utente può averne più d'uno; `amministratore` non include `approvatore`."""

    READER = "lettore"
    TRIAGE = "triage"
    APPROVER = "approvatore"
    ADMIN = "amministratore"


# --- identità ----------------------------------------------------------------------------------


class Me(_Strict):
    model_config = _examples(
        {
            "issuer": "https://idp.example",
            "subject": "user-42",
            "name": "Ada",
            "tenant": "acme",
            "roles": ["lettore", "triage"],
        }
    )

    issuer: str
    subject: str
    name: Annotated[str, Field(max_length=200)] | None = None
    email: Annotated[str, Field(max_length=320)] | None = None
    tenant: str
    roles: list[Role]


# --- repository e scansioni --------------------------------------------------------------------


class ScanSummary(_Strict):
    model_config = _examples(
        {
            "id": _UUID,
            "repository_id": _UUID_2,
            "kind": "full",
            "ref": "refs/heads/main",
            "commit": _SHA,
            "status": "complete",
            "started_at": _NOW,
            "duration_seconds": 412.5,
        }
    )

    id: UUID
    repository_id: UUID
    kind: ScanKind
    ref: Annotated[str, Field(max_length=500)] | None = None
    pull_request: Annotated[int, Field(ge=1)] | None = None
    commit: str = Field(pattern=r"^[0-9a-f]{40,64}$")
    status: ReportStatus
    started_at: AwareDatetime
    duration_seconds: Annotated[float, Field(ge=0)]


_REPOSITORY_EXAMPLE: dict[str, JsonValue] = {
    "id": _UUID_2,
    "provider": "github",
    "name": "acme/shop",
    "default_branch": "main",
    "tier": 1,
    "internet_facing": True,
}


class RepositorySummary(_Strict):
    model_config = _examples(_REPOSITORY_EXAMPLE)

    id: UUID
    provider: Literal["github", "gitlab"]
    name: Annotated[str, Field(max_length=500)]
    default_branch: Annotated[str, Field(max_length=200)] | None = None
    tier: Annotated[int, Field(ge=1, le=3)] | None = None
    internet_facing: StrictBool | None = None
    catalog_id: Annotated[str, Field(max_length=200)] | None = None
    current_scan: ScanSummary | None = Field(
        default=None, description="La scansione corrente (ADR-0018), se ce n'è una."
    )


class RepositoryPage(_Strict):
    items: list[RepositorySummary]
    next_cursor: str | None = None


class ScanPage(_Strict):
    items: list[ScanSummary]
    next_cursor: str | None = None


class ScanDetail(_Strict):
    """I campi del report che non sono finding (ADR-0029): il server li ha dal report."""

    summary: ScanSummary
    plugins: list[PluginRun]
    warnings: list[Warning_]
    gate: Gate
    scoring: ScoringInfo | None = None
    enrichment: list[EnrichmentSnapshot] = Field(default_factory=list)
    baseline: Baseline | None = Field(
        default=None,
        description="Solo per una scansione di PR: conteggi di nuovi, esistenti, risolti.",
    )


class ScanRef(_Strict):
    id: UUID


class RepositoryPatch(_Strict):
    """Registrazione di tier ed esposizione (ADR-0028). Solo `amministratore`."""

    tier: Annotated[int, Field(ge=1, le=3)] | None = None
    internet_facing: StrictBool | None = None
    catalog_id: Annotated[str, Field(max_length=200)] | None = None


# --- finding -----------------------------------------------------------------------------------


class SortKey(StrEnum):
    IMPACT = "impact"
    FIRST_SEEN = "first_seen"
    PATH = "path"
    SCORE_A = "score_a"
    SCORE_B = "score_b"


class ExceptionOrigin(StrEnum):
    SERVER = "server"
    REPOSITORY = "repository"


class FindingListItem(_Strict):
    """Forma breve (ADR-0029): evidenze, fattori e passi di correzione stanno nel dettaglio."""

    model_config = _examples(
        {
            "id": _UUID,
            "repository_id": _UUID_2,
            "repository_name": "acme/shop",
            "fingerprint": _FP,
            "level": "alto",
            "level_source": "tool_severity",
            "title": "Chiamata a subprocess con shell=True",
            "rule_id": "B602",
            "category": "sast",
            "tools": ["bandit"],
            "path": "app/run.py",
            "start_line": 3,
            "status": "aperto",
            "new": True,
            "first_seen": _NOW,
            "last_seen": _NOW,
            "score_a": 49.0,
            "level_a": "alto",
            "score_b": 49.0,
            "level_b": "alto",
        }
    )

    id: UUID
    repository_id: UUID
    repository_name: Annotated[str, Field(max_length=500)]
    fingerprint: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    level: Level | None = None
    level_source: LevelSource | None = None
    title: Annotated[str, Field(max_length=500)]
    rule_id: Annotated[str, Field(max_length=200)]
    category: Category
    tools: list[str]
    path: Annotated[str, Field(max_length=4096)] | None = None
    start_line: Annotated[int, Field(ge=1)] | None = None
    status: Status
    exception_origin: ExceptionOrigin | None = Field(
        default=None, description="Origine dell'eccezione che rende il finding `accettato`."
    )
    new: StrictBool | None = Field(
        default=None, description="Nuovo rispetto alla baseline (ADR-0025); assente senza baseline."
    )
    first_seen: AwareDatetime | None = Field(
        default=None, description="Nullo per un finding visto solo in una PR (ADR-0018)."
    )
    last_seen: AwareDatetime | None = None
    owner: Annotated[str, Field(max_length=200)] | None = None
    score_a: Annotated[float, Field(ge=0, le=100)] | None = None
    level_a: Level | None = None
    score_b: Annotated[float, Field(ge=0, le=100)] | None = None
    level_b: Level | None = None


class FindingPage(_Strict):
    model_config = _examples(
        {
            "items": [],
            "next_cursor": None,
            "total": 0,
            "total_new": 0,
        }
    )

    items: list[FindingListItem]
    next_cursor: str | None = None
    total: StrictInt = Field(ge=0, description="Finding con i filtri attivi.")
    total_new: StrictInt = Field(ge=0, description="Di questi, i nuovi rispetto alla baseline.")


class LevelCounts(_Strict):
    critico: StrictInt = Field(ge=0)
    alto: StrictInt = Field(ge=0)
    medio: StrictInt = Field(ge=0)
    basso: StrictInt = Field(ge=0)
    senza_livello: StrictInt = Field(ge=0, description="Finding senza livello: la somma torna.")


class Counts(_Strict):
    """Finding aperti e in corso, come stato effettivo: ognuno è il `total` della lista con i
    filtri corrispondenti (ADR-0029, emendamento del 2026-12-20)."""

    total: StrictInt = Field(ge=0)
    total_new: StrictInt = Field(ge=0)
    by_level: LevelCounts


class RepositoryCounts(_Strict):
    repository: RepositorySummary
    counts: Counts | None = Field(
        description="Nullo se il repository non ha una scansione corrente: non è zero."
    )


class CategoryCounts(_Strict):
    category: Category
    counts: Counts


class Overview(_Strict):
    model_config = _examples(
        {
            "totals": {
                "total": 3,
                "total_new": 1,
                "by_level": {"critico": 1, "alto": 2, "medio": 0, "basso": 0, "senza_livello": 0},
            },
            "repositories": [],
            "repositories_truncated": False,
            "categories": [],
        }
    )

    totals: Counts
    repositories: list[RepositoryCounts] = Field(
        description=(
            "Dal più urgente: più critici, poi alti, medi, bassi, poi nome; senza scansione in "
            "fondo. È l'ordine del livello provvisorio, non un punteggio validato."
        )
    )
    repositories_truncated: StrictBool = Field(
        description="Vero se i repository superano il limite di configurazione; i totali no."
    )
    categories: list[CategoryCounts] = Field(description="Sempre tutte le categorie.")


class PathCounts(_Strict):
    path: Annotated[str, Field(max_length=1000)]
    counts: Counts


class RuleCounts(_Strict):
    rule_id: Annotated[str, Field(max_length=500)]
    counts: Counts


class RepositoryOverview(_Strict):
    model_config = _examples(
        {
            "repository": _REPOSITORY_EXAMPLE,
            "counts": {
                "total": 3,
                "total_new": 1,
                "by_level": {"critico": 1, "alto": 2, "medio": 0, "basso": 0, "senza_livello": 0},
            },
            "categories": [],
            "paths": [],
            "paths_truncated": False,
            "rules": [],
            "rules_truncated": False,
        }
    )

    repository: RepositorySummary
    counts: Counts | None = Field(
        description="Nullo se il repository non ha una scansione corrente: assenza, non zero."
    )
    categories: list[CategoryCounts] = Field(
        description="Tutte le categorie se c'è una scansione corrente, altrimenti nessuna."
    )
    paths: list[PathCounts] = Field(
        description=(
            "I percorsi con più finding aperti, poi per percorso. I finding senza percorso, come "
            "le dipendenze transitive, non compaiono."
        )
    )
    paths_truncated: StrictBool = Field(description="Vero se i percorsi superano il limite.")
    rules: list[RuleCounts] = Field(description="Le regole con più finding aperti, poi per regola.")
    rules_truncated: StrictBool = Field(description="Vero se le regole superano il limite.")


AgeName = Literal["fino_a_7_giorni", "da_8_a_30_giorni", "da_31_a_90_giorni", "oltre_90_giorni"]
ChangeLevel = Literal["totale", "critico", "alto", "medio", "basso", "senza_livello"]
TrendWeeks = Literal[4, 12]


class RepositoryName(_Strict):
    id: UUID
    name: Annotated[str, Field(max_length=500)]


class OpenCounts(_Strict):
    """Finding aperti e in corso, come stato effettivo, a un istante."""

    total: StrictInt = Field(ge=0)
    by_level: LevelCounts


class Flows(_Strict):
    """Movimenti tra il punto precedente e questo: `open` di questo punto è `open` del precedente
    più `new` più `reentered` meno `closed`."""

    new: StrictInt = Field(ge=0, description="Visti per la prima volta sul branch principale.")
    reentered: StrictInt = Field(
        ge=0,
        description=(
            "Di nuovo aperti: un `risolto` ricomparso, un'eccezione scaduta o revocata, un falso "
            "positivo riaperto. Non sono nuovi."
        ),
    )
    closed: StrictInt = Field(ge=0, description="La somma dei tre campi che seguono.")
    closed_resolved: StrictInt = Field(ge=0, description="Assenti da una scansione completa.")
    closed_accepted: StrictInt = Field(ge=0, description="Coperti da un'eccezione valida.")
    closed_false_positive: StrictInt = Field(ge=0)


class MeasureChangeKind(StrEnum):
    TOOL_ADDED = "strumento_aggiunto"
    TOOL_REMOVED = "strumento_tolto"
    TOOL_FAILED = "strumento_fallito"
    LEVEL_CONFIG = "configurazione_livelli"


class MeasureChange(_Strict):
    """Un cambio di misura: muove i numeri senza che il codice cambi (ADR-0029, regola 5)."""

    repository: RepositoryName
    kind: MeasureChangeKind
    tools: list[Annotated[str, Field(max_length=200)]] = Field(
        description="I plugin coinvolti; vuoto per `configurazione_livelli`, o se non noti."
    )


class TrendPoint(_Strict):
    at: AwareDatetime = Field(
        description="Fine della settimana, lunedì alle 00:00 UTC; l'ultimo punto è adesso."
    )
    open: OpenCounts
    flows: Flows | None = Field(description="Nullo per il primo punto.")
    measure_changes: list[MeasureChange] = Field(
        description="Cambi di misura dopo il punto precedente, fino a questo."
    )


class Direction(StrEnum):
    BETTER = "migliora"
    WORSE = "peggiora"
    STABLE = "stabile"


class LevelChange(_Strict):
    level: ChangeLevel
    start: StrictInt = Field(ge=0)
    end: StrictInt = Field(ge=0)
    change: StrictInt
    direction: Direction = Field(
        description=(
            "Meno aperti è `migliora`. `stabile` se la variazione non supera `stable_percent` "
            "degli aperti all'inizio; da zero, solo se resta zero."
        )
    )


class RepositoryChange(_Strict):
    repository: RepositoryName
    start: OpenCounts
    end: OpenCounts


class AgeBucket(_Strict):
    age: AgeName = Field(
        description="Giorni interi da quando il finding è stato visto la prima volta."
    )
    counts: OpenCounts


class Trend(_Strict):
    model_config = _examples(
        {
            "weeks": 4,
            "stable_percent": 5,
            "points": [],
            "changes": [],
            "repositories": [],
            "repositories_truncated": False,
            "excluded": [],
            "excluded_truncated": False,
            "age": [],
        }
    )

    weeks: TrendWeeks
    stable_percent: StrictInt = Field(ge=0, description="Dalla configurazione del server.")
    points: list[TrendPoint] = Field(
        description=(
            "`weeks` + 1 punti, dal più vecchio, sui soli repository di `repositories`. Vuoto se "
            "nessun repository aveva una scansione all'inizio del periodo."
        )
    )
    changes: list[LevelChange] = Field(
        description="Primo punto contro ultimo: il totale, poi un elemento per livello."
    )
    repositories: list[RepositoryChange] = Field(
        description=(
            "I repository confrontati: avevano una scansione corrente all'inizio del periodo. "
            "Dal maggior aumento di aperti, poi per nome."
        )
    )
    repositories_truncated: StrictBool = Field(
        description="Vero se superano il limite di configurazione; i punti restano completi."
    )
    excluded: list[RepositoryName] = Field(
        description="Con una scansione corrente oggi, ma nessuna all'inizio: fuori dal confronto."
    )
    excluded_truncated: StrictBool
    age: list[AgeBucket] = Field(
        description="Da quanto sono aperti i finding dell'ultimo punto; la somma è il suo totale."
    )


class ExceptionRecord(_Strict):
    id: UUID
    origin: ExceptionOrigin
    reason: Annotated[str, Field(min_length=1, max_length=2000)]
    expires: date
    approved_by: Annotated[str, Field(max_length=300)]
    approved_by_verified: StrictBool = Field(
        description="Falso per `repository`: è una dichiarazione, non verificata (ADR-0018)."
    )
    revoked_at: AwareDatetime | None = None


class FindingEvent(_Strict):
    at: AwareDatetime
    actor: Annotated[str, Field(max_length=300)]
    action: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")]
    from_state: Status | None = None
    to_state: Status | None = None
    reason: Annotated[str, Field(max_length=2000)] | None = None


class Occurrence(_Strict):
    """Occorrenza nella scansione corrente, con fattori ed evidenze delle due varianti."""

    scan_id: UUID
    commit: str = Field(pattern=r"^[0-9a-f]{40,64}$")
    variant_scores: list[VariantScore] = Field(default_factory=list, max_length=2)


class FindingDetail(_Strict):
    finding: Finding
    occurrence: Occurrence | None = None
    exceptions: list[ExceptionRecord] = Field(default_factory=list)
    events: list[FindingEvent] = Field(default_factory=list, description="Dal più recente.")


_CONTROL = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]"
)  # + bidirezionali
_CONTROL_LINE = re.compile(
    "[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]"
)  # anche a capo e tabulazione


def _plain(value: str | None) -> str | None:
    """Testo scritto da un utente: niente caratteri di controllo né bidirezionali (S1-B1), che
    finirebbero in registro, commenti e UI. A capo e tabulazione restano nelle motivazioni."""
    if value is not None and _CONTROL.search(value):
        raise ValueError("caratteri di controllo non ammessi")
    return value


def _one_line(value: str | None) -> str | None:
    if value is not None and _CONTROL_LINE.search(value):
        raise ValueError("caratteri di controllo non ammessi")
    return value


class SetStatus(_Strict):
    model_config = _examples(
        {"action": "set-status", "status": "falso_positivo", "reason": "Input già validato a monte"}
    )

    action: Literal["set-status"] = "set-status"
    status: Literal["aperto", "in_corso", "falso_positivo"]
    reason: Annotated[str, Field(min_length=1, max_length=2000), AfterValidator(_plain)] | None = (
        Field(default=None, description="Obbligatoria per `falso_positivo`.")
    )


class SetOwner(_Strict):
    action: Literal["set-owner"] = "set-owner"
    owner: Annotated[str, Field(max_length=200), AfterValidator(_one_line)] | None = None


class CreateException(_Strict):
    """`approved_by` non è nel corpo: è l'identità autenticata (ADR-0019)."""

    model_config = _examples(
        {
            "action": "create-exception",
            "reason": "Accettato fino alla migrazione",
            "expires": "2027-06-30",
        }
    )

    action: Literal["create-exception"] = "create-exception"
    reason: Annotated[str, Field(min_length=1, max_length=2000), AfterValidator(_plain)]
    expires: date = Field(description="Futura; non oltre il massimo configurato dal server.")


class RevokeException(_Strict):
    action: Literal["revoke-exception"] = "revoke-exception"
    exception_id: UUID


FindingPatch = Annotated[
    SetStatus | SetOwner | CreateException | RevokeException, Field(discriminator="action")
]
