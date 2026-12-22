"""Route dell'API v1 dichiarate dal contratto (C-08, ADR-0017, ADR-0019, ADR-0029).

Il contratto precede il codice: ogni route ha modelli di richiesta e risposta, errori ed esempi, e
`operationId` esplicito e stabile. Realizzate da B-03 (ingestione), B-04 e B-05 (autenticazione e
ruoli), B-06 (scansioni), B-08 e B-09 (finding), B-10 (repository, contesto del servizio) e B-11
(SBOM e grafo). Senza database o archivio configurati rispondono 500 `internal-error`.
`x-required-roles` è la riga della matrice di ADR-0019 (`P`: identità di una pipeline), che B-05
verifica con i test.
"""

import time
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Body, File, Path, Query, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool

from ca_api import findings, overview, reads, trend
from ca_api.access import session_for
from ca_api.auth.authorize import (
    Admin,
    Pipeline,
    Reader,
    ReaderOrPipeline,
    User,
    authorize_patch,
)
from ca_api.auth.deps import CurrentIdentity
from ca_api.ingest import Parts, ingest
from ca_api.models import (
    FindingDetail,
    FindingPage,
    FindingPatch,
    Me,
    Overview,
    RepositoryOverview,
    RepositoryPage,
    RepositoryPatch,
    RepositorySummary,
    ScanDetail,
    ScanPage,
    ScanRef,
    SortKey,
    Trend,
)
from ca_api.problem import PROBLEM_MEDIA_TYPE, ApiProblem, Problem, ProblemCode, ProblemError
from ca_core.models.finding import Category, Level, Status
from ca_core.models.graph import Graph
from ca_core.models.service_context_file import ServiceContextFile
from ca_core.schema_validation import SchemaStore

LIMIT_MAX = 200
ID = Annotated[UUID, Path(description="Identificativo opaco.")]


def _problem(description: str) -> dict[str, Any]:
    return {"model": Problem, "description": description, "content": {PROBLEM_MEDIA_TYPE: {}}}


COMMON: dict[int | str, dict[str, Any]] = {
    401: _problem("Token mancante o non valido."),
    403: _problem("Azione non permessa dal ruolo o dall'identità."),
    404: _problem("Risorsa inesistente, o di un altro tenant (l'esistenza non si rivela)."),
    422: _problem("Richiesta non valida."),
    500: _problem("Errore interno, senza traccia né messaggio interno."),
}


def roles(value: str) -> dict[str, Any]:
    return {"x-required-roles": value}


router = APIRouter(prefix="/v1", responses=COMMON)
READ = "lettore, triage, approvatore, amministratore"


@router.get(
    "/me",
    operation_id="getMe",
    response_model=Me,
    summary="Identità, ruoli e tenant",
    openapi_extra=roles("utente con qualunque ruolo, o senza ruoli"),
)
def get_me(identity: User) -> Me:
    """L'unico endpoint che risponde 200 a un utente autenticato senza ruoli."""
    return Me(
        issuer=identity.issuer,
        subject=identity.subject,
        name=identity.name,
        email=identity.email,
        tenant=identity.tenant,
        roles=sorted(identity.roles),
    )


@router.get(
    "/repositories",
    operation_id="listRepositories",
    response_model=RepositoryPage,
    summary="Repository del tenant",
    openapi_extra=roles(READ),
)
def list_repositories(
    request: Request,
    identity: Reader,
    limit: Annotated[int, Query(ge=1, le=LIMIT_MAX)] = 50,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> RepositoryPage:
    with session_for(request, identity) as session:
        return reads.list_repositories(session, limit=limit, cursor=cursor)


@router.get(
    "/repositories/{id}",
    operation_id="getRepository",
    response_model=RepositorySummary,
    summary="Un repository, con tier ed esposizione se registrati",
    openapi_extra=roles(READ),
)
def get_repository(request: Request, identity: Reader, id: ID) -> RepositorySummary:
    with session_for(request, identity) as session:
        return reads.repository_summary(session, reads.get_repository(session, id))


@router.patch(
    "/repositories/{id}",
    operation_id="patchRepository",
    response_model=RepositorySummary,
    summary="Registra tier ed esposizione (ADR-0028)",
    openapi_extra=roles("amministratore"),
)
def patch_repository(
    request: Request, identity: Admin, id: ID, body: Annotated[RepositoryPatch, Body()]
) -> RepositorySummary:
    with session_for(request, identity) as session:
        row = reads.get_repository(session, id)
        for name in ("tier", "internet_facing", "catalog_id"):
            if name in body.model_fields_set:  # un campo `null` esplicito lo azzera
                setattr(row, name, getattr(body, name))
        row.updated_by, row.updated_at = identity.actor, request.app.state.clock.now()
        session.flush()
        return reads.repository_summary(session, row)


@router.get(
    "/repositories/{id}/scans",
    operation_id="listRepositoryScans",
    response_model=ScanPage,
    summary="Scansioni di un repository, dalla più recente",
    openapi_extra=roles(READ),
)
def list_repository_scans(
    request: Request,
    identity: Reader,
    id: ID,
    limit: Annotated[int, Query(ge=1, le=LIMIT_MAX)] = 50,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> ScanPage:
    with session_for(request, identity) as session:
        return reads.list_scans(session, id, limit=limit, cursor=cursor)


@router.post(
    "/scans",
    operation_id="createScan",
    response_model=ScanRef,
    status_code=201,
    summary="Registra una scansione già eseguita (ingestione)",
    description=(
        "Corpo `multipart/form-data`: `report` (obbligatoria, `scan-report`), `sarif`, `sbom` e "
        "`graph` (facoltative). Ogni parte è un input non fidato, validato contro `schemas/`; un "
        "artefatto non valido respinge tutta la richiesta. Idempotente per (repository, SHA-256 "
        "del report): 201 la prima volta, 200 con lo stesso `id` alla ripetizione, 409 se la "
        "ripetizione porta artefatti diversi. Il repository del report deve coincidere con quello "
        "del token (403 `repository-mismatch`); oltre i limiti di dimensione 413."
    ),
    responses={
        200: {"model": ScanRef, "description": "Già registrata: stesso `id`, nessun effetto."},
        409: _problem("Stesso report con `sarif`, `sbom` o `graph` diversi."),
        413: _problem("Una parte o la richiesta supera i limiti di dimensione."),
        429: _problem(
            "Troppe ingestioni per il repository o in corso per il tenant (`Retry-After`)."
        ),
    },
    openapi_extra=roles("P: solo il proprio repository"),
)
async def create_scan(
    request: Request,
    response: Response,
    identity: Pipeline,
    report: Annotated[UploadFile, File(description="`scan-report`")],
    sarif: UploadFile | None = None,
    sbom: UploadFile | None = None,
    graph: UploadFile | None = None,
) -> ScanRef:
    state = request.app.state
    if state.engine is None or state.store is None:
        raise ApiProblem(
            500, ProblemCode.INTERNAL_ERROR, detail="database o archivio non configurati"
        )
    token = identity.repository
    assert token is not None
    state.throttle.admit(
        (identity.tenant, token.provider, identity.issuer, token.external_id), state.clock.now()
    )
    with state.throttle.slot(identity.tenant):  # ingestioni in parallelo del tenant (S1-A2)
        limit = state.settings.max_part_bytes

        async def read(part: UploadFile | None) -> bytes | None:
            if part is None:
                return None
            data = await part.read(limit + 1)
            if len(data) > limit:  # il corpo intero è già limitato dal middleware, mentre si legge
                raise ApiProblem(413, ProblemCode.PAYLOAD_TOO_LARGE)
            return data

        parts = Parts(
            report=await read(report) or b"",
            sarif=await read(sarif),
            sbom=await read(sbom),
            graph=await read(graph),
        )
        schemas = state.schemas or _schemas(state)
        started = time.perf_counter()
        try:
            result = await run_in_threadpool(
                ingest,
                state.engine,
                state.store,
                schemas,
                state.settings,
                identity,
                parts,
                now=state.clock.now(),
            )
        except ApiProblem:
            state.telemetry.ingestion(time.perf_counter() - started, "refused")
            raise
        except Exception:
            state.telemetry.ingestion(time.perf_counter() - started, "failed")
            raise
        state.telemetry.ingestion(
            time.perf_counter() - started, "created" if result.created else "repeated"
        )
        response.status_code = 201 if result.created else 200
        return ScanRef(id=result.id)


def _store(request: Request) -> Any:
    store = request.app.state.store
    if store is None:
        raise ApiProblem(500, ProblemCode.INTERNAL_ERROR, detail="archivio non configurato")
    return store


def _schemas(state: Any) -> SchemaStore:
    state.schemas = SchemaStore.packaged()
    return state.schemas  # type: ignore[no-any-return]


@router.get(
    "/scans/{id}",
    operation_id="getScan",
    response_model=ScanDetail,
    summary="Stato e riepilogo di una scansione",
    openapi_extra=roles(f"{READ}; P: solo il proprio repository"),
)
def get_scan(request: Request, identity: ReaderOrPipeline, id: ID) -> ScanDetail:
    with session_for(request, identity) as session:
        return reads.scan_detail(session, _store(request), id, identity)


@router.get(
    "/scans/{id}/sarif",
    operation_id="getScanSarif",
    summary="SARIF aggregato della scansione",
    response_model=None,
    response_class=Response,  # il corpo è il documento così com'è: se ne dichiara il tipo
    responses={
        200: {"description": "SARIF 2.1.0 (`ADR-0011`).", "content": {"application/sarif+json": {}}}
    },
    openapi_extra=roles(f"{READ}; P: solo il proprio repository"),
)
def get_scan_sarif(request: Request, identity: ReaderOrPipeline, id: ID) -> Response:
    with session_for(request, identity) as session:
        data = reads.scan_sarif(session, _store(request), id, identity)
    return Response(data, media_type="application/sarif+json")


@router.get(
    "/repositories/{id}/findings",
    operation_id="listFindings",
    response_model=FindingPage,
    summary="Finding di un repository",
    description=(
        "Senza `scan`: la scansione corrente (ADR-0018). Con `scan`: quella data, che è il modo di "
        "vedere una PR. Nessun filtro implicito sul server. Ordine totale e stabile; paginazione a "
        "cursore, che vale solo per la stessa combinazione di filtri e ordinamento."
    ),
    openapi_extra=roles(READ),
)
def list_findings(
    request: Request,
    identity: Reader,
    id: ID,
    scan: Annotated[UUID | None, Query()] = None,
    level: Annotated[list[Level] | None, Query()] = None,
    category: Annotated[list[Category] | None, Query()] = None,
    status: Annotated[list[Status] | None, Query()] = None,
    tool: Annotated[list[str] | None, Query(max_length=50)] = None,
    new: Annotated[bool | None, Query()] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=2, max_length=200, description="Sottostringa, senza espressioni regolari."
        ),
    ] = None,
    rule: Annotated[
        list[str] | None, Query(max_length=200, description="Regola, confronto esatto.")
    ] = None,
    path: Annotated[
        list[str] | None, Query(max_length=4096, description="Percorso, confronto esatto.")
    ] = None,
    sort: SortKey = SortKey.IMPACT,
    limit: Annotated[int, Query(ge=1, le=LIMIT_MAX)] = 50,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> FindingPage:
    filters = findings.Filters(level, category, status, tool, new, q, rule, path)
    with session_for(request, identity) as session:
        return findings.list_findings(
            session,
            [reads.get_repository(session, id)],
            filters,
            scan=scan,
            sort=sort,
            limit=limit,
            cursor=cursor,
            today=request.app.state.clock.now().date(),
        )


@router.get(
    "/findings",
    operation_id="listAllFindings",
    response_model=FindingPage,
    summary="Finding di tutti i repository del tenant",
    description=(
        "La lista di `listFindings` sullo stato corrente di ogni repository, ristretta da "
        "`repository` se dato. `new` vale rispetto alla scansione corrente di ciascun repository. "
        "Serve ai numeri della panoramica che sommano più repository (ADR-0029)."
    ),
    openapi_extra=roles(READ),
)
def list_all_findings(
    request: Request,
    identity: Reader,
    repository: Annotated[list[UUID] | None, Query(max_length=200)] = None,
    level: Annotated[list[Level] | None, Query()] = None,
    category: Annotated[list[Category] | None, Query()] = None,
    status: Annotated[list[Status] | None, Query()] = None,
    tool: Annotated[list[str] | None, Query(max_length=50)] = None,
    new: Annotated[bool | None, Query()] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=2, max_length=200, description="Sottostringa, senza espressioni regolari."
        ),
    ] = None,
    rule: Annotated[
        list[str] | None, Query(max_length=200, description="Regola, confronto esatto.")
    ] = None,
    path: Annotated[
        list[str] | None, Query(max_length=4096, description="Percorso, confronto esatto.")
    ] = None,
    sort: SortKey = SortKey.IMPACT,
    limit: Annotated[int, Query(ge=1, le=LIMIT_MAX)] = 50,
    cursor: Annotated[str | None, Query(max_length=512)] = None,
) -> FindingPage:
    filters = findings.Filters(level, category, status, tool, new, q, rule, path)
    with session_for(request, identity) as session:
        chosen = (
            [reads.get_repository(session, r) for r in dict.fromkeys(repository)]
            if repository
            else None
        )
        return findings.list_findings(
            session,
            chosen,
            filters,
            scan=None,
            sort=sort,
            limit=limit,
            cursor=cursor,
            today=request.app.state.clock.now().date(),
        )


@router.get(
    "/overview",
    operation_id="getOverview",
    response_model=Overview,
    summary="Conteggi dei finding aperti per repository e per categoria",
    description=(
        "Finding `aperto` e `in_corso` come stato effettivo. Ogni conteggio è il `total` della "
        "lista con i filtri corrispondenti (ADR-0029, emendamento del 2026-12-20)."
    ),
    openapi_extra=roles(READ),
)
def get_overview(request: Request, identity: Reader) -> Overview:
    with session_for(request, identity) as session:
        return overview.overview(
            session,
            today=request.app.state.clock.now().date(),
            max_repositories=request.app.state.settings.overview_max_repositories,
        )


@router.get(
    "/repositories/{id}/overview",
    operation_id="getRepositoryOverview",
    response_model=RepositoryOverview,
    summary="Riepilogo dei finding aperti di un repository",
    description=(
        "Gli stessi conteggi della panoramica per un repository, più i percorsi e le regole con "
        "più finding aperti. Ogni conteggio è il `total` della lista del repository con i filtri "
        "corrispondenti (ADR-0029, emendamento del 2026-12-20)."
    ),
    openapi_extra=roles(READ),
)
def get_repository_overview(request: Request, identity: Reader, id: ID) -> RepositoryOverview:
    with session_for(request, identity) as session:
        return overview.repository_overview(
            session,
            reads.get_repository(session, id),
            today=request.app.state.clock.now().date(),
            max_items=request.app.state.settings.overview_max_items,
        )


@router.get(
    "/trend",
    operation_id="getTrend",
    response_model=Trend,
    summary="Andamento settimanale dei finding aperti",
    description=(
        "Lo stato a fine di ogni settimana, ricostruito da scansioni, eventi ed eccezioni, sui "
        "repository che avevano una scansione all'inizio del periodo. Movimenti e cambi di misura "
        "tra un punto e il successivo (ADR-0029, emendamento del 2026-12-20)."
    ),
    openapi_extra=roles(READ),
)
def get_trend(
    request: Request,
    identity: Reader,
    weeks: Annotated[
        int, Query(description="Periodo in settimane: 4 o 12.", json_schema_extra={"enum": [4, 12]})
    ] = 12,
) -> Trend:
    if weeks not in (4, 12):
        raise ApiProblem(
            422,
            ProblemCode.VALIDATION_FAILED,
            errors=[ProblemError(pointer="/query/weeks", message="4 o 12")],
        )
    settings = request.app.state.settings
    with session_for(request, identity) as session:
        return trend.trend(
            session,
            now=request.app.state.clock.now(),
            weeks=weeks,
            stable_percent=settings.trend_stable_percent,
            max_repositories=settings.overview_max_repositories,
        )


@router.get(
    "/findings/{id}",
    operation_id="getFinding",
    response_model=FindingDetail,
    summary="Dettaglio di un finding",
    openapi_extra=roles(READ),
)
def get_finding(request: Request, identity: Reader, id: ID) -> FindingDetail:
    with session_for(request, identity) as session:
        return findings.get_finding(session, id, today=request.app.state.clock.now().date())


@router.patch(
    "/findings/{id}",
    operation_id="patchFinding",
    response_model=FindingDetail,
    summary="Triage di un finding",
    description=(
        "Un corpo cambia una cosa sola. `falso_positivo` richiede una motivazione; `accettato` si "
        "ottiene solo creando un'eccezione, con motivazione e scadenza futura; `risolto` non è "
        "assegnabile. `approved_by` è l'identità autenticata. Ruoli: `triage` per stato `aperto` o "
        "`in_corso` e owner; `approvatore` per falso positivo ed eccezioni."
    ),
    responses={409: _problem("Lo stato attuale non permette la modifica.")},
    openapi_extra=roles("triage (stato, owner); approvatore (falso positivo, eccezioni)"),
)
def patch_finding(
    request: Request, identity: CurrentIdentity, id: ID, body: Annotated[FindingPatch, Body()]
) -> FindingDetail:
    authorize_patch(identity, body)
    clock = request.app.state.clock
    with session_for(request, identity) as session:
        findings.patch_finding(
            session,
            id,
            body,
            identity,
            now=clock.now(),
            max_exception_days=request.app.state.settings.exception_max_days,
        )
        return findings.get_finding(session, id, today=clock.now().date())


@router.get(
    "/repositories/{id}/sbom",
    operation_id="getRepositorySbom",
    summary="SBOM CycloneDX della scansione corrente",
    response_model=None,
    response_class=Response,  # il corpo è il documento così com'è: se ne dichiara il tipo
    responses={
        200: {"description": "CycloneDX 1.7.", "content": {"application/vnd.cyclonedx+json": {}}}
    },
    openapi_extra=roles(READ),
)
def get_repository_sbom(request: Request, identity: Reader, id: ID) -> Response:
    with session_for(request, identity) as session:
        data = reads.repository_sbom(session, _store(request), id)
    return Response(data, media_type="application/vnd.cyclonedx+json")


@router.get(
    "/repositories/{id}/graph",
    operation_id="getRepositoryGraph",
    response_model=Graph,
    summary="Grafo dei moduli della scansione corrente",
    openapi_extra=roles(READ),
)
def get_repository_graph(request: Request, identity: Reader, id: ID) -> Graph:
    with session_for(request, identity) as session:
        return reads.repository_graph(session, _store(request), id)


@router.get(
    "/service-context",
    operation_id="getServiceContext",
    response_model=ServiceContextFile,
    response_model_exclude_none=True,
    summary="Contesto del servizio del repository del token (ADR-0028)",
    openapi_extra=roles("P: solo il proprio repository"),
)
def get_service_context(request: Request, identity: Pipeline) -> ServiceContextFile:
    with session_for(request, identity) as session:
        return ServiceContextFile.model_validate(reads.service_context_of(session, identity))
