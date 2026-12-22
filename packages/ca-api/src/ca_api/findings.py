"""Elenco, dettaglio e triage dei finding (B-08, B-09, ADR-0018, ADR-0019, ADR-0029).

Lo stato effettivo di un finding è `accettato` se è `aperto` o `in_corso` e vale almeno una
eccezione: una del server non scaduta né revocata, oppure una dichiarata dal repository e applicata
nella scansione corrente (ADR-0018). Le due origini non si fondono: il dettaglio le mostra distinte,
e quella del repository porta un approvatore dichiarato e non verificato. `risolto` lo assegna solo
l'ingestione: l'API non lo rende assegnabile.
"""

import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import (
    ColumnElement,
    String,
    and_,
    case,
    cast,
    exists,
    func,
    literal,
    or_,
    select,
    tuple_,
)
from sqlalchemy.orm import Session, aliased, join

from ca_api.access import binding_of, decode_cursor, encode_cursor, not_found
from ca_api.auth.verify import Identity
from ca_api.db.models import ExceptionRow, Finding, FindingEvent, FindingOccurrence, Repository
from ca_api.db.models import Scan as ScanRow
from ca_api.models import (
    CreateException,
    ExceptionOrigin,
    ExceptionRecord,
    FindingDetail,
    FindingListItem,
    FindingPage,
    FindingPatch,
    Occurrence,
    RevokeException,
    SetOwner,
    SetStatus,
    SortKey,
)
from ca_api.models import FindingEvent as EventModel
from ca_api.problem import ApiProblem, ProblemCode, ProblemError
from ca_core.models.finding import (
    Category,
    ImpactFactors,
    Level,
    Status,
    VariantScore,
)
from ca_core.models.finding import (
    Finding as FindingModel,
)

LEVEL_RANK = {"critico": 0, "alto": 1, "medio": 2, "basso": 3}
EFFECTIVE_OPEN = ("aperto", "in_corso")


def _scope_scan(
    session: Session, repository: Repository, scan: uuid.UUID | None
) -> uuid.UUID | None:
    if scan is None:
        return repository.current_scan_id
    row = session.get(ScanRow, scan)
    if row is None or row.repository_id != repository.id:
        raise not_found()
    return row.id


def _is_partial(scope_row: ScanRow | None) -> bool:
    return scope_row is not None and scope_row.status == "partial"


def _last_main_scan(finding: Any, branch: Any) -> Any:
    """La scansione del branch principale che ha visto il finding per ultima: `last_seen` è il suo
    inizio (ADR-0018). Nulla se la conservazione l'ha cancellata."""
    return (
        select(ScanRow.id)
        .join(FindingOccurrence, FindingOccurrence.scan_id == ScanRow.id)
        .where(
            FindingOccurrence.finding_id == finding.id,
            ScanRow.kind == "full",
            or_(ScanRow.ref == branch, ScanRow.ref == func.concat("refs/heads/", branch)),
            ScanRow.started_at == finding.last_seen,
        )
        .order_by(ScanRow.id.desc())
        .limit(1)
    )


def _active_exception(finding: Any, scope: Any, today: date) -> ColumnElement[bool]:
    return exists().where(
        ExceptionRow.finding_id == finding.id,
        ExceptionRow.revoked_at.is_(None),
        ExceptionRow.expires >= today,
        or_(ExceptionRow.origin == "server", ExceptionRow.scan_id == scope),
    )


@dataclass(frozen=True)
class Filters:
    level: list[Level] | None = None
    category: list[Category] | None = None
    status: list[Status] | None = None
    tool: list[str] | None = None
    new: bool | None = None
    q: str | None = None
    rule: list[str] | None = None
    path: list[str] | None = None

    def key(self) -> list[Any]:
        return [
            sorted(x.value for x in self.level or []),
            sorted(x.value for x in self.category or []),
            sorted(x.value for x in self.status or []),
            sorted(self.tool or []),
            self.new,
            self.q,
            sorted(self.rule or []),
            sorted(self.path or []),
        ]


@dataclass
class Listing:
    """La lista come espressione SQL: la usano sia le pagine sia i conteggi (ADR-0029, emendamento
    del 2026-12-20), così un conteggio è per costruzione il `total` della lista corrispondente."""

    f: Any
    o: Any
    r: Any
    current: Any
    source: Any
    conditions: list[ColumnElement[bool]]
    level: ColumnElement[Any]
    effective: ColumnElement[Any]
    active: ColumnElement[bool]
    is_new: ColumnElement[bool]
    scope_row: ScanRow | None
    path: ColumnElement[Any]


def build_listing(
    repositories: list[uuid.UUID] | None,
    filters: Filters,
    *,
    today: date,
    scope_row: ScanRow | None = None,
) -> Listing:
    """Senza `scope_row`, lo stato corrente di ciascun repository: le occorrenze della sua scansione
    corrente e, se quella è parziale, i finding aperti che non ha visto, con l'ultima occorrenza
    del branch principale (ADR-0018). Con `scope_row`, le sole occorrenze di quella scansione."""
    f, o, r, cur = Finding, aliased(FindingOccurrence), Repository, aliased(ScanRow)
    if scope_row is not None:
        seen_in: Any = literal(scope_row.id)
        in_scope: ColumnElement[bool] = o.id.is_not(None)
        if scope_row.kind == "pr":
            is_new: ColumnElement[bool] = o.baseline_state == "new"
        else:
            is_new = and_(o.id.is_not(None), f.first_seen == scope_row.started_at)
    else:
        partial = cur.status == "partial"
        seen_in = case(
            (
                and_(partial, f.last_seen != cur.started_at),
                _last_main_scan(f, r.default_branch).correlate(f, r).scalar_subquery(),
            ),
            else_=r.current_scan_id,
        )
        # anche senza occorrenza, se la conservazione l'ha cancellata
        in_scope = or_(
            o.id.is_not(None),
            and_(partial, f.first_seen.is_not(None), f.status != "risolto"),
        )
        is_new = and_(o.id.is_not(None), f.first_seen == cur.started_at)
    source = (
        join(f, r, r.id == f.repository_id)
        .outerjoin(cur, cur.id == r.current_scan_id)
        .outerjoin(o, and_(o.finding_id == f.id, o.scan_id == seen_in))
    )
    active = _active_exception(f, o.scan_id, today)
    effective = case((and_(f.status.in_(EFFECTIVE_OPEN), active), "accettato"), else_=f.status)
    level_expr = func.coalesce(o.level, f.data["level"].astext)
    path_expr = func.coalesce(o.path, f.data["location"]["path"].astext)

    wanted_status = {s.value for s in filters.status or []}
    conditions: list[ColumnElement[bool]] = []
    if repositories is not None:
        conditions.append(f.repository_id.in_(repositories))
    if "risolto" in wanted_status:
        in_scope = or_(in_scope, f.status == "risolto")  # i risolti solo se il filtro li chiede
    conditions.append(in_scope)
    if filters.level:
        conditions.append(level_expr.in_([item.value for item in filters.level]))
    if filters.category:
        conditions.append(f.category.in_([item.value for item in filters.category]))
    if wanted_status:
        conditions.append(effective.in_(wanted_status))
    if filters.tool:
        conditions.append(or_(*[f.data["tools"].contains([t]) for t in filters.tool]))
    if filters.rule:
        conditions.append(f.rule_id.in_(filters.rule))
    if filters.path:
        conditions.append(path_expr.in_(filters.path))
    if filters.new is not None:
        conditions.append(is_new if filters.new else ~is_new)
    if filters.q:
        q = filters.q
        conditions.append(
            or_(
                f.title.icontains(q, autoescape=True),
                f.rule_id.icontains(q, autoescape=True),
                o.path.icontains(q, autoescape=True),
                f.data["location"]["purl"].astext.icontains(q, autoescape=True),
            )
        )
    return Listing(
        f,
        o,
        r,
        cur,
        source,
        conditions,
        level_expr,
        effective,
        active,
        is_new,
        scope_row,
        path_expr,
    )


def list_findings(
    session: Session,
    repositories: list[Repository] | None,
    filters: Filters,
    *,
    scan: uuid.UUID | None,
    sort: SortKey,
    limit: int,
    cursor: str | None,
    today: date,
) -> FindingPage:
    """Una pagina della lista. `repositories` nullo: tutti i repository del tenant. `scan` vale solo
    con un repository."""
    scope_row = None
    if scan is not None:
        assert repositories is not None and len(repositories) == 1
        scope = _scope_scan(session, repositories[0], scan)
        scope_row = session.get(ScanRow, scope)
    ids = None if repositories is None else [x.id for x in repositories]
    view = build_listing(ids, filters, today=today, scope_row=scope_row)
    f, o, r = view.f, view.o, view.r

    rank = case(*[(view.level == name, value) for name, value in LEVEL_RANK.items()], else_=4)
    first_seen_key = -func.coalesce(func.extract("epoch", f.first_seen), 0.0)
    keys: dict[SortKey, list[ColumnElement[Any]]] = {
        SortKey.IMPACT: [
            rank,
            case((view.is_new, 0), else_=1),
            first_seen_key,
            cast(f.id, String),
        ],
        SortKey.FIRST_SEEN: [first_seen_key, cast(f.id, String)],
        SortKey.PATH: [func.coalesce(o.path, ""), cast(f.id, String)],
        SortKey.SCORE_A: [-func.coalesce(o.a_score, -1.0), cast(f.id, String)],
        SortKey.SCORE_B: [-func.coalesce(o.b_score, -1.0), cast(f.id, String)],
    }
    order = keys[sort]
    labels = [expr.label(f"k{i}") for i, expr in enumerate(order)]
    binding = binding_of(
        sorted(str(i) for i in ids) if ids is not None else None,
        str(scan),
        *filters.key(),
        sort.value,
    )

    page_conditions = list(view.conditions)
    if cursor is not None:
        state = decode_cursor(cursor, binding)
        try:
            values = [state["k"][i] for i in range(len(order))]
        except KeyError, IndexError, TypeError:
            raise ApiProblem(422, ProblemCode.INVALID_CURSOR) from None
        page_conditions.append(tuple_(*order) > tuple_(*[literal(v) for v in values]))

    base = select(
        f,
        o,
        view.effective.label("eff"),
        view.is_new.label("is_new"),
        r.name.label("repository_name"),
        r.current_scan_id.label("current_scan_id"),
        *labels,
    ).select_from(view.source)
    rows = session.execute(base.where(*page_conditions).order_by(*order).limit(limit + 1)).all()
    counted = select(func.count()).select_from(view.source)
    total = session.scalar(counted.where(*view.conditions)) or 0
    total_new = session.scalar(counted.where(*view.conditions, view.is_new)) or 0

    page = rows[:limit]
    items = [_list_item(session, row, scope_row) for row in page]
    next_cursor = None
    if len(rows) > limit:
        last = page[-1]
        marker = [getattr(last, f"k{i}") for i in range(len(order))]
        next_cursor = encode_cursor(
            {"k": [m if isinstance(m, int | float | str) else float(m) for m in marker]}, binding
        )
    return FindingPage(items=items, next_cursor=next_cursor, total=total, total_new=total_new)


def _item_is_new(
    occurrence: FindingOccurrence | None, scope_row: ScanRow | None, is_new: bool | None
) -> bool | None:
    if occurrence is None:
        return None
    if scope_row is not None and scope_row.kind == "pr" and occurrence.baseline_state is None:
        return None
    return bool(is_new)


def _list_item(session: Session, row: Any, scope_row: ScanRow | None) -> FindingListItem:
    finding: Finding = row[0]
    occurrence: FindingOccurrence | None = row[1]
    scope = scope_row.id if scope_row is not None else row.current_scan_id
    data = finding.data
    location = data.get("location", {}) if isinstance(data.get("location"), dict) else {}
    origin: ExceptionOrigin | None = None
    if row.eff == "accettato":
        origin = _exception_origin(session, finding.id, occurrence.scan_id if occurrence else scope)
    return FindingListItem(
        id=finding.id,
        repository_id=finding.repository_id,
        repository_name=row.repository_name[:500],
        fingerprint=finding.fingerprint,
        level=(occurrence.level if occurrence else data.get("level")),
        level_source=(occurrence.level_source if occurrence else data.get("level_source")),
        title=finding.title[:500],
        rule_id=finding.rule_id,
        category=finding.category,  # type: ignore[arg-type]
        tools=list(data.get("tools", [])),
        path=(occurrence.path if occurrence else location.get("path")),
        start_line=(occurrence.start_line if occurrence else location.get("start_line")),
        status=row.eff,
        exception_origin=origin,
        new=_item_is_new(occurrence, scope_row, row.is_new),
        first_seen=finding.first_seen,
        last_seen=finding.last_seen,
        owner=finding.owner,
        score_a=occurrence.a_score if occurrence else None,
        level_a=occurrence.a_level if occurrence else None,
        score_b=occurrence.b_score if occurrence else None,
        level_b=occurrence.b_level if occurrence else None,
    )


def _exception_origin(
    session: Session, finding_id: uuid.UUID, scope: uuid.UUID | None
) -> ExceptionOrigin | None:
    rows = session.scalars(
        select(ExceptionRow.origin).where(
            ExceptionRow.finding_id == finding_id,
            ExceptionRow.revoked_at.is_(None),
            or_(ExceptionRow.origin == "server", ExceptionRow.scan_id == scope),
        )
    ).all()
    if "server" in rows:
        return ExceptionOrigin.SERVER
    return ExceptionOrigin.REPOSITORY if rows else None


# --- dettaglio -----------------------------------------------------------------------------------


def _variant(occurrence: FindingOccurrence, prefix: str) -> VariantScore | None:
    score, level, factors = (
        getattr(occurrence, f"{prefix}_{n}") for n in ("score", "level", "factors")
    )
    if score is None or level is None or factors is None:
        return None
    return VariantScore(
        variant="A" if prefix == "a" else "B",
        score=score,
        level=Level(level),
        impact=ImpactFactors.model_validate(factors),
    )


def get_finding(session: Session, finding_id: uuid.UUID, *, today: date) -> FindingDetail:
    row = session.get(Finding, finding_id)
    if row is None:
        raise not_found()
    repository = session.get(Repository, row.repository_id)
    assert repository is not None
    scope = repository.current_scan_id
    occurrence = None
    if scope is not None:
        occurrence = session.scalar(
            select(FindingOccurrence).where(
                FindingOccurrence.finding_id == row.id, FindingOccurrence.scan_id == scope
            )
        )
    exception_scan = scope
    if occurrence is None and row.status != "risolto":
        if _is_partial(session.get(ScanRow, scope) if scope is not None else None):
            last = session.scalar(_last_main_scan(row, repository.default_branch))
            if last is not None:  # non visto da una parziale: vale l'ultima volta che è stato visto
                exception_scan = last
                occurrence = session.scalar(
                    select(FindingOccurrence).where(
                        FindingOccurrence.finding_id == row.id, FindingOccurrence.scan_id == last
                    )
                )
    if occurrence is None:
        occurrence = session.scalar(
            select(FindingOccurrence)
            .join(ScanRow, ScanRow.id == FindingOccurrence.scan_id)
            .where(FindingOccurrence.finding_id == row.id)
            .order_by(ScanRow.started_at.desc())
            .limit(1)
        )
    exceptions = list(
        session.scalars(
            select(ExceptionRow)
            .where(ExceptionRow.finding_id == row.id)
            .order_by(ExceptionRow.created_at.desc())
        )
    )
    active = any(
        e.revoked_at is None
        and e.expires >= today
        and (e.origin == "server" or e.scan_id == exception_scan)
        for e in exceptions
    )
    effective = "accettato" if row.status in EFFECTIVE_OPEN and active else row.status
    data = dict(row.data)
    data.update(
        {
            "id": str(row.id),
            "status": effective,
            "owner": row.owner,
            "due_date": row.due_date.isoformat() if row.due_date else None,
        }
    )
    for name in ("first_seen", "last_seen"):  # i valori del server, se ci sono (ADR-0018)
        value = getattr(row, name)
        if value is not None:
            data[name] = value.isoformat()
    finding = FindingModel.model_validate({k: v for k, v in data.items() if v is not None})
    scores: list[VariantScore] = []
    if occurrence is not None:
        scores = [
            v for v in (_variant(occurrence, "a"), _variant(occurrence, "b")) if v is not None
        ]
    events = session.scalars(
        select(FindingEvent)
        .where(FindingEvent.finding_id == row.id)
        .order_by(FindingEvent.at.desc())
    )
    return FindingDetail(
        finding=finding,
        occurrence=(
            Occurrence(scan_id=occurrence.scan_id, commit=occurrence.commit, variant_scores=scores)
            if occurrence is not None
            else None
        ),
        exceptions=[
            ExceptionRecord(
                id=e.id,
                origin=ExceptionOrigin(e.origin),
                reason=e.reason,
                expires=e.expires,
                approved_by=e.approved_by,
                approved_by_verified=e.approved_by_verified,
                revoked_at=e.revoked_at,
            )
            for e in exceptions
        ],
        events=[
            EventModel(
                at=e.at,
                actor=e.actor,
                action=e.action,
                from_state=Status(e.from_state) if e.from_state else None,
                to_state=Status(e.to_state) if e.to_state else None,
                reason=e.reason,
            )
            for e in events
        ],
    )


# --- triage ---------------------------------------------------------------------------------------


def _bad(pointer: str, message: str) -> ApiProblem:
    return ApiProblem(
        422, ProblemCode.VALIDATION_FAILED, errors=[ProblemError(pointer=pointer, message=message)]
    )


def patch_finding(
    session: Session,
    finding_id: uuid.UUID,
    body: SetStatus | SetOwner | CreateException | RevokeException,
    identity: Identity,
    *,
    now: datetime,
    max_exception_days: int,
) -> None:
    """Una modifica di triage con il suo evento. `approved_by` è l'identità autenticata."""
    row = session.scalars(select(Finding).where(Finding.id == finding_id).with_for_update()).first()
    if row is None:
        raise not_found()
    before = row.status
    actor = identity.actor
    if isinstance(body, SetStatus):
        if row.status == "risolto":
            raise ApiProblem(409, ProblemCode.STATE_CONFLICT, detail="il finding è risolto")
        if body.status == "falso_positivo" and not body.reason:
            raise _bad("/reason", "obbligatoria per falso_positivo")
        row.status = body.status
        session.add(
            FindingEvent(
                finding_id=row.id,
                actor=actor,
                action="set-status",
                from_state=before,
                to_state=row.status,
                reason=body.reason,
            )
        )
    elif isinstance(body, SetOwner):
        previous = row.owner
        row.owner = body.owner
        session.add(
            FindingEvent(
                finding_id=row.id,
                actor=actor,
                action="set-owner",
                from_state=before,
                to_state=before,
                reason=f"{previous or '-'} -> {body.owner or '-'}"[:500],
            )
        )
    elif isinstance(body, CreateException):
        today = now.date()
        if body.expires <= today:
            raise _bad("/expires", "deve essere futura")
        if body.expires > today + timedelta(days=max_exception_days):
            raise _bad("/expires", f"oltre il massimo di {max_exception_days} giorni")
        if row.status == "risolto":
            raise ApiProblem(409, ProblemCode.STATE_CONFLICT, detail="il finding è risolto")
        session.add(
            ExceptionRow(
                finding_id=row.id,
                origin="server",
                reason=body.reason,
                expires=body.expires,
                approved_by=actor,
                approved_by_verified=True,  # identità autenticata, non una dichiarazione
            )
        )
        session.add(
            FindingEvent(
                finding_id=row.id,
                actor=actor,
                action="create-exception",
                from_state=before,
                to_state="accettato",
                reason=body.reason,
            )
        )
    else:
        exception = session.get(ExceptionRow, body.exception_id)
        if exception is None or exception.finding_id != row.id:
            raise not_found()
        if exception.origin != "server":
            raise ApiProblem(
                409,
                ProblemCode.STATE_CONFLICT,
                detail="un'eccezione del repository non si revoca da qui",
            )
        if exception.revoked_at is not None:
            raise ApiProblem(409, ProblemCode.STATE_CONFLICT, detail="già revocata")
        # l'ora del database, come `created_at` e gli eventi: l'andamento li confronta (ADR-0029)
        exception.revoked_at = func.now()
        session.add(
            FindingEvent(
                finding_id=row.id,
                actor=actor,
                action="revoke-exception",
                from_state="accettato",
                to_state=before,
                reason=exception.reason[:500],
            )
        )
    session.flush()


__all__ = [
    "Filters",
    "FindingPatch",
    "build_listing",
    "get_finding",
    "list_findings",
    "patch_finding",
]
