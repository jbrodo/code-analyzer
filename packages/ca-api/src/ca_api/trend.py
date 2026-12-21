"""Andamento dei finding aperti nel tempo (ADR-0029, emendamento del 2026-12-20). Solo lettura.

Lo stato di un finding a un istante passato `t` si ricostruisce dai dati che il server conserva,
senza tabelle derivate:

- la scansione corrente a `t`: tra le scansioni `full` del branch principale arrivate entro `t`,
  l'ultima diventata corrente al suo arrivo, cioè non più vecchia della corrente di allora;
- i finding visti sul branch principale e non `risolto` a `t`: le occorrenze delle scansioni
  diventate correnti dall'ultima `complete` fino a quella corrente. Una scansione completa risolve
  ogni finding che non contiene, una parziale nessuno (ADR-0018, emendamento): prima dell'ultima
  completa non resta niente di aperto. Livello e scansione vengono dall'ultima di queste occorrenze;
- lo stato di triage a `t`: l'ultimo evento di stato (`set-status`, `resolved`, `reopened`) fino a
  `t`, altrimenti `aperto`;
- `accettato` a `t`: un'eccezione creata entro `t`, non revocata a `t` e non scaduta nel giorno di
  `t`; quella del repository solo se è della scansione dell'occorrenza, come nella lista.

Gli istanti sono del database (`received_at`, `at`, `created_at`, `revoked_at`); il giorno di una
scadenza è quello di `t`. All'ultimo punto, adesso, la ricostruzione dà la lista corrente.
"""

import uuid
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, cast

from sqlalchemy import Float, String, func, or_, select
from sqlalchemy import cast as cast_
from sqlalchemy.orm import Session

from ca_api.db.models import ExceptionRow, Finding, FindingEvent, FindingOccurrence, Repository
from ca_api.db.models import Scan as ScanRow
from ca_api.findings import EFFECTIVE_OPEN, LEVEL_RANK
from ca_api.models import (
    AgeBucket,
    AgeName,
    ChangeLevel,
    Direction,
    Flows,
    LevelChange,
    LevelCounts,
    MeasureChange,
    MeasureChangeKind,
    OpenCounts,
    RepositoryChange,
    RepositoryName,
    Trend,
    TrendPoint,
    TrendWeeks,
)

NO_LEVEL = "senza_livello"
LEVELS = [*LEVEL_RANK, NO_LEVEL]
STATE_ACTIONS = ("set-status", "resolved", "reopened")
AGES: tuple[tuple[AgeName, timedelta | None], ...] = (  # giorni interi: "fino a 7" è meno di 8
    ("fino_a_7_giorni", timedelta(days=8)),
    ("da_8_a_30_giorni", timedelta(days=31)),
    ("da_31_a_90_giorni", timedelta(days=91)),
    ("oltre_90_giorni", None),
)
CHUNK = 5000
FindingId = str  # come testo: il driver lo converte più in fretta di un UUID


# --- la ricostruzione, senza database -------------------------------------------------------------


@dataclass(frozen=True)
class ScanFact:
    id: uuid.UUID
    repository_id: uuid.UUID
    started_at: datetime
    received_at: datetime
    complete: bool
    scoring_config_version: str | None = None
    plugins: tuple[tuple[str, str], ...] | None = None  # (nome, esito); nullo se non registrati


@dataclass(frozen=True)
class ExceptionFact:
    origin: str
    scan_id: uuid.UUID | None
    created_at: datetime
    revoked_at: datetime | None
    expires: date

    def active(self, t: datetime, occurrence_scan: uuid.UUID) -> bool:
        return (
            self.created_at <= t
            and (self.revoked_at is None or self.revoked_at > t)
            and self.expires >= t.date()
            and (self.origin == "server" or self.scan_id == occurrence_scan)
        )


@dataclass(frozen=True)
class Candidates:
    level: dict[FindingId, str]
    seen_in: dict[FindingId, uuid.UUID]
    tally: Counter[str]
    special: set[FindingId]  # con eventi o eccezioni: gli altri sono `aperto` per costruzione


@dataclass
class History:
    """Quanto serve per ricostruire: le scansioni del branch principale e, per i finding che vi
    compaiono, occorrenze, eventi di stato ed eccezioni."""

    scans: list[ScanFact]
    occurrences: dict[uuid.UUID, dict[FindingId, str]]  # scansione -> finding -> livello
    first_seen: dict[FindingId, float | None]  # secondi dall'epoca, come gli istanti degli eventi
    events: dict[FindingId, list[tuple[float, str]]] = field(default_factory=dict)
    exceptions: dict[FindingId, list[ExceptionFact]] = field(default_factory=dict)
    names: dict[uuid.UUID, str] = field(default_factory=dict)  # repository -> nome
    _candidates: dict[tuple[uuid.UUID, ...], Candidates] = field(default_factory=dict)

    def candidates(self, scans: Sequence[ScanFact]) -> Candidates:
        """I finding non risolti di una finestra, calcolati una volta per finestra."""
        key = tuple(scan.id for scan in scans)
        found = self._candidates.get(key)
        if found is None:
            level: dict[FindingId, str] = {}
            seen_in: dict[FindingId, uuid.UUID] = {}
            for scan in scans:
                occurrences = self.occurrences.get(scan.id, {})
                level.update(occurrences)
                seen_in.update(dict.fromkeys(occurrences, scan.id))
            special = level.keys() & (self.events.keys() | self.exceptions.keys())
            found = Candidates(level, seen_in, Counter(level.values()), special)
            self._candidates[key] = found
        return found


def current_chain(scans: Iterable[ScanFact]) -> dict[uuid.UUID, list[ScanFact]]:
    """Per repository, le scansioni diventate correnti al loro arrivo, in ordine di arrivo: come
    l'ingestione, una scansione non più vecchia della corrente di allora la sostituisce."""
    chains: dict[uuid.UUID, list[ScanFact]] = defaultdict(list)
    for scan in sorted(scans, key=lambda s: (s.received_at, s.started_at)):
        chain = chains[scan.repository_id]
        if not chain or scan.started_at >= chain[-1].started_at:
            chain.append(scan)
    return chains


def window(chain: Sequence[ScanFact], t: datetime) -> list[ScanFact]:
    """Le scansioni da cui vengono i finding non risolti a `t`: dall'ultima completa alla
    corrente. Vuota se a `t` il repository non aveva ancora una scansione."""
    arrived = [s for s in chain if s.received_at <= t]
    start = 0
    for i, scan in enumerate(arrived):
        if scan.complete:
            start = i
    return arrived[start:]


@dataclass(frozen=True)
class State:
    """Lo stato di un repository a un istante: i finding non risolti con il loro livello, e lo
    stato effettivo di quelli che non sono aperti né in corso."""

    current: ScanFact | None
    candidates: Candidates
    closed: dict[FindingId, str]

    @property
    def level(self) -> dict[FindingId, str]:
        return self.candidates.level

    def open(self) -> set[FindingId]:
        return self.candidates.level.keys() - self.closed.keys()

    def closed_as(self, finding: FindingId) -> str:
        """Lo stato di un finding che non è aperto; fuori dalla finestra è `risolto`."""
        return self.closed.get(finding, "risolto")

    def counts(self) -> OpenCounts:
        tally = self.candidates.tally - Counter(self.level[f] for f in self.closed)
        return _counts(tally.elements())


_EMPTY = Candidates({}, {}, Counter(), set())


def _effective(history: History, finding: FindingId, t: datetime, seen_in: uuid.UUID) -> str:
    base = "aperto"
    events = history.events.get(finding)
    if events:
        i = bisect_right(events, t.timestamp(), key=lambda e: e[0])
        if i:
            base = events[i - 1][1]
    if base in EFFECTIVE_OPEN and any(
        e.active(t, seen_in) for e in history.exceptions.get(finding, ())
    ):
        return "accettato"
    return base


def state_at(history: History, chain: Sequence[ScanFact], t: datetime) -> State:
    scans = window(chain, t)
    if not scans:
        return State(None, _EMPTY, {})
    found = history.candidates(scans)
    closed: dict[FindingId, str] = {}
    for finding in found.special:
        state = _effective(history, finding, t, found.seen_in[finding])
        if state not in EFFECTIVE_OPEN:
            closed[finding] = state
    return State(scans[-1], found, closed)


# --- punti, movimenti e cambi di misura -------------------------------------------------------


def points(now: datetime, weeks: int) -> list[datetime]:
    """Fine di ciascuna delle ultime settimane, lunedì alle 00:00 UTC, poi adesso: `weeks` + 1
    punti, `weeks` intervalli. L'ultimo è la settimana in corso, fino a adesso."""
    now = now.astimezone(UTC)
    monday = datetime(now.year, now.month, now.day, tzinfo=UTC) - timedelta(days=now.weekday())
    if monday == now:
        monday -= timedelta(days=7)
    return [monday - timedelta(days=7 * (weeks - 1 - i)) for i in range(weeks)] + [now]


def _flows(before: State, after: State, history: History) -> Flows:
    was, now_open = before.open(), after.open()
    new = reentered = resolved = accepted = false_positive = 0
    limit = before.current.started_at.timestamp() if before.current else None
    for finding in now_open - was:
        first = history.first_seen.get(finding)
        if limit is None or (first is not None and first > limit):
            new += 1
        else:
            reentered += 1
    for finding in was - now_open:
        state = after.closed_as(finding)
        if state == "accettato":
            accepted += 1
        elif state == "falso_positivo":
            false_positive += 1
        else:
            resolved += 1
    return Flows(
        new=new,
        reentered=reentered,
        closed=resolved + accepted + false_positive,
        closed_resolved=resolved,
        closed_accepted=accepted,
        closed_false_positive=false_positive,
    )


def _measure_changes(
    chain: Sequence[ScanFact], start: datetime, end: datetime, name: RepositoryName
) -> list[MeasureChange]:
    """Cambi di misura tra le scansioni diventate correnti in `(start, end]`, ciascuna rispetto
    alla corrente prima di lei."""
    found: dict[MeasureChangeKind, set[str]] = {}
    previous: ScanFact | None = None
    for scan in chain:
        if scan.received_at > end:
            break
        if scan.received_at > start and previous is not None:
            if scan.plugins is not None and previous.plugins is not None:
                before = {n for n, _ in previous.plugins}
                after = {n for n, _ in scan.plugins}
                if after - before:
                    found.setdefault(MeasureChangeKind.TOOL_ADDED, set()).update(after - before)
                if before - after:
                    found.setdefault(MeasureChangeKind.TOOL_REMOVED, set()).update(before - after)
            if not scan.complete:
                failed = {n for n, outcome in scan.plugins or () if outcome == "failed"}
                found.setdefault(MeasureChangeKind.TOOL_FAILED, set()).update(failed)
            if scan.scoring_config_version != previous.scoring_config_version:
                found.setdefault(MeasureChangeKind.LEVEL_CONFIG, set())
        previous = scan
    return [
        MeasureChange(repository=name, kind=kind, tools=sorted(found[kind]))
        for kind in MeasureChangeKind
        if kind in found
    ]


def _counts(levels: Iterable[str]) -> OpenCounts:
    tally = Counter(levels)
    by_level = {name: tally.get(name, 0) for name in LEVELS}
    return OpenCounts(total=sum(by_level.values()), by_level=LevelCounts(**by_level))


def _merge(parts: Iterable[OpenCounts]) -> OpenCounts:
    tally: Counter[str] = Counter()
    for part in parts:
        tally.update(part.by_level.model_dump())
    return _counts(tally.elements())


def _direction(start: int, end: int, stable_percent: int) -> Direction:
    change = end - start
    if (start == 0 and change == 0) or (start and abs(change) * 100 <= stable_percent * start):
        return Direction.STABLE
    return Direction.WORSE if change > 0 else Direction.BETTER


def _changes(first: OpenCounts, last: OpenCounts, stable_percent: int) -> list[LevelChange]:
    pairs: list[tuple[str, int, int]] = [("totale", first.total, last.total)] + [
        (name, getattr(first.by_level, name), getattr(last.by_level, name)) for name in LEVELS
    ]
    return [
        LevelChange(
            level=cast(ChangeLevel, name),
            start=a,
            end=b,
            change=b - a,
            direction=_direction(a, b, stable_percent),
        )
        for name, a, b in pairs
    ]


def _age(state: State, history: History, now: datetime) -> list[AgeBucket]:
    buckets: dict[AgeName, list[str]] = {name: [] for name, _ in AGES}
    for finding in state.open():
        first = history.first_seen.get(finding)
        age = now.timestamp() - first if first is not None else 0.0
        for name, limit in AGES:
            if limit is None or age < limit.total_seconds():
                buckets[name].append(state.level[finding])
                break
    return [AgeBucket(age=name, counts=_counts(levels)) for name, levels in buckets.items()]


def build_trend(
    history: History,
    *,
    now: datetime,
    weeks: TrendWeeks,
    stable_percent: int,
    max_repositories: int,
) -> Trend:
    times = points(now, weeks)
    names = history.names
    chains = current_chain(history.scans)
    compared: list[uuid.UUID] = []
    excluded: list[RepositoryName] = []
    for repo in sorted(chains, key=lambda r: (names[r], r)):
        if window(chains[repo], times[0]):
            compared.append(repo)
        else:
            excluded.append(RepositoryName(id=repo, name=names[repo]))
    states = {repo: [state_at(history, chains[repo], t) for t in times] for repo in compared}

    trend_points: list[TrendPoint] = []
    for i, t in enumerate(times):
        per_repo = [states[r][i].counts() for r in compared]
        flows = None
        changes: list[MeasureChange] = []
        if i:
            parts = [_flows(states[r][i - 1], states[r][i], history) for r in compared]
            totals = {key: sum(getattr(p, key) for p in parts) for key in Flows.model_fields}
            flows = Flows(**totals)
            for r in compared:
                changes += _measure_changes(
                    chains[r], times[i - 1], t, RepositoryName(id=r, name=names[r])
                )
        trend_points.append(
            TrendPoint(at=t, open=_merge(per_repo), flows=flows, measure_changes=changes)
        )

    repositories = [
        RepositoryChange(
            repository=RepositoryName(id=r, name=names[r]),
            start=states[r][0].counts(),
            end=states[r][-1].counts(),
        )
        for r in compared
    ]
    repositories.sort(key=lambda c: (-(c.end.total - c.start.total), c.repository.name))
    age_parts = [_age(states[r][-1], history, now) for r in compared]
    age = [
        AgeBucket(age=name, counts=_merge(part[i].counts for part in age_parts))
        for i, (name, _) in enumerate(AGES)
    ]
    return Trend(
        weeks=weeks,
        stable_percent=stable_percent,
        points=trend_points if compared else [],
        changes=_changes(trend_points[0].open, trend_points[-1].open, stable_percent)
        if compared
        else [],
        repositories=repositories[:max_repositories],
        repositories_truncated=len(repositories) > max_repositories,
        excluded=excluded[:max_repositories],
        excluded_truncated=len(excluded) > max_repositories,
        age=age if compared else [],
    )


# --- lettura dal database -------------------------------------------------------------------------


def _epoch(column: Any) -> Any:
    """Secondi dall'epoca come `float8`: il driver li legge molto più in fretta di un istante."""
    return cast_(func.extract("epoch", column), Float)


def _chunks(items: Sequence[Any]) -> Iterable[Sequence[Any]]:
    for i in range(0, len(items), CHUNK):
        yield items[i : i + CHUNK]


def load_history(session: Session, times: Sequence[datetime]) -> History:
    """Quanto serve per ricostruire lo stato agli istanti `times`, in ordine crescente."""
    now = times[-1]
    r, s = Repository, ScanRow
    names = {row.id: row.name for row in session.execute(select(r.id, r.name))}
    rows = session.execute(
        select(
            s.id,
            s.repository_id,
            s.started_at,
            s.received_at,
            s.status,
            s.scoring_config_version,
            s.plugins,
        )
        .join(r, r.id == s.repository_id)
        .where(
            s.kind == "full",
            s.received_at <= now,
            or_(s.ref == r.default_branch, s.ref == func.concat("refs/heads/", r.default_branch)),
        )
    )
    scans = [
        ScanFact(
            id=row.id,
            repository_id=row.repository_id,
            started_at=row.started_at,
            received_at=row.received_at,
            complete=row.status == "complete",
            scoring_config_version=row.scoring_config_version,
            plugins=tuple((p["name"], p["outcome"]) for p in row.plugins)
            if row.plugins is not None
            else None,
        )
        for row in rows
    ]
    chains = current_chain(scans)
    needed: set[uuid.UUID] = set()
    for chain in chains.values():
        for t in times:
            needed.update(scan.id for scan in window(chain, t))
    history = History(scans=scans, occurrences=defaultdict(dict), first_seen={}, names=names)
    o, f, e, x = FindingOccurrence, Finding, FindingEvent, ExceptionRow
    scan_ids = sorted(needed)
    for part in _chunks(scan_ids):
        for scan_id, finding, level in session.execute(
            select(o.scan_id, cast_(o.finding_id, String), func.coalesce(o.level, NO_LEVEL)).where(
                o.scan_id.in_(part)
            )
        ):
            history.occurrences[scan_id][str(finding)] = str(level)
    seen = select(o.finding_id).where(o.scan_id.in_(scan_ids)).scalar_subquery()
    for finding, first in session.execute(
        select(cast_(f.id, String), _epoch(f.first_seen)).where(f.id.in_(seen))
    ):
        history.first_seen[finding] = first
    events: dict[FindingId, list[tuple[float, str]]] = defaultdict(list)
    for finding, at, state in session.execute(
        select(cast_(e.finding_id, String), _epoch(e.at), e.to_state)
        .where(e.finding_id.in_(seen), e.action.in_(STATE_ACTIONS), e.at <= now)
        .order_by(e.at)
    ):
        events[finding].append((at, state))
    exceptions: dict[FindingId, list[ExceptionFact]] = defaultdict(list)
    for row in session.execute(
        select(
            cast_(x.finding_id, String).label("finding"),
            x.origin,
            x.scan_id,
            x.created_at,
            x.revoked_at,
            x.expires,
        ).where(x.finding_id.in_(seen))
    ):
        exceptions[str(row.finding)].append(
            ExceptionFact(row.origin, row.scan_id, row.created_at, row.revoked_at, row.expires)
        )
    history.events, history.exceptions = dict(events), dict(exceptions)
    return history


def trend(
    session: Session,
    *,
    now: datetime,
    weeks: TrendWeeks,
    stable_percent: int,
    max_repositories: int,
) -> Trend:
    return build_trend(
        load_history(session, points(now, weeks)),
        now=now,
        weeks=weeks,
        stable_percent=stable_percent,
        max_repositories=max_repositories,
    )
