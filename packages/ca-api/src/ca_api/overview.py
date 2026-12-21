"""Panoramica: conteggi dei finding aperti per repository e per categoria (ADR-0029, emendamento
del 2026-12-20). Solo lettura.

I conteggi vengono dalla stessa espressione della lista (`findings.build_listing`) con gli stati
`aperto` e `in_corso`: ogni numero è il `total` della lista con i filtri corrispondenti. Calcolati
alla lettura con un raggruppamento, senza tabelle derivate.
"""

from collections import defaultdict
from datetime import date
from typing import Any

from sqlalchemy import Integer, cast, func, or_, select, tuple_
from sqlalchemy.orm import Session

from ca_api import reads
from ca_api.db.models import Repository
from ca_api.findings import LEVEL_RANK, Filters, build_listing
from ca_api.models import (
    CategoryCounts,
    Counts,
    LevelCounts,
    Overview,
    PathCounts,
    RepositoryCounts,
    RepositoryOverview,
    RuleCounts,
)
from ca_core.models.finding import Category, Status

OPEN = Filters(status=[Status.OPEN, Status.IN_PROGRESS])
NO_LEVEL = "senza_livello"
# `grouping(category, path, rule_id)`: un bit a 1 per ogni colonna fuori dal raggruppamento
_BY_CATEGORY, _BY_PATH, _BY_RULE = 0b011, 0b101, 0b110


class _Tally:
    def __init__(self) -> None:
        self.by_level: dict[str, int] = defaultdict(int)
        self.new = 0

    def add(self, level: str, count: int, new: int) -> None:
        self.by_level[level] += count
        self.new += new

    def counts(self) -> Counts:
        levels = {name: self.by_level.get(name, 0) for name in [*LEVEL_RANK, NO_LEVEL]}
        return Counts(
            total=sum(levels.values()), total_new=self.new, by_level=LevelCounts(**levels)
        )

    def urgency(self) -> tuple[int, ...]:
        return tuple(-self.by_level.get(name, 0) for name in LEVEL_RANK)


def _open_rows(repositories: list[Any] | None, today: date) -> Any:
    """Le righe della lista dei finding aperti, una per finding, con le colonne da raggruppare."""
    view = build_listing(repositories, OPEN, today=today)
    return (
        select(
            view.f.repository_id.label("repository_id"),
            view.f.category.label("category"),
            func.coalesce(view.level, NO_LEVEL).label("level"),
            cast(view.is_new, Integer).label("new"),
            view.path.label("path"),
            view.f.rule_id.label("rule_id"),
        )
        .select_from(view.source)
        .where(*view.conditions)
        .subquery()
    )


def _level(name: str) -> str:
    return name if name in LEVEL_RANK else NO_LEVEL


def repository_overview(
    session: Session, repository: Repository, *, today: date, max_items: int
) -> RepositoryOverview:
    summary = reads.repository_summary(session, repository)
    if repository.current_scan_id is None:
        return RepositoryOverview(
            repository=summary,
            counts=None,
            categories=[],
            paths=[],
            paths_truncated=False,
            rules=[],
            rules_truncated=False,
        )
    c = _open_rows([repository.id], today).c
    # una lettura sola della lista, con tre raggruppamenti; i primi percorsi e regole li sceglie
    # il database
    groups = (
        select(
            func.grouping(c.category, c.path, c.rule_id).label("kind"),
            func.coalesce(c.category, c.path, c.rule_id).label("key"),
            c.level,
            func.count().label("n"),
            func.sum(c.new).label("new"),
        )
        .group_by(
            func.grouping_sets(
                tuple_(c.category, c.level), tuple_(c.path, c.level), tuple_(c.rule_id, c.level)
            )
        )
        .subquery()
    )
    g = groups.c
    with_totals = (
        select(
            g.kind,
            g.key,
            g.level,
            g.n,
            g.new,
            func.sum(g.n).over(partition_by=(g.kind, g.key)).label("key_total"),
        )
        .where(g.key.is_not(None))  # i finding senza percorso non hanno un posto tra i percorsi
        .subquery()
    )
    t = with_totals.c
    rank = func.dense_rank().over(partition_by=t.kind, order_by=(t.key_total.desc(), t.key))
    ranked = select(t.kind, t.key, t.level, t.n, t.new, rank.label("rank")).subquery()
    k = ranked.c
    rows = session.execute(
        select(k.kind, k.key, k.level, k.n, k.new, k.rank).where(
            or_(k.kind == _BY_CATEGORY, k.rank <= max_items + 1)
        )
    ).all()
    totals, by_category = _Tally(), defaultdict(_Tally)
    tops: dict[int, dict[str, _Tally]] = {_BY_PATH: {}, _BY_RULE: {}}
    beyond = {_BY_PATH: False, _BY_RULE: False}
    for group, value, name, count, new, position in rows:
        if group == _BY_CATEGORY:
            for tally in (totals, by_category[value]):
                tally.add(_level(name), int(count), int(new or 0))
        elif position > max_items:
            beyond[group] = True
        else:
            tops[group].setdefault(value, _Tally()).add(_level(name), int(count), int(new or 0))

    def ordered(group: int) -> list[tuple[str, Counts]]:
        found = [(value, tally.counts()) for value, tally in tops[group].items()]
        return sorted(found, key=lambda item: (-item[1].total, item[0]))

    paths, rules = ordered(_BY_PATH), ordered(_BY_RULE)
    paths_truncated, rules_truncated = beyond[_BY_PATH], beyond[_BY_RULE]
    return RepositoryOverview(
        repository=summary,
        counts=totals.counts(),
        categories=[
            CategoryCounts(category=k, counts=by_category[k.value].counts()) for k in Category
        ],
        paths=[PathCounts(path=p, counts=n) for p, n in paths],
        paths_truncated=paths_truncated,
        rules=[RuleCounts(rule_id=r, counts=n) for r, n in rules],
        rules_truncated=rules_truncated,
    )


def overview(session: Session, *, today: date, max_repositories: int) -> Overview:
    c = _open_rows(None, today).c
    rows = session.execute(
        select(c.repository_id, c.category, c.level, func.count(), func.sum(c.new)).group_by(
            c.repository_id, c.category, c.level
        )
    ).all()
    totals, by_repo, by_category = _Tally(), defaultdict(_Tally), defaultdict(_Tally)
    for repository_id, category, name, count, new in rows:
        name = _level(name)
        for tally in (totals, by_repo[repository_id], by_category[category]):
            tally.add(name, int(count), int(new or 0))

    repositories = list(session.scalars(select(Repository)))
    scanned = [r for r in repositories if r.current_scan_id is not None]
    never = sorted((r for r in repositories if r.current_scan_id is None), key=lambda r: r.name)
    scanned.sort(key=lambda r: (by_repo[r.id].urgency(), r.name))
    ordered = [*scanned, *never]
    return Overview(
        totals=totals.counts(),
        repositories=[
            RepositoryCounts(
                repository=reads.repository_summary(session, r),
                counts=by_repo[r.id].counts() if r.current_scan_id is not None else None,
            )
            for r in ordered[:max_repositories]
        ],
        repositories_truncated=len(ordered) > max_repositories,
        categories=[
            CategoryCounts(category=c, counts=by_category[c.value].counts()) for c in Category
        ],
    )
