"""Panoramica: conteggi dei finding aperti per repository e per categoria (ADR-0029, emendamento
del 2026-12-20). Solo lettura.

I conteggi vengono dalla stessa espressione della lista (`findings.build_listing`) con gli stati
`aperto` e `in_corso`: ogni numero è il `total` della lista con i filtri corrispondenti. Calcolati
alla lettura con un raggruppamento, senza tabelle derivate.
"""

from collections import defaultdict
from datetime import date

from sqlalchemy import Integer, cast, func, select
from sqlalchemy.orm import Session

from ca_api import reads
from ca_api.db.models import Repository
from ca_api.findings import LEVEL_RANK, Filters, build_listing
from ca_api.models import (
    CategoryCounts,
    Counts,
    LevelCounts,
    Overview,
    RepositoryCounts,
)
from ca_core.models.finding import Category, Status

OPEN = Filters(status=[Status.OPEN, Status.IN_PROGRESS])
NO_LEVEL = "senza_livello"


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


def overview(session: Session, *, today: date, max_repositories: int) -> Overview:
    view = build_listing(None, OPEN, today=today)
    rows_of_the_list = (
        select(
            view.f.repository_id.label("repository_id"),
            view.f.category.label("category"),
            func.coalesce(view.level, NO_LEVEL).label("level"),
            cast(view.is_new, Integer).label("new"),
        )
        .select_from(view.source)
        .where(*view.conditions)
        .subquery()
    )
    c = rows_of_the_list.c
    rows = session.execute(
        select(c.repository_id, c.category, c.level, func.count(), func.sum(c.new)).group_by(
            c.repository_id, c.category, c.level
        )
    ).all()
    totals, by_repo, by_category = _Tally(), defaultdict(_Tally), defaultdict(_Tally)
    for repository_id, category, name, count, new in rows:
        name = name if name in LEVEL_RANK else NO_LEVEL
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
