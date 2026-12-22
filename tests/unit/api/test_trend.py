"""Ricostruzione dell'andamento senza database (ADR-0029, emendamento del 2026-12-20)."""

import uuid
from datetime import UTC, date, datetime, timedelta

from ca_api import trend
from ca_api.models import Direction, MeasureChangeKind, RepositoryName

REPO = uuid.uuid4()
T = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)  # un mercoledì


def scan(
    minutes: int, *, started: int | None = None, complete: bool = True, **kv
) -> trend.ScanFact:
    return trend.ScanFact(
        id=uuid.uuid4(),
        repository_id=REPO,
        started_at=T + timedelta(minutes=minutes if started is None else started),
        received_at=T + timedelta(minutes=minutes),
        complete=complete,
        **kv,
    )


def test_points_are_week_ends_at_monday_midnight_then_now() -> None:
    got = trend.points(T, 4)
    assert len(got) == 5 and got[-1] == T
    assert got[-2] == datetime(2026, 11, 30, tzinfo=UTC)
    assert all(b - a == timedelta(days=7) for a, b in zip(got, got[1:-1], strict=False))
    monday = datetime(2026, 11, 30, tzinfo=UTC)
    assert trend.points(monday, 4)[-2] == monday - timedelta(days=7)  # nessun intervallo vuoto


def test_an_older_report_never_becomes_current_and_the_window_starts_at_the_last_complete() -> None:
    first, partial, stale, latest = (
        scan(0),
        scan(10, complete=False),
        scan(20, started=-5),
        scan(30, complete=False),
    )
    chain = trend.current_chain([latest, stale, partial, first])[REPO]
    assert chain == [first, partial, latest]
    assert trend.window(chain, T - timedelta(minutes=1)) == []
    assert trend.window(chain, T + timedelta(minutes=35)) == [first, partial, latest]
    second = scan(40)
    chain = trend.current_chain([first, partial, latest, second])[REPO]
    assert trend.window(chain, T + timedelta(minutes=45)) == [second]


def history(*scans: trend.ScanFact, **kv) -> trend.History:
    return trend.History(scans=list(scans), **kv)


def test_events_and_exceptions_decide_the_state_at_each_instant() -> None:
    s = scan(0)
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    h = history(
        s,
        occurrences={s.id: {a: "alto", b: "basso"}},
        first_seen={a: T.timestamp(), b: T.timestamp()},
        events={
            a: [
                ((T + timedelta(hours=1)).timestamp(), "falso_positivo"),
                ((T + timedelta(hours=3)).timestamp(), "aperto"),
            ]
        },
        exceptions={
            b: [
                trend.ExceptionFact(
                    "server", None, T + timedelta(hours=1), None, date(2026, 12, 3)
                ),
                trend.ExceptionFact("repository", uuid.uuid4(), T, None, date(2027, 1, 1)),
            ]
        },
    )
    chain = trend.current_chain(h.scans)[REPO]
    at = [trend.state_at(h, chain, T + timedelta(hours=n)).open() for n in (0, 2, 4)]
    assert at == [{a, b}, set(), {a}]
    expired = trend.state_at(h, chain, datetime(2026, 12, 4, tzinfo=UTC))
    assert expired.open() == {a, b}  # l'eccezione del server è scaduta; quella del repository
    # è di un'altra scansione


def test_flows_tell_new_from_reentered_and_say_why_a_finding_closed() -> None:
    s1, s2 = scan(0), scan(60)
    old, gone, fp, accepted, fresh = (str(uuid.uuid4()) for _ in range(5))
    h = history(
        s1,
        s2,
        occurrences={
            s1.id: {old: "alto", gone: "alto", fp: "medio", accepted: "basso"},
            s2.id: {old: "alto", fp: "medio", accepted: "basso", fresh: "critico"},
        },
        first_seen={
            **dict.fromkeys([old, gone, fp, accepted], T.timestamp()),
            fresh: (T + timedelta(minutes=60)).timestamp(),
        },
        events={fp: [((T + timedelta(minutes=30)).timestamp(), "falso_positivo")]},
        exceptions={
            accepted: [
                trend.ExceptionFact(
                    "server", None, T + timedelta(minutes=40), None, date(2027, 1, 1)
                )
            ]
        },
    )
    chain = trend.current_chain(h.scans)[REPO]
    before = trend.state_at(h, chain, T + timedelta(minutes=10))
    after = trend.state_at(h, chain, T + timedelta(minutes=70))
    flows = trend._flows(before, after, h)
    assert (flows.new, flows.reentered) == (1, 0)
    assert (flows.closed_resolved, flows.closed_false_positive, flows.closed_accepted) == (1, 1, 1)
    assert len(after.open()) == len(before.open()) + flows.new + flows.reentered - flows.closed

    back = trend.state_at(h, chain, T + timedelta(minutes=20))
    h.events[fp].append(((T + timedelta(minutes=80)).timestamp(), "aperto"))
    again = trend.state_at(h, chain, T + timedelta(minutes=90))
    assert trend._flows(after, again, h).reentered == 1 and fp in back.open()


def test_measure_changes_name_the_tools_and_the_level_configuration() -> None:
    s1 = scan(0, plugins=(("bandit", "ok"), ("semgrep", "ok")), scoring_config_version="1")
    s2 = scan(
        10,
        complete=False,
        plugins=(("bandit", "ok"), ("semgrep", "failed")),
        scoring_config_version="1",
    )
    s3 = scan(20, plugins=(("bandit", "ok"), ("osv-scanner", "ok")), scoring_config_version="2")
    s4 = scan(30, scoring_config_version="2")  # strumenti non registrati: nessun confronto
    chain = trend.current_chain([s1, s2, s3, s4])[REPO]
    name = RepositoryName(id=REPO, name="acme/shop")
    got = trend._measure_changes(chain, T, T + timedelta(minutes=40), name)
    assert [(c.kind, c.tools) for c in got] == [
        (MeasureChangeKind.TOOL_ADDED, ["osv-scanner"]),
        (MeasureChangeKind.TOOL_REMOVED, ["semgrep"]),
        (MeasureChangeKind.TOOL_FAILED, ["semgrep"]),
        (MeasureChangeKind.LEVEL_CONFIG, []),
    ]
    assert (
        trend._measure_changes(chain, T + timedelta(minutes=25), T + timedelta(minutes=40), name)
        == []
    )


def test_stable_is_within_the_configured_share_of_the_start() -> None:
    assert trend._direction(100, 105, 5) is Direction.STABLE
    assert trend._direction(100, 106, 5) is Direction.WORSE
    assert trend._direction(100, 90, 5) is Direction.BETTER
    assert trend._direction(0, 0, 5) is Direction.STABLE
    assert trend._direction(0, 1, 50) is Direction.WORSE
    assert trend._direction(10, 10, 0) is Direction.STABLE
