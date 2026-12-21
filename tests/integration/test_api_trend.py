"""Andamento (ADR-0029, emendamento del 2026-12-20). `CA_TEST_DOCKER=1`.

La prova che l'ADR chiede prima dell'andamento: lo stato di un finding a un istante passato si
ricostruisce da scansioni, eventi ed eccezioni. Dopo ogni passo (scansioni complete, parziali e
fuori ordine, triage, eccezioni create, revocate, scadute, dichiarate dal repository) si fotografa
la lista dei finding aperti; alla fine la ricostruzione a ciascun istante deve dare la stessa lista,
con gli stessi livelli.
"""

# ruff: noqa: F811
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import text, update
from test_api_ingest import (  # noqa: F401  (fixture condivise)
    Env,
    database,
    env,
)
from test_api_overview import APPROVER, OPEN, PAY, SHOP, finding, get, upload

from ca_api import trend
from ca_api.db.engine import tenant_session
from ca_api.db.models import ExceptionRow, FindingEvent, Scan
from ca_core.models.finding import Level


class Clock:
    def __init__(self, offset: timedelta = timedelta(0)) -> None:
        self.offset = offset

    def now(self) -> datetime:
        return datetime.now(UTC) + self.offset


def real_clock(env: Env, offset: timedelta = timedelta(0)) -> None:
    env.client.app.state.clock = Clock(offset)  # type: ignore[attr-defined]


def db_now(env: Env) -> datetime:
    with env.engine.connect() as connection:
        value = connection.execute(text("SELECT clock_timestamp()")).scalar_one()
    assert isinstance(value, datetime)
    return value


def open_list(env: Env) -> dict[str, str]:
    page = get(env, "/v1/findings", status=OPEN, limit=200)
    assert page["next_cursor"] is None
    return {item["id"]: item["level"] or "senza_livello" for item in page["items"]}


def ids(env: Env) -> dict[str, str]:
    """Titolo -> identificativo, per tutti i finding con qualunque stato."""
    statuses = [*OPEN, "accettato", "falso_positivo", "risolto"]
    page = get(env, "/v1/findings", status=statuses, limit=200)
    return {item["title"]: item["id"] for item in page["items"]}


def act(env: Env, title: str, body: dict[str, Any]) -> dict[str, Any]:
    response = env.client.patch(
        f"/v1/findings/{ids(env)[title]}", headers=env.user(*APPROVER), json=body
    )
    assert response.status_code == 200, response.text
    return response.json()


def reconstructed(env: Env, times: list[datetime]) -> list[dict[str, str]]:
    with tenant_session(env.engine, env.schema) as session:
        history = trend.load_history(session, times)
    chains = trend.current_chain(history.scans)
    out = []
    for t in times:
        merged: dict[str, str] = {}
        for chain in chains.values():
            state = trend.state_at(history, chain, t)
            merged.update({str(f): state.level[f] for f in state.open()})
        out.append(merged)
    return out


def shift(env: Env, delta: timedelta) -> None:
    """Sposta indietro la storia del tenant: arrivi, eventi ed eccezioni."""
    with tenant_session(env.engine, env.schema) as session:
        session.execute(update(Scan).values(received_at=Scan.received_at - delta))
        session.execute(update(FindingEvent).values(at=FindingEvent.at - delta))
        session.execute(
            update(ExceptionRow).values(
                created_at=ExceptionRow.created_at - delta,
                revoked_at=ExceptionRow.revoked_at - delta,
            )
        )


def history_of_shop(
    env: Env, today: date, gaps: list[timedelta] | None = None
) -> list[tuple[str, datetime, dict[str, str]]]:
    """La sequenza della prova; dopo ogni passo l'istante e la lista degli aperti. Con `gaps`,
    dopo ogni passo la storia fin lì si sposta indietro del primo intervallo rimasto."""
    from builders import fp_of, plugin  # sul percorso grazie a `test_api_ingest`

    snaps: list[tuple[str, datetime, dict[str, str]]] = []
    pending = list(gaps or [])

    def snap(name: str) -> None:
        snaps.append((name, db_now(env), open_list(env)))
        if pending:
            shift(env, pending.pop(0))

    upload(
        env,
        SHOP,
        [
            finding("a", level=Level.CRITICAL),
            finding("b", level=Level.HIGH),
            finding("c", level=Level.MEDIUM),
            finding("d", level=Level.LOW),
        ],
    )
    upload(env, PAY, [finding("p", level=Level.HIGH), finding("q")])
    upload(
        env,
        PAY,
        [finding("p-pr", level=Level.CRITICAL)],
        scan={"kind": "pr", "pull_request": 3, "base_commit": "c" * 40},
    )
    snap("prime scansioni")
    act(env, "t-a", {"action": "set-status", "status": "in_corso"})
    act(env, "t-b", {"action": "set-status", "status": "falso_positivo", "reason": "prova"})
    expires = (today + timedelta(days=30)).isoformat()
    detail = act(env, "t-c", {"action": "create-exception", "reason": "prova", "expires": expires})
    snap("triage")
    upload(
        env,
        SHOP,
        [finding("a", level=Level.CRITICAL), finding("d", level=Level.HIGH), finding("e")],
        minutes=10,
        status="partial",
        plugins=[plugin(), plugin("semgrep", outcome="failed", failure="uscita 2")],
    )
    snap("parziale: d cambia livello, e nuovo, c non visto ma accettato")
    act(env, "t-c", {"action": "revoke-exception", "exception_id": detail["exceptions"][0]["id"]})
    snap("revoca: c rientra")
    upload(
        env,
        SHOP,
        [finding("a", level=Level.CRITICAL), finding("e"), finding("f", level=Level.HIGH)],
        minutes=20,
        plugins=[plugin(), plugin("osv-scanner")],
        exceptions=[
            {
                "fingerprint": fp_of("f"),
                "reason": "dal repository",
                "expires": expires,
                "approved_by": "qualcuno",
            }
        ],
    )
    snap("completa: b, c, d risolti; f accettato dal repository")
    upload(env, SHOP, [finding("z", level=Level.CRITICAL)], minutes=5)  # più vecchia: non conta
    snap("scansione fuori ordine")
    upload(
        env,
        SHOP,
        [
            finding("a", level=Level.CRITICAL),
            finding("b", level=Level.HIGH),
            finding("e"),
            finding("f", level=Level.HIGH),
        ],
        minutes=30,
    )
    snap("b ricompare; l'eccezione di f era della scansione precedente")
    act(env, "t-a", {"action": "set-status", "status": "aperto"})
    act(env, "t-e", {"action": "set-status", "status": "falso_positivo", "reason": "prova"})
    soon = (today + timedelta(days=10)).isoformat()
    act(env, "t-b", {"action": "create-exception", "reason": "prova", "expires": soon})
    snap("triage finale")
    return snaps


def test_the_state_at_any_past_instant_is_rebuilt_from_scans_events_and_exceptions(
    env: Env,
) -> None:
    real_clock(env)
    today = datetime.now(UTC).date()
    snaps = history_of_shop(env, today)
    expected = [
        {"a", "b", "c", "d", "p", "q"},
        {"a", "d", "p", "q"},
        {"a", "d", "e", "p", "q"},
        {"a", "c", "d", "e", "p", "q"},
        {"a", "e", "p", "q"},
        {"a", "e", "p", "q"},
        {"a", "b", "e", "f", "p", "q"},
        {"a", "f", "p", "q"},
    ]
    titles = {v: k for k, v in ids(env).items()}
    assert [{titles[i][2:] for i in s} for _, _, s in snaps] == expected
    rebuilt = reconstructed(env, [t for _, t, _ in snaps])
    for (name, _, listed), got in zip(snaps, rebuilt, strict=True):
        assert got == listed, name

    # più avanti l'eccezione di b scade: la lista di quel giorno e la ricostruzione coincidono
    later = timedelta(days=20)
    real_clock(env, later)
    then = db_now(env) + later
    assert {titles[i][2:] for i in open_list(env)} == {"a", "b", "f", "p", "q"}
    assert reconstructed(env, [then])[0] == open_list(env)


def test_the_trend_adds_up_and_ends_at_the_current_overview(env: Env) -> None:
    real_clock(env)
    today = datetime.now(UTC).date()
    # un passo a settimana, il primo prima dell'inizio del periodo
    history_of_shop(env, today, [timedelta(days=100)] + [timedelta(days=7)] * 6)
    data = get(env, "/v1/trend", weeks=12)
    points = data["points"]
    assert len(points) == 13 and data["weeks"] == 12
    assert sum(1 for p in points[1:] if p["flows"] != points[1]["flows"]) > 1  # si muove
    assert [r["repository"]["name"] for r in data["repositories"]] == ["acme/pay", "acme/shop"]
    assert data["excluded"] == []
    for before, after in zip(points, points[1:], strict=False):
        flows = after["flows"]
        assert after["open"]["total"] == (
            before["open"]["total"] + flows["new"] + flows["reentered"] - flows["closed"]
        )
        assert flows["closed"] == (
            flows["closed_resolved"] + flows["closed_accepted"] + flows["closed_false_positive"]
        )
    assert points[0]["flows"] is None

    overview = get(env, "/v1/overview")
    assert points[-1]["open"]["by_level"] == overview["totals"]["by_level"]
    assert points[-1]["open"]["total"] == overview["totals"]["total"]
    assert sum(a["counts"]["total"] for a in data["age"]) == points[-1]["open"]["total"]
    total = data["changes"][0]
    assert total["level"] == "totale" and total["end"] == overview["totals"]["total"]

    kinds = {(c["kind"], tuple(c["tools"])) for p in points for c in p["measure_changes"]}
    assert ("strumento_fallito", ("semgrep",)) in kinds
    assert ("strumento_aggiunto", ("osv-scanner",)) in kinds


def test_a_repository_without_a_scan_at_the_start_is_left_out_and_named(env: Env) -> None:
    real_clock(env)
    upload(env, SHOP, [finding("a", level=Level.CRITICAL)])
    shift(env, timedelta(days=40))
    upload(env, PAY, [finding("p", level=Level.HIGH)])
    data = get(env, "/v1/trend", weeks=4)
    assert [r["repository"]["name"] for r in data["repositories"]] == ["acme/shop"]
    assert [r["name"] for r in data["excluded"]] == ["acme/pay"]
    assert len(data["points"]) == 5
    assert data["points"][-1]["open"]["total"] == 1  # pay non entra nel confronto

    longer = get(env, "/v1/trend", weeks=12)  # 40 giorni fa è dentro le 12 settimane
    assert longer["points"] == [] and len(longer["excluded"]) == 2


def test_without_any_repository_to_compare_there_are_no_points(env: Env) -> None:
    real_clock(env)
    upload(env, SHOP, [finding("a", level=Level.CRITICAL)])
    data = get(env, "/v1/trend")
    assert data["weeks"] == 12
    assert data["points"] == [] and data["changes"] == [] and data["age"] == []
    assert [r["name"] for r in data["excluded"]] == ["acme/shop"]
    bad = env.client.get("/v1/trend", headers=env.user("readers"), params={"weeks": 6})
    assert bad.status_code == 422
