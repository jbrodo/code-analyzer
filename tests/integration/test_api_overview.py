"""Panoramica e lista su tutti i repository (ADR-0029, emendamento del 2026-12-20).

`CA_TEST_DOCKER=1`. La regola che conta: ogni conteggio di `GET /v1/overview` è il `total` della
lista con i filtri corrispondenti, anche con eccezioni, stati di triage e scansioni parziali.
"""

# ruff: noqa: F811
import uuid
from datetime import timedelta
from typing import Any

from test_api_ingest import (  # noqa: F401  (fixture condivise)
    SHA,
    T0,
    Env,
    builders_finding,
    database,
    env,
    report,
)

from ca_api.app import create_app
from ca_api.config import Settings
from ca_core.models.finding import Category, Level

READER = ("readers",)
APPROVER = ("approvers",)
LEVELS = ["critico", "alto", "medio", "basso"]
OPEN = ["aperto", "in_corso"]

SHOP = {"repo_id": "9001", "name": "acme/shop"}
PAY = {"repo_id": "9002", "name": "acme/pay"}
DOCS = {"repo_id": "9003", "name": "acme/docs"}


def finding(name: str, **kv: Any):
    return builders_finding(name, **kv)


def upload(env: Env, who: dict[str, str], findings, minutes: int = 0, **kv: Any) -> str:
    data = report(
        findings,
        started_at=T0 + timedelta(minutes=minutes),
        repository={"name": who["name"].split("/")[1], "commit": SHA, "history": "full"},
        **kv,
    )
    ref = kv.pop("ref", None) or (
        "refs/pull/3/merge" if kv.get("scan", {}).get("kind") == "pr" else "refs/heads/main"
    )
    response = env.post(data.model_dump_json().encode(), headers=env.token(**who, ref=ref))
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def get(env: Env, url: str, *groups: str, **params: Any) -> Any:
    response = env.client.get(url, headers=env.user(*(groups or READER)), params=params)
    assert response.status_code == 200, response.text
    return response.json()


def total(env: Env, **params: Any) -> tuple[int, int]:
    page = get(env, "/v1/findings", status=OPEN, limit=1, **params)
    return page["total"], page["total_new"]


def counts_match_the_list(env: Env, data: dict[str, Any]) -> int:
    checked = 0

    def check(counts: dict[str, Any], **params: Any) -> None:
        nonlocal checked
        assert (counts["total"], counts["total_new"]) == total(env, **params), params
        for name in LEVELS:
            assert counts["by_level"][name] == total(env, level=name, **params)[0], (name, params)
        assert sum(counts["by_level"].values()) == counts["total"]
        checked += 1

    check(data["totals"])
    for item in data["repositories"]:
        if item["counts"] is not None:
            check(item["counts"], repository=item["repository"]["id"])
    for item in data["categories"]:
        check(item["counts"], category=item["category"])
    return checked


def seed(env: Env) -> None:
    upload(
        env,
        SHOP,
        [
            finding("s-crit", level=Level.CRITICAL, category=Category.SECRET),
            finding("s-high", level=Level.HIGH, category=Category.DEPENDENCY, path="req.txt"),
            finding("s-med", level=Level.MEDIUM, category=Category.QUALITY, path="lib/a.py"),
            finding("s-gone", level=Level.LOW),
            finding("s-none"),
        ],
    )
    upload(
        env,
        PAY,
        [
            finding("p-crit", level=Level.CRITICAL),
            finding("p-crit2", level=Level.CRITICAL, path="api/hook.py"),
            finding("p-low", level=Level.LOW, category=Category.IAC),
        ],
    )
    upload(
        env,
        DOCS,
        [finding("d-pr", level=Level.HIGH)],
        scan={"kind": "pr", "pull_request": 3, "base_commit": "c" * 40},
    )


def test_every_count_of_the_overview_is_the_total_of_the_matching_list(env: Env) -> None:
    seed(env)
    # un secondo giro su shop: un nuovo, una parziale che non vede `s-gone` ma non lo risolve
    upload(
        env,
        SHOP,
        [
            finding("s-crit", level=Level.CRITICAL, category=Category.SECRET),
            finding("s-high", level=Level.HIGH, category=Category.DEPENDENCY, path="req.txt"),
            finding("s-med", level=Level.MEDIUM, category=Category.QUALITY, path="lib/a.py"),
            finding("s-none"),
            finding("s-new", level=Level.HIGH, category=Category.SAST),
        ],
        minutes=10,
        status="partial",
    )
    data = get(env, "/v1/overview")
    assert counts_match_the_list(env, data) == 1 + 2 + len(Category)
    assert data["totals"]["total"] == 9 and data["totals"]["total_new"] == 4
    assert data["totals"]["by_level"] == {
        "critico": 3,
        "alto": 2,
        "medio": 1,
        "basso": 2,
        "senza_livello": 1,
    }


def test_repositories_come_by_urgency_and_one_without_a_current_scan_has_no_counts(
    env: Env,
) -> None:
    seed(env)
    data = get(env, "/v1/overview")
    names = [item["repository"]["name"] for item in data["repositories"]]
    assert names == [
        "acme/pay",
        "acme/shop",
        "acme/docs",
    ]  # 2 critici, poi 1, poi nessuna scansione
    assert data["repositories"][2]["counts"] is None
    assert data["repositories"][2]["repository"]["current_scan"] is None
    assert data["repositories_truncated"] is False
    assert [c["category"] for c in data["categories"]] == [c.value for c in Category]
    health = next(c for c in data["categories"] if c["category"] == "health")
    assert health["counts"]["total"] == 0


def test_accepted_false_positives_and_resolved_are_not_counted_in_progress_is(env: Env) -> None:
    seed(env)
    items = {i["title"]: i["id"] for i in get(env, "/v1/findings", limit=50)["items"]}

    def act(title: str, body: dict[str, Any]) -> None:
        response = env.client.patch(
            f"/v1/findings/{items[title]}", headers=env.user(*APPROVER), json=body
        )
        assert response.status_code == 200, response.text

    act("t-s-crit", {"action": "set-status", "status": "in_corso"})
    act("t-p-crit", {"action": "set-status", "status": "falso_positivo", "reason": "fixture"})
    act("t-p-crit2", {"action": "create-exception", "reason": "fixture", "expires": "2027-06-30"})
    data = get(env, "/v1/overview")
    counts_match_the_list(env, data)
    assert data["totals"]["by_level"]["critico"] == 1  # solo quello in corso
    pay = next(i for i in data["repositories"] if i["repository"]["name"] == "acme/pay")
    assert pay["counts"]["total"] == 1
    assert [i["repository"]["name"] for i in data["repositories"]][0] == "acme/shop"


def test_a_complete_scan_resolves_and_the_counts_follow(env: Env) -> None:
    seed(env)
    upload(env, SHOP, [finding("s-crit", level=Level.CRITICAL, category=Category.SECRET)], 10)
    data = get(env, "/v1/overview")
    counts_match_the_list(env, data)
    shop = next(i for i in data["repositories"] if i["repository"]["name"] == "acme/shop")
    assert shop["counts"]["total"] == 1


def test_the_list_of_all_repositories_filters_by_repository_rule_and_path(env: Env) -> None:
    seed(env)
    everything = get(env, "/v1/findings", limit=50)
    assert everything["total"] == 8  # la PR di docs non conta: nessuna scansione corrente
    first = everything["items"][0]
    assert first["level"] == "critico" and first["repository_name"] in {"acme/shop", "acme/pay"}
    pay = next(i for i in everything["items"] if i["repository_name"] == "acme/pay")[
        "repository_id"
    ]
    only = get(env, "/v1/findings", repository=pay)
    assert only["total"] == 3 and {i["repository_name"] for i in only["items"]} == {"acme/pay"}
    assert get(env, "/v1/findings", rule="r-p-low")["total"] == 1
    assert get(env, "/v1/findings", path="api/hook.py")["total"] == 1
    assert get(env, "/v1/findings", path="api/hook")["total"] == 0  # confronto esatto
    assert get(env, f"/v1/repositories/{pay}/findings", rule=["r-p-low", "r-p-crit"])["total"] == 2
    unknown = env.client.get(
        "/v1/findings", headers=env.user(*READER), params={"repository": str(uuid.uuid4())}
    )
    assert unknown.status_code == 404


def test_the_list_of_all_repositories_pages_without_repeats(env: Env) -> None:
    seed(env)
    seen, cursor = [], None
    while True:
        page = get(env, "/v1/findings", limit=3, **({"cursor": cursor} if cursor else {}))
        seen += [i["id"] for i in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(seen) == len(set(seen)) == 8
    other = env.client.get(
        "/v1/findings",
        headers=env.user(*READER),
        params={"cursor": get(env, "/v1/findings", limit=3)["next_cursor"], "level": "alto"},
    )
    assert other.status_code == 422  # il cursore vale per la stessa combinazione di filtri


def test_the_list_of_the_repositories_is_capped_by_configuration(env: Env) -> None:
    seed(env)
    env.client.app.state.settings = Settings(overview_max_repositories=1)  # type: ignore[attr-defined]
    data = get(env, "/v1/overview")
    assert [i["repository"]["name"] for i in data["repositories"]] == ["acme/pay"]
    assert data["repositories_truncated"] is True and data["totals"]["total"] == 8


def test_another_tenant_sees_none_of_these_counts(env: Env, database) -> None:
    from apiauth import GITHUB_IDP, USER_IDP
    from idp import build, pipeline_issuer, user_issuer
    from starlette.testclient import TestClient

    from ca_api.db import stores

    seed(env)
    other = stores.create_tenant(database, f"other-{uuid.uuid4().hex[:6]}")
    _, fetcher, _, verifier = build(
        user_issuer().model_copy(update={"tenant": other.name}), pipeline_issuer()
    )
    fetcher.publish(USER_IDP.jwks_url, USER_IDP.jwk())
    fetcher.publish(GITHUB_IDP.jwks_url, GITHUB_IDP.jwk())
    client = TestClient(
        create_app(env.settings, verifier=verifier, engine=database, store=env.store)
    )
    headers = {"Authorization": "Bearer " + USER_IDP.sign(groups=["readers"])}
    data = client.get("/v1/overview", headers=headers).json()
    assert data["totals"]["total"] == 0 and data["repositories"] == []
    assert client.get("/v1/findings", headers=headers).json()["total"] == 0


def repo_id(env: Env, name: str) -> str:
    rows = get(env, "/v1/overview")["repositories"]
    return next(i["repository"]["id"] for i in rows if i["repository"]["name"] == name)


def same_rule(item: Any, rule: str) -> Any:
    return item.model_copy(update={"rule_id": rule})


def test_every_count_of_a_repository_summary_is_the_total_of_its_list(env: Env) -> None:
    upload(
        env,
        SHOP,
        [
            same_rule(finding("a", level=Level.CRITICAL, path="app/db.py"), "sql"),
            same_rule(finding("b", level=Level.HIGH, path="app/db.py"), "sql"),
            same_rule(finding("c", level=Level.MEDIUM, path="app/web.py"), "sql"),
            finding("d", level=Level.LOW, path="app/web.py"),
            finding("e", level=Level.HIGH, category=Category.DEPENDENCY, path=None),
            finding("f", category=Category.QUALITY, path="lib/x.py"),
        ],
    )
    shop = repo_id(env, "acme/shop")
    data = get(env, f"/v1/repositories/{shop}/overview")
    assert data["repository"]["name"] == "acme/shop" and data["counts"]["total"] == 6

    def listed(**params: Any) -> tuple[int, int]:
        page = get(env, f"/v1/repositories/{shop}/findings", status=OPEN, limit=1, **params)
        return page["total"], page["total_new"]

    def check(counts: dict[str, Any], **params: Any) -> None:
        assert (counts["total"], counts["total_new"]) == listed(**params), params
        for name in LEVELS:
            assert counts["by_level"][name] == listed(level=name, **params)[0], (name, params)

    check(data["counts"])
    for item in data["categories"]:
        check(item["counts"], category=item["category"])
    for item in data["paths"]:
        check(item["counts"], path=item["path"])
    for item in data["rules"]:
        check(item["counts"], rule=item["rule_id"])
    # i primi per numero, a pari numero in ordine; il finding senza percorso non c'è
    assert [p["path"] for p in data["paths"]] == ["app/db.py", "app/web.py", "lib/x.py"]
    assert [r["rule_id"] for r in data["rules"]][0] == "sql"
    assert data["rules"][0]["counts"]["total"] == 3
    assert data["paths_truncated"] is False and data["rules_truncated"] is False


def test_a_repository_summary_is_capped_by_configuration(env: Env) -> None:
    seed(env)
    env.client.app.state.settings = Settings(overview_max_items=1)  # type: ignore[attr-defined]
    data = get(env, f"/v1/repositories/{repo_id(env, 'acme/shop')}/overview")
    assert len(data["paths"]) == 1 and data["paths_truncated"] is True
    assert len(data["rules"]) == 1 and data["rules_truncated"] is True
    assert data["counts"]["total"] == 5  # i conteggi restano completi


def test_a_repository_without_a_current_scan_has_no_counts(env: Env) -> None:
    seed(env)
    docs = next(
        i["repository"]["id"]
        for i in get(env, "/v1/overview")["repositories"]
        if i["repository"]["name"] == "acme/docs"
    )
    data = get(env, f"/v1/repositories/{docs}/overview")
    assert data["counts"] is None and data["categories"] == data["paths"] == data["rules"] == []
    unknown = env.client.get(f"/v1/repositories/{uuid.uuid4()}/overview", headers=env.user(*READER))
    assert unknown.status_code == 404
