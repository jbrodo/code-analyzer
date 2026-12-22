"""Dati di prova per il server di sviluppo (I-05, U-05): tre repository finti con dodici settimane
di storia.

Serve a guardare la UI con qualcosa dentro: livelli e categorie diversi, una dipendenza con la sua
catena, una licenza, un segreto, punteggi A e B con il ripiego della B, passi di correzione, una
eccezione del repository valida, un titolo con markup ostile (deve apparire come
testo), finding risolti, nuovi e rientrati tra una scansione e l'altra, una scansione di PR con la
sua baseline e, per ultima, una scansione parziale (un plugin fallito).

L'andamento: `acme/shop` migliora, `acme/payments` peggiora, `acme/web` ha la prima scansione
cinque settimane fa (entra nel confronto a 4 settimane, non in quello a 12).

Parla con l'IdP finto del compose (`/github/token`) e con l'API; mai fuori dal loopback. Il server
registra l'arrivo di ogni scansione con il proprio orologio: alla fine lo script porta gli arrivi
all'inizio di ciascuna scansione, nel database del compose (serve `CA_DEV_DB_PASSWORD`, la stessa
dell'avvio). Con `--no-history` non tocca il database e la storia resta schiacciata su oggi.

    docker compose -f deploy/compose/server-dev.yaml up -d --wait
    CA_UPLOAD_ALLOW_LOOPBACK_HTTP=1 uv run python deploy/compose/seed_dev.py
"""

import argparse
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from ca_core.fingerprint import compute_fingerprint
from ca_core.models.finding import (
    BaselineState,
    Category,
    Finding,
    ImpactFactors,
    Level,
    Location,
    Remediation,
    RemediationSource,
    VariantScore,
)
from ca_core.models.scan_report import ScanReport

DIGEST = "sha256:" + "d" * 64
DURATION = timedelta(seconds=83)
REPOSITORIES = {"acme/shop": "9001", "acme/payments": "9002", "acme/web": "9003"}
HOSTILE = '<img src=x onerror="alert(1)"> **non grassetto** [link](http://evil.example)'


def fingerprint(key: str) -> str:
    return compute_fingerprint("code", key, "seed", key, "")


def scores(
    g: float, p: float, e: float, c: float, *, b_fallback: bool = False
) -> list[VariantScore]:
    evidence = {
        "g": {"rule": "severity", "source": "cvss"},
        "p": {"rule": "epss", "epss": 0.12},
        "e": {"rule": "reach", "reach": "raggiungibile"},
        "c": {"rule": "tier", "tier": 2, "source": "service-context"},
    }
    value = round(100 * g * p * e * c, 2)
    level = (
        Level.CRITICAL
        if value >= 70
        else Level.HIGH
        if value >= 40
        else Level.MEDIUM
        if value >= 15
        else Level.LOW
    )
    out = []
    for variant in ("A", "B"):
        b_only = variant == "B" and b_fallback
        extra = {"fallbacks": ["variante-b-non-configurata"]} if b_only else {}
        out.append(
            VariantScore(
                variant=variant,  # type: ignore[arg-type]
                score=value,
                level=level,
                impact=ImpactFactors(
                    g=g, p=p, e=e, c=c, variant=variant, evidence={**evidence, **extra}
                ),
            )
        )
    return out


def build(now: datetime, repository: str = "shop") -> dict[str, Finding]:
    """I finding di un repository. Le chiavi di `shop` danno le impronte di sempre; gli altri
    repository le prefissano con il proprio nome."""
    prefix = "" if repository == "shop" else f"{repository}:"

    def f(
        key: str,
        level: Level,
        category: Category,
        tool: str,
        path: str | None,
        title: str,
        rule: str,
        **extra: Any,
    ) -> Finding:
        fp = fingerprint(prefix + key)
        location = extra.pop(
            "location", Location(repository=repository, path=path, start_line=12 if path else None)
        )
        return Finding(
            id=fp,
            fingerprint=fp,
            category=category,
            rule_id=rule,
            tool=tool,
            tools=[tool],
            title=title,
            message=title,
            location=location,
            evidence={tool: {}},
            level=level,
            first_seen=now,
            last_seen=now,
            **extra,
        )

    fix = Remediation(
        text=(
            "Usa una query parametrizzata invece di formattare la stringa.\n"
            "Verifica che nessun altro punto costruisca SQL a mano."
        ),
        source=RemediationSource.TOOL,
        references=["https://owasp.org/www-community/attacks/SQL_Injection"],
    )
    return {
        "sql": f(
            "sql",
            Level.CRITICAL,
            Category.SAST,
            "semgrep",
            "app/db/queries.py",
            "Costruzione di una query SQL con una stringa formattata",
            "python.lang.security.audit.formatted-sql-query",
            remediation=fix,
            variant_scores=scores(1.0, 0.8, 1.0, 1.0),
        ),
        "jwt": f(
            "jwt",
            Level.CRITICAL,
            Category.SECRET,
            "gitleaks",
            "config/settings.py",
            "Chiave privata JWT nel codice",
            "generic-api-key",
        ),
        "pillow": f(
            "pillow",
            Level.HIGH,
            Category.DEPENDENCY,
            "osv-scanner",
            "requirements.txt",
            "pillow 9.5.0: lettura fuori dai limiti in ImageFont (CVE-2023-4863)",
            "CVE-2023-4863",
            cve=["CVE-2023-4863"],
            cwe=["CWE-787"],
            remediation=Remediation(
                text="Aggiorna pillow alla versione 10.0.1 o successiva.",
                source=RemediationSource.DERIVED,
            ),
            variant_scores=scores(0.75, 0.4, 0.6, 1.0),
            location=Location(
                repository=repository,
                path="requirements.txt",
                start_line=3,
                purl="pkg:pypi/pillow@9.5.0",
                dependency_path=["shop", "imaging-utils 2.1", "pillow 9.5.0"],
            ),
        ),
        "xss": f(
            "xss",
            Level.HIGH,
            Category.SAST,
            "semgrep",
            "app/web/views/profile.py",
            "Output non neutralizzato nel template del profilo",
            "python.django.security.xss",
        ),
        "yaml": f(
            "yaml",
            Level.MEDIUM,
            Category.SAST,
            "bandit",
            "app/importer/loader.py",
            "Uso di yaml.load senza Loader sicuro",
            "B506",
        ),
        "cc": f(
            "cc",
            Level.MEDIUM,
            Category.QUALITY,
            "ruff",
            "app/orders/pricing.py",
            "Funzione con complessità ciclomatica 31",
            "C901",
            variant_scores=scores(0.5, 1.0, 0.6, 0.75, b_fallback=True),
        ),
        "cycle": f(
            "cycle",
            Level.MEDIUM,
            Category.ARCHITECTURE,
            "ca-graph",
            "app/orders",
            "Ciclo di dipendenza tra orders e billing",
            "arch-cycle",
        ),
        "lic": f(
            "lic",
            Level.LOW,
            Category.LICENSE,
            "scancode",
            "vendor/lib/LICENSE",
            "Licenza non dichiarata nel pacchetto vendorizzato",
            "license-undeclared",
            license_spdx="LicenseRef-seed-unknown",
        ),
        "dates": f(
            "dates",
            Level.LOW,
            Category.QUALITY,
            "ruff",
            "app/utils/dates.py",
            "Variabile non usata",
            "F841",
        ),
        "assert": f(
            "assert",
            Level.LOW,
            Category.SAST,
            "bandit",
            "tests/helpers.py",
            "Uso di assert fuori dai test",
            "B101",
        ),
        "iac": f(
            "iac",
            Level.HIGH,
            Category.IAC,
            "checkov",
            "deploy/Dockerfile",
            "Il contenitore gira come root",
            "CKV_DOCKER_3",
        ),
        "hostile": f(
            "hostile",
            Level.MEDIUM,
            Category.SAST,
            "bandit",
            "app/render.py",
            HOSTILE,
            "seed.hostile-markup",
        ),
        "late1": f(
            "late1",
            Level.HIGH,
            Category.SAST,
            "semgrep",
            "app/api/upload.py",
            "Percorso di file costruito da input non fidato",
            "python.lang.security.path-traversal",
        ),
        "late2": f(
            "late2",
            Level.MEDIUM,
            Category.DEPENDENCY,
            "osv-scanner",
            "package-lock.json",
            "lodash 4.17.20: prototype pollution",
            "CVE-2021-23337",
            location=Location(
                repository=repository, path="package-lock.json", purl="pkg:npm/lodash@4.17.20"
            ),
        ),
        # Solo nella storia: risolti prima delle ultime scansioni.
        "aws": f(
            "aws",
            Level.CRITICAL,
            Category.SECRET,
            "gitleaks",
            "scripts/deploy.sh",
            "Chiave di accesso AWS nel codice",
            "aws-access-token",
        ),
        "pickle": f(
            "pickle",
            Level.HIGH,
            Category.SAST,
            "bandit",
            "app/cache.py",
            "Deserializzazione con pickle di dati esterni",
            "B301",
        ),
        "debug": f(
            "debug",
            Level.HIGH,
            Category.SAST,
            "semgrep",
            "app/main.py",
            "Applicazione avviata in modalità debug",
            "python.flask.security.audit.debug-enabled",
        ),
        "md5": f(
            "md5",
            Level.MEDIUM,
            Category.SAST,
            "bandit",
            "app/auth/tokens.py",
            "Hash MD5 usato per un token",
            "B324",
        ),
        "requests": f(
            "requests",
            Level.MEDIUM,
            Category.DEPENDENCY,
            "osv-scanner",
            "requirements.txt",
            "requests 2.25.0: intestazione Proxy-Authorization inoltrata ai redirect",
            "CVE-2023-32681",
            cve=["CVE-2023-32681"],
        ),
    }


def report(
    findings: list[Finding],
    *,
    started: datetime,
    commit: str,
    status: str = "complete",
    failed: tuple[str, ...] = (),
    pr: int | None = None,
    base: str | None = None,
    exceptions: list[dict[str, str]] | None = None,
    baseline: dict[str, Any] | None = None,
    repository: str = "shop",
) -> bytes:
    names = ["bandit", "ruff", "semgrep", "gitleaks", "osv-scanner", "checkov", "ca-graph"]
    plugins = [
        {
            "name": n,
            "version": "1.0.0",
            "digest": DIGEST,
            "signature": "verified",
            "isolation": "gvisor",
            "duration_seconds": 4.5,
            "outcome": "failed" if n in failed else "ok",
            **({"failure": "tempo scaduto"} if n in failed else {}),
        }
        for n in names
    ]
    data: dict[str, Any] = {
        "version": 1,
        "status": status,
        "started_at": started,
        "duration_seconds": DURATION.total_seconds(),
        "repository": {"name": repository, "commit": commit, "history": "full"},
        "gate": {
            "mode": "new-findings-only" if pr else "all",
            "effective_mode": "new-findings-only" if pr else "all",
        },
        "plugins": plugins,
        "findings": findings,
        "warnings": [{"code": "feeds-stale", "message": "I feed EPSS e KEV hanno più di un giorno"}]
        if status == "partial"
        else [],
        "exceptions": exceptions or [],
    }
    if pr:
        data["scan"] = {"kind": "pr", "base_commit": base, "pull_request": pr}
        data["baseline"] = baseline
    return ScanReport.model_validate(data).model_dump_json().encode()


def multipart(report_bytes: bytes) -> tuple[bytes, str]:
    boundary = "seed-" + secrets.token_hex(12)
    body = (
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="report"; '
            'filename="report.json"\r\n'
            f"Content-Type: application/json\r\n\r\n"
        ).encode()
        + report_bytes
        + f"\r\n--{boundary}--\r\n".encode()
    )
    return body, f"multipart/form-data; boundary={boundary}"


def loopback(url: str) -> str:
    if urlsplit(url).hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("solo loopback: questo script carica dati di prova nel server di sviluppo")
    return url.rstrip("/")


@dataclass(frozen=True)
class Upload:
    repository: str  # nome completo, per esempio acme/shop
    ref: str
    started: datetime
    data: bytes


def plan(now: datetime) -> list[Upload]:
    """Le scansioni da caricare, in ordine di inizio."""
    sha = lambda n: format(n, "x").rjust(40, "0")  # noqa: E731
    out: list[Upload] = []

    def main_scan(repository: str, ago: timedelta, keys: list[str], **extra: Any) -> None:
        name = repository.split("/")[1]
        pool = build(now, name)
        out.append(
            Upload(
                repository,
                "refs/heads/main",
                now - ago,
                report(
                    [pool[k] for k in keys],
                    started=now - ago,
                    commit=sha(len(out) + 1),
                    repository=name,
                    **extra,
                ),
            )
        )

    shop = build(now)
    first = ["sql", "jwt", "pillow", "xss", "yaml", "cc", "cycle", "lic", "dates", "assert"]
    first += ["iac", "hostile"]
    second = ["sql", "jwt", "pillow", "xss", "cc", "cycle", "lic", "iac", "hostile", "late1"]
    second += ["late2"]
    repo_exceptions = [
        {
            "fingerprint": shop["lic"].fingerprint,
            "reason": "Licenza verificata a mano",
            "expires": "2999-01-01",
            "approved_by": "Chiunque",
        },
        {
            "fingerprint": shop["iac"].fingerprint,
            "reason": "Eccezione scaduta",
            "expires": "2020-01-01",
            "approved_by": "Chiunque",
        },
    ]
    week = timedelta(weeks=1)
    # acme/shop migliora: chiude il segreto AWS, poi il resto; `dates` sparisce e rientra.
    older = ["aws", "pickle", "debug", "md5", "requests"]
    history = [
        (12 * week, [*first, *older]),
        (10 * week, [*first, *older[1:]]),
        (8 * week, [*first, "pickle", "debug", "requests"]),
        (6 * week, [k for k in first if k != "dates"] + ["debug", "requests"]),
        (4 * week, first),
    ]
    for ago, keys in history:
        main_scan("acme/shop", ago, keys, exceptions=repo_exceptions)
    main_scan("acme/shop", timedelta(days=9), first, exceptions=repo_exceptions)
    main_scan("acme/shop", timedelta(days=2), second, exceptions=repo_exceptions)
    out.append(
        Upload(
            "acme/shop",
            "refs/pull/7/merge",
            now - timedelta(days=1),
            report(
                [
                    *(
                        shop[k].model_copy(update={"baseline_state": BaselineState.EXISTING})
                        for k in second
                    ),
                    shop["yaml"].model_copy(update={"baseline_state": BaselineState.NEW}),
                ],
                started=now - timedelta(days=1),
                commit=sha(len(out) + 1),
                pr=7,
                base=sha(len(out)),
                baseline={
                    "status": "valid",
                    "commit": sha(len(out)),
                    "source": "ci-artifact",
                    "new": 1,
                    "existing": len(second),
                    "resolved": [],
                    "not_evaluated": 0,
                },
            ),
        )
    )
    main_scan(
        "acme/shop",
        timedelta(hours=1),
        ["sql", "jwt", "pillow", "cc", "cycle", "late2", "hostile"],
        status="partial",
        failed=("semgrep",),
        exceptions=repo_exceptions,
    )
    # acme/payments peggiora: nuove vulnerabilità si aggiungono.
    for ago, keys in [
        (12 * week, ["sql", "cc", "dates"]),
        (8 * week, ["sql", "cc", "dates", "pillow"]),
        (4 * week, ["sql", "cc", "dates", "pillow", "late1"]),
        (2 * week, ["sql", "cc", "pillow", "late1", "xss", "requests"]),
        (timedelta(days=3), ["sql", "cc", "pillow", "late1", "xss", "requests"]),
    ]:
        main_scan("acme/payments", ago, keys)
    # acme/web: prima scansione cinque settimane fa, quasi stabile.
    for ago, keys in [
        (5 * week, ["cc", "cycle", "dates", "assert", "late2"]),
        (3 * week, ["cc", "cycle", "dates", "late2"]),
        (week, ["cc", "dates", "late2", "debug"]),
    ]:
        main_scan("acme/web", ago, keys)
    return sorted(out, key=lambda u: u.started)


def upload(server: str, idp: str, owner_id: str, item: Upload) -> str:
    query = urllib.parse.urlencode(
        {
            "repository": item.repository,
            "repository_id": REPOSITORIES[item.repository],
            "owner_id": owner_id,
            "ref": item.ref,
        }
    )
    request = urllib.request.Request(f"{idp}/github/token?{query}", data=b"", method="POST")
    token = json.load(urllib.request.urlopen(request, timeout=10))["token"]  # noqa: S310
    body, content_type = multipart(item.data)
    request = urllib.request.Request(
        f"{server}/v1/scans",
        data=body,
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": content_type},
    )
    return json.load(urllib.request.urlopen(request, timeout=30))["id"]  # noqa: S310


def backdate(url: str, tenant: str) -> int:
    """Porta l'arrivo di ogni scansione al suo inizio, e la nascita delle eccezioni del repository
    all'arrivo della loro scansione: così l'andamento vede la storia. Restituisce le scansioni."""
    from sqlalchemy import select, update

    from ca_api.db.engine import make_engine, tenant_session
    from ca_api.db.models import ExceptionRow, Scan, Tenant

    engine = make_engine(url, pool_size=1)
    try:
        with engine.connect() as connection:
            schema = connection.execute(
                select(Tenant.schema).where(Tenant.name == tenant)
            ).scalar_one()
        with tenant_session(engine, schema) as session:
            moved = session.execute(update(Scan).values(received_at=Scan.started_at + DURATION))
            arrival = select(Scan.received_at).where(Scan.id == ExceptionRow.scan_id)
            session.execute(
                update(ExceptionRow)
                .where(ExceptionRow.scan_id.is_not(None))
                .values(created_at=arrival.scalar_subquery())
            )
            return moved.rowcount
    finally:
        engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--server", default="http://127.0.0.1:8000")
    parser.add_argument("--idp", default="http://127.0.0.1:9000")
    parser.add_argument("--owner-id", default="4242")
    parser.add_argument("--db-port", default=os.environ.get("CA_DB_PORT", "55432"))
    parser.add_argument("--tenant", default="dev")
    parser.add_argument("--no-history", action="store_true", help="non toccare il database")
    args = parser.parse_args()
    server, idp = loopback(args.server), loopback(args.idp)
    password = os.environ.get("CA_DEV_DB_PASSWORD", "")
    if not args.no_history and not password:
        sys.exit("manca CA_DEV_DB_PASSWORD (la stessa dell'avvio del compose), o usa --no-history")
    now = datetime.now(UTC).replace(microsecond=0)
    for item in plan(now):
        try:
            scan = upload(server, idp, args.owner_id, item)
        except urllib.error.HTTPError as error:
            print(
                f"{item.repository} {item.ref}: {error.code} {error.read().decode()[:200]}",
                file=sys.stderr,
            )
            return 1
        print(f"{item.repository} {item.ref} {item.started:%Y-%m-%d}: {scan}")
    if not args.no_history:
        quoted = urllib.parse.quote(password, safe="")
        url = f"postgresql+pg8000://ca:{quoted}@127.0.0.1:{args.db_port}/code_analyzer"
        print(f"storia: {backdate(url, args.tenant)} scansioni portate alla loro data")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
