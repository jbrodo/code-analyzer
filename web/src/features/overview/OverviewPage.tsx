import { Suspense, lazy, useEffect } from "react";
import { Link } from "react-router";

import type { Schemas } from "@/api/client";
import { useClient } from "@/auth/session";
import { LevelBadge } from "@/components/LevelBadge";
import { DEFAULT_STATUS, parseFilters, toParams } from "@/features/findings/filters";
import type { Filters } from "@/features/findings/filters";
import { CATEGORY_LABEL, LEVELS, LEVEL_LABEL, dateTime, location, middleTruncate } from "@/lib/format";
import type { Level } from "@/lib/format";
import { useResource } from "@/lib/useResource";
import { ErrorBlock, plural } from "./shared";

export { ErrorBlock, plural };

/* L'andamento ha i suoi grafici e la sua chiamata: si carica a parte, dopo il resto della pagina. */
const TrendSection = lazy(() => import("./TrendSection").then((m) => ({ default: m.TrendSection })));

type Counts = Schemas["Counts"];
type Overview = Schemas["Overview"];

const TOP = 5;
const PLURAL: Record<Level, [string, string]> = {
  critico: ["critico", "critici"],
  alto: ["alto", "alti"],
  medio: ["medio", "medi"],
  basso: ["basso", "bassi"],
};

/** L'indirizzo della lista di tutti i repository con questi filtri: ha tante righe quante dice il numero. */
export function listHref(patch: Partial<Filters>, base = "/finding"): string {
  const params = toParams({ ...parseFilters(new URLSearchParams()), ...patch });
  return params.size > 0 ? `${base}?${params.toString()}` : base;
}


/** Un numero: un collegamento alla lista filtrata se è maggiore di zero, testo se è zero. */
export function Count({ value, href, label }: { value: number; href: string; label: string }) {
  if (value === 0) return <span className="count-zero">0</span>;
  return (
    <Link to={href} className="count-link" aria-label={`${String(value)} ${label}`}>
      {value}
    </Link>
  );
}

/** Il titolo con il dato che conta: i finding del livello più alto presente (e dove, se si sa). */
export function headline(totals: Counts, where: (level: Level) => string = () => ""): string {
  const level = LEVELS.find((l) => totals.by_level[l] > 0);
  if (level === undefined) {
    return totals.total > 0 ? `${plural(totals.total, "finding", "finding")} senza livello` : "Nessun finding aperto";
  }
  const [one, many] = PLURAL[level];
  const count = totals.by_level[level];
  return `${String(count)} finding ${count === 1 ? one : many}${where(level)}`;
}

function inRepositories(data: Overview) {
  return (level: Level) => {
    const where = data.repositories.filter((r) => (r.counts?.by_level[level] ?? 0) > 0).length;
    return where > 0 ? ` in ${plural(where, "repository", "repository")}` : "";
  };
}

export function LevelCells({
  counts, filter, name, base = "/finding",
}: { counts: Counts; filter: Partial<Filters>; name: string; base?: string }) {
  return (
    <>
      {LEVELS.map((level) => (
        <td key={level} className="num" data-level={counts.by_level[level] > 0 ? level : undefined}>
          <Count
            value={counts.by_level[level]}
            href={listHref({ ...filter, level: [level] }, base)}
            label={`finding di livello ${LEVEL_LABEL[level].toLowerCase()} in ${name}`}
          />
        </td>
      ))}
      <td className="num">
        <Count value={counts.total} href={listHref(filter, base)} label={`finding aperti in ${name}`} />
      </td>
    </>
  );
}

/**
 * La ripartizione per livello di una riga, lunga quanto il suo totale rispetto alla riga più grande.
 * Ripete i numeri della riga, quindi i lettori di schermo la saltano.
 */
export function LevelBar({ counts, max }: { counts: Counts; max: number }) {
  if (counts.total === 0 || max === 0) return null;
  const none = counts.total - LEVELS.reduce((sum, level) => sum + counts.by_level[level], 0);
  return (
    <span className="level-track" aria-hidden="true">
      <span className="level-bar" style={{ width: `${((counts.total / max) * 100).toFixed(1)}%` }}>
        {LEVELS.map((level) =>
          counts.by_level[level] > 0 ? (
            <span key={level} data-level={level} style={{ flexGrow: counts.by_level[level] }} />
          ) : null,
        )}
        {none > 0 && <span data-level="senza_livello" style={{ flexGrow: none }} />}
      </span>
    </span>
  );
}

function largest(rows: readonly { readonly counts: Counts | null }[]): number {
  return Math.max(0, ...rows.map((row) => row.counts?.total ?? 0));
}

export function CountsHead({ first }: { first: string }) {
  return (
    <thead>
      <tr>
        <th scope="col">{first}</th>
        {LEVELS.map((level) => (
          <th key={level} scope="col" className="num">{LEVEL_LABEL[level]}</th>
        ))}
        <th scope="col" className="num">Totale</th>
      </tr>
    </thead>
  );
}

export function Dashes() {
  return (
    <>
      {[...LEVELS, "total"].map((key) => (
        <td key={key} className="num muted" aria-label="nessun dato">—</td>
      ))}
    </>
  );
}

function RepositoryTable({ data }: { data: Overview }) {
  const max = largest(data.repositories);
  return (
    <section aria-labelledby="by-repository" className="overview-section">
      <h2 id="by-repository">Per repository</h2>
      <div className="counts-region">
        <table className="counts">
          <caption className="visually-hidden">Finding aperti per repository e livello</caption>
          <CountsHead first="Repository" />
          <tbody>
            {data.repositories.map(({ repository, counts }) => {
              const scan = repository.current_scan;
              return (
                <tr key={repository.id}>
                  <th scope="row">
                    <Link to={`/r/${repository.id}/panoramica`}>{repository.name}</Link>
                    {scan === null || scan === undefined ? (
                      <span className="sub">Nessuna scansione ricevuta</span>
                    ) : scan.status === "partial" ? (
                      <span className="sub">
                        <Link to={`/r/${repository.id}/scans/${scan.id}`} className="tag-warn">Parziale</Link>
                      </span>
                    ) : null}
                    {counts !== null && <LevelBar counts={counts} max={max} />}
                  </th>
                  {counts === null ? (
                    <Dashes />
                  ) : (
                    <LevelCells counts={counts} filter={{ repository: [repository.id] }} name={repository.name} />
                  )}
                </tr>
              );
            })}
          </tbody>
          <tfoot>
            <tr>
              <th scope="row">Tutti</th>
              <LevelCells counts={data.totals} filter={{}} name="tutti i repository" />
            </tr>
          </tfoot>
        </table>
      </div>
      {data.repositories_truncated && (
        <p className="muted">Sono elencati i primi {data.repositories.length} repository; il totale li comprende tutti.</p>
      )}
    </section>
  );
}

function CategoryTable({ data }: { data: Overview }) {
  const max = largest(data.categories);
  return (
    <section aria-labelledby="by-category" className="overview-section">
      <h2 id="by-category">Per categoria</h2>
      <div className="counts-region">
        <table className="counts">
          <caption className="visually-hidden">Finding aperti per categoria e livello</caption>
          <CountsHead first="Categoria" />
          <tbody>
            {data.categories.map(({ category, counts }) => (
              <tr key={category}>
                <th scope="row">
                  {CATEGORY_LABEL[category]}
                  <LevelBar counts={counts} max={max} />
                </th>
                <LevelCells counts={counts} filter={{ category: [category] }} name={`categoria ${CATEGORY_LABEL[category]}`} />
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.totals.by_level.senza_livello > 0 && (
        <p className="muted">
          I totali comprendono {plural(data.totals.by_level.senza_livello, "finding", "finding")} senza livello.
        </p>
      )}
    </section>
  );
}

function FixFirst() {
  const client = useClient();
  const [top, reload] = useResource(
    (signal) => client.listAllFindings({ status: [...DEFAULT_STATUS], sort: "impact", limit: TOP }, signal),
    [],
  );
  return (
    <section aria-labelledby="fix-first" className="overview-section">
      <h2 id="fix-first">Da correggere per primi</h2>
      {top.status === "loading" && <div className="skeleton-block" aria-hidden="true" />}
      {top.status === "error" && <ErrorBlock error={top.error} retry={reload} what="Da correggere per primi" />}
      {top.status === "ready" && top.data.items.length === 0 && <p className="muted">Nessun finding aperto.</p>}
      {top.status === "ready" && top.data.items.length > 0 && (
        <>
          <ol className="fix-list">
            {top.data.items.map((item) => {
              const place = location(item.path, item.start_line);
              return (
                <li key={item.id}>
                  <LevelBadge level={item.level} />
                  <div className="fix-main">
                    <Link to={`/finding/f/${item.id}`} className="fix-title">{item.title}</Link>
                    <span className="sub">
                      {item.repository_name}
                      {place !== null && (
                        <>
                          {" · "}
                          <span className="mono" title={place}>{middleTruncate(place, 60)}</span>
                        </>
                      )}
                    </span>
                  </div>
                  {item.new === true && <strong className="new">Nuovo</strong>}
                </li>
              );
            })}
          </ol>
          {top.data.total > TOP && (
            <p><Link to="/finding">Tutti i {top.data.total} finding aperti</Link></p>
          )}
        </>
      )}
    </section>
  );
}

function Summary({ data }: { data: Overview }) {
  const scanned = data.repositories.filter((r) => r.repository.current_scan);
  const partial = scanned.filter((r) => r.repository.current_scan?.status === "partial");
  const latest = scanned
    .map((r) => r.repository.current_scan?.started_at ?? "")
    .sort()
    .at(-1);
  const none = data.totals.total === 0;
  return (
    <header className="overview-head">
      <h1>
        {headline(data.totals, inRepositories(data))}
        {none && partial.length > 0 && `, ma ${partial.length === 1 ? "una scansione è parziale" : `${String(partial.length)} scansioni sono parziali`}`}
      </h1>
      {none ? (
        <p className="muted">
          {plural(scanned.length, "repository analizzato", "repository analizzati")}
          {latest ? `, ultima scansione il ${dateTime(latest)}` : ""}.
          {partial.length > 0 && (
            <>
              {" "}Parziale:{" "}
              {partial.map((r, i) => (
                <span key={r.repository.id}>
                  {i > 0 ? ", " : ""}
                  <Link to={`/r/${r.repository.id}/scans/${r.repository.current_scan?.id ?? ""}`}>{r.repository.name}</Link>
                </span>
              ))}
              . Zero finding da una scansione parziale non è una buona notizia.
            </>
          )}
        </p>
      ) : (
        <p className="overview-lead">
          <Link to="/finding">{plural(data.totals.total, "finding aperto", "finding aperti")}</Link>
          {", "}
          {data.totals.total_new > 0 ? (
            <Link to={listHref({ onlyNew: true })}>{plural(data.totals.total_new, "nuovo", "nuovi")}</Link>
          ) : (
            "nessuno nuovo"
          )}
          {". "}
          <span className="muted">I livelli sono provvisori: non sono ancora validati.</span>
        </p>
      )}
    </header>
  );
}

/** Panoramica (`/` con sessione, doc/ux/fase-2.md §7): il problema da correggere per primo, poi dove sono gli altri. */
export function OverviewPage() {
  const client = useClient();
  const [overview, reload] = useResource((signal) => client.overview(signal), []);
  useEffect(() => {
    document.title = "Panoramica · Code Analyzer";
  }, []);

  if (overview.status === "loading") {
    return (
      <main id="contenuto" className="overview" aria-busy="true">
        <h1>Panoramica</h1>
        <div className="skeleton-block" aria-hidden="true" />
        <div className="skeleton-block" aria-hidden="true" />
      </main>
    );
  }
  if (overview.status === "error") {
    return (
      <main id="contenuto" className="overview">
        <h1>Panoramica</h1>
        <ErrorBlock error={overview.error} retry={reload} what="Panoramica" />
      </main>
    );
  }
  const data = overview.data;
  if (data.repositories.length === 0) {
    return (
      <main id="contenuto" className="overview">
        <h1>Panoramica</h1>
        <div className="state-text">
          <p>Nessun repository.</p>
          <p className="muted">Le scansioni arrivano dalla CI con <code>code-analyzer upload</code>.</p>
        </div>
      </main>
    );
  }
  return (
    <main id="contenuto" className="overview">
      <Summary data={data} />
      {data.totals.total > 0 && <FixFirst />}
      <Suspense fallback={<div className="skeleton-block" aria-hidden="true" />}>
        <TrendSection />
      </Suspense>
      <RepositoryTable data={data} />
      <CategoryTable data={data} />
    </main>
  );
}
