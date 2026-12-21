import { useEffect } from "react";
import { Link, useParams } from "react-router";

import type { Schemas } from "@/api/client";
import { useClient } from "@/auth/session";
import { CATEGORY_LABEL, dateTime, middleTruncate } from "@/lib/format";
import { useResource } from "@/lib/useResource";
import { CountsHead, ErrorBlock, LevelCells, headline, listHref, plural } from "./OverviewPage";

type Summary = Schemas["RepositoryOverview"];

/** Una tabella di conteggi per gruppo: ogni numero apre la lista del repository con quel filtro. */
function GroupTable({
  id, title, first, rows, base, truncated, note,
}: {
  id: string;
  title: string;
  first: string;
  rows: { key: string; label: React.ReactNode; name: string; filter: Parameters<typeof listHref>[0]; counts: Schemas["Counts"] }[];
  base: string;
  truncated?: boolean;
  note?: string;
}) {
  return (
    <section aria-labelledby={id} className="overview-section">
      <h2 id={id}>{title}</h2>
      {rows.length === 0 ? (
        <p className="muted">Nessun finding aperto.</p>
      ) : (
        <div className="counts-region">
          <table className="counts">
            <caption className="visually-hidden">Finding aperti per {first.toLowerCase()} e livello</caption>
            <CountsHead first={first} />
            <tbody>
              {rows.map((row) => (
                <tr key={row.key}>
                  <th scope="row">{row.label}</th>
                  <LevelCells counts={row.counts} filter={row.filter} name={row.name} base={base} />
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {truncated === true && <p className="muted">Sono elencati i primi {rows.length}; i totali li comprendono tutti.</p>}
      {note !== undefined && <p className="muted">{note}</p>}
    </section>
  );
}

function Body({ data }: { data: Summary }) {
  const base = `/r/${data.repository.id}`;
  const scan = data.repository.current_scan;
  const counts = data.counts;
  if (counts === null || scan === null || scan === undefined) {
    return (
      <div className="state-text">
        <h1>Nessuna scansione ricevuta</h1>
        <p>Questo repository non ha ancora una scansione del branch principale.</p>
        <p className="muted">Le scansioni arrivano dalla CI con <code>code-analyzer upload</code>.</p>
      </div>
    );
  }
  const partial = scan.status === "partial";
  return (
    <>
      <header className="overview-head">
        <h1>
          {headline(counts)}
          {counts.total === 0 && partial ? ", ma la scansione è parziale" : ""}
        </h1>
        <p className="overview-lead">
          {counts.total > 0 ? (
            <>
              <Link to={base}>{plural(counts.total, "finding aperto", "finding aperti")}</Link>
              {", "}
              {counts.total_new > 0 ? (
                <Link to={listHref({ onlyNew: true }, base)}>{plural(counts.total_new, "nuovo", "nuovi")}</Link>
              ) : (
                "nessuno nuovo"
              )}
              {". "}
            </>
          ) : null}
          <span className="muted">
            Scansione {partial ? "parziale" : "completa"} del {dateTime(scan.started_at)}.{" "}
          </span>
          <Link to={`${base}/scans/${scan.id}`}>Vai alla scansione</Link>
        </p>
        {partial && (
          <p className="banner" data-tone="warn">
            <strong>Scansione parziale.</strong> I finding degli strumenti non riusciti non sono aggiornati.
          </p>
        )}
      </header>
      <GroupTable
        id="by-path"
        title="Percorsi con più finding"
        first="Percorso"
        base={base}
        truncated={data.paths_truncated}
        note="I finding senza percorso, come le dipendenze transitive, non compaiono qui."
        rows={data.paths.map(({ path, counts: n }) => ({
          key: path,
          label: <span className="mono" title={path}>{middleTruncate(path, 60)}</span>,
          name: path,
          filter: { path: [path] },
          counts: n,
        }))}
      />
      <GroupTable
        id="by-rule"
        title="Regole con più finding"
        first="Regola"
        base={base}
        truncated={data.rules_truncated}
        rows={data.rules.map(({ rule_id, counts: n }) => ({
          key: rule_id,
          label: <span className="mono">{rule_id}</span>,
          name: `regola ${rule_id}`,
          filter: { rule: [rule_id] },
          counts: n,
        }))}
      />
      <GroupTable
        id="by-category"
        title="Per categoria"
        first="Categoria"
        base={base}
        rows={data.categories.map(({ category, counts: n }) => ({
          key: category,
          label: CATEGORY_LABEL[category],
          name: `categoria ${CATEGORY_LABEL[category]}`,
          filter: { category: [category] },
          counts: n,
        }))}
      />
    </>
  );
}

/** Riepilogo di un repository (`/r/:repository/panoramica`, doc/ux/fase-2.md §7). */
export function RepositoryOverviewPage() {
  const { repository = "" } = useParams();
  const client = useClient();
  const [summary, reload] = useResource((signal) => client.repositoryOverview(repository, signal), [repository]);
  const name = summary.status === "ready" ? summary.data.repository.name : "Repository";
  useEffect(() => {
    document.title = `Riepilogo · ${name} · Code Analyzer`;
  }, [name]);

  return (
    <main id="contenuto" className="overview" aria-busy={summary.status === "loading"}>
      <p className="overview-eyebrow">
        {name}
        <span className="muted"> · Riepilogo</span>
      </p>
      {summary.status === "loading" && (
        <>
          <h1>Riepilogo</h1>
          <div className="skeleton-block" aria-hidden="true" />
        </>
      )}
      {summary.status === "error" &&
        (summary.error.status === 404 ? (
          <div role="alert" className="state-text">
            <h1>Repository non trovato</h1>
            <p><Link to="/">Torna alla panoramica</Link></p>
          </div>
        ) : (
          <>
            <h1>Riepilogo</h1>
            <ErrorBlock error={summary.error} retry={reload} what="Riepilogo" />
          </>
        ))}
      {summary.status === "ready" && <Body data={summary.data} />}
    </main>
  );
}
