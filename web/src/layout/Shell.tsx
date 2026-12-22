import { Suspense, lazy, useState } from "react";
import { Link, Route, Routes, useLocation, useMatch, useNavigate } from "react-router";

import type { Schemas } from "@/api/client";
import { useClient } from "@/auth/session";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { OverviewPage } from "@/features/overview/OverviewPage";
import { age } from "@/lib/format";
import { MeContext } from "./me";
import { useResource } from "@/lib/useResource";

/* La panoramica e la lista arrivano con la prima pagina; il resto si carica quando serve. */
const FindingPanel = lazy(() => import("@/features/finding/FindingPanel").then((m) => ({ default: m.FindingPanel })));
const RepositoryOverviewPage = lazy(() =>
  import("@/features/overview/RepositoryOverviewPage").then((m) => ({ default: m.RepositoryOverviewPage })),
);
const ScansPage = lazy(() => import("@/features/scans/ScansPage").then((m) => ({ default: m.ScansPage })));
const ScanPage = lazy(() => import("@/features/scans/ScanPage").then((m) => ({ default: m.ScanPage })));

function PageLoading() {
  return (
    <main id="contenuto" className="page" aria-busy="true">
      <div className="skeleton-block" aria-hidden="true" />
    </main>
  );
}

function PanelLoading() {
  return <aside className="panel" aria-busy="true" aria-label="Dettaglio del finding" />;
}

function RepositorySelect({ current }: { current: string | null }) {
  const client = useClient();
  const navigate = useNavigate();
  const [list, reload] = useResource((signal) => client.listRepositories({ limit: 100 }, signal), []);
  const items = list.status === "ready" ? list.data.items : [];
  return (
    <div className="field field-inline">
      <label htmlFor="repository-select">Repository</label>
      <select
        id="repository-select"
        value={current ?? ""}
        disabled={items.length === 0}
        onChange={(event) => {
          if (event.target.value !== "") void navigate(`/r/${event.target.value}`);
        }}
      >
        {current === null && <option value="">Scegli…</option>}
        {items.map((repo) => (
          <option key={repo.id} value={repo.id}>{repo.name}</option>
        ))}
      </select>
      {list.status === "error" && (
        <button type="button" className="link-button" onClick={reload}>Ricarica repository</button>
      )}
    </div>
  );
}

/** Lo stato dell'ultima scansione, sempre visibile nella barra (U-01): collegamento alla scansione. */
function ScanStatus({ repository }: { repository: string }) {
  const client = useClient();
  const [repo, reload] = useResource((signal) => client.getRepository(repository, signal), [repository]);
  const [now] = useState(() => new Date());
  if (repo.status === "error") return <button type="button" className="link-button" onClick={reload}>Ricarica scansione</button>;
  if (repo.status !== "ready") return null;
  const scan: Schemas["ScanSummary"] | null | undefined = repo.data.current_scan;
  if (scan === null || scan === undefined) return <p className="scan-status muted">Nessuna scansione</p>;
  return (
    <p className="scan-status">
      <Link to={`/r/${repository}/scans/${scan.id}`}>
        <span data-partial={scan.status === "partial"}>{scan.status === "partial" ? "Parziale" : "Completa"}</span>
        {" · "}
        <span className="mono">{scan.commit.slice(0, 7)}</span>
        {" · "}
        {age(scan.started_at, now)} fa
      </Link>
    </p>
  );
}

/** Navigazione laterale (doc/ux/fase-2.md §7); sotto i 48rem diventa una riga in alto. */
function SideNav({ repository }: { repository: string | null }) {
  const { pathname } = useLocation();
  const scans = repository !== null && pathname.startsWith(`/r/${repository}/scans`);
  const summary = repository !== null && pathname === `/r/${repository}/panoramica`;
  const items = [
    { to: "/", label: "Panoramica", current: pathname === "/" },
    {
      to: repository === null ? "/finding" : `/r/${repository}`,
      label: "Finding",
      current: pathname.startsWith("/finding") || (repository !== null && !scans && !summary),
    },
    ...(repository === null
      ? []
      : [
          { to: `/r/${repository}/panoramica`, label: "Riepilogo", current: summary },
          { to: `/r/${repository}/scans`, label: "Scansioni", current: scans },
        ]),
  ];
  return (
    <nav className="side-nav" aria-label="Sezioni">
      <Link to="/" className="brand">Code Analyzer</Link>
      <ul>
        {items.map((item) => (
          <li key={item.label}>
            <Link to={item.to} aria-current={item.current ? "page" : undefined}>{item.label}</Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

export function Shell() {
  const client = useClient();
  const match = useMatch("/r/:repository/*");
  const repository = match?.params.repository ?? null;
  const [user, reloadUser] = useResource((signal) => client.me(signal), [client]);
  const me = user.status === "ready" ? user.data : null;

  return (
    <>
      <a className="skip-link" href="#contenuto">Vai al contenuto</a>
      <div className="app">
      <SideNav repository={repository} />
      <div className="app-main">
      <header className="topbar">
        <RepositorySelect current={repository} />
        {repository !== null && <ScanStatus repository={repository} />}
        {user.status === "error" && <button type="button" className="link-button" onClick={reloadUser}>Ricarica utente</button>}
        {me !== null && (
          <p className="topbar-user">
            {me.name ?? me.subject}
            <span className="muted"> · {me.roles.join(", ") || "nessun ruolo"}</span>
          </p>
        )}
      </header>
      <MeContext.Provider value={me}>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/finding" element={<FindingsPage />}>
          <Route path="f/:finding" element={<Suspense fallback={<PanelLoading />}><FindingPanel /></Suspense>} />
        </Route>
        <Route path="/r/:repository" element={<FindingsPage />}>
          <Route path="f/:finding" element={<Suspense fallback={<PanelLoading />}><FindingPanel /></Suspense>} />
        </Route>
        <Route path="/r/:repository/panoramica" element={<Suspense fallback={<PageLoading />}><RepositoryOverviewPage /></Suspense>} />
        <Route path="/r/:repository/scans" element={<Suspense fallback={<PageLoading />}><ScansPage /></Suspense>} />
        <Route path="/r/:repository/scans/:scan" element={<Suspense fallback={<PageLoading />}><ScanPage /></Suspense>} />
        <Route
          path="*"
          element={
            <main id="contenuto">
              <h1>Pagina non trovata</h1>
              <p><Link to="/">Torna alla panoramica</Link></p>
            </main>
          }
        />
      </Routes>
      </MeContext.Provider>
      </div>
      </div>
    </>
  );
}
