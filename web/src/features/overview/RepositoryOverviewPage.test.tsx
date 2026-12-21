import { cleanup, screen, within } from "@testing-library/react";
import { Route, Routes } from "react-router";
import { afterEach, expect, test, vi } from "vitest";

import { ApiError } from "@/api/client";
import type { Client } from "@/api/client";
import { parseFilters, toQuery } from "@/features/findings/filters";
import { REPO, repository, repositoryOverview, scan } from "@/fixtures";
import { renderInSession } from "@/test-utils";
import { RepositoryOverviewPage } from "./RepositoryOverviewPage";

afterEach(cleanup);

function mount(load: () => Promise<unknown>) {
  const client = { repositoryOverview: vi.fn(load) };
  renderInSession(
    <Routes>
      <Route path="/r/:repository/panoramica" element={<RepositoryOverviewPage />} />
    </Routes>,
    client as unknown as Partial<Client>,
    `/r/${REPO}/panoramica`,
  );
  return client;
}

const queryOf = (href: string | null) => toQuery(parseFilters(new URLSearchParams((href ?? "").split("?")[1] ?? "")));

test("percorsi e regole aprono la lista del repository con il filtro esatto", async () => {
  const client = mount(() => Promise.resolve(repositoryOverview()));
  expect(await screen.findByRole("heading", { level: 1, name: "1 finding critico" })).toBeDefined();
  expect(client.repositoryOverview).toHaveBeenCalledWith(REPO, expect.anything());
  const paths = screen.getByRole("table", { name: "Finding aperti per percorso e livello" });
  const db = within(paths).getByRole("row", { name: /app\/db\.py/ });
  const critical = within(db).getByRole("link", { name: "1 finding di livello critico in app/db.py" });
  expect(critical.getAttribute("href")?.startsWith(`/r/${REPO}?`)).toBe(true);
  expect(queryOf(critical.getAttribute("href"))).toMatchObject({ path: ["app/db.py"], level: ["critico"] });
  const rules = screen.getByRole("table", { name: "Finding aperti per regola e livello" });
  expect(queryOf(within(rules).getByRole("link", { name: "3 finding aperti in regola sql" }).getAttribute("href"))).toMatchObject({ rule: ["sql"] });
  expect(screen.getByText(/Sono elencati i primi 2/)).toBeDefined();
  expect(screen.getByText(/I finding senza percorso/)).toBeDefined();
});

test("un repository senza scansione corrente non ha conteggi", async () => {
  mount(() => Promise.resolve(repositoryOverview({ repository: repository({ current_scan: null }), counts: null, categories: [], paths: [], rules: [] })));
  expect(await screen.findByRole("heading", { level: 1, name: "Nessuna scansione ricevuta" })).toBeDefined();
  expect(screen.queryByRole("table")).toBeNull();
});

test("nessun finding da una scansione parziale lo dice nel titolo", async () => {
  mount(() =>
    Promise.resolve(
      repositoryOverview({
        repository: repository({ current_scan: scan(1, { status: "partial" }) }),
        counts: { total: 0, total_new: 0, by_level: { critico: 0, alto: 0, medio: 0, basso: 0, senza_livello: 0 } },
        paths: [], rules: [], categories: [],
      }),
    ),
  );
  expect(await screen.findByRole("heading", { level: 1, name: "Nessun finding aperto, ma la scansione è parziale" })).toBeDefined();
});

test("un repository che non c'è dà un messaggio, non un errore da riprovare", async () => {
  mount(() => Promise.reject(new ApiError(404, "not-found", null)));
  expect(await screen.findByRole("heading", { level: 1, name: "Repository non trovato" })).toBeDefined();
  expect(screen.queryByRole("button", { name: "Riprova" })).toBeNull();
});
