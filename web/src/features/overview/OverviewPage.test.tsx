import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";

import { ApiError } from "@/api/client";
import type { Client } from "@/api/client";
import { parseFilters, toQuery } from "@/features/findings/filters";
import { counts, item, overview, page, repository, scan, trend, uuid } from "@/fixtures";
import { renderInSession } from "@/test-utils";
import { OverviewPage, listHref } from "./OverviewPage";

afterEach(cleanup);

function mount(over: Partial<Record<keyof Client, unknown>> = {}) {
  const client = {
    overview: vi.fn(() => Promise.resolve(overview())),
    trend: vi.fn(() => Promise.resolve(trend())),
    listAllFindings: vi.fn(() => Promise.resolve({ ...page([item(1, { level: "critico", new: true, repository_name: "acme/pay", path: "api/hook.py", start_line: 3 })]), total: 9 })),
    ...over,
  };
  renderInSession(<OverviewPage />, client as Partial<Client>);
  return client;
}

const queryOf = (href: string) => toQuery(parseFilters(new URLSearchParams(href.split("?")[1] ?? "")));

test("il titolo dice quanti critici e in quanti repository, poi aperti e nuovi come collegamenti", async () => {
  mount();
  expect(await screen.findByRole("heading", { level: 1, name: "3 finding critici in 2 repository" })).toBeDefined();
  expect(screen.getByRole("link", { name: "9 finding aperti" }).getAttribute("href")).toBe("/finding");
  expect(screen.getByRole("link", { name: "4 nuovi" }).getAttribute("href")).toBe("/finding?new=true");
  expect(screen.getByText(/I livelli sono provvisori/)).toBeDefined();
});

test("senza critici il titolo usa il livello più alto presente", async () => {
  mount({ overview: () => Promise.resolve(overview({ totals: counts(0, 1), repositories: [{ repository: repository(), counts: counts(0, 1) }] })) });
  expect(await screen.findByRole("heading", { level: 1, name: "1 finding alto in 1 repository" })).toBeDefined();
});

test("ogni numero maggiore di zero apre la lista con gli stessi filtri dei conteggi; lo zero è testo", async () => {
  mount();
  const table = await screen.findByRole("table", { name: "Finding aperti per repository e livello" });
  const pay = within(table).getByRole("row", { name: /acme\/pay/ });
  const critical = within(pay).getByRole("link", { name: "2 finding di livello critico in acme/pay" });
  expect(queryOf(critical.getAttribute("href") ?? "")).toEqual({
    level: ["critico"], status: ["aperto", "in_corso"], repository: [uuid(21)], sort: "impact",
  });
  expect(within(pay).getAllByText("0")).toHaveLength(2); // alto e medio
  expect(within(pay).queryByRole("link", { name: /livello alto/ })).toBeNull();
  const secret = within(screen.getByRole("table", { name: "Finding aperti per categoria e livello" })).getByRole("row", { name: /Segreti/ });
  expect(queryOf(within(secret).getByRole("link", { name: /critico/ }).getAttribute("href") ?? "")).toMatchObject({
    category: ["secret"], level: ["critico"],
  });
});

test("un repository mai analizzato ha trattini, non zeri; una scansione parziale si dichiara", async () => {
  mount();
  const docs = await screen.findByRole("row", { name: /acme\/docs/ });
  expect(within(docs).getByText("Nessuna scansione ricevuta")).toBeDefined();
  expect(within(docs).getAllByText("—")).toHaveLength(5);
  expect(within(docs).queryByText("0")).toBeNull();
  const shop = screen.getByRole("row", { name: /acme\/shop/ });
  expect(within(shop).getByRole("link", { name: "Parziale" }).getAttribute("href")).toBe(`/r/${uuid(22)}/scans/${uuid(22)}`);
  expect(screen.getByText(/comprendono 1 finding senza livello/)).toBeDefined();
});

test("da correggere per primi: i primi cinque della lista di tutti i repository, ognuno apre il dettaglio", async () => {
  const client = mount();
  const fix = await screen.findByRole("link", { name: "Problema 1" });
  expect(fix.getAttribute("href")).toBe(`/finding/f/${uuid(1)}`);
  expect(client.listAllFindings).toHaveBeenCalledWith({ status: ["aperto", "in_corso"], sort: "impact", limit: 5 }, expect.anything());
  expect(screen.getByText("Nuovo")).toBeDefined();
  expect(screen.getByText("api/hook.py:3")).toBeDefined();
  expect(screen.getByRole("link", { name: "Tutti i 9 finding aperti" })).toBeDefined();
});

test("nessun finding aperto con una scansione parziale lo dice nel titolo", async () => {
  mount({
    overview: () => Promise.resolve(overview({
      totals: counts(),
      repositories: [{ repository: repository({ current_scan: scan(1, { status: "partial" }) }), counts: counts() }],
    })),
  });
  expect(await screen.findByRole("heading", { level: 1, name: "Nessun finding aperto, ma una scansione è parziale" })).toBeDefined();
  expect(screen.queryByRole("heading", { name: "Da correggere per primi" })).toBeNull();
});

test("un errore mostra il codice e Riprova ricarica", async () => {
  const load = vi.fn().mockRejectedValueOnce(new ApiError(500, "internal-error", null)).mockResolvedValue(overview());
  mount({ overview: load });
  expect(await screen.findByText("internal-error")).toBeDefined();
  await userEvent.setup().click(screen.getByRole("button", { name: "Riprova" }));
  expect(await screen.findByRole("heading", { level: 1, name: /critici/ })).toBeDefined();
});

test("i repository oltre il limite si dichiarano", async () => {
  mount({ overview: () => Promise.resolve(overview({ repositories_truncated: true })) });
  expect(await screen.findByText(/Sono elencati i primi 3 repository/)).toBeDefined();
});

test("listHref lascia fuori i predefiniti", () => {
  expect(listHref({})).toBe("/finding");
  expect(listHref({ level: ["alto"] })).toBe("/finding?level=alto");
});

test("sotto ogni nome una barra ripartisce i livelli, lunga quanto il totale rispetto alla riga più grande", async () => {
  mount({
    overview: () =>
      Promise.resolve(
        overview({
          totals: counts(2, 1, 3),
          repositories: [
            { repository: repository({ id: uuid(1), name: "acme/pay" }), counts: counts(2, 1, 1) },
            { repository: repository({ id: uuid(2), name: "acme/web" }), counts: counts(0, 0, 2) },
            { repository: repository({ id: uuid(3), name: "acme/new", current_scan: null }), counts: null },
          ],
        }),
      ),
  });
  const pay = (await screen.findByRole("rowheader", { name: /acme\/pay/ })).querySelector(".level-track");
  expect(pay?.getAttribute("aria-hidden")).toBe("true");
  const bar = pay?.querySelector<HTMLElement>(".level-bar");
  expect(bar?.style.width).toBe("100%");
  expect([...(bar?.children ?? [])].map((s) => [s.getAttribute("data-level"), (s as HTMLElement).style.flexGrow])).toEqual([
    ["critico", "2"], ["alto", "1"], ["medio", "1"],
  ]);
  const web = screen.getByRole("rowheader", { name: /acme\/web/ }).querySelector<HTMLElement>(".level-bar");
  expect(web?.style.width).toBe("50%");
  expect(screen.getByRole("rowheader", { name: /acme\/new/ }).querySelector(".level-track")).toBeNull();
});
