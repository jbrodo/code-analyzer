import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";

import { ApiError } from "@/api/client";
import type { Client } from "@/api/client";
import { trend } from "@/fixtures";
import { renderInSession } from "@/test-utils";
import { TrendSection, pointDay, signed } from "./TrendSection";

afterEach(cleanup);

function mount(over: Partial<Record<keyof Client, unknown>> = {}) {
  const client = { trend: vi.fn(() => Promise.resolve(trend())), ...over };
  renderInSession(<TrendSection />, client as Partial<Client>);
  return client;
}

test("la frase dice dove vanno gli aperti e i critici, anche in direzioni opposte", async () => {
  mount();
  const sentence = await screen.findByText(/I finding aperti/);
  expect(sentence.textContent).toBe(
    "I finding aperti migliorano: 8, erano 10 quattro settimane fa. I critici peggiorano: da 1 a 3.",
  );
});

test("una linea per livello, ciascuna con il valore, la direzione scritta e una descrizione", async () => {
  mount();
  expect(await screen.findByRole("img", { name: "Critico: da 1 a 3 aperti in 4 settimane" })).toBeDefined();
  expect(screen.getByRole("img", { name: "Alto: da 4 a 2 aperti in 4 settimane" })).toBeDefined();
  expect(screen.getByText("Peggiora, +2")).toBeDefined();
  expect(screen.getByText("Migliora, −2")).toBeDefined();
  expect(screen.getByText("Ogni livello ha la sua scala, che parte da zero.")).toBeDefined();
});

test("nuovi, rientrati e chiusi sono distinti, e un cambio di misura è segnalato", async () => {
  mount();
  expect(await screen.findByRole("img", { name: "4 nuovi, 1 rientrato e 6 chiusi in 4 settimane" })).toBeDefined();
  expect(screen.getByText(/acme\/shop, strumento fallito \(semgrep\)/)).toBeDefined();
});

test("i dati dei grafici sono anche in una tabella, dal più recente", async () => {
  mount();
  const table = await screen.findByRole("table", { name: /Finding aperti a fine settimana/ });
  const rows = within(table).getAllByRole("row");
  expect(rows).toHaveLength(6);
  expect(within(rows[1] as HTMLElement).getAllByRole("cell").map((c) => c.textContent)).toEqual([
    "3", "2", "2", "1", "8", "2", "0", "2",
  ]);
  expect(within(rows[5] as HTMLElement).getAllByRole("cell").at(-1)?.textContent).toBe("—");
});

test("variazione per repository, età e repository fuori dal confronto", async () => {
  mount();
  expect(await screen.findByText(": da 2 a 3 aperti", { exact: false })).toBeDefined();
  expect(screen.getByText("+1")).toBeDefined();
  expect(screen.getByText("Fino a 7 giorni")).toBeDefined();
  expect(screen.getByRole("link", { name: "acme/docs" }).getAttribute("href")).toMatch(/\/panoramica$/);
});

test("il periodo si sceglie tra 4 e 12 settimane", async () => {
  const client = mount();
  await screen.findByText(/I finding aperti/);
  const twelve = screen.getByRole("button", { name: "12 settimane" });
  expect(twelve.getAttribute("aria-pressed")).toBe("false");
  await userEvent.click(twelve);
  expect(client.trend).toHaveBeenLastCalledWith(12, expect.anything());
  expect(twelve.getAttribute("aria-pressed")).toBe("true");
});

test("senza repository da confrontare l'andamento dice che serve un'altra scansione", async () => {
  mount({ trend: () => Promise.resolve(trend({ points: [], changes: [], age: [], repositories: [] })) });
  expect(await screen.findByText("Serve almeno un'altra scansione per l'andamento.")).toBeDefined();
  expect(screen.queryByRole("img")).toBeNull();
});

test("un errore resta nella sezione, con Riprova", async () => {
  mount({ trend: () => Promise.reject(new ApiError(500, "internal-error", null)) });
  expect(await screen.findByRole("alert")).toBeDefined();
  expect(screen.getByText("internal-error")).toBeDefined();
  expect(screen.getByRole("button", { name: "Riprova" })).toBeDefined();
});

test("le date: la domenica per una settimana chiusa, oggi per l'ultimo punto; i segni", () => {
  const point = trend().points[1];
  if (point === undefined) throw new Error("fixture");
  expect(pointDay(point, false)).toBe("6 dic");
  expect(pointDay(point, true)).toBe("7 dic");
  expect([signed(3), signed(-2), signed(0)]).toEqual(["+3", "−2", "0"]);
});
