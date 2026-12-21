import { cleanup, screen, within } from "@testing-library/react";
import { Route, Routes } from "react-router";
import { afterEach, expect, test, vi } from "vitest";

import { REPO, item, page, repository, uuid } from "@/fixtures";
import { renderInSession } from "@/test-utils";
import { FindingsPage } from "./FindingsPage";

afterEach(cleanup);

test("la lista di tutti i repository chiede /findings con repository, regola e percorso, e mostra il repository", async () => {
  const listAllFindings = vi.fn().mockResolvedValue(page([item(1, { repository_name: "acme/pay" })]));
  const client = {
    listAllFindings,
    listRepositories: vi.fn(() => Promise.resolve({ items: [repository({ name: "acme/pay" })], next_cursor: null })),
    getRepository: vi.fn(),
  };
  renderInSession(
    <Routes>
      <Route path="/finding" element={<FindingsPage />}>
        <Route path="f/:finding" element={null} />
      </Route>
    </Routes>,
    client,
    `/finding?repository=${REPO}&rule=r-1&path=app/a.py&scan=${uuid(5)}`,
  );
  const table = await screen.findByRole("table");
  expect(within(table).getByRole("columnheader", { name: "Repository" })).toBeDefined();
  expect(within(table).getByText("acme/pay")).toBeDefined();
  expect(within(table).getByRole("link", { name: /Problema 1/ }).getAttribute("href")).toContain(`/finding/f/${uuid(1)}`);
  const query = listAllFindings.mock.calls[0]?.[0] as Record<string, unknown>;
  expect(query).toMatchObject({ repository: [REPO], rule: ["r-1"], path: ["app/a.py"], limit: 50 });
  expect(query).not.toHaveProperty("scan"); // vale sempre lo stato corrente di ciascun repository
  expect(client.getRepository).not.toHaveBeenCalled();
  expect(await screen.findByRole("button", { name: "Rimuovi filtro repository acme/pay" })).toBeDefined();
  expect(screen.getByRole("button", { name: "Rimuovi filtro regola r-1" })).toBeDefined();
  expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Finding · tutti i repository");
});
