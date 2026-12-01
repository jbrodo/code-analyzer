import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";

import { repository, REPO, page } from "@/fixtures";
import { renderInSession } from "@/test-utils";
import { Shell } from "./Shell";

afterEach(cleanup);

test("la barra recupera repository, scansione e utente dopo un errore di rete", async () => {
  const listRepositories = vi.fn().mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValue({ items: [repository()], next_cursor: null });
  const me = vi.fn().mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValue({ subject: "ada", name: "Ada", roles: ["triage"] });
  const getRepository = vi.fn().mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValue(repository());
  renderInSession(<Shell />, {
    listRepositories,
    me,
    getRepository,
    listFindings: vi.fn().mockResolvedValue(page([])),
  }, `/r/${REPO}`);

  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Ricarica repository" }));
  await user.click(await screen.findByRole("button", { name: "Ricarica scansione" }));
  await user.click(await screen.findByRole("button", { name: "Ricarica utente" }));
  expect(await screen.findByRole("option", { name: "acme/shop" })).toBeDefined();
  expect(await screen.findByText("Ada")).toBeDefined();
  expect(screen.queryByRole("button", { name: "Ricarica scansione" })).toBeNull();
  expect(listRepositories).toHaveBeenCalledTimes(2);
  expect(me).toHaveBeenCalledTimes(2);
});
