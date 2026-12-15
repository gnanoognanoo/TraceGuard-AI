import { afterEach, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { ContextEvidence } from "./ContextEvidence";
import { ContextBenchmark } from "./ContextBenchmark";
import snapshot from "./context-benchmark.json";

afterEach(cleanup);

it("keeps source disagreements, absent context and raw text separate", () => {
  const { container, rerender } = render(<ContextEvidence />);
  screen.getByText(/No context attached/);
  const row = { timestamp: "2026-01-01T00:00:00Z", kind: "device", source: "fleet registry" };
  rerender(
    <ContextEvidence
      data={{
        records: [
          { ...row, id: "c1", value: "managed device" },
          { ...row, id: "c2", value: "<img src=x>", source: "inventory mirror" },
        ],
        conflicts: ["device"],
        missing: ["session"],
      }}
    />,
  );
  screen.getByText(/Conflicting evidence · device/);
  screen.getByText("Missing context · session");
  screen.getByText(/<img src=x>/);
  expect(container.querySelector("img")).toBeNull();
  expect(screen.getAllByText("2026-01-01 00:00:00")).toHaveLength(2);
});

it("defaults to unseen cases and exports the reviewed local aggregate", () => {
  render(<ContextBenchmark />);
  expect(screen.getByText("Held-out · 36").getAttribute("aria-pressed")).toBe("true");
  fireEvent.click(screen.getByText("All scenarios · 60"));
  const table = within(screen.getByRole("table", { name: "Context comparison" }));
  expect(table.getAllByText(/\/ 60$/)).toHaveLength(2);
  table.getByText("Accuracy on decisions");
  const url = screen.getByText("Export context metrics").getAttribute("href")!;
  expect(JSON.parse(decodeURIComponent(url.slice(url.indexOf(",") + 1)))).toEqual(snapshot);
});

it("counts rejected responses separately from decisions and abstentions", () => {
  for (const cohort of Object.values(snapshot.scores)) {
    for (const score of Object.values(cohort)) {
      const rejected = score.matrix.reduce((n: number, row: number[]) => n + row[3], 0);
      expect(score.coverage + score.abstention + rejected / score.n).toBeCloseTo(1);
      expect(score.matrix[2][2] / (score.n / 3)).toBeCloseTo(score.suspicious_recall);
      const decisive = score.matrix[0][0] + score.matrix[2][2];
      if (score.coverage)
        expect(decisive / (score.coverage * score.n)).toBeCloseTo(score.decisive_accuracy!);
      else expect(score.decisive_accuracy).toBeNull();
    }
  }
});
