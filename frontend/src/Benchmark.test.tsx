import { afterEach, expect, it } from "vitest";
import { cleanup, render, screen, fireEvent, within } from "@testing-library/react";
import { Benchmark, scores } from "./Benchmark";
import snapshot from "./benchmark.json";
afterEach(cleanup);

it("defaults to held-out results and switches cohorts and models", () => {
  render(<Benchmark />);
  const table = within(screen.getByRole("table", { name: "Paired benchmark" }));
  expect(table.getAllByRole("row")).toHaveLength(6);
  expect(screen.getByRole("button", { name: "Held-out · 18" }).getAttribute("aria-pressed")).toBe(
    "true",
  );
  fireEvent.click(screen.getByText("All cases · 27"));
  fireEvent.change(screen.getByLabelText("Matrix method"), { target: { value: "TG-AUTH-001" } });
  const matrix = within(screen.getByRole("table", { name: "Confusion matrix" }));
  expect(matrix.getAllByRole("row")).toHaveLength(4);
  expect(matrix.getAllByText("9")).toHaveLength(3);
  const url = screen.getByRole("link", { name: "Export metrics" }).getAttribute("href")!;
  expect(JSON.parse(decodeURIComponent(url.slice(url.indexOf(",") + 1)))).toEqual(snapshot);
}, 15_000);

it("keeps each matrix paired to its displayed denominator and accuracy", () => {
  for (const cohort of Object.values(scores)) {
    for (const method of Object.values(cohort)) {
      expect(method.matrix.flat().reduce((a, b) => a + b, 0)).toBe(method.n);
      expect(method.matrix.reduce((n, row, i) => n + row[i], 0) / method.n).toBeCloseTo(
        method.accuracy,
      );
      expect(method.matrix.reduce((n, row) => n + row[1], 0) / method.n).toBeCloseTo(
        method.abstention,
      );
    }
  }
});
