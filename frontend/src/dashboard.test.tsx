import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import App from "./App";
import { Browse, Evidence } from "./ui";
import { request, type EventRow } from "./api";
import { Evaluation } from "./Review";

// JSDOM has no layout engine. Give the real charts fixed parent dimensions.
vi.mock("recharts", async (original) => {
  const lib = await original<typeof import("recharts")>();
  return {
    ...lib,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
      <lib.ResponsiveContainer width={460} height={220}>
        {children}
      </lib.ResponsiveContainer>
    ),
  };
});

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      disconnect() {}
      unobserve() {}
    },
  );
  vi.stubGlobal("scrollTo", vi.fn());
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  localStorage.clear();
});

const event: EventRow = {
  event_id: "demo-003",
  account: "lab-user",
  timestamp: "2026-01-01T00:00:00Z",
  source_ip: "192.0.2.3",
  source_file: "sample",
  source_line: 3,
  windows_event_id: 4625,
};
const alert = {
  source: "traceguard",
  alert_id: "a".repeat(64),
  rule_id: "TG-AUTH-001",
  account: event.account,
  source_ip: event.source_ip,
  event_ids: [event.event_id],
  name: "Auth",
  explanation: "Sample",
  last_seen: event.timestamp,
  mitre: { known_ids: ["T1110"], unknown_ids: [] },
};
const review = {
  id: 15,
  model: "qwen3:8b",
  prompt_version: "test",
  validation: "verified",
  evidence_current: true,
  alert_id: alert.alert_id,
  review_status: "pending",
  snapshot: { events: [event] },
  interpretation: "ambiguous",
  findings: {
    incident_summary: "Sample facts",
    assessment: "Review required.",
    uncertainty: "Unclear.",
    suspected_mitre_techniques: ["T1110"],
    defensive_recommendations: ["Check context."],
    missing_evidence: ["Owner confirmation."],
  },
};
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status });
function mock(page: string, stale = false) {
  window.history.replaceState(null, "", "#" + page);
  let saved = stale;
  let status = "pending";
  const fetcher = vi.fn(async (path: string, options: RequestInit) => {
    if (path === "/health") return json({ version: "test" });
    if (path.endsWith("ai/health")) return json({ model: "qwen3:8b" });
    if (path.endsWith("/events")) return json([event]);
    if (path.endsWith("/wazuh/alerts")) return json([]);
    if (path.endsWith("/alerts")) return json([alert]);
    if (path.endsWith("/techniques")) return json({ techniques: [] });
    if (path.endsWith("/investigations"))
      return json(saved ? [{ ...review, evidence_current: !stale, review_status: status }] : []);
    if (path.endsWith("/investigate")) {
      saved = true;
      return json({ investigation_id: 15 });
    }
    if (path.endsWith("/review")) {
      status = JSON.parse(String(options.body)).status;
      return json({ id: 15 });
    }
    throw Error("Unexpected endpoint");
  });
  vi.stubGlobal("fetch", fetcher);
  render(<App />);
  return fetcher;
}

it("renders user text literally", () => {
  const raw = "<img src=x onerror=alert(1)>";
  const { container } = render(<Evidence events={[{ ...event, account: raw }]} />);
  expect(container.textContent).toContain(raw);
  expect(container.querySelector("img")).toBeNull();
});

it("filters, reverses, searches and resets pagination", () => {
  render(
    <Browse
      rows={[1, 2, 3, 4, 5, 6, 7]}
      group={(n) => (n % 2 ? "Odd" : "Even")}
      options={["Odd", "Even"]}
      text={String}
      render={(rs) => <span>{rs.join("-")}</span>}
    />,
  );
  fireEvent.click(screen.getByLabelText("Next page"));
  screen.getByText("7");
  fireEvent.change(screen.getByLabelText("Filter records"), { target: { value: "Even" } });
  screen.getByText("2-4-6");
  fireEvent.change(screen.getByLabelText("Sort records"), { target: { value: "reverse" } });
  screen.getByText("6-4-2");
  fireEvent.change(screen.getByLabelText("Search records"), { target: { value: "9" } });
  screen.getByText(/No matches/);
});
it("explains empty stores", () => {
  render(<Browse rows={[]} group={() => ""} options={[]} text={String} render={() => null} />);
  screen.getByText(/No records yet/);
});
it("shows the sample limitation of the archived benchmark", () => {
  render(<Evaluation />);
  screen.getByText(/33.33% classification/);
  screen.getByText(/1 correct out of 3 cases/);
});
it("loads backend counts", async () => {
  mock("overview");
  await screen.findByText("100.0% of events");
  screen.getByText("1 native · 0 offline");
});
it("runs a mock investigation, reloads verified history and writes human review", async () => {
  const fetcher = mock("workspace");
  await screen.findByText(/Ready · qwen3/);
  fireEvent.click(screen.getByText("Run investigation"));
  await screen.findByText("Verified facts at capture");
  screen.getByText(/AI interpretation/);
  screen.getByText("Unknown information");
  fireEvent.click(screen.getByRole("button", { name: "accepted" }));
  await screen.findByText(/Review #15 saved/);
  expect(fetcher).toHaveBeenCalledWith(
    "/api/v1/investigations/15/review",
    expect.objectContaining({
      method: "POST",
      body: '{"status":"accepted"}',
      headers: expect.objectContaining({ "X-TraceGuard": "dashboard" }),
    }),
  );
});
it("disables acceptance for stale history", async () => {
  mock("history", true);
  fireEvent.click(await screen.findByText(/#15 · qwen3/));
  expect((screen.getByRole("button", { name: "accepted" }) as HTMLButtonElement).disabled).toBe(
    true,
  );
});
it("handles API unavailability and retries", async () => {
  window.history.replaceState(null, "", "#events");
  const fetcher = vi.fn(async () => json({ detail: "Offline" }, 503));
  vi.stubGlobal("fetch", fetcher);
  render(<App />);
  expect((await screen.findByRole("alert")).textContent).toContain("Offline");
  const count = fetcher.mock.calls.length;
  fireEvent.click(screen.getByLabelText("Refresh workspace"));
  await waitFor(() => expect(fetcher.mock.calls.length).toBeGreaterThan(count));
});
it("distinguishes export timeouts from inference", async () => {
  vi.stubGlobal("fetch", async () => json({}, 504));
  await expect(request("reports/traceguard/a", "POST")).rejects.toThrow(
    "Report generation timed out",
  );
});
it("handles gateway timeouts", async () => {
  vi.stubGlobal("fetch", async () => json({}, 504));
  await expect(request("alerts/a/investigate", "POST")).rejects.toThrow("AI timed out");
});
it("aborts a stalled request", async () => {
  vi.useFakeTimers();
  vi.stubGlobal(
    "fetch",
    (_path: string, o: RequestInit) =>
      new Promise((_, reject) => o.signal?.addEventListener("abort", () => reject(Error("abort")))),
  );
  const assertion = expect(request("alerts/a/investigate", "POST")).rejects.toThrow(
    "Request timed out",
  );
  await vi.advanceTimersByTimeAsync(185000);
  await assertion;
});
