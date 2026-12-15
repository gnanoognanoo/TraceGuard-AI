import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Reports, verifyFiles } from "./Reports";
import type { Data, Native, Review } from "./api";

const alert: Native = {
  source: "traceguard",
  name: "Sample alert",
  alert_id: "a".repeat(64),
  rule_id: "TG-AUTH-001",
  first_seen: "2026-01-01T00:00:00Z",
  last_seen: "2026-01-01T00:05:00Z",
  account: "lab-demo",
  source_ip: "192.0.2.1",
  event_ids: ["demo-001"],
  explanation: "Test",
  mitre: {
    known_ids: [],
    unknown_ids: [],
    status: "missing",
    provenance: "test",
    catalog_version: "20.1",
  },
};
const data: Data = {
  native: [alert],
  alerts: [alert],
  version: "1",
  reviews: [],
  events: [],
  catalog: { version: "1", revision: 1, techniques: [] },
};
const file = {
  sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  base64: "YWJj",
};
const bundle = {
  report_id: "TG-" + "a".repeat(32),
  generated_at: "2026-01-01T00:00:00Z",
  artifacts: { html: file, json: file },
};
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("blocks filenames outside the report ID format", async () => {
  await expect(verifyFiles({ ...bundle, report_id: "../other" })).rejects.toThrow(
    "Invalid report ID",
  );
});
it("blocks all downloads if one hash differs", async () => {
  const digest = vi.fn(
    async () => Uint8Array.from(file.sha256.match(/../g)!, (x) => parseInt(x, 16)).buffer,
  );
  vi.stubGlobal("crypto", { subtle: { digest } });
  await expect(
    verifyFiles({
      ...bundle,
      artifacts: { ...bundle.artifacts, json: { ...file, sha256: "0".repeat(64) } },
    }),
  ).rejects.toThrow("Checksum mismatch");
  expect(digest).toHaveBeenCalledTimes(2);
});
it("explains an empty store", () => {
  render(<Reports data={{ ...data, native: [], alerts: [] }} target="" select={() => {}} />);
  screen.getByText(/Import samples/);
});
it("requests the selected stored investigation without sending any report text", async () => {
  const fetcher = vi
    .fn()
    .mockResolvedValue(
      new Response(JSON.stringify({ detail: "Evidence changed" }), { status: 409 }),
    );
  vi.stubGlobal("fetch", fetcher);
  const reviews = [
    {
      id: 5,
      alert_id: alert.alert_id,
      review_status: "rejected",
      created_at: "2026-01-01",
      model: "mock:fixture",
      validation: "verified",
      evidence_current: true,
      findings: null,
    },
  ] as Review[];
  render(<Reports data={{ ...data, reviews }} target="" select={() => {}} />);
  screen.getByText(/AI conclusions will be withheld/);
  fireEvent.change(screen.getByLabelText(/Stored investigation/), { target: { value: "5" } });
  fireEvent.click(screen.getByText("Generate report"));
  await screen.findByText(/Evidence changed/);
  expect(fetcher).toHaveBeenCalledWith(
    "/api/v1/reports/traceguard/" + alert.alert_id + "/5",
    expect.objectContaining({ method: "POST", body: undefined }),
  );
});
