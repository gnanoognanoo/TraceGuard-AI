import { render, screen } from "@testing-library/react";
import { it } from "vitest";
import { WazuhStatus } from "./Review";
import type { Data } from "./api";

it("distinguishes captured probes from offline samples without asserting service health", () => {
  const data = { alerts: [{ source: "wazuh", origin: "offline" }] } as Data;
  const view = render(<WazuhStatus data={data} />);
  screen.getByText(/No manager test evidence/);
  view.rerender(
    <WazuhStatus
      data={
        {
          alerts: [{ source: "wazuh", origin: "manager-test", timestamp: "2026-01-01T00:00:00Z" }],
        } as Data
      }
    />,
  );
  screen.getByText(/Manager test imports · 1/);
  screen.getByText(/cluster health unverified/);
  view.unmount();
});
