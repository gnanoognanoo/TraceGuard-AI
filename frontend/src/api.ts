export type EventRow = {
  event_id: string;
  timestamp: string;
  account: string;
  source_ip: string;
  windows_event_id: 4624 | 4625;
  source_file: string;
  source_line: number;
};
type Mapping = {
  known_ids: string[];
  unknown_ids: string[];
  status: string;
  provenance: string;
  catalog_version: string;
};
type BaseAlert = { alert_id: string; rule_id: string; mitre: Mapping };
export type ContextData = {
  records: { id: string; kind: string; value: string; source: string; timestamp: string }[];
  missing: string[];
  conflicts: string[];
};
export type Native = BaseAlert & {
  context?: ContextData | null;
  source: "traceguard";
  name: string;
  first_seen: string;
  last_seen: string;
  account: string;
  source_ip: string;
  explanation: string;
  event_ids: string[];
};
export type Imported = BaseAlert & {
  source: "wazuh";
  description: string;
  timestamp: string;
  severity: number;
  origin?: "offline" | "manager-test";
  agent: { name: string; ip?: string; id: string };
  manager: string;
  source_file: string;
  source_line: number;
  evidence_sha256: string;
  firedtimes: number;
};
export type Alert = Native | Imported;
export type Technique = { id: string; name: string; tactics: string[]; version: string };
export type Catalog = { version: string; revision: number; techniques: Technique[] };
export const statuses = ["pending", "needs-review", "accepted", "rejected"] as const;
export type Status = (typeof statuses)[number];
export type Review = {
  id: number;
  alert_id: string;
  created_at: string;
  review_status: Status;
  model: string;
  model_digest: string | null;
  prompt_version: string;
  validation: string;
  evidence_current: boolean;
  snapshot: { events: EventRow[]; mapping: Mapping; context?: ContextData };
  interpretation: string | null;
  findings: null | {
    assessment: string;
    uncertainty: string;
    defensive_recommendations: string[];
    missing_evidence: string[];
    incident_summary: string;
    suspected_mitre_techniques: string[];
  };
};
export type Data = {
  events: EventRow[];
  alerts: Alert[];
  native: Native[];
  catalog: Catalog;
  reviews: Review[];
  version: string;
};
export function title(a: Alert) {
  return a.source === "traceguard" ? a.name : a.description;
}
export function stamp(a: Alert) {
  return a.source === "traceguard" ? a.last_seen : a.timestamp;
}
export function key(a: Alert) {
  return a.source === "traceguard" ? a.alert_id : a.manager + "/" + a.alert_id;
}
export function time(s: string) {
  return new Date(s).toISOString().slice(11, 19);
}
export function date(s: string) {
  return new Date(s).toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  });
}
export const errorText = (error: unknown) =>
  error instanceof Error ? error.message : "Request failed.";
export async function request<T>(route: string, method = "GET", body?: object): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    route.endsWith("/investigate") ? 185000 : route.startsWith("reports/") ? 40000 : 25000,
  );
  try {
    const response = await fetch(route === "health" ? "/health" : "/api/v1/" + route, {
      method,
      signal: controller.signal,
      redirect: "error",
      credentials: "omit",
      headers: {
        "X-TraceGuard": "dashboard",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (response.status === 504) {
      if (route.startsWith("reports/"))
        throw new Error("Report generation timed out. Retry the export.");
      if (route.endsWith("/investigate"))
        throw new Error("AI timed out. Check history before retrying.");
      throw new Error("Request timed out. Refresh before retrying.");
    }
    if (!response.ok) {
      const details = await response.json().catch(() => ({}));
      throw new Error(
        typeof details.detail === "string"
          ? details.detail + " (" + response.status + ")"
          : "Request failed (" + response.status + "). Check the local API and retry.",
      );
    }
    return await response.json();
  } catch (e) {
    if (controller.signal.aborted) throw new Error("Request timed out. Refresh before retrying.");
    if (e instanceof TypeError || e instanceof SyntaxError)
      throw new Error("Cannot reach the local API. Check the dashboard server and retry.");
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

export async function loadData(): Promise<Data> {
  const [health, events, native, imports, catalog] = await Promise.all([
    request<{ version: string }>("health"),
    request<EventRow[]>("events"),
    request<Native[]>("alerts"),
    request<Imported[]>("wazuh/alerts"),
    request<Catalog>("mitre/techniques"),
  ]);
  const alerts: Alert[] = [...native, ...imports].sort(
    (a, b) => Date.parse(stamp(b)) - Date.parse(stamp(a)),
  );
  const reviews = (
    await Promise.all(
      native.map((a) => request<Review[]>("alerts/" + a.alert_id + "/investigations")),
    )
  )
    .flat()
    .sort((a, b) => b.id - a.id);
  return { version: health.version, events, alerts, native, catalog, reviews };
}
