import { useEffect, useRef, useState } from "react";
import {
  ArrowRight,
  ChartNoAxesCombined,
  Check,
  ChevronDown,
  ChevronRight,
  Database,
  FileText,
  FileClock,
  FlaskConical,
  History as Clock,
  LayoutDashboard,
  ListFilter,
  PanelLeft,
  RefreshCw,
  Search,
  Settings2,
  ShieldAlert,
  Sparkles,
  Upload,
  Waypoints,
  X,
} from "lucide-react";
import {
  type Alert,
  type Data,
  type EventRow,
  type Native,
  type Status,
  date,
  errorText,
  key,
  loadData,
  request,
  stamp,
  title,
} from "./api";
import { AlertDetails, Alerts, Events, Intel, Overview, Timeline } from "./Monitor";
import { Workspace, History, Evaluation, Settings } from "./Review";
import { Badge, Empty, Evidence, Sheet } from "./ui";
import { Reports } from "./Reports";

const routes = [
  ["overview", "Overview", LayoutDashboard, "Security overview", "Monitor"],
  ["events", "Event explorer", ListFilter, "Security events"],
  ["alerts", "Security alerts", ShieldAlert, "Security alerts"],
  ["timeline", "Incident timeline", FileClock, "Incident timeline"],
  ["workspace", "AI investigations", Sparkles, "AI investigations", "Intelligence"],
  ["mitre", "MITRE ATT&CK", Waypoints, "MITRE ATT&CK"],
  ["history", "Review history", Clock, "Investigation history"],
  ["reports", "Reports", FileText, "Incident reports"],
  ["evaluation", "AI evaluation", ChartNoAxesCombined, "AI evaluation"],
  ["settings", "System health", Settings2, "System health & settings", "System"],
] as const;
const samples = [
  ["Windows logons", "events/ingest-sample"],
  ["Context · requires Windows logons", "context/ingest-sample"],
  ["Wazuh · offline", "wazuh/ingest-sample"],
  ["Wazuh · MITRE tags", "wazuh/ingest-mitre-sample"],
];
function Logo() {
  return (
    <svg viewBox="0 0 36 40" width="34" height="38" fill="none" aria-hidden="true">
      <path
        d="M18 2 33 8v11q-1 12-15 19Q4 31 3 19V8Z"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinejoin="round"
      />
      <path
        d="M3 20h9l4-9 5 16 4-9h8"
        stroke="currentColor"
        strokeWidth="3"
        strokeLinejoin="round"
      />
    </svg>
  );
}
function current() {
  return routes.find((r) => r[0] === location.hash.slice(1)) ?? routes[0];
}
type Modal = "search" | "import" | Alert | EventRow | null;
function Finder({
  data,
  go,
  show,
}: {
  data?: Data;
  go: (s: string) => void;
  show: (m: Modal) => void;
}) {
  const [q, set] = useState("");
  const items = [
    ...routes.map(([id, label]) => ({ label, select: () => go(id) })),
    ...(data?.alerts ?? []).map((a) => ({
      label: title(a) + " · " + a.rule_id,
      select: () => show(a),
    })),
    ...(data?.events ?? []).map((e) => ({
      label: e.event_id + " · " + e.account + " · " + e.source_ip,
      select: () => show(e),
    })),
  ];
  const matches = items.filter((i) => i.label.toLowerCase().includes(q.toLowerCase()));
  return (
    <>
      <label className="search">
        <Search />
        <input
          autoFocus
          aria-label="Search workspace"
          placeholder="Find pages, alerts or events…"
          value={q}
          onChange={(e) => set(e.target.value)}
        />
      </label>
      <div className="listing">
        {matches.slice(0, 20).map((item, i) => (
          <button key={i} onClick={item.select}>
            {item.label}
            <ArrowRight />
          </button>
        ))}
        {!matches.length && <Empty>No matches.</Empty>}
      </div>
    </>
  );
}
export default function App() {
  const [reportTarget, setReportTarget] = useState("");
  const [route, setRoute] = useState(current),
    [collapsed, collapse] = useState(false),
    [mobile, setMobile] = useState(false);
  const [modal, show] = useState<Modal>(null),
    [data, setData] = useState<Data>(),
    [ai, setAI] = useState("Checking local AI…"),
    [busy, setBusy] = useState(""),
    [error, fail] = useState(""),
    [message, notify] = useState(""),
    [active, pick] = useState("");
  const [compact, setCompact] = useState(() => localStorage.getItem("compact") === "yes");
  const generation = useRef(0);
  const go = (s: string) => {
    location.hash = s;
    show(null);
    setMobile(false);
  };
  async function refresh() {
    const id = ++generation.current;
    setBusy("refresh");
    fail("");
    setAI("Checking local AI…");
    request<{ model: string }>("ai/health")
      .then((r) => {
        if (id === generation.current) setAI("Ready · " + r.model);
      })
      .catch((e) => {
        if (id === generation.current) setAI(errorText(e));
      });
    try {
      const d = await loadData();
      if (id === generation.current) setData(d);
    } catch (e) {
      if (id === generation.current) fail(errorText(e));
    } finally {
      if (id === generation.current) setBusy("");
    }
  }
  useEffect(() => {
    refresh();
    const change = () => {
      setRoute(current());
      show(null);
      setMobile(false);
      window.scrollTo(0, 0);
    };
    const keys = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        show("search");
      }
      if (e.key === "Escape") setMobile(false);
    };
    window.addEventListener("hashchange", change);
    window.addEventListener("keydown", keys);
    return () => {
      window.removeEventListener("hashchange", change);
      window.removeEventListener("keydown", keys);
    };
  }, []);
  async function act(kind: string, fn: () => Promise<string>) {
    if (busy) return;
    show(null);
    setBusy(kind);
    fail("");
    notify("");
    let issue = "";
    try {
      notify(await fn());
    } catch (e) {
      issue = errorText(e);
    }
    await refresh();
    if (issue) fail(issue);
  }
  function ingest(inputs: string[][]) {
    act("import", async () => {
      let inserted = 0,
        duplicates = 0;
      for (const [, route] of inputs) {
        const r = await request<{ inserted: number; duplicates: number }>(route, "POST");
        inserted += r.inserted;
        duplicates += r.duplicates;
      }
      return "Samples imported · " + inserted + " added · " + duplicates + " duplicates skipped.";
    });
  }
  const decide = (id: number, status: Status) =>
    act("review", async () => {
      await request("investigations/" + id + "/review", "POST", { status });
      return "Review #" + id + " saved as " + status + ".";
    });
  const run = (a: Native) =>
    act("ai", async () => {
      await request("alerts/" + a.alert_id + "/investigate", "POST");
      return "Investigation saved. Review the evidence in History.";
    });
  const investigate = (a: Native) => {
    pick(a.alert_id);
    go("workspace");
  };
  const page = route[0];
  const common = { busy: !!busy, decide };
  const days = data
    ? [...data.events.map((e) => e.timestamp), ...data.alerts.map(stamp)].sort()
    : [];
  const range = days.length
    ? [...new Set([date(days[0]), date(days.at(-1)!)])].join(" – ") + " · UTC"
    : "Local workspace · UTC";
  return (
    <div
      className={
        "layout " +
        (collapsed ? "collapsed " : "") +
        (mobile ? "mobile " : "") +
        (compact ? "compact" : "")
      }
    >
      {mobile && (
        <button
          aria-label="Close navigation"
          className="backdrop"
          onClick={() => setMobile(false)}
        />
      )}
      <aside>
        <button className="brand" onClick={() => go("overview")} aria-label="TraceGuard AI home">
          <Logo />
          <span>
            TraceGuard <em>AI</em>
          </span>
        </button>
        <nav aria-label="Workspace">
          {routes.map(([id, label, Icon, , group]) => (
            <div key={id}>
              {group && <div className="group">{group}</div>}
              <a
                href={"#" + id}
                aria-label={label}
                title={label}
                onClick={() => setMobile(false)}
                aria-current={page === id ? "page" : undefined}
              >
                <Icon />
                <span>{label}</span>
                {id === "alerts" && !!data?.alerts.length && <b>{data.alerts.length}</b>}
              </a>
            </div>
          ))}
        </nav>
        <div className="lab">
          <div className="mark mint">
            <Database />
          </div>
          <span>
            Local lab<small>Synthetic telemetry</small>
          </span>
        </div>
      </aside>
      <div className="canvas">
        <header>
          <button
            aria-label="Toggle sidebar"
            className="icon toggle"
            onClick={() =>
              window.matchMedia("(max-width: 800px)").matches
                ? setMobile(!mobile)
                : collapse(!collapsed)
            }
          >
            <PanelLeft />
          </button>
          <span className="mobile-brand">
            <Logo />
            TraceGuard AI
          </span>
          <span className="crumb">
            Workspace <ChevronRight /> <b>{route[1]}</b>
          </span>
          <button
            className="search global"
            aria-label="Open workspace search"
            onClick={() => show("search")}
          >
            <Search />
            <span>Search workspace</span>
            <kbd>Ctrl K</kbd>
          </button>
          <div className="status">
            <i className={error ? "bad" : data ? "" : "waiting"} />
            {error ? "Check API" : data ? "API connected" : "Connecting"}
          </div>
        </header>
        <main>
          <div className="heading">
            <div>
              <h1>{route[3]}</h1>
              <div className="subtitle">
                <Badge tone="amber">
                  <FlaskConical />
                  Synthetic data
                </Badge>
                <span>{range}</span>
              </div>
            </div>
            <div className="actions">
              <button
                className="secondary"
                aria-label="Refresh workspace"
                disabled={!!busy}
                onClick={() => {
                  notify("");
                  refresh();
                }}
              >
                <RefreshCw className={busy === "refresh" ? "animate-spin" : ""} />
                Refresh
              </button>
              <button className="primary" disabled={!!busy || !data} onClick={() => show("import")}>
                <Upload />
                Import samples
                <ChevronDown />
              </button>
            </div>
          </div>
          {error && (
            <div role="alert" className="notice warn">
              {error} {data && "Displayed values may be stale."}
              <button className="link" onClick={() => refresh()} disabled={!!busy}>
                Refresh
              </button>
            </div>
          )}
          {message && (
            <div className="notice" role="status">
              <Check />
              {message}
              <button aria-label="Dismiss" onClick={() => notify("")}>
                <X />
              </button>
            </div>
          )}
          {busy && busy !== "refresh" && (
            <div role="status" className="notice">
              <RefreshCw className="animate-spin" />
              {busy === "ai"
                ? "Running local inference. This may take up to three minutes…"
                : busy === "review"
                  ? "Saving review…"
                  : "Importing synthetic samples…"}
            </div>
          )}
          {!data && !error && (
            <div className="skeleton" role="status">
              Loading workspace…
            </div>
          )}
          {page === "evaluation" && <Evaluation />}
          {data && (
            <>
              {!days.length && page === "overview" && (
                <div className="notice">
                  Your local store is empty.
                  <button className="link" disabled={!!busy} onClick={() => ingest(samples)}>
                    Load all samples <ArrowRight />
                  </button>
                </div>
              )}
              {page === "overview" && <Overview data={data} go={go} open={show} />}
              {page === "events" && <Events data={data} inspect={show} />}
              {page === "alerts" && <Alerts data={data} open={show} />}
              {page === "timeline" && <Timeline data={data} open={show} inspect={show} />}
              {page === "mitre" && <Intel data={data} open={show} />}
              {page === "history" && <History data={data} {...common} />}
              {page === "reports" && (
                <Reports data={data} target={reportTarget} select={setReportTarget} />
              )}
              {page === "workspace" && (
                <Workspace
                  data={data}
                  {...common}
                  run={run}
                  running={busy === "ai"}
                  active={active}
                  pick={pick}
                  ai={ai}
                />
              )}
              {page === "settings" && (
                <Settings
                  data={data}
                  ai={ai}
                  compact={compact}
                  change={() => {
                    localStorage.setItem("compact", compact ? "no" : "yes");
                    setCompact(!compact);
                  }}
                  refresh={() => {
                    if (!busy) refresh();
                  }}
                />
              )}
            </>
          )}
        </main>
      </div>
      {modal && (
        <Sheet
          label={
            modal === "import"
              ? "Import synthetic samples"
              : modal === "search"
                ? "Search workspace"
                : "event_id" in modal
                  ? "Event details"
                  : "Alert details"
          }
          close={() => show(null)}
        >
          {modal === "search" ? (
            <Finder data={data} go={go} show={show} />
          ) : modal === "import" ? (
            <>
              <p>
                Import fixed local fixtures into SQLite. Existing records are skipped. Wazuh
                monitoring is offline.
              </p>
              <div className="listing">
                {samples.map((s) => (
                  <button key={s[1]} onClick={() => ingest([s])}>
                    {s[0]}
                    <ArrowRight />
                  </button>
                ))}
              </div>
              <button className="primary" onClick={() => ingest(samples)}>
                Import all samples
              </button>
            </>
          ) : "event_id" in modal ? (
            <>
              <Evidence events={[modal]} />
              <h3>Linked alerts</h3>
              {data?.native.some((a) => a.event_ids.includes(modal.event_id)) ? (
                data.native
                  .filter((a) => a.event_ids.includes(modal.event_id))
                  .map((a) => (
                    <button key={key(a)} className="link" onClick={() => show(a)}>
                      {title(a)}
                      <ArrowRight />
                    </button>
                  ))
              ) : (
                <p>No linked alert.</p>
              )}
            </>
          ) : (
            data && (
              <>
                <button
                  className="secondary"
                  onClick={() => {
                    setReportTarget(key(modal));
                    go("reports");
                  }}
                >
                  <FileText />
                  Create incident report
                </button>
                <AlertDetails alert={modal} data={data} investigate={investigate} />
              </>
            )
          )}
        </Sheet>
      )}
    </div>
  );
}
