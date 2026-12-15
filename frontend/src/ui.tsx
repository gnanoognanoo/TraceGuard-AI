import { useEffect, useRef, useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight, Inbox, Search, X } from "lucide-react";
import { type Alert, type EventRow, date, time } from "./api";

export function Badge({ children, tone = "" }: { children: ReactNode; tone?: string }) {
  return <span className={"badge " + tone}>{children}</span>;
}
export function Source({ alert }: { alert: Alert }) {
  return alert.source === "traceguard" ? (
    <Badge tone="mint">TraceGuard</Badge>
  ) : (
    <Badge tone="violet">
      {alert.origin === "manager-test" ? "Wazuh · manager test" : "Wazuh · offline"}
    </Badge>
  );
}
export function Mapping({ alert }: { alert: Alert }) {
  return (
    <div className="flex gap-1 flex-wrap">
      {alert.mitre.known_ids.map((id) => (
        <Badge key={id} tone="blue">
          {id}
        </Badge>
      ))}
      {alert.mitre.unknown_ids.map((id) => (
        <Badge key={id} tone="amber">
          {id} unknown
        </Badge>
      ))}
      {alert.mitre.status === "missing" && <span className="muted">Unmapped</span>}
    </div>
  );
}
export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="empty">
      <Inbox size={26} />
      {children}
    </div>
  );
}
export function Sheet({
  label,
  close,
  children,
}: {
  label: string;
  close: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={label}
      onCancel={close}
      onClick={(e) => {
        if (e.target === ref.current) close();
      }}
    >
      <div className="sheet">
        <div className="row">
          <h2>{label}</h2>
          <button className="icon" aria-label="Close" onClick={close}>
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
export function Evidence({ events }: { events: EventRow[] }) {
  return (
    <div className="evidence">
      {events.map((e) => (
        <div key={e.event_id}>
          <div className="row">
            <strong className="mono">{e.event_id}</strong>
            <span>
              {date(e.timestamp)} · {time(e.timestamp)} UTC
            </span>
          </div>
          <p>
            {e.account} · {e.source_ip} · Windows {e.windows_event_id}
          </p>
          <small>
            {e.source_file} · line {e.source_line}
          </small>
        </div>
      ))}
      {!events.length && <Empty>No linked events found.</Empty>}
    </div>
  );
}
export function Browse<T>({
  rows,
  options,
  group,
  text,
  render,
  newest = "Newest first",
  oldest = "Oldest first",
  initial = "",
}: {
  rows: T[];
  options: string[];
  group: (r: T) => string | string[];
  text: (r: T) => string;
  render: (rs: T[]) => ReactNode;
  newest?: string;
  oldest?: string;
  initial?: string;
}) {
  const [search, setSearch] = useState(initial),
    [filter, setFilter] = useState(""),
    [reverse, setReverse] = useState(false),
    [page, setPage] = useState(0);
  const matches = rows.filter(
    (r) =>
      (!filter || [group(r)].flat().includes(filter)) &&
      text(r).toLowerCase().includes(search.trim().toLowerCase()),
  );
  if (reverse) matches.reverse();
  const size = 6,
    last = Math.max(0, Math.ceil(matches.length / size) - 1),
    active = Math.min(last, page);
  return (
    <section className="card browser">
      <div className="toolbar">
        <label className="search">
          <Search />
          <input
            aria-label="Search records"
            placeholder="Search records…"
            value={search}
            onChange={(e) => {
              setPage(0);
              setSearch(e.target.value);
            }}
          />
        </label>
        <select
          aria-label="Filter records"
          value={filter}
          onChange={(e) => {
            setPage(0);
            setFilter(e.target.value);
          }}
        >
          <option value="">All types</option>
          {options.map((o) => (
            <option key={o}>{o}</option>
          ))}
        </select>
        <select
          aria-label="Sort records"
          value={reverse ? "reverse" : "default"}
          onChange={(e) => {
            setReverse(e.target.value === "reverse");
            setPage(0);
          }}
        >
          <option value="default">{newest}</option>
          <option value="reverse">{oldest}</option>
        </select>
      </div>
      {matches.length ? (
        render(matches.slice(active * size, active * size + size))
      ) : (
        <Empty>
          {rows.length
            ? "No matches. Change your search or filter."
            : "No records yet. Import samples to begin."}
        </Empty>
      )}
      <footer className="row">
        <span>{matches.length} results</span>
        <div className="flex items-center gap-3">
          <button
            className="icon"
            aria-label="Previous page"
            disabled={!active}
            onClick={() => setPage(active - 1)}
          >
            <ChevronLeft />
          </button>
          {active + 1} / {last + 1}
          <button
            className="icon"
            aria-label="Next page"
            disabled={active === last}
            onClick={() => setPage(active + 1)}
          >
            <ChevronRight />
          </button>
        </div>
      </footer>
    </section>
  );
}
