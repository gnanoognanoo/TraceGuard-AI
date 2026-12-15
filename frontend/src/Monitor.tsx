import { useState } from "react";
import { ContextEvidence } from "./ContextEvidence";
import {
  Activity,
  ArrowRight,
  ChevronRight,
  Fingerprint,
  Layers3,
  ShieldAlert,
  ShieldX,
  Sparkles,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import {
  type Alert,
  type Data,
  type EventRow,
  type Native,
  date,
  key,
  stamp,
  time,
  title,
} from "./api";
import { Badge, Browse, Empty, Evidence, Mapping, Source } from "./ui";

type Props = { data: Data; open: (a: Alert) => void };
const colors = ["#32d6bd", "#9982fe"];
const who = (a: Alert) => (a.source === "traceguard" ? a.account : a.agent.name);
const source = (a: Alert) =>
  a.source === "traceguard"
    ? "TraceGuard"
    : a.origin === "manager-test"
      ? "Wazuh manager test"
      : "Wazuh offline";
const words = (a: Alert) =>
  [
    title(a),
    who(a),
    source(a),
    a.rule_id,
    a.alert_id,
    ...a.mitre.known_ids,
    ...a.mitre.unknown_ids,
    a.source === "traceguard" ? a.source_ip : a.agent.ip,
  ].join(" ");

function AlertTable({ rows, open }: { rows: Alert[]; open: Props["open"] }) {
  return (
    <div className="scroll">
      <table className="alerts">
        <thead>
          <tr>
            <th>Alert</th>
            <th>Source</th>
            <th>Account / agent</th>
            <th>MITRE ATT&CK</th>
            <th>Last seen · UTC</th>
            <th aria-label="Details" />
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={key(a)} onClick={() => open(a)}>
              <td>
                <button className="tablelink">
                  <span className={"mark " + (a.source === "traceguard" ? "rose" : "violet")}>
                    {a.source === "traceguard" ? <ShieldAlert /> : <Layers3 />}
                  </span>
                  <span>
                    {title(a)}
                    <small className="mono">{a.rule_id}</small>
                  </span>
                </button>
              </td>
              <td>
                <Source alert={a} />
              </td>
              <td className="mono">{who(a)}</td>
              <td>
                <Mapping alert={a} />
              </td>
              <td>
                {date(stamp(a))}
                <small className="mono">{time(stamp(a))}</small>
              </td>
              <td>
                <ChevronRight size={16} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AlertDetails({
  alert: a,
  data,
  investigate,
}: {
  alert: Alert;
  data: Data;
  investigate: (a: Native) => void;
}) {
  return (
    <>
      <Source alert={a} />
      <h3>{title(a)}</h3>
      <p className="mono">{a.alert_id}</p>
      <dl>
        <dt>Rule</dt>
        <dd>{a.rule_id}</dd>
        <dt>Last seen</dt>
        <dd>
          {date(stamp(a))} · {time(stamp(a))} UTC
        </dd>
        <dt>Technique tags</dt>
        <dd>
          <Mapping alert={a} />
        </dd>
        <dt>Mapping source</dt>
        <dd>
          {a.mitre.provenance} · {a.mitre.status}
        </dd>
      </dl>
      {a.source === "traceguard" ? (
        <>
          <p>{a.explanation}</p>
          <button className="primary" onClick={() => investigate(a)}>
            <Sparkles />
            Open AI workspace
          </button>
          <h3>Linked evidence ({a.event_ids.length})</h3>
          <Evidence events={data.events.filter((e) => a.event_ids.includes(e.event_id))} />
          <ContextEvidence data={a.context} />
        </>
      ) : (
        <>
          <h3>{a.origin === "manager-test" ? "Manager test evidence" : "Offline evidence"}</h3>
          <p>
            {a.origin === "manager-test"
              ? "Synthetic heartbeat from the isolated manager. No endpoint monitoring."
              : "Imported from a fictional Wazuh file. No live agent or native event links."}
          </p>
          <dl>
            <dt>Agent</dt>
            <dd>
              {a.agent.name} · {a.agent.ip ?? "No IP supplied"} · {a.agent.id}
            </dd>
            <dt>Manager</dt>
            <dd>{a.manager}</dd>
            <dt>Rule level</dt>
            <dd>{a.severity} / 16</dd>
            <dt>Fired times</dt>
            <dd>{a.firedtimes}</dd>
            <dt>Source</dt>
            <dd>
              {a.source_file} · line {a.source_line}
            </dd>
            <dt>SHA-256</dt>
            <dd className="mono">{a.evidence_sha256}</dd>
          </dl>
        </>
      )}
    </>
  );
}

export function Alerts({ data, open }: Props) {
  return (
    <Browse
      rows={data.alerts}
      options={["TraceGuard", "Wazuh offline", "Wazuh manager test"]}
      group={source}
      text={words}
      render={(rows) => <AlertTable rows={rows} open={open} />}
    />
  );
}

export function Events({ data, inspect }: { data: Data; inspect: (e: EventRow) => void }) {
  const type = (e: EventRow) => (e.windows_event_id === 4625 ? "Failed" : "Successful");
  return (
    <Browse
      rows={[...data.events].reverse()}
      options={["Failed", "Successful"]}
      group={type}
      text={(r) => Object.values(r).join(" ")}
      render={(rows) => (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {[
                  "Event ID",
                  "Timestamp · UTC",
                  "Logon",
                  "Windows ID",
                  "Account",
                  "Source IP",
                  "",
                ].map((s) => (
                  <th key={s}>{s}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.event_id} onClick={() => inspect(r)}>
                  <td>
                    <button className="tablelink mono">{r.event_id}</button>
                  </td>
                  <td>
                    {date(r.timestamp)} · {time(r.timestamp)}
                  </td>
                  <td>
                    <Badge tone={type(r) === "Failed" ? "rose" : "mint"}>{type(r)}</Badge>
                  </td>
                  <td>{r.windows_event_id}</td>
                  <td>{r.account}</td>
                  <td className="mono">{r.source_ip}</td>
                  <td>
                    <ChevronRight size={16} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    />
  );
}

export function Timeline({ data, open, inspect }: Props & { inspect: (e: EventRow) => void }) {
  const entries = [
    ...data.events.map((e) => ({
      id: e.event_id,
      at: e.timestamp,
      kind: "Windows",
      name: e.windows_event_id === 4625 ? "Failed logon" : "Successful logon",
      sub: e.account + " · " + e.source_ip,
      show: () => inspect(e),
    })),
    ...data.alerts.map((a) => ({
      id: key(a),
      at: stamp(a),
      kind: source(a),
      name: title(a),
      sub: who(a) + " · " + a.rule_id,
      show: () => open(a),
    })),
  ].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  return (
    <Browse
      rows={entries}
      options={["Windows", "TraceGuard", "Wazuh offline", "Wazuh manager test"]}
      group={(r) => r.kind}
      text={(r) => [r.name, r.id, r.sub, r.at].join(" ")}
      render={(rows) => (
        <div className="timeline">
          {rows.map((r) => (
            <button key={r.id} onClick={r.show}>
              <span>
                {date(r.at)}
                <small className="mono">{time(r.at)} UTC</small>
              </span>
              <i />
              <span>
                <b>{r.name}</b>
                <small>{r.sub}</small>
              </span>
              <Badge
                tone={r.kind === "Windows" ? "blue" : r.kind === "TraceGuard" ? "mint" : "violet"}
              >
                {r.kind}
              </Badge>
              <ChevronRight />
            </button>
          ))}
        </div>
      )}
    />
  );
}

export function Intel({ data, open }: Props) {
  const { catalog, alerts } = data;
  return (
    <>
      <p className="note">
        Enterprise ATT&CK v{catalog.version} · Local revision {catalog.revision}. All mappings are
        suspected. Unknown IDs are outside this catalog.
      </p>
      <Browse
        rows={[...catalog.techniques].sort((a, b) => a.id.localeCompare(b.id))}
        options={[...new Set(catalog.techniques.flatMap((t) => t.tactics))]}
        group={(t) => t.tactics}
        text={(t) => [t.id, t.name, ...t.tactics].join(" ")}
        newest="ID ascending"
        oldest="ID descending"
        render={(rows) => (
          <div className="tiles">
            {rows.map((t) => (
              <article key={t.id}>
                <Badge tone="blue">{t.id}</Badge>
                <h3>{t.name}</h3>
                <p>
                  {t.tactics.join(", ")} · v{t.version}
                </p>
                {alerts.some((a) => a.mitre.known_ids.includes(t.id)) ? (
                  alerts
                    .filter((a) => a.mitre.known_ids.includes(t.id))
                    .map((a) => (
                      <button className="link" key={key(a)} onClick={() => open(a)}>
                        {title(a)} <ArrowRight />
                      </button>
                    ))
                ) : (
                  <small>No linked alerts</small>
                )}
              </article>
            ))}
          </div>
        )}
      />
      {alerts
        .filter((a) => a.mitre.unknown_ids.length)
        .map((a) => (
          <button key={key(a)} className="link" onClick={() => open(a)}>
            Unknown · {a.mitre.unknown_ids.join(", ")} · {title(a)} <ArrowRight />
          </button>
        ))}
    </>
  );
}

function EventChart({ events }: { events: EventRow[] }) {
  const [seconds, set] = useState(45);
  if (!events.length) return <Empty>Import the Windows sample to chart logons.</Empty>;
  const first = Date.parse(events[0].timestamp),
    last = Date.parse(events.at(-1)!.timestamp);
  const step = Math.max(seconds, Math.ceil((last - first) / 60000)) * 1000;
  const points = Array.from({ length: Math.floor((last - first) / step) + 1 }, (_, i) => ({
    at: new Date(first + i * step).toISOString(),
    Failed: 0,
    Successful: 0,
  }));
  events.forEach(
    (e) =>
      points[Math.floor((Date.parse(e.timestamp) - first) / step)][
        e.windows_event_id === 4625 ? "Failed" : "Successful"
      ]++,
  );
  return (
    <>
      <div className="row">
        <h2>Event activity</h2>
        <select aria-label="Time interval" value={seconds} onChange={(e) => set(+e.target.value)}>
          {[15, 30, 45, 60].map((n) => (
            <option key={n} value={n}>
              {n} sec
            </option>
          ))}
        </select>
      </div>
      <div className="legend">
        <span>
          <i />
          Failed logons
        </span>
        <span>
          <i />
          Successful logons
        </span>
      </div>
      <div className="graph">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={points} margin={{ left: -32, right: 24, top: 8, bottom: 0 }}>
            <defs>
              {colors.map((c, i) => (
                <linearGradient key={c} id={"fill" + i} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={c} stopOpacity=".33" />
                  <stop offset="100%" stopColor={c} stopOpacity=".015" />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid vertical={false} stroke="#293342" strokeDasharray="4 4" />
            <XAxis
              tick={{ fill: "#a5b5ca", fontSize: 11 }}
              dataKey="at"
              tickFormatter={(s) => time(s)}
              minTickGap={22}
              tickMargin={10}
              tickLine={false}
              axisLine={false}
            />
            <YAxis
              tick={{ fill: "#a5b5ca", fontSize: 11 }}
              tickCount={3}
              allowDecimals={false}
              tickLine={false}
              axisLine={false}
              width={60}
              tickMargin={10}
            />
            <Tooltip
              labelFormatter={(v) => time(String(v)) + " UTC"}
              contentStyle={{ background: "#111b29", border: "1px solid #384759", borderRadius: 8 }}
            />
            {["Failed", "Successful"].map((k, i) => (
              <Area
                key={k}
                dataKey={k}
                type="monotone"
                stroke={colors[i]}
                strokeWidth={2.4}
                fill={"url(#fill" + i + ")"}
                dot={{ r: 3, fill: colors[i], stroke: "#101721", strokeWidth: 1.5 }}
                isAnimationActive={false}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </>
  );
}

export function Overview({ data, open, go }: Props & { go: (s: string) => void }) {
  const failed = data.events.filter((e) => e.windows_event_id === 4625).length;
  const probes = data.alerts.filter(
    (a) => a.source === "wazuh" && a.origin === "manager-test",
  ).length;
  const split = [
    { name: "TraceGuard", value: data.native.length },
    { name: "Wazuh · offline", value: data.alerts.length - data.native.length - probes },
    ...(probes ? [{ name: "Wazuh · manager test", value: probes }] : []),
  ];
  const mapped = new Set(data.alerts.flatMap((a) => a.mitre.known_ids)).size;
  const metrics = [
    {
      label: "Total events",
      value: data.events.length,
      icon: Activity,
      tone: "mint",
      caption: new Set(data.events.map((e) => e.account)).size + " unique accounts",
      target: "events",
    },
    {
      label: "Failed logons",
      value: failed,
      icon: ShieldX,
      tone: "rose",
      caption: data.events.length
        ? ((100 * failed) / data.events.length).toFixed(1) + "% of events"
        : "No events",
      target: "events",
    },
    {
      label: "Security alerts",
      value: data.alerts.length,
      icon: ShieldAlert,
      tone: "amber",
      caption:
        data.native.length +
        " native · " +
        split[1].value +
        " offline" +
        (probes ? " · " + probes + " test" : ""),
      target: "alerts",
    },
    {
      label: "Mapped techniques",
      value: mapped,
      icon: Fingerprint,
      tone: "violet",
      caption: "MITRE ATT&CK",
      target: "mitre",
    },
  ];
  return (
    <>
      <div className="stats">
        {metrics.map((m) => (
          <button className="card metric" key={m.label} onClick={() => go(m.target)}>
            <span className={"mark " + m.tone}>
              <m.icon />
            </span>
            <span>{m.label}</span>
            <strong>{m.value}</strong>
            <small>{m.caption}</small>
          </button>
        ))}
      </div>
      <div className="panels">
        <section className="card chart">
          <EventChart events={data.events} />
        </section>
        <section className="card chart">
          <h2>Alert sources</h2>
          {data.alerts.length ? (
            <>
              <div className="donut">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      innerRadius="73%"
                      outerRadius="96%"
                      startAngle={90}
                      endAngle={-270}
                      paddingAngle={3}
                      data={split}
                      dataKey="value"
                      stroke="none"
                      cornerRadius={4}
                      isAnimationActive={false}
                    >
                      {[...colors, "#f7bd64"].map((c) => (
                        <Cell key={c} fill={c} />
                      ))}
                    </Pie>
                  </PieChart>
                </ResponsiveContainer>
                <div>
                  <strong>{data.alerts.length}</strong>
                  <small>Total alerts</small>
                </div>
              </div>
              <div className="legend sources">
                {split.map((d) => (
                  <span key={d.name}>
                    <i />
                    {d.name}
                    <b>{d.value}</b>
                  </span>
                ))}
              </div>
            </>
          ) : (
            <Empty>No alerts to display.</Empty>
          )}
        </section>
      </div>
      <section className="card">
        <div className="row cardtitle">
          <h2>Recent alerts</h2>
          <button className="link" onClick={() => go("alerts")}>
            View all <ArrowRight />
          </button>
        </div>
        {data.alerts.length ? (
          <AlertTable rows={data.alerts.slice(0, 5)} open={open} />
        ) : (
          <Empty>Import a synthetic sample to see alerts.</Empty>
        )}
      </section>
    </>
  );
}
