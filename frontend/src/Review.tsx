import { useState } from "react";
import { ContextEvidence } from "./ContextEvidence";
import { Sparkles, ChevronRight, LoaderCircle } from "lucide-react";
import { type Review, type Data, type Native, type Status, statuses, stamp } from "./api";
import { Browse, Evidence, Badge, Empty } from "./ui";
import { Benchmark } from "./Benchmark";
import { ContextBenchmark } from "./ContextBenchmark";

type Props = { data: Data; busy: boolean; decide: (id: number, status: Status) => void };
function Findings({ record: r, decide, busy }: Omit<Props, "data"> & { record: Review }) {
  const f = r.findings;
  return (
    <section className="card detail">
      <div className="row">
        <h2>Investigation #{r.id}</h2>
        <Badge tone="blue">{r.review_status}</Badge>
      </div>
      <p>
        {r.created_at} UTC · {r.model} · {r.prompt_version} · {r.validation}
      </p>
      <small className="mono">Digest · {r.model_digest ?? "Unavailable"}</small>
      {!r.evidence_current && (
        <p className="warn">Evidence changed. Request a new investigation before accepting.</p>
      )}
      <div className="review-grid">
        <div>
          <h3 className="mint">Verified facts at capture</h3>
          <p>{f?.incident_summary}</p>
          <Evidence events={r.snapshot.events} />
          <ContextEvidence data={r.snapshot.context} />
        </div>
        <div>
          {f ? (
            <>
              <h3 className="violet">AI interpretation · {r.interpretation}</h3>
              {r.interpretation === "ambiguous" && (
                <p>
                  Abstained. The available evidence does not distinguish benign from suspicious
                  activity.
                </p>
              )}
              <p>
                {f.assessment} Suspected mapping · {f.suspected_mitre_techniques.join(", ")}
              </p>
              <p>Suggested check · {f.defensive_recommendations.join(" ")}</p>
              <h3 className="amber">Unknown information</h3>
              <p>
                {f.uncertainty} Missing evidence · {f.missing_evidence.join(" ")}
              </p>
            </>
          ) : (
            <p className="warn">Output withheld. Validation result · {r.validation}</p>
          )}
          <h3>Human review</h3>
          <p>Acceptance records usefulness only. No incident is confirmed.</p>
          <div className="flex flex-wrap gap-2">
            {statuses.map((status) => (
              <button
                key={status}
                className={r.review_status === status ? "primary" : "secondary"}
                disabled={
                  busy ||
                  status === r.review_status ||
                  (status === "accepted" && (!f || !r.evidence_current))
                }
                onClick={() => decide(r.id, status)}
              >
                {status}
              </button>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

export function History({ data, decide, busy }: Props) {
  const [id, set] = useState<number>();
  const selected = data.reviews.find((r) => r.id === id);
  if (!data.reviews.length) return <Empty>Run a local AI investigation to create a review.</Empty>;
  return (
    <>
      <Browse
        rows={data.reviews}
        group={(r) => r.review_status}
        options={[...statuses]}
        text={(r) =>
          [
            r.id,
            r.model,
            r.validation,
            r.interpretation,
            r.alert_id,
            r.created_at,
            ...r.snapshot.events.map((e) => e.event_id),
          ].join(" ")
        }
        render={(rows) => (
          <div className="listing">
            {rows.map((r) => (
              <button key={r.id} onClick={() => set(r.id)} aria-pressed={r.id === id}>
                #{r.id} · {r.model} · {r.created_at} UTC · {r.validation}
                <Badge tone="blue">{r.review_status}</Badge>
                <ChevronRight />
              </button>
            ))}
          </div>
        )}
      />
      {selected && <Findings record={selected} decide={decide} busy={busy} />}
    </>
  );
}

export function Workspace({
  data,
  decide,
  busy,
  run,
  running,
  active,
  pick,
  ai,
}: Props & {
  run: (a: Native) => void;
  running: boolean;
  active: string;
  pick: (s: string) => void;
  ai: string;
}) {
  const a = data.native.find((r) => r.alert_id === active) ?? data.native[0];
  if (!a)
    return (
      <Empty>
        Import Windows events to create a native alert. Offline Wazuh alerts are excluded.
      </Empty>
    );
  const latest = data.reviews.find((r) => r.alert_id === a.alert_id);
  return (
    <>
      <section className="card detail">
        <h2>Investigate a native alert</h2>
        <select
          aria-label="Native alert"
          disabled={busy}
          value={a.alert_id}
          onChange={(e) => pick(e.target.value)}
        >
          {data.native.map((r) => (
            <option key={r.alert_id} value={r.alert_id}>
              {r.rule_id} · {r.account} · {r.source_ip} · {r.last_seen}
            </option>
          ))}
        </select>
        <p>{a.explanation}</p>
        <details>
          <summary>Current evidence ({a.event_ids.length})</summary>
          <Evidence events={data.events.filter((e) => a.event_ids.includes(e.event_id))} />
        </details>
        <ContextEvidence data={a.context} />
        <p>{ai}</p>
        {!ai.startsWith("Ready") && !ai.startsWith("Checking") && (
          <p>
            Start with <code>npm start -- --ai</code> and check System health. The model must be
            installed locally and offline.
          </p>
        )}
        <button
          className="primary"
          disabled={busy || !ai.startsWith("Ready")}
          onClick={() => run(a)}
        >
          {running ? (
            <>
              <LoaderCircle className="animate-spin" />
              Processing locally…
            </>
          ) : (
            <>
              <Sparkles />
              Run investigation
            </>
          )}
        </button>
      </section>
      {latest && <Findings record={latest} decide={decide} busy={busy} />}
    </>
  );
}

// Immutable, reviewed Task 10 observations. The API has no benchmark endpoint.
const cases = [
  ["stale-sync", "Benign", "Suspicious", 9.069],
  ["unclear-cluster", "Ambiguous", "Suspicious", 5.55],
  ["dense-burst", "Suspicious", "Suspicious", 5.62],
] as const;
export function Evaluation() {
  return (
    <>
      <ContextBenchmark />
      <Benchmark />
      <section className="card detail">
        <div className="flex flex-wrap gap-2">
          <Badge tone="violet">Task 10 snapshot</Badge>
          <Badge>qwen3:8b · auth-review-v3</Badge>
        </div>
        <h2>33.33% classification accuracy</h2>
        <p>
          1 correct out of 3 cases. Both the rule and the model labeled every case suspicious. This
          small synthetic sample cannot establish general accuracy.
        </p>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                {["Scenario", "Hidden label", "Baseline", "Qwen3", "Latency"].map((s) => (
                  <th key={s}>{s}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {cases.map(([name, label, prediction, seconds]) => (
                <tr key={name}>
                  <td>{name}</td>
                  <td>{label}</td>
                  <td>{prediction}</td>
                  <td>
                    <Badge tone={prediction === label ? "mint" : "amber"}>{prediction}</Badge>
                  </td>
                  <td>{seconds.toFixed(3)} s</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p>
          Full deterministic baseline · 9 / 27 correct. Initial v2 output failed validation in 3 / 3
          cases. The revised schema allows one recommendation and one gap.
        </p>
      </section>
      <div className="panels">
        <section className="card detail">
          <h2>Evidence quality · v3</h2>
          <dl>
            <dt>Exact references</dt>
            <dd>3 / 3</dd>
            <dt>Unsupported</dt>
            <dd>0 / 3</dd>
            <dt>Invalid</dt>
            <dd>0 / 3</dd>
          </dl>
          <p>Exact IDs do not establish intent or confirm a compromise.</p>
        </section>
        <section className="card detail">
          <h2>Same-case latency</h2>
          <p>Cold · 9.069 s</p>
          <div className="bar" />
          <p>Warm · 5.299 s</p>
          <div className="bar warm" />
          <small>Warm repeat excluded from scoring.</small>
        </section>
      </div>
    </>
  );
}

export function WazuhStatus({ data }: { data: Data }) {
  const tests = data.alerts.filter((a) => a.source === "wazuh" && a.origin === "manager-test");
  return (
    <>
      {tests.length ? (
        <span>
          Manager test imports · {tests.length} · Latest alert {stamp(tests[0])}
        </span>
      ) : (
        <span>Offline mode · No manager test evidence</span>
      )}
      <small>Current cluster health unverified · No continuous monitoring</small>
    </>
  );
}

export function Settings({
  data,
  ai,
  compact,
  change,
  refresh,
}: {
  data: Data;
  ai: string;
  compact: boolean;
  change: () => void;
  refresh: () => void;
}) {
  return (
    <>
      <section className="card detail">
        <h2>Local services</h2>
        <dl>
          <dt>FastAPI</dt>
          <dd>Connected · v{data.version}</dd>
          <dt>SQLite</dt>
          <dd>Readable · {data.events.length} events</dd>
          <dt>Ollama</dt>
          <dd>{ai}</dd>
          <dt>Wazuh</dt>
          <dd>
            <WazuhStatus data={data} />
          </dd>
          <dt>MITRE ATT&CK</dt>
          <dd>Local catalog v{data.catalog.version}</dd>
        </dl>
        <button className="secondary" onClick={refresh}>
          Recheck services
        </button>
      </section>
      <section className="card detail">
        <h2>Display preferences</h2>
        <label className="flex items-center gap-3">
          <input type="checkbox" checked={compact} onChange={change} /> Compact table rows
        </label>
        <p>
          Saved in this browser. Timestamps use UTC. AI access is controlled by the local startup
          command.
        </p>
      </section>
    </>
  );
}
