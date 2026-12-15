import { useState } from "react";
import { Download } from "lucide-react";
import snapshot from "./benchmark.json";
import { Badge } from "./ui";

const cohorts = {
  held_out: "Held-out",
  development: "Development",
  all: "All cases",
  matched_v3: "Task 10 subset",
};
type Method = keyof typeof snapshot.scores.held_out;
type Score = (typeof snapshot.scores)[keyof typeof cohorts][Method];
export const scores: Record<keyof typeof cohorts, Record<string, Score>> = snapshot.scores;
const pct = (n: number | null) => (n == null ? "—" : (100 * n).toFixed(2) + "%");
const seconds = (n: number | null) => (n == null ? "—" : n.toFixed(n < 0.01 ? 5 : 2) + " s");
const modelName = (key: string) =>
  key === "TG-AUTH-001" ? "Rule baseline" : key.endsWith("(v3)") ? "Qwen3 8B · v3" : key + " · v4";

export function Benchmark() {
  const [split, change] = useState<keyof typeof cohorts>("held_out");
  const [model, pick] = useState(snapshot.selected);
  const results = scores[split];
  const rows = Object.entries(results);
  const selected = rows.find(([name]) => name === model)![1];
  const best = rows.find(([name]) => name === snapshot.selected)![1];
  const timing = Object.entries(scores.all);
  return (
    <>
      <section className="card detail">
        <div className="flex flex-wrap items-center gap-3">
          <Badge tone="mint">Task 13 · {snapshot.prompt}</Badge>
          <Badge>Local replay · {snapshot.started.slice(0, 10)}</Badge>
          <a
            download="traceguard-task13-summary.json"
            className="link"
            href={
              "data:application/json;charset=utf-8," +
              encodeURIComponent(JSON.stringify(snapshot, null, 2))
            }
          >
            <Download />
            Export metrics
          </a>
        </div>
        <h2>How well does the model distinguish alert patterns?</h2>
        <p>
          All three v4 models deferred every case. The development comparison selected{" "}
          {snapshot.selected} for assisted review on speed after a quality tie. No model
          demonstrated reliable classification.
        </p>
        <div className="flex gap-2 flex-wrap">
          {(Object.keys(cohorts) as (keyof typeof cohorts)[]).map((key) => (
            <button
              key={key}
              aria-pressed={split === key}
              className={split === key ? "primary" : "secondary"}
              onClick={() => change(key)}
            >
              {cohorts[key]} · {snapshot.scores[key]["TG-AUTH-001"].n}
            </button>
          ))}
        </div>
        <div className="scroll">
          <table aria-label="Paired benchmark">
            <thead>
              <tr>
                {[
                  "Method",
                  "Correct",
                  "Accuracy",
                  "Precision",
                  "Recall",
                  "F1",
                  "Abstained",
                  "Mean time",
                ].map((s) => (
                  <th key={s}>{s}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map(([m, r]) => (
                <tr key={m}>
                  <td>{modelName(m)}</td>
                  <td>
                    {r.correct} / {r.n}
                  </td>
                  <td>{pct(r.accuracy)}</td>
                  <td>{pct(r.precision)}</td>
                  <td>{pct(r.recall)}</td>
                  <td>{pct(r.f1)}</td>
                  <td>{pct(r.abstention)}</td>
                  <td>{seconds(r.mean_seconds)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p>
          Precision, recall and F1 are three-class macro averages. An abstention matches only the
          ambiguous label. Of {best.n} cases, {best.correct} matched that way for{" "}
          {snapshot.selected}. Its decisive accuracy is undefined because it made zero decisive
          calls.
        </p>
      </section>
      <section className="card detail">
        <div className="row flex-wrap">
          <h2>Confusion matrix · {cohorts[split]}</h2>
          <select aria-label="Matrix method" value={model} onChange={(e) => pick(e.target.value)}>
            {rows.map(([m]) => (
              <option key={m} value={m}>
                {modelName(m)}
              </option>
            ))}
          </select>
        </div>
        <small>
          Rows show the scenario label. Columns show the prediction. Counts include rejected
          responses.
        </small>
        <div className="scroll">
          <table aria-label="Confusion matrix">
            <thead>
              <tr>
                {["Scenario", "Benign", "Ambiguous / abstain", "Suspicious", "Rejected"].map(
                  (k) => (
                    <th key={k}>{k}</th>
                  ),
                )}
              </tr>
            </thead>
            <tbody>
              {selected.matrix.map((row, i) => (
                <tr key={i}>
                  <td>{snapshot.labels[i]}</td>
                  {row.map((count, j) => (
                    <td key={j}>
                      {count ? <Badge tone={i === j ? "mint" : "amber"}>{count}</Badge> : 0}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="flex gap-3 flex-wrap">
          <Badge tone="blue">Exact references · {pct(selected.exact_refs)}</Badge>
          <Badge>Unsupported · {pct(selected.unsupported)}</Badge>
          <Badge>Invalid · {pct(selected.invalid)}</Badge>
          <Badge>Decisive accuracy · {pct(selected.decisive_accuracy)}</Badge>
        </div>
        <small>
          Evidence IDs are constrained by the schema. A reference match does not validate an
          interpretation. The rule has no generated claims.
        </small>
      </section>
      <section className="card detail">
        <h2>Local inference cost · all 27 cases per run</h2>
        <div className="scroll">
          <table aria-label="Model resources">
            <thead>
              <tr>
                {["Model", "Cold", "Cold mean", "Warm", "Warm mean", "Resident VRAM"].map((k) => (
                  <th key={k}>{k}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {timing
                .filter(([m]) => m !== "TG-AUTH-001")
                .map(([m, r]) => (
                  <tr key={m}>
                    <td>{modelName(m)}</td>
                    <td>{r.cold.n}</td>
                    <td>{seconds(r.cold.seconds)}</td>
                    <td>{r.warm.n}</td>
                    <td>{seconds(r.warm.seconds)}</td>
                    <td>
                      {r.max_resident_bytes
                        ? (r.max_resident_bytes / 2 ** 30).toFixed(2) + " GiB"
                        : "—"}
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
        <p>
          Cold means unloaded before the request. Warm means the same model digest was resident.
          Memory is the largest observed Ollama allocation. The matched v3 replay uses the original
          prompt with a fixed seed. The historical three-case run follows below.
        </p>
      </section>
    </>
  );
}
