import { useState } from "react";
import { Download } from "lucide-react";
import snapshot from "./context-benchmark.json";
import { Badge } from "./ui";

const cohorts = { held_out: "Held-out", development: "Development", all: "All scenarios" };
const pct = (n: number | null) => (n == null ? "—" : (n * 100).toFixed(2) + "%");
const sec = (n: number | null) => (n == null ? "—" : n.toFixed(n < 0.01 ? 5 : 2) + " s");

type Cohort = (typeof snapshot.scores)[keyof typeof cohorts];
type Metrics = Cohort[keyof Cohort];
const comparisons: [string, (m: Metrics) => string | number][] = [
  ["Correct", (m) => m.correct + " / " + m.n],
  ["Accuracy", (m) => pct(m.accuracy)],
  ["Macro F1", (m) => pct(m.f1)],
  ["Suspicious recall", (m) => pct(m.suspicious_recall)],
  ["Abstained", (m) => pct(m.abstention)],
  ["Decision coverage", (m) => pct(m.coverage)],
  ["Accuracy on decisions", (m) => pct(m.decisive_accuracy)],
  ["Exact references", (m) => pct(m.exact_refs)],
  ["Rejected", (m) => m.matrix.reduce((n, row) => n + row[3], 0)],
  ["Mean latency", (m) => sec(m.mean_seconds)],
];

export function ContextBenchmark() {
  const [split, setSplit] = useState<keyof typeof cohorts>("held_out");
  const results = snapshot.scores[split];
  const model = results["mistral:latest"];
  const total = snapshot.scores.all["mistral:latest"];
  const matrix = model.matrix;
  const rejected = matrix.reduce((n, row) => n + row[3], 0);
  const decisions = matrix.reduce((n, row) => n + row[0] + row[2], 0);
  return (
    <section className="card detail">
      <div className="flex flex-wrap items-center gap-3">
        <Badge tone="mint">Task 14 · {snapshot.prompt}</Badge>
        <Badge>Paired synthetic cases · {snapshot.started.slice(0, 10)}</Badge>
        <a
          className="link"
          download="traceguard-task14-summary.json"
          href={
            "data:application/json;charset=utf-8," +
            encodeURIComponent(JSON.stringify(snapshot, null, 2))
          }
        >
          <Download /> Export context metrics
        </a>
      </div>
      <h2>Context and decision coverage</h2>
      <p>
        Both methods receive identical observations. The rule and the labels share a synthetic
        rubric. Task 13 used different cases with timing alone, so the scores cannot isolate a
        prompt effect.
      </p>
      <div className="flex flex-wrap gap-2">
        {(Object.keys(cohorts) as (keyof typeof cohorts)[]).map((key) => (
          <button
            key={key}
            className={split === key ? "primary" : "secondary"}
            aria-pressed={split === key}
            onClick={() => setSplit(key)}
          >
            {cohorts[key]} · {snapshot.scores[key]["context rule"].n}
          </button>
        ))}
      </div>
      <div className="scroll">
        <table aria-label="Context comparison">
          <thead>
            <tr>
              <th>Metric</th>
              <th>Context rule</th>
              <th>Mistral</th>
            </tr>
          </thead>
          <tbody>
            {comparisons.map(([label, format]) => (
              <tr key={label}>
                <td>{label}</td>
                <td>{format(results["context rule"])}</td>
                <td>{format(model)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p>
        Mistral made {decisions} decisions, deferred {model.n - decisions - rejected} and had{" "}
        {rejected} rejected outputs. Deferrals match only ambiguous labels. Rejected outputs count
        as misses. A dash means no decisions.
      </p>
      <details>
        <summary>Mistral confusion matrix and run details</summary>
        <div className="scroll">
          <table aria-label="Context confusion matrix">
            <thead>
              <tr>
                <th>Actual ↓ / Predicted →</th>
                <th>Benign</th>
                <th>Ambiguous</th>
                <th>Suspicious</th>
                <th>Rejected</th>
              </tr>
            </thead>
            <tbody>
              {matrix.map((row, i) => (
                <tr key={i}>
                  <td>{["Benign", "Ambiguous", "Suspicious"][i]}</td>
                  {row.map((value, j) => (
                    <td key={j}>{value}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p>
          Entire run · Cold {sec(total.cold.seconds)} ({total.cold.n}) · Warm mean{" "}
          {sec(total.warm.seconds)} ({total.warm.n})
        </p>
        <p className="mono">Model digest · {snapshot.digest.slice(0, 16)}…</p>
        <p>
          Human review is required. Exact references check ordered event and context IDs. They
          cannot establish intent.
        </p>
      </details>
    </section>
  );
}
