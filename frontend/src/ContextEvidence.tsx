import type { ContextData } from "./api";

export function ContextEvidence({ data }: { data?: ContextData | null }) {
  if (!data)
    return <p>No context attached to this snapshot. Timing alone cannot establish cause.</p>;
  return (
    <section>
      <h3 className="mint">Verified context · synthetic</h3>
      <p>Records are checked against the stored sample. Their sources may disagree.</p>
      {data.conflicts.length > 0 && (
        <p className="warn">
          Conflicting evidence · {data.conflicts.join(", ")}. Resolve before deciding.
        </p>
      )}
      <p>Missing context · {data.missing.join(", ") || "No missing source categories"}</p>
      {data.records.length > 0 && (
        <div className="scroll">
          <table aria-label="Context observations">
            <thead>
              <tr>
                <th>Ref</th>
                <th>Observation</th>
                <th>Source</th>
                <th>Time (UTC)</th>
              </tr>
            </thead>
            <tbody>
              {data.records.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.id}</td>
                  <td className={data.conflicts.includes(r.kind) ? "amber" : ""}>
                    {r.kind} · {r.value}
                  </td>
                  <td>{r.source}</td>
                  <td>{new Date(r.timestamp).toISOString().slice(0, 19).replace("T", " ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
