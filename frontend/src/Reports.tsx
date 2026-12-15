import { useEffect, useState } from "react";
import { Download, FileCheck2, FileText, LoaderCircle, ShieldCheck } from "lucide-react";
import { type Alert, type Data, errorText, key, request, stamp, title } from "./api";
import { Badge, Empty, Source } from "./ui";

type FileData = { sha256: string; base64: string };
type Bundle = {
  report_id: string;
  generated_at: string;
  artifacts: { html: FileData; json: FileData; pdf?: FileData };
};
type DownloadFile = { name: string; blob: Blob; hash: string; label: string };
const mime = { pdf: "application/pdf", html: "text/html;charset=utf-8", json: "application/json" };
export async function verifyFiles(bundle: Bundle) {
  if (!/^TG-[a-f0-9]{32}$/.test(bundle.report_id)) throw Error("Invalid report ID.");
  const files: DownloadFile[] = [];
  for (const format of ["pdf", "html", "json"] as const) {
    const file = bundle.artifacts[format];
    if (!file && format === "pdf") continue;
    if (!file) throw Error("Incomplete export. Generate a new report.");
    const bytes = Uint8Array.from(atob(file.base64), (c) => c.charCodeAt(0));
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    const hash = Array.from(new Uint8Array(digest), (x) => x.toString(16).padStart(2, "0")).join(
      "",
    );
    if (hash !== file.sha256)
      throw Error("Checksum mismatch. Downloads blocked. Generate a new report.");
    files.push({
      name: bundle.report_id + "." + format,
      blob: new Blob([bytes], { type: mime[format] }),
      hash,
      label: format.toUpperCase(),
    });
  }
  const manifest = files.map((f) => f.hash + "  " + f.name + "\n").join("");
  return {
    files,
    manifest: new Blob([manifest], { type: "text/plain" }),
    id: bundle.report_id,
    generated: bundle.generated_at,
  };
}
function Save({ blob, name, label }: { blob: Blob; name: string; label: string }) {
  const [url, set] = useState("");
  useEffect(() => {
    const link = URL.createObjectURL(blob);
    set(link);
    return () => URL.revokeObjectURL(link);
  }, [blob]);
  return (
    <a className="secondary" href={url} download={name}>
      <Download size={16} />
      Download {label}
    </a>
  );
}
function Package({ alert, data }: { alert: Alert; data: Data }) {
  const [choice, choose] = useState("");
  const [bundle, save] = useState<Awaited<ReturnType<typeof verifyFiles>>>();
  const [error, fail] = useState("");
  const [busy, setBusy] = useState(false);
  const reviews = data.reviews.filter((r) => r.alert_id === alert.alert_id);
  const selected = choice ? reviews.find((r) => String(r.id) === choice) : reviews[0];
  const native = alert.source === "traceguard";
  async function generate() {
    setBusy(true);
    fail("");
    save(undefined);
    try {
      const route = native
        ? "traceguard/" + alert.alert_id + (choice ? "/" + choice : "")
        : "wazuh/" + key(alert);
      save(await verifyFiles(await request<Bundle>("reports/" + route, "POST")));
    } catch (e) {
      fail(errorText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="panels reportPanels">
      <section className="card detail">
        <Source alert={alert} />
        <h2>{title(alert)}</h2>
        <dl>
          <dt>Rule</dt>
          <dd>{alert.rule_id}</dd>
          <dt>Alert ID</dt>
          <dd className="mono">{alert.alert_id}</dd>
          <dt>Last seen</dt>
          <dd>{stamp(alert)}</dd>
          <dt>Evidence</dt>
          <dd>
            {native
              ? alert.event_ids.length + " linked events"
              : alert.source_file + " · line " + alert.source_line}
          </dd>
        </dl>
        {reviews.length > 0 && (
          <label>
            Stored investigation
            <select
              className="block mt-2"
              disabled={busy}
              value={choice}
              onChange={(e) => {
                choose(e.target.value);
                save(undefined);
                fail("");
              }}
            >
              <option value="">Latest available</option>
              {reviews.map((r) => (
                <option key={r.id} value={r.id}>
                  #{r.id} · {r.created_at} UTC · {r.review_status}
                </option>
              ))}
            </select>
          </label>
        )}
        {selected ? (
          <>
            <Badge tone={selected.review_status === "accepted" ? "mint" : "amber"}>
              #{selected.id} · {selected.review_status}
            </Badge>
            <p>
              {selected.model} · {selected.prompt_version} · {selected.validation}
            </p>
            {(!selected.evidence_current ||
              !selected.findings ||
              selected.review_status === "rejected") && (
              <p className="warn">
                AI conclusions will be withheld. Evidence and review status remain included.
              </p>
            )}
          </>
        ) : (
          <p>No AI investigation. The report will use verified evidence only.</p>
        )}
        <button className="primary" disabled={busy} onClick={generate}>
          {busy ? (
            <>
              <LoaderCircle className="animate-spin" />
              Preparing exports…
            </>
          ) : (
            <>
              <FileText />
              Generate report
            </>
          )}
        </button>
        {error && (
          <p role="alert" className="warn">
            {error}
          </p>
        )}
      </section>
      <section className="card detail">
        {bundle ? (
          <>
            <div className="flex items-center gap-2 mint" role="status">
              <FileCheck2 />
              <h2>Report ready</h2>
            </div>
            <small className="mono">{bundle.id}</small>
            <p>Generated {bundle.generated} · UTC</p>
            {bundle.files.length < 3 && (
              <p className="warn" role="alert">
                PDF unavailable. Check local Chrome and Windows Node.js. HTML and JSON are
                available.
              </p>
            )}
            {bundle.files.map((f) => (
              <div key={f.name} className="reportFile">
                <Save name={f.name} label={f.label} blob={f.blob} />
                <small className="mono">{f.hash}</small>
              </div>
            ))}
            <Save name={bundle.id + ".sha256"} blob={bundle.manifest} label="checksums" />
            <small>
              SHA-256 verified in your browser. Save these files before leaving this page. Generate
              again after evidence or review changes.
            </small>
          </>
        ) : (
          <>
            <ShieldCheck className="mint" size={30} />
            <h2>Local export package</h2>
            <p>One evidence snapshot, three formats. No new model request.</p>
            {[
              "PDF · A4 incident brief",
              "HTML · Self-contained report",
              "JSON · Structured evidence",
              "SHA-256 · File checksums",
            ].map((s) => (
              <div key={s} className="reportFile">
                {s}
              </div>
            ))}
            <small>
              Reports cover synthetic activity only. Human review does not confirm an incident.
            </small>
          </>
        )}
      </section>
    </div>
  );
}
export function Reports({
  data,
  target,
  select,
}: {
  data: Data;
  target: string;
  select: (s: string) => void;
}) {
  const alerts = [...data.native, ...data.alerts.filter((a) => a.source === "wazuh")];
  const selected = alerts.find((a) => key(a) === target) ?? alerts[0];
  if (!selected) return <Empty>Import samples to create an incident report.</Empty>;
  return (
    <>
      <label className="card detail">
        Select an alert
        <select value={key(selected)} onChange={(e) => select(e.target.value)}>
          {alerts.map((a) => (
            <option key={key(a)} value={key(a)}>
              {a.source === "traceguard"
                ? "TraceGuard"
                : a.origin === "manager-test"
                  ? "Wazuh manager test"
                  : "Wazuh offline"}{" "}
              · {title(a)} · {a.rule_id} · {stamp(a)} · {key(a).slice(-10)}
            </option>
          ))}
        </select>
      </label>
      <Package key={key(selected)} alert={selected} data={data} />
    </>
  );
}
