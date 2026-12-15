"""Self-contained, script-free HTML shared with the local PDF printer."""

from html import escape

STYLE = """
*{box-sizing:border-box}
body{background:#e7edf0;color:#162d40;font:14px/1.48 'Segoe UI',Arial,sans-serif;margin:0}
main{background:white;max-width:940px;margin:30px auto;padding:44px}
header{display:flex;align-items:center;justify-content:space-between;border-bottom:3px solid #07856f;padding-bottom:13px}
.brand{font-size:21px;font-weight:750;letter-spacing:-.7px}
.brand span,b{color:#006e60}
svg{vertical-align:middle;margin-right:8px}
.label,th,h2{font-weight:700;text-transform:uppercase;letter-spacing:1.1px;font-size:11px}
.label{color:#006e60}
h1{font-size:28px;line-height:1.15;letter-spacing:-.7px;margin:15px 0 5px}
h2{margin:0 0 6px;color:#006e60;break-after:avoid}
p{margin:4px 0}
.meta,small{color:#496172;font-size:12px}
.summary{margin-top:16px;padding:12px 16px;border-left:4px solid #07856f;background:#edf8f5}
section{margin-top:16px;break-inside:avoid}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.grid section{border-top:1px solid #b7c9d1;padding-top:10px;min-width:0}
code{font:12px Consolas,monospace}
main,code{overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;text-align:left;table-layout:fixed;margin:6px 0}
th,td{border-bottom:1px solid #d6e1e5;padding:6px 7px;vertical-align:top}
th{background:#edf2f5;color:#42596c;font-size:10px}
th:first-child{width:27%}
th:last-child{width:15%}
tr{break-inside:avoid}
footer{border-top:1px solid #b7c9d1;margin-top:15px;padding-top:9px;color:#496172;break-inside:avoid}
@media screen and (max-width:650px){main{margin:0;padding:16px}.grid{display:block}header{flex-wrap:wrap}}
@media print{
body{font-size:9.5pt;line-height:1.37;background:white;print-color-adjust:exact}
main{padding:0;margin:0}
td{font-size:9pt}
h1{font-size:20pt}
}
"""


def text(value):
    return escape(str(value), quote=True)


def utc_label(value):
    return value.replace("T", " ").removesuffix("+00:00").removesuffix("Z").removesuffix(".000000")


def section(name, *lines):
    parts = "".join(f"<p>{text(line)}</p>" for line in lines if line)
    return f"<section><h2>{text(name)}</h2>{parts}</section>"


def render(report):
    context = ""
    if data := report.get("context"):
        lines = [f"{r['id']} / {utc_label(r['timestamp'])} UTC / {r['source']} / "
                 f"{r['kind']} — {r['value']}" for r in data["records"]]
        context = section("Verified synthetic context", *lines,
                          "Missing sources — " + (", ".join(data["missing"]) or "none"),
                          "Conflicting sources — " + (", ".join(data["conflicts"]) or "none"),
                          "Source records verify observations only. Resolve disagreements with a reviewer.")
    elif report["source"] == "TraceGuard":
        context = section("Synthetic context", "No contextual sources attached.")
    review = report["investigation"]
    evidence = report["verified_evidence"]
    first = evidence[0]
    native = report["source"] == "TraceGuard"
    if native:
        detail = f"Account {first['account']} / Source {first['source_ip']}"
    else:
        agent = first["agent"]
        detail = (f"Manager {first['manager']} / Agent {agent['name']} ({agent['id']}) / "
                  f"IP {agent.get('ip', 'not supplied')} / Level {first['severity']} / Fired times {first['firedtimes']}")
    mapping = report["mitre"]
    names = [f"{t['id']} / {t['name']} (suspected)" for t in report["techniques"]]
    names.extend(f"{i} / Unknown in local catalog" for i in mapping["unknown_ids"])
    techniques = section("MITRE ATT&CK", *names or ["No technique supplied."],
                         f"{mapping['provenance']} / v{mapping['catalog_version']} "
                         f"rev. {mapping['catalog_revision']}")
    decision = review["review_label"] if review else "No AI investigation"
    if review and not review["evidence_current"]:
        decision += " (historical only)"
    review_text = (f"Investigation #{review['id']} / {review['created_at']} / "
                   f"Validation: {review['validation']}") if review else "No findings to review."
    human = section("Human review", decision, review_text)
    findings = review["findings"] if review else None
    ai = section("AI findings", review["note"] if review else "No model output included.",
                 findings and findings["uncertainty"],
                 findings and "Missing: " + " ".join(findings["missing_evidence"]))
    recommendations = section("Defensive recommendations", *report["defensive_recommendations"],
                              findings and "AI suggestion: " +
                              " ".join(findings["defensive_recommendations"]))
    model = ""
    if review:
        model = (f"<p class='meta'>Model {text(review['model'])} / Prompt "
                 f"{text(review['prompt_version'])} / SHA-256 "
                 f"<code>{text(review['model_digest'] or 'unavailable')}</code></p>")
    rows = "".join(
        f"<tr><td>{text(utc_label(item['timestamp']))}</td>"
        f"<td>{text(item['activity'])}</td><td><code>{text(item['id'])}</code></td>"
        f"<td>{text(record['source_line'])}</td></tr>"
        for item, record in zip(report["timeline"], evidence, strict=True)
    )
    digest = "" if native else (
        f"<p class='meta'>Original timestamp {text(first['original_timestamp'])} / "
        f"Source SHA-256 <code>{text(first['evidence_sha256'])}</code></p>"
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TraceGuard AI | {text(report['report_id'])}</title><style>{STYLE}</style></head>
<body><main>
<header><div class="brand"><svg width="26" height="30" viewBox="0 0 36 40" fill="none"
stroke="#007966" stroke-width="3" stroke-linejoin="round" aria-hidden="true">
<path d="M18 2 33 8v11q-1 12-15 19Q4 31 3 19V8Z M3 20h9l4-9 5 16 4-9h8"/>
</svg>TraceGuard <span>AI</span></div><div class="label">Synthetic data / {text(report['source'])}</div></header>
<h1>Incident report</h1>
<div class="meta"><code>{text(report['report_id'])}</code> &nbsp; / &nbsp; Generated {text(utc_label(report['generated_at']))} UTC</div>
<section class="summary"><h2>Executive summary</h2>{text(report['executive_summary'])}
<p><b>Unconfirmed</b> &nbsp; / &nbsp; {text(decision)}</p></section>
<section><h2>Incident details</h2><strong>{text(report['title'])}</strong> &nbsp; / &nbsp; Rule {text(report['rule_id'])}
<p>{text(detail)}</p><p class="meta">Alert ID &nbsp; <code>{text(report['alert_id'])}</code></p></section>
<div class="grid">{techniques}{human}</div>
<section><h2>Timeline and verified evidence</h2>
<div class="meta">Source file &nbsp; <code>{text(first['source_file'])}</code> &nbsp; / &nbsp; Records: {len(evidence)}</div></section>
<table><thead><tr><th>Timestamp (UTC)</th><th>Activity</th><th>Evidence ID</th><th>Line</th></tr></thead>
<tbody>{rows}</tbody></table>{digest}{context}
<div class="grid">{ai}{recommendations}</div>{model}
<footer><h2>Limitations</h2>{text(report['limitations'])}</footer>
</main></body></html>"""
