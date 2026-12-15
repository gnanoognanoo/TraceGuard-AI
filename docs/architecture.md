# Architecture

## Lab roles

| Component | Role |
| --- | --- |
| Windows 11 | Host for the dashboard tools. No endpoint activity is collected. |
| Optional external lab guests | Outside the supported demo. Leave powered off. |
| Ubuntu 24.04 LTS on WSL2 | Runs Python, FastAPI and SQLite and serves the built React dashboard. |
| Docker Desktop | Future single-node Wazuh manager, indexer and dashboard. |
| Ollama on Windows | Optional local inference using redacted synthetic fields. |

## Supported setup

See the [setup plan](setup-plan.md) for prerequisites and verification.

## Isolation before first use

The demo reads only the project fixtures. Keep external lab guests powered off. Do not bridge them to the host network, forward ports or send traffic to other systems. Any separate lab exercise requires verified isolation and explicit approval.

## First milestone

Windows 11 hosts the editor and Ollama. Ubuntu runs the isolated FastAPI backend. [Sample ingestion](event-ingestion.md) and [detection](detection-rules.md) operate offline without Kali, Ollama or Windows telemetry.

1. Read a small fixture from data/samples/. Validate size, timestamp, source and event type. Reject malformed entries without echoing their contents.
2. Preserve each fixture ID, normalize time to UTC and store sample references in SQLite. Detect repeated failures and link alerts to evidence in the same transaction.
3. Review alerts by ID through FastAPI on loopback. Match supporting IDs against the event list to locate original fixture lines.
4. On explicit request, the [investigation engine](ai-investigation-engine.md) checks the SQLite evidence for a native TG-AUTH-001 alert. It sends a count-based summary, relative failure times, elapsed time, synthetic IDs and suspected technique IDs to local Ollama. It checks the structured answer against the evidence again and returns it with the alert ID and model. Evidence review works independently of AI.

## Context enrichment

The [context module](../backend/app/context.py) joins a fixed synthetic observation bundle to the original Windows alert after checking its account, address, start and event IDs. The empty POST route `/api/v1/context/ingest-sample` accepts no caller data. The restricted dashboard proxy allows only this additional import. The sample startup flag also attaches it. Old stores gain one additive table when opened. No backfill or destructive migration is required.

Each alert can have one immutable bundle in `synthetic_context`. Each reference is scoped to that alert. A SHA-256 digest binds the payload to the alert ID. Readback reconstructs the allowed source names, clock offsets, observation values, IDs, gaps and device conflicts. This detects accidental changes under the local trusted-store assumption. Anyone controlling the database could rewrite both the data and digest.

| Source | Time relative to first failure | Observation |
| --- | --- | --- |
| Login archive | −60 min | Network history |
| Fleet registry and optional inventory mirror | −5 min | Device enrollment |
| Session broker | +5 min | Session outcome |
| Account audit | +6 min | Account activity |
| Endpoint log | +7 min | Corroborating observation |

These timestamps describe a retrospective review. Post-alert events would be unavailable at detection time. The records are synthetic observations, with no assertion that a session belongs to a particular person. Two different inventory values at the same instant flag a conflict. Mixed risk indicators from different categories remain visible even when they do not logically contradict one another.

## Investigation history

The additive SQLite investigations table references the source alert. A read transaction captures all linked event fields and the versioned rule mapping. Inference runs outside the transaction. A short write transaction compares the full snapshot again and stores validation and provenance separately from event records. Only verified output is saved. Each row has an independent human review status. Acceptance requires revalidation against current evidence and never confirms an incident.

The [evaluation harness](ai-evaluation.md) uses disposable per-case databases. Scenario labels stay outside prompts. Normal test runs mock generation. Explicit live comparisons briefly keep the model resident for warm timing.

## Isolated manager test

The [heartbeat integration](wazuh-integration.md) adds a one-shot, approval-gated Docker Desktop workflow. It reuses the existing Wazuh normalization and identity checks while keeping a separate strict manager-side record contract. The additive wazuh_probe table retains bounded source evidence for report verification. The UI reports capture history and never infers live availability from saved records. Deployment remains deferred pending a successful resource check and approval.

## Offline Wazuh adapter

The adapter follows the [Wazuh JSON alert example](https://documentation.wazuh.com/current/user-manual/capabilities/command-monitoring/command-output-analysis.html), [alert management format](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) and [rule classification](https://documentation.wazuh.com/current/user-manual/ruleset/rules/rules-classification.html). It supports a deliberately narrow fictional subset of manager alerts.json records.

1. The local POST at `/api/v1/wazuh/ingest-sample` accepts no parameters or body. It reads only `data/samples/wazuh_alerts_sample.jsonl`. The limit is 1,000 UTF-8 lines of 4,096 bytes each, including line endings.
2. The adapter rejects duplicate JSON keys, extra fields, raw logs, invalid timestamps, non-lab names and addresses outside the two documentation networks. The fixture uses a fixed location, decoder, group and training description pattern. Invalid records return HTTP 422 with a line number and a safe reason. The batch rolls back.
3. The existing SQLite connection creates an additional `wazuh_alerts` table if absent. The manager name and original alert ID form the primary key. Reordered JSON keys or formatting changes do not create another row. Changed content for the same key rejects the batch. Provenance remains that of the first accepted record.
4. GET `/api/v1/wazuh/alerts` returns imported records in UTC order. The table below maps the accepted fields.

| Input | Stored and returned |
| --- | --- |
| id, manager.name | alert_id and manager as strings |
| timestamp | original_timestamp plus UTC timestamp with microsecond precision |
| rule.id, rule.level | rule_id as text and severity as an integer from 0 to 16 |
| rule.description, rule.groups, rule.firedtimes | description, groups and firedtimes metadata |
| agent.id, agent.name, agent.ip | agent object retaining leading zeros in IDs |
| location, decoder.name | location and decoder |
| Fixture provenance | source_file, one-based source_line and evidence_sha256 of line bytes excluding CR/LF |

Each imported row represents one alert. The firedtimes field never multiplies the count. Imported alerts do not create Windows events or run TG-AUTH-001. TraceGuard detections retain their own evidence links. Different manager/ID pairs can describe related activity. The adapter does not infer cross-source incident equivalence. The digest supports comparison with the fixture and does not authenticate the producer.

## MITRE ATT&CK reference data

The [local Enterprise catalog](../backend/app/attack_catalog.json) contains three entries from [MITRE ATT&CK v20.1](https://attack.mitre.org/resources/versions/), local revision 1. The reviewed references are [T1110](https://attack.mitre.org/techniques/T1110/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) and [T1078](https://attack.mitre.org/techniques/T1078/). Each entry retains its individual version, name, tactics and official link. Runtime lookup is entirely local. To refresh, review the official entries, update the release and revision, and rerun the suite. MITRE ATT&CK® is a registered trademark of The MITRE Corporation.

| Source | Mapping and evidence |
| --- | --- |
| TraceGuard | The alert list and detail compute the current local rule mapping at read time. TG-AUTH-001 maps to suspected T1110. The existing alert ID and supporting event IDs remain unchanged. |
| Wazuh | The adapter validates the optional [rule.mitre.id](https://documentation.wazuh.com/current/user-manual/ruleset/mitre.html) list. Each tagged import stores its original classification and catalog revision in wazuh_mitre, keyed by a foreign key to the manager and alert ID. The source filename, line and digest stay on the parent alert. |

The Wazuh fixture subset accepts up to 32 uppercase technique IDs, each T plus four digits and optionally a dot and three digits. Repeated IDs count once. Missing or empty tags yield `missing`. Valid IDs absent from this subset yield `unknown`, which makes no claim about the full MITRE catalog. A combination yields `mixed`. A malformed identifier rejects the whole batch with HTTP 422 and the line number. Changing an existing alert's set of IDs is a conflict. Untagged Task 07C rows remain readable without a backfill.

Known and mixed mappings indicate suspected behavior only. Unknown and missing mappings are unassessed. The API always marks confirmed_incident false. AI cannot confirm incidents or take action.

GET `/api/v1/mitre/techniques` returns the snapshot. GET `/api/v1/mitre/techniques/{technique_id}` returns a single entry, 404 for an absent ID or 422 for invalid syntax. POST `/api/v1/wazuh/ingest-mitre-sample` imports the fixed tagged sample without accepting request data.

## Local inference transport

WSL 2 NAT separates the two loopback interfaces under the supported setup. The Ubuntu client invokes Windows PowerShell to check the listener and Windows curl to reach Windows loopback. Each generation requires the expected listener owner, offline mode and a locally installed model. No forwarding or firewall changes are needed.

## Local dashboard

Windows Node.js builds React, TypeScript, Tailwind CSS, Lucide, Recharts and a local Inter font with Vite. The [dashboard launcher](frontend-guide.md) runs one Uvicorn worker under Ubuntu at 127.0.0.1:8765. An in-process ASGI proxy serves the built index and assets and passes only the required method and path combinations to FastAPI. The browser has no database or Ollama connection. No second port, development server, runtime CDN, external analytics or network forwarding is needed.

The proxy requires a loopback peer and exact host, rejects cross-site requests, unexpected queries and non-allowlisted routes, and requires a custom header and bounded content length on writes. A same-origin content policy disables framing and external scripts. Local applications can still act as clients. The lab assumes a trusted single-user machine.

The dashboard loads Windows events, native alerts with context, offline Wazuh records, the technique catalog and per-alert investigation history through the API. It recomputes counts and UTC chart buckets after imports and refreshes. Evaluation bundles reviewed Task 14 and Task 13 aggregate metrics and retains the historical Task 10 snapshot. The only browser preference saved is table density.

## Incident reporting

The [Reports page](incident-reporting.md) sends only a native alert ID and optional investigation ID, or an offline manager and alert ID. A single SQLite read transaction captures the evidence, mapping and review decision. The backend validates the source and stored findings before rendering. No model is called. Native reports can contain up to 1,000 linked records. The AI input cap remains 20.

The report renderer creates JSON and escaped, self-contained HTML in memory. A fixed Windows Node.js helper uses the existing Playwright package and installed sandboxed Chrome to print that HTML to A4 with JavaScript and network access disabled for the page. Rendering is serialized per worker. The server hashes the final bytes, the browser verifies them and the user saves the desired files and manifest. No report download directory is exposed.

## Later components

Live Wazuh deployment is deferred pending memory review and separate approval. Keep ingestion one-way and disable active response.

## Resource budget

Measure available memory before and during each stage. Use one API worker, small batches and no containers during inference. The default quantized model runs one investigation at a time per worker and requests unloading after generation.

[Microsoft documents WSL2 coexistence with recent VirtualBox versions](https://learn.microsoft.com/en-us/windows/wsl/faq). [Oracle warns of conflicts and slowdowns with Hyper-V](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/Troubleshooting.html). Coexistence is untested here. Keep Windows security features enabled and run workloads separately if performance suffers.

Test Wazuh separately with inference unloaded. Check the chosen release's requirements before deployment. Defer it if Windows becomes unresponsive, paging persists or the stack cannot fit. Keep test runs short and review disk growth from indexes and reports.
