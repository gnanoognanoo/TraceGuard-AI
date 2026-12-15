# Local AI investigations

TraceGuard can ask a local model to select defensive checks and identify missing evidence for a synthetic TG-AUTH-001 alert. A person must review the result. The detector and evidence browser work with AI disabled.

## Run one review

Use Ubuntu under WSL 2 with Windows interop and the existing Windows Ollama app running. From the activated backend environment, start one worker with AI enabled for that command only.

```bash
TRACEGUARD_OLLAMA_ENABLED=true OLLAMA_MODEL=mistral:latest \
  python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second Ubuntu terminal, check readiness. This only checks metadata and does not load a model.

```bash
api=http://127.0.0.1:8000/api/v1
curl -sS "$api/ai/health"
```

When ready, import the fixed fictional sample and list the native alerts. Importing the same sample again is safe.

```bash
curl -sS -X POST "$api/events/ingest-sample"
curl -sS -X POST "$api/context/ingest-sample"
curl -sS "$api/alerts"
```

Copy the 64-character alert ID into the prompt below. The POST accepts no body or query parameters.

```bash
read -r -p 'Alert ID: ' alert_id
curl -sS -X POST "$api/alerts/$alert_id/investigate"
```

Stop the server with Ctrl+C. The normal README launch leaves AI disabled by default. Use only trusted local clients. This lab API has no user authentication.

## Trust boundaries

- The Windows user settings are `OLLAMA_HOST=127.0.0.1:11434` and `OLLAMA_NO_CLOUD=1`. These affect other clients of the same Windows installation. The backend never changes them. See [Ollama's FAQ](https://docs.ollama.com/faq).
- Ubuntu uses the Windows system PowerShell and curl executables through WSL interop. Before inference the client requires exactly one listener on port 11434 at IPv4 loopback owned by the standard per-user Ollama executable, cloud disabled in the status response and the selected local tag present. These checks are snapshots and assume a trusted host. Missing interop, a custom installation path or an unverifiable state blocks the call.
- The URL is fixed. Proxy use, curl configuration and redirect following are disabled. Model input travels on stdin. Choose another installed lowercase `name:tag` via `OLLAMA_MODEL`. Remote models, cloud tags and repository paths are unsupported. No model downloads occur.
- SQLite supplies 5–20 linked synthetic 4625 failures for one account and source. The episode must still satisfy the five-in-five-minute rule. The client excludes raw logs, explanations, usernames, IPs and absolute timestamps. The v4 prompt receives a count summary, elapsed seconds, relative failure offsets, constrained demo IDs and suspected technique IDs. Ambiguous means the model abstained. The default Mistral model is for assisted evidence review only.
- The [chat request](https://docs.ollama.com/api/chat) uses a JSON schema, 4,096 context tokens, 512 output tokens, temperature zero and immediate unload requested during normal use. Strict validation checks the summary, ordered evidence IDs and suspected T1110 mapping. The model chooses a tentative assessment, one recommended check and one evidence gap from reviewed lists. Free-form claims, duplicate keys, extra fields and tool requests are rejected.
- Before returning the result, the engine recomputes the evidence facts and rejects changes. It attaches the model tag, alert ID and `confirmed_incident=false`. See [history and review](ai-evaluation.md) for local persistence. The model cannot confirm intent, run actions or investigate imported Wazuh alerts.

## Reviewing contextual evidence

Alerts without an attached bundle keep the v4 timing workflow. When a bundle is present, v5 adds ordered context IDs, category and observation values, missing categories and conflicts. The server supplies source and timestamp details from SQLite. The model cannot write these facts. Its only permitted gap in this closed fixture is owner confirmation, which none of the five sources provides.

A decisive assessment with inconsistent inventory or a net signal margin below two is rejected. Validation never converts a rejected answer to an abstention. Direction remains a tentative model judgment. Check each source even for verified output. Newly attached context makes prior timing-only reviews stale. The full snapshot is checked again after inference and before acceptance or export.

## Troubleshooting

| HTTP | Meaning |
| --- | --- |
| 404 / 422 | Unknown native alert or invalid request. Check the ID and send an empty POST. |
| 409 | Evidence is unsupported, inconsistent, too large or changed. Review the linked events. |
| 429 | One investigation is already running in this worker. |
| 502 | Invalid response or unsupported claim. Review the evidence directly. |
| 503 | Disabled, unavailable or unsafe configuration. Check health and the installed model tag. Keep loopback restrictions in place. |
| 504 | A local check or inference timed out. Chat has a 150-second limit. Allow the host to recover before retrying. |

Run `python -m pytest -q` from the activated backend directory. Automated tests use mocked responses and temporary SQLite databases. A live review is a separate manual resource check.
