# TraceGuard AI dashboard

## Start from Windows

Open PowerShell at the project root. The tested host already has the frontend dependencies installed. On a fresh checkout, prepare the [Ubuntu environment](development-environment.md) and run `npm.cmd ci --ignore-scripts --no-audit --no-fund` inside `frontend` once with Windows Node.js 22.22.3 and npm 10.9.8.

```powershell
Set-Location frontend
npm.cmd start -- --samples --ai
```

When Uvicorn says it is running, open [http://127.0.0.1:8765](http://127.0.0.1:8765). Use the exact address. Keep PowerShell open and press Ctrl+C there to stop. Startup compiles the TypeScript application and runs the Ubuntu backend through WSL. This command serves the built files without a Vite development server.

| Command from frontend | Behavior |
| --- | --- |
| `npm.cmd start` | Open the persistent store with AI off. Import from the dashboard when ready. |
| `npm.cmd start -- --samples --ai` | Add fixed fictional samples to SQLite and enable on-demand local inference. Duplicate imports are skipped. |
| `npm.cmd start -- --temporary --samples` | Explore a disposable sample database with AI off. Changes disappear on normal shutdown. |

The flags are independent. The default database is `data/traceguard.sqlite3`. The AI switch applies to this process only. It does not start Ollama, change its settings or download a model. See the [local AI guide](ai-investigation-engine.md) for offline checks. Do not expose this unauthenticated lab to other hosts.

## Walk through an investigation

1. On **Overview**, select **Import samples** and import Windows logons before Context, or use **Import all samples**. Expect nine Windows events, one TraceGuard alert with a fictional context bundle and six offline Wazuh alerts. In the native alert, compare the fleet registry and inventory mirror. In history, check the snapshot at capture before accepting a review.
2. Use **Event explorer** to search a fictional account or source IP and filter logons. Select an event for its source line and linked detections. Ctrl+K opens workspace search. Escape closes a dialog.
3. In **Security alerts**, filter to TraceGuard and open the repeated failures alert. Compare its five linked events with the account and address. The separate Wazuh details show original identifiers, severity, agent, fixture location and digest.
4. Use **Incident timeline** to compare UTC event times and alert last-seen times. **MITRE ATT&CK** shows local catalog mappings and unrecognized tags. All mappings require human interpretation.
5. In **AI investigations**, check readiness, then choose **Run investigation**. Only native synthetic alerts qualify. Compare verified facts with the tentative assessment, recommendations and unknowns. After a timeout check history before retrying. A browser timeout cannot cancel work already underway on the server.
6. In **Review history**, open a record and choose pending, needs-review, accepted or rejected. The server revalidates acceptance. A status change never confirms an incident or executes a response.
7. **AI evaluation** opens the [context comparison](ai-evaluation.md#task-14-context-comparison). Select a cohort and expand the confusion matrix to check missed suspicious cases. Export context metrics saves aggregate JSON. Task 13 and Task 10 remain available below. Opening this page never runs inference.
8. **System health** displays API, storage, AI, offline Wazuh and catalog status. Compact rows are a local browser preference. Refresh manually after external changes.
9. **Reports** creates [downloadable incident reports](incident-reporting.md) from verified records. You can also open it from an alert. Download the checksum manifest alongside your files.

## Testing

From frontend run `npm.cmd test` and `npm.cmd run build`. Unit and integration tests use mocked API responses. For installed Chrome, use two PowerShell terminals in frontend.

| Terminal 1 | Terminal 2 after startup |
| --- | --- |
| `npm.cmd start -- --temporary` | `npm.cmd run e2e` |
| `npm.cmd start -- --temporary --ai` | `npm.cmd run e2e -- --live` |

Stop the first server before switching modes. The browser check requires a disposable store. Live mode uses the configured local model, runs one investigation and checks a temporary needs-review decision. Screenshots stay in ignored `reports/dashboard/`. Run `python -m pytest -q` from backend in the activated Ubuntu environment for backend regression tests.

If the API is unavailable, check the terminal for build or WSL errors and verify the exact host and port. If port 8765 is busy, close only a dashboard session you started. Keep loopback checks in place. The history view reads the most recent 100 investigations per listed native alert. Search, filtering and pagination run in the browser on these small lab datasets.
