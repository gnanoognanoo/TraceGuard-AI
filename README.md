# TraceGuard AI

**Local security investigations with traceable evidence** · v1.0.0 candidate · [MIT](LICENSE)

Five failed logons trigger a rule. One inventory says the device is managed. Another says it is unregistered. What can a reviewer actually conclude?

TraceGuard AI is a defensive learning lab for following that question from a fictional Windows event to a reviewed incident report. Every alert links back to its source records. An optional local model can suggest an interpretation, and the reviewer can see which observations conflict, which are missing and why an answer was withheld.

[Run the demo](#run-the-demo) · [Architecture](#architecture) · [Evaluation](#evaluation) · [Quality checks](docs/testing-and-quality.md) · [Release notes](RELEASE_NOTES.md)

![TraceGuard dashboard showing nine synthetic events, one native alert and six offline Wazuh alerts](docs/screenshots/overview.png)

## What to explore

- **From detection to evidence.** TG-AUTH-001 groups repeated failures by account and source. Overlapping five-minute windows extend an episode and retain the original event IDs.
- **Reviewable AI.** The backend checks ordered references, allowed fields, the suspected MITRE ATT&CK® mapping and evidence freshness. It withholds unsupported output. Acceptance records usefulness and never confirms compromise.
- **Reproducible reporting.** Download JSON, HTML and, with Chrome installed, PDF from the stored snapshot. A SHA-256 manifest lets you check each file. Exporting never requests new inference.
- **A comparison you can inspect.** The evaluation page shows a deterministic baseline, Mistral predictions, confusion matrices, abstentions and rejected answers across the same synthetic cases.

## Run the demo

The tested setup uses Windows 11, Ubuntu 24.04 under WSL 2 named `Ubuntu-24.04`, Python 3.12 with virtual environment support in Ubuntu, and Windows Node.js 22.22.3 with npm 10.9.8. Install dependencies once with registry access. The offline demo needs no AI model, Docker container, security agent or virtual lab guest.

### 1. Prepare the backend in Ubuntu

From the checkout root in WSL, create a fresh environment at the location expected by the launcher. If one already exists, verify it before reusing it. See [Python setup](docs/development-environment.md) if venv or ensurepip is unavailable.

```bash
cd backend
python3.12 -m venv "$HOME/.venvs/traceguard-ai"
source "$HOME/.venvs/traceguard-ai/bin/activate"
python -m pip install --only-binary=:all: -r requirements.lock
python -m pip check
```

### 2. Start the dashboard in Windows PowerShell

From the same checkout root in Windows, run the following commands.

```powershell
Set-Location frontend
npm.cmd ci --ignore-scripts --no-audit --no-fund
npm.cmd start -- --temporary --samples
```

Open [127.0.0.1:8765](http://127.0.0.1:8765). Press Ctrl+C to stop the server and discard the temporary database. For persistent local storage use `npm.cmd start -- --samples`. Keep the unauthenticated dashboard on loopback.

### 3. Follow one alert

1. **Overview** shows nine fictional Windows events, one native detection and six imported offline Wazuh records. Import the samples again to check duplicate prevention.
2. Open **Security alerts → Repeated Failed Authentication**. Follow the five linked failures for `lab-lumen`. The two device inventories disagree and the account audit is absent.
3. Compare event order in **Incident timeline** with the suspected T1110 mapping in **MITRE ATT&CK**. A mapping alone cannot establish intent.
4. Select **Create incident report** and generate an evidence-only package. Compare the JSON evidence IDs with the dashboard. The [reporting guide](docs/incident-reporting.md) explains verification.
5. Open **AI evaluation** to compare saved results without running a model.

### Optional local investigation

Follow the [Ollama safety checks](docs/ai-investigation-engine.md) first. Use an already installed local `mistral:latest` model with cloud access disabled. Restart from `frontend` with `npm.cmd start -- --temporary --samples --ai`. In **AI investigations**, select **Run investigation**, inspect the evidence and record a decision in **Review history**.

![Actual local Mistral review showing contradictory device records, an ambiguous assessment and pending human review](docs/screenshots/investigation.png)

Both screenshots come from local Chrome sessions with synthetic data. The investigation shown above used opt-in AI.

## Architecture

```mermaid
flowchart TD
    W[Windows logon fixtures] --> D[Validate and group failures]
    C[Context fixtures] --> S[(SQLite evidence store)]
    D --> S
    Z[Offline Wazuh fixtures] --> A[Strict Wazuh adapter]
    A --> S
    M[Local ATT&CK catalog] --> API[FastAPI on WSL 2]
    S <--> API
    UI[React dashboard on loopback] <--> API
    API -. Selected observations .-> L[Optional local Ollama]
    L -. Structured response .-> V[Validate against snapshot]
    S --> V
    V --> H[Human review]
    H --> S
    API --> R[PDF / HTML / JSON and SHA-256]
```

| Layer | Technology |
| --- | --- |
| Detection, storage and API | Python 3.12, FastAPI, Pydantic, SQLite, Uvicorn |
| Interface | React, TypeScript, Vite, Tailwind CSS, Recharts, Lucide |
| Local analysis | Ollama, Mistral, a versioned ATT&CK catalog |
| Verification | pytest, Vitest, Testing Library, Playwright Core and Chrome |

[Architecture details](docs/architecture.md) · [Grouping policy](docs/alert-grouping.md) · [Context evaluation](docs/ai-evaluation.md)

## Evaluation

The contextual benchmark uses 60 fictional scenarios. The prompt and scoring rules were frozen before evaluation. The 24 development and 36 held-out cases are balanced across benign, ambiguous and suspicious labels.

| Held-out measure | Context rule | Mistral |
| --- | ---: | ---: |
| Three-class accuracy | 36/36 (100%) | 28/36 (77.78%) |
| Macro F1 | 100% | 83.74% |
| Suspicious recall | 12/12 | 12/12 |
| Decision coverage | 24/36 | 23/36 |
| Correct among decisions | 24/24 | 23/23 |
| Valid abstentions | 12 | 6 |
| Rejected outputs | 0 | 7 |

The model made 23 correct decisions and matched five ambiguous labels. One benign case was deferred. Seven unsupported answers counted as misses. The rule closely matches the rubric used to author the labels. **AI classification still requires independent evaluation** on fresh, separately adjudicated cases. See the [aggregate data](frontend/src/context-benchmark.json) and [scoring definitions](docs/ai-evaluation.md#task-15-denominator-reconciliation).

## Verification and limits

The clean local check passed **195 automated tests** (174 backend and 21 frontend), the production build and all nine dashboard views. Chrome verified both native and offline report packages. [GitHub Actions](.github/workflows/tests.yml) runs the unit suites and build. Hosted execution remains unverified.

- **Live Wazuh integration is prepared but unverified.** Memory headroom prevented deployment. The [isolated trial](docs/wazuh-integration.md) is separate from this demo.
- The lab accepts fixed fictional samples. It has no continuous endpoint collection, autonomous response, multi-user authentication or reviewer identity audit.
- The portfolio release uses v1.0.0. The API and frontend package retain their own 0.1.0 version identifiers.

## Test and commit locally

Run `python -m pytest -q` in the activated backend environment. Run `npm.cmd test` and `npm.cmd run build` in frontend. See [Contributing](CONTRIBUTING.md) and the [release checklist](docs/testing-and-quality.md) for clean checks and browser testing.

[Security policy](SECURITY.md) · [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
