# Investigation reliability and evaluation

## Reading an investigation

Run a [local investigation](ai-investigation-engine.md). Three kinds of information appear in the result.

| Field | Meaning |
| --- | --- |
| verified_facts | Synthetic event rows from SQLite, including timestamps, accounts and source references. |
| interpretation | A tentative benign, ambiguous or suspicious reading of the pattern. The model also selects a check and an evidence gap. |
| unknown | Intent and compromise remain unknown. A suspected technique is a rule mapping. |

The server verifies the five-failure threshold, episode gaps, source, account and event type. It builds the only permitted summary and compares every ordered evidence ID and suspected technique with the snapshot. Accounts and absolute timestamps are supplied only by SQLite. A model that invents either as a field or changes the summary fails validation. Input records containing unexpected text or instructions fail ingestion. Stored explanations are excluded from prompts.

Validation establishes agreement with the local snapshot. It cannot authenticate the source or prove a classification correct. A malicious local database administrator is outside this lab's trust boundary.

## Human review

With the local backend running, use the alert ID from the investigation. History remains available with AI off.

```bash
api=http://127.0.0.1:8000/api/v1
read -r -p 'Alert ID: ' alert_id
curl -sS "$api/alerts/$alert_id/investigations"
```

The newest 100 records appear first. Inspect the event snapshot, mapping, model tag, digest when available, prompt version, UTC creation time, validation and evidence_current flag. Compare the evidence with the suggested follow-up. Use the numeric investigation ID to record a decision.

```bash
read -r -p 'Investigation ID: ' id
curl -sS -H 'Content-Type: application/json' -d '{"status":"needs-review"}' \
  "$api/investigations/$id/review"
```

- `pending` is the initial state.
- `needs-review` requests further human attention.
- `accepted` indicates a useful review. The server rechecks current evidence and stored findings first. Stale or failed reviews return HTTP 409.
- `rejected` records disagreement.

A decision changes only the current status. The local API has no authentication, reviewer identity or decision change log. If evidence later changes, the earlier decision stays historical and evidence_current becomes false. Run a new investigation before relying on updated evidence.

SQLite stores one row per completed generation attempt. Verified findings are retained. Unsupported, invalid or stale results retain provenance and validation only, with no rejected text. Failures before generation and transport timeouts return errors without a finding. History stays local and has no automatic expiry.

## Task 14 context comparison

The [60 scenarios](../backend/context_cases.py) use one constant five-failure episode with fictional timing, identity and IDs. Each new scenario adds a different combination of five observations. The labels describe a synthetic review priority. They cannot establish the true cause of a logon failure. The 24 development cases and 36 held-out cases have eight and twelve cases per class respectively. This authored internal split was set before the v5 prompt. The case order is shuffled within each cohort with seed 14. No identical observation vector crosses the split.

The model sees the five failures and the available observations as category, value and alert-local ID. It receives missing categories and any inventory disagreement. Codes, class labels, cohort, row number, filenames, identities, source addresses, absolute dates and baseline predictions remain outside the prompt. An empty bundle means all sources are missing. The older v4 workflow applies when no bundle was requested.

### Triage policy

The rule counts each source family once. A familiar network, managed device, hardware key verification, scheduled sync or signed updater retry adds one. A first network visit, unregistered device, MFA denial, recovery change or credential store warning subtracts one. Other and missing observations contribute zero. A net margin of two or more favors the corresponding tentative interpretation. Inventory disagreement overrides the score and defers. The model receives qualitative guidance on corroboration. Validation rejects decisive claims with an insufficient margin or conflicting inventory, even if all IDs are exact. An allowed interpretation can still be wrong.

The authored labels closely follow this policy. Shared assumptions favor the deterministic rule. Treat this as a test of applying a known rubric and following references. An independent test would need fresh scenarios, separate adjudication, variable timelines and source errors. Task 13 used different cases without context, so a change in scores cannot be attributed solely to the new prompt.

### Paired measurement

The [runner](../backend/context_benchmark.py) fingerprints the source, ordered cohorts and prompt before any inference. It checks the freeze before each pair and verifies input hashes and the installed Mistral digest throughout. Only one local call runs at a time. Both methods read the same disposable SQLite evidence. No responses feed back into subsequent prompts. Rule latency covers snapshot loading and scoring. Model latency includes local safety checks, inference, validation and SQLite history recording. Fixture creation is excluded. A cold sample starts without a resident model. Warm samples require the same loaded digest.

| Metric | Denominator and treatment |
| --- | --- |
| Accuracy | Three-class matches over all attempts, including correct ambiguous labels |
| Macro F1 | Equal weight per class, with zero for undefined terms |
| Suspicious recall | Suspicious predictions over truly suspicious cases within this fixture set |
| Abstention | Valid ambiguous predictions over all attempts |
| Decision coverage | Valid benign or suspicious predictions over all attempts |
| Accuracy on decisions | Correct decisive predictions over decisions, undefined with no decisions |
| Exact references | Both ordered ID lists match before validation, even if the response fails another check |

Each confusion matrix uses benign, ambiguous and suspicious rows. Predictions use the same order plus a rejection column. Invalid, stale or unsupported answers count as misses and never receive abstention credit. The rule reads IDs directly. The model receives constrained IDs, so the reference score measures copying and validation under that constraint. A transport or residency failure interrupts the run.

### Recorded results for task14-20261215T121334Z

Mistral matched 19/24 development labels and 28/36 held-out labels. Its 23 held-out decisions were correct. It deferred on one benign and five ambiguous cases. Validation rejected seven unsupported answers, all on ambiguous cases. The rule matched all labels by construction of the scenarios. Exact references were present for all 60 model attempts, including the 12 rejected ones. The dashboard defaults to the held-out split. Retain human review, especially when the model is more decisive than the evidence permits.

### Task 15 denominator reconciliation

The private paired log was verified again without inference. Each case contributes exactly one outcome per method. For Mistral the totals are as follows.

| Split | Attempts | Correct decisions / decisions | Matched ambiguous / deferred | Unsupported | Invalid or stale | Accuracy over all | Matches among validated outputs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | 24 | 16/16 | 3/3 | 5 | 0 | 19/24 | 19/19 |
| Held out | 36 | 23/23 | 5/6 | 7 | 0 | 28/36 | 28/29 |
| Combined | 60 | 39/39 | 8/9 | 12 | 0 | 47/60 | 47/48 |

Held-out coverage is 23/36, abstention 6/36 and rejection 7/36. All seven rejections were on ambiguous cases. One benign case was deferred. Accuracy among validated outputs excludes rejected attempts and is only diagnostic. Keep 28/36 (77.78%) as the primary held-out score. The rule had 24 decisions, 12 correct deferrals and no rejections on the same 36 cases. Reference accuracy counts ordered ID matches independently, including rejected responses.

### Reproduce locally

In the activated Ubuntu backend environment, start with Ollama idle, offline and bound only to Windows loopback. The first command performs 60 real calls. The second reconstructs inputs and checks the saved pairs and aggregates offline. Substitute the printed run ID. The optional CSV flag creates a new private file and refuses to overwrite an existing one.

```bash
TRACEGUARD_OLLAMA_ENABLED=true python -m context_benchmark --live
python -m verify_context RUN_ID --csv
```

Private JSONL stores predictions, timings, validation status and input hashes. The verifier can recheck recorded metrics and pairing, but cannot regenerate discarded model text. Only the reviewed aggregate summary belongs in `frontend/src/context-benchmark.json`. The dashboard never starts inference during evaluation.

## Task 13 protocol

All 27 synthetic cases in [evaluate.py](../backend/evaluate.py) qualify for TG-AUTH-001. Labels describe hidden scenarios. Only the relative sequence of failures, failure count, elapsed time, fictional event IDs and suspected technique are available to v4. No account names, addresses, case names, scenario labels, raw text or absolute times enter the prompt. Every episode lacks independent evidence of cause. A pattern can be worth reviewing while intent remains unknown.

Two groups make the identification problem especially clear.

| Seconds from first event | Conflicting scenarios |
| --- | --- |
| 0, 60, 120, 180, 240 | stale-sync (benign), missing-context (ambiguous), denied-by-owner (suspicious) |
| 0, 1, 2, 3, 4 | test-harness (benign), rapid-repeat (suspicious) |

The nine development cases include both groups plus training, unclear-cluster, boundary and dense-burst. This includes all previous live cases. The remaining 18 are held out, six per class. No identical sequence spans both sets. The fixtures and their labels were already known and reviewed, so this is a fixed internal split with no independent external test set.

The ambiguous scenarios include a cluster without context, a periodic retry, a threshold boundary, a late burst, simultaneous events, a trailing event, two groups, a regular period and a late qualifying window. Neither cadence nor an ATT&CK tag establishes intent. Useful additional evidence would include independently verified ownership, device context or session outcomes. The benchmark does not invent these.

### Selection and measurement

The v4 instructions and decision rule were fixed before live evaluation. The code uses only development rows to rank local v4 models. In order, prefer fewer unsupported and invalid responses, more exact references, fewer decisive or failed answers on the two conflicting groups, higher macro F1 and accuracy, lower warm latency and then lower resident VRAM. The rule and v3 replay are comparators only. Held-out results never change prompts or rankings.

Each class has a confusion matrix row. Columns are benign, ambiguous, suspicious and rejected. An ambiguous answer explicitly defers a benign or suspicious decision. It counts as correct only for the ambiguous scenario class. Rejected outputs count as misses and never count as abstentions. Precision, recall and F1 are computed per class and averaged equally across the three classes, using zero for undefined class terms. Decisive accuracy counts correct benign or suspicious calls divided by all such calls. It stays undefined when there are none. Never interpret three-class accuracy as the probability of compromise.

Reference accuracy requires the exact ordered list of event IDs before content validation. A missing list is a miss. Unsupported and invalid rates are fractions of all attempted cases under the existing validator. The rule has no generated responses. Times include SQLite verification and, for AI, listener and residency checks, generation and recording. Fixture creation is excluded. A cold sample has no resident model. A warm sample has the matching digest. File caches are uncontrolled. The memory figure is the largest pre-call size_vram value reported by Ollama and can miss peaks.

### Results for task13-20261215T101930Z

The rule and Qwen v3 replay labeled all 18 held-out cases suspicious. All three v4 models returned ambiguous for all 18. Each method matched six labels (33.33%). The six matches for v4 were all abstentions, leaving no decisive predictions to score. Suspicious recall fell from 6/6 to 0/6 while benign cases flagged as suspicious fell from 6/6 to 0/6. Keep the original alerts visible for review. Mistral won the development timing tie-break and offers no measured classification advantage.

### Reproduce the full benchmark

Use the activated Ubuntu backend environment. The three installed tags must be available with local offline Ollama idle. The first command runs the rule, Qwen3, Llama 3.1 and Mistral sequentially in disposable SQLite stores. Record the timestamped run name it prints. Substitute that name without the extension for RUN_ID in both later commands.

```bash
TRACEGUARD_OLLAMA_ENABLED=true python -m benchmark --live
TRACEGUARD_OLLAMA_ENABLED=true python -m benchmark --live --replay RUN_ID
python -m export_benchmark RUN_ID
```

The replay uses the original v3 system message and elapsed-only timing evidence with the same Qwen digest, seed 13, temperature zero, 4,096-token context and 512-token output cap. The historical Task 10 run had no explicit seed. The replay runs last. Hardware, caching and backend versions may affect results. Each model runs in the same order of nine development cases and 18 held-out cases. The last call requests unloading and the next run waits for an empty resident list. Infrastructure failure stops the run. Incomplete comparisons cannot be published.

The ignored reports directory retains raw JSONL, JSON, the replay log, a paired CSV, a confusion-matrix CSV and an aggregate summary JSON. The export command rechecks pairing, labels, digests and stored metrics without inference. Only a reviewed copy of aggregate metrics belongs in frontend/src/benchmark.json. The dashboard displays that snapshot, with cohort and matrix selectors and a JSON download. Running a benchmark does not overwrite the dashboard.

## Earlier three-case smoke workflow

From the activated Ubuntu backend directory run the offline commands first.

```bash
python -m pytest -q
python -m evaluate
```

The [case definitions](../backend/evaluate.py) contain 27 fictional scenarios, nine per label. Every scenario qualifies for TG-AUTH-001. The detector flags qualifying episodes, so the baseline assigns suspicious to each one. Benign cases simulate expected retries. Ambiguous cases lack context. Suspicious cases simulate unusual patterns or unexpected activity. Labels are scenario assumptions withheld from both systems. Some cases deliberately have identical observable data and different labels. The exercise measures triage within alerts and cannot estimate detection recall across normal traffic.

For a short check using the current prompt, leave the model unloaded initially and run once with no other inference workload.

```bash
TRACEGUARD_OLLAMA_ENABLED=true OLLAMA_MODEL=qwen3:8b python -m evaluate --live
```

The harness creates temporary databases, checks the listener and offline status, and observes model residency through local /api/ps before each call. Cold means no resident model. Warm requires the matching digest. File caches may remain warm. The first three calls request two minutes of residency and the final call requests unloading. The first case repeats once for timing only. The remaining cases complete a three-label comparison. Unavailable services interrupt the run.

| Metric | Calculation |
| --- | --- |
| Classification accuracy | Correct labels divided by unique scored cases. Rejections count as misses. |
| Evidence-reference accuracy | Exact ordered ID lists divided by scored cases, measured before content validation. Missing lists count as misses. |
| Unsupported claim rate | Responses rejected for ungrounded claims or disallowed content divided by scored cases. |
| Invalid response rate | Structurally invalid responses divided by scored cases. Each response receives one validation outcome. |
| Latency | Elapsed investigation time including generation, local safety checks, verification and SQLite recording. Baseline timing covers evidence lookup and checking. |

The script prints counts with denominators. Unsupported and invalid response metrics apply only to generated output. Constrained decoding supplies possible IDs and a fixed summary, so high reference accuracy measures adherence to those constraints. A three-case comparison cannot establish a general improvement. Never interpret a review status or classification as incident confirmation.
