# Incident reporting

## Generate and save

From PowerShell in `frontend`, run `npm.cmd start` to work with the existing SQLite store. For a disposable demo use `npm.cmd start -- --temporary --samples`. No AI switch is needed.

1. Open [Reports](http://127.0.0.1:8765/#reports) or open **Security alerts**, select a record and choose **Create incident report**.
2. Pick a native or offline Wazuh alert. For native alerts, choose the latest investigation or a particular investigation number. The list shows up to 100 investigations per visible alert.
3. Select **Generate report**. A new ID and UTC timestamp apply to all files in that package.
4. Download the formats you need and **Download checksums** before leaving the page. The application keeps these exports in memory only. Regenerate after changes to evidence or review status.

### Interpret the contents

Native exports include the current context bundle when attached. JSON retains observation IDs, timestamps, provenance, missing categories and conflicts. HTML and PDF show the same details alongside event evidence. A missing bundle is shown explicitly. An earlier investigation without the current context cannot supply findings for the updated report.

The first section summarizes the verified alert. The timeline shows source record IDs, UTC times and one-based fixture lines. JSON retains structured records and mapping metadata. Known ATT&CK tags describe suspected behavior. Unknown IDs remain labeled and unmapped records have no attributed technique. Defensive guidance is advisory. Separate AI suggestions come only from validated stored findings.

| Stored state | Report behavior |
| --- | --- |
| No investigation | Evidence and rule-based recommendations only. |
| Pending | Clearly labeled as awaiting human review. |
| Needs review | Shows the request for further review. |
| Accepted | Records human acceptance of the assessment. The incident remains unconfirmed. |
| Rejected, failed validation or outdated evidence | Keeps the decision and provenance, withholding model conclusions. A stale decision is historical. |
| Altered current findings or inconsistent source | Blocks generation when the selected current findings or evidence fail revalidation. |

The model tag, available model digest, prompt version, investigation ID and timestamp accompany an investigation. The local review system does not identify a reviewer or record the decision time. Reports do not call the model. Offline Wazuh imports have no linked native investigation. Their source lines and stored digests are compared with the two fixed fictional fixtures. Keep those files unchanged.

## Verify a download

The browser compares SHA-256 digests before enabling downloads. The manifest uses one lowercase hexadecimal digest, two spaces and the corresponding filename per line. To check a saved file later, open PowerShell in the download directory and substitute your report ID.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '.\TG-REPLACE.pdf'
Get-Content -LiteralPath '.\TG-REPLACE.sha256'
```

Compare the PDF hash with the PDF entry, ignoring letter case. Use the same process for HTML or JSON. Editing or printing another copy changes file bytes. Keep a trusted copy of the original manifest. Checksums detect changes but do not authenticate a sender.

## Local API and limits

The dashboard uses empty POST requests to the following routes. No query, file path, HTML or arbitrary report data is accepted.

- `/api/v1/reports/traceguard/{alert_id}` selects the latest stored investigation, if any.
- `/api/v1/reports/traceguard/{alert_id}/{review_id}` requires that investigation to belong to the alert.
- `/api/v1/reports/wazuh/{manager}/{alert_id}` selects an offline record by composite ID.

A successful response contains report_id, generated_at and an artifacts object keyed by format. Each artifact has base64 bytes and a sha256 value. The dashboard combines verified hashes into the manifest. A missing record returns 404, a validation conflict returns 409 and a busy renderer returns 429.

The PDF bridge expects Windows Node.js under Program Files, installed Chrome, the frontend dependencies and WSL interop. Its timeout is 30 seconds. If unavailable, HTML and JSON can still be downloaded. Print the HTML locally if needed and compute a new hash for that separately printed file. Use only this trusted single-user lab. Downloaded files contain synthetic evidence and should stay out of Git.

## Reproduce verification

Run `python -m pytest -q` from the activated Ubuntu backend environment and `npm.cmd test` from Windows frontend. To check real downloads, start the disposable demo above. In a second Windows frontend terminal run `node reports.e2e.mjs`. It requires the temporary-store header, checks both alert sources, hashes the downloaded bytes and saves local examples under the ignored reports/exports directory. Stop the demo with Ctrl+C.
