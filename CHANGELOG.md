# Changelog

## 1.0.0 — Unreleased

First portfolio release candidate for the single-user, offline TraceGuard AI demonstration.

### Included

- Synthetic Windows logon ingestion with SQLite persistence, episode grouping and evidence links.
- Offline Wazuh fixtures and a three-entry Enterprise ATT&CK catalog.
- Nine dashboard views, fictional context, optional local Ollama investigations and human review history.
- PDF, HTML and JSON reporting with SHA-256 checksums.
- Saved synthetic benchmark comparisons, including unsupported responses and abstentions.
- Automated backend and frontend checks with a production build.

### Quality and scope

- Reject duplicate JSON keys and distinguish report timeouts from inference timeouts.
- Update the Vitest test toolchain to 4.1.12.
- Verify 195 automated tests and the offline browser workflow locally. Hosted CI is pending.
- Keep live Wazuh deployment deferred. AI classification requires independent evaluation. No operational monitoring or autonomous response is included.

The API and frontend package keep their existing 0.1.0 identifiers.
