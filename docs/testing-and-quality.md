# Testing and release readiness

The supported target is one trusted Windows 11 user with Ubuntu 24.04 on WSL 2, fictional data, a loopback dashboard and optional local Ollama. No live Wazuh deployment is required. Treat the dashboard and API as unauthenticated local tools.

## Repeat the checks

Use the [Ubuntu setup](development-environment.md) and [dashboard setup](frontend-guide.md). For a clean check use an empty temporary directory and an isolated Python 3.12 environment. Keep the project store and installed environments intact. Fresh dependencies require approved access to the public package registries.

From backend in Ubuntu with the environment activated, run the following commands.

```bash
TRACEGUARD_OLLAMA_ENABLED=false python -m pytest -q
python -m pip check
python -m pip freeze | diff -u <(tr -d '\r' < requirements.lock) -
```

From frontend in Windows PowerShell, run the local checks.

```powershell
npm.cmd ls --all
npm.cmd test
npm.cmd run build
npm.cmd start -- --temporary
```

Use a second PowerShell in frontend. Chrome tests require the disposable server, refuse a persistent store and save screenshots and reports under ignored reports directories.

```powershell
npm.cmd run e2e
node reports.e2e.mjs
```

For the optional live check stop the disposable server with Ctrl+C. Start a fresh one using `npm.cmd start -- --temporary --ai`. Keep Wazuh and other inference workloads idle. Verify [local-only Ollama readiness](ai-investigation-engine.md) before generation. In the second terminal run these commands.

```powershell
npm.cmd run e2e -- --live
node reports.e2e.mjs --reviewed
```

The live test submits a synthetic context sample and selects needs-review. It exercises the workflow without recording a real person's judgment. The report test verifies current findings, matching event and context IDs, the device conflict, an unconfirmed incident state and every download digest. If a model returns unsupported output, investigate the rejection. Never weaken validation to make the test pass. Stop the temporary server after testing.

## Quality and security review

- Malformed, duplicate-key and conflicting fixture records must fail safely. Reopen temporary SQLite stores to verify persistence, foreign keys, original IDs, replay handling and rollback. Keep dynamic paths out of report generation.
- Run the loopback dashboard through the supplied script. The proxy restricts host, peer, origin, paths, write headers and body size. The direct FastAPI development server has a different route surface. Never publish either service. Local processes and the database owner remain trusted.
- AI verification checks the source snapshot, ordered IDs and allowed fields. A person must review interpretations. Test unavailable services, timeouts, stale evidence and rejected findings. A valid reference list does not establish intent. Keep [Task 14 scoring](ai-evaluation.md#task-15-denominator-reconciliation) separate from workflow smoke checks.
- HTML output is escaped. Chrome prints with scripts and external requests blocked. The download manifest detects byte changes but provides no independent signature. Verify native and offline packages separately.
- With approval, run `npm.cmd audit` and `npm.cmd audit --omit=dev` against the official npm registry. Check each locked Python version through the [PyPI release API](https://docs.pypi.org/api/json/). Review results against maintainer advisories before changing versions. Never run forced audit fixes.
- Vitest 4.1.12 was selected for the [UI server](https://github.com/advisories/GHSA-5xrq-8626-4rwp), [redirect mock](https://github.com/advisories/GHSA-82fw-gwwq-j7x9) and [manual mock](https://github.com/advisories/GHSA-qxg6-89mg-rqv8) fixes. Use the headless test command. No test UI needs to listen.
- Review staged changes for credentials, local paths, personal information and generated files. Keep private reports and logs untracked. Review package lock integrity and registry origins. A current-tree check does not cover Git history or prove absence of secrets.

## Release checklist · Task 16

- [x] Original 193 tests passed before changes. Both new regressions reproduced and passed after correction.
- [x] Clean environment checks passed for the Python and JavaScript locks. No outstanding findings from the checked registries on the review date.
- [x] TypeScript, production build, nine dashboard views, responsive layouts and browser error handling passed.
- [x] Verified local Mistral, synthetic evidence and needs-review round trip. Real native and offline report downloads matched SHA-256 manifests.
- [x] Verified temporary storage, loopback listeners and clean test shutdown. No change to model scores.
- [ ] Before claiming live Wazuh support, meet the resource gate and separately approve and verify the [isolated deployment](wazuh-integration.md).
- [x] Reviewed the local Git history and [third-party notices](../THIRD_PARTY_NOTICES.md) for the v1.0.0 source candidate. Verified fresh dependency installs on the existing host.
- [ ] Confirm the public author identity before publication. Review Python artifact hashes and a fresh-machine installation before broader distribution. Resolve the Starlette TestClient deprecation before removing compatibility support.
- [ ] Before any multi-user or operational use, design authentication, authorization, reviewer attribution, change history and retention. Independently evaluate AI performance beyond synthetic cases.

The local offline demo passed its release checks. The open items limit broader claims. Nothing is authorized for public deployment or publication.
