# Contributing to TraceGuard AI

Start with the [demo](README.md#run-the-demo), [architecture](docs/architecture.md) and [lab rules](docs/security-policy.md). Changes should be small enough to verify with fictional fixtures on a local machine.

## Local workflow

1. Start a topic branch from a clean checkout. Check `git status --short` first.
2. Describe the behavior you expect and reproduce the problem using a disposable store. For fixes, include a test that fails before your change.
3. Run `python -m pytest -q` and `python -m pip check` in the activated Ubuntu backend environment. Run `npm.cmd test` and `npm.cmd run build` in frontend on Windows. Use the [browser checklist](docs/testing-and-quality.md) for UI or export changes.
4. Inspect new files and `git diff`. Stage only reviewed paths. Check `git diff --cached --check` and read `git diff --cached` before committing. Keep local reports, model files, credentials and databases out of Git.
5. In a proposed change, explain the user-visible impact, list checks actually run and disclose unverified behavior. Use synthetic screenshots only.

## Evidence and evaluation

Use fictional lab identities and documentation IP ranges. Never contribute personal telemetry. Preserve event IDs, provenance, review state and the distinction between rejected output and abstention. Avoid tuning against held-out cases. Keep model calls mocked in standard tests. Do not deploy a stack or download a model for CI.

Dependency changes should identify the reason, upstream source, version, license and lockfile impact. Do not alter the loopback restrictions or enable automatic responses. For sensitive findings follow [private reporting guidance](SECURITY.md).

Submit only material you have permission to share under the [project license](LICENSE). Preserve third-party notices.
