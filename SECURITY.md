# Security policy

TraceGuard AI is an educational lab for synthetic data and one trusted local user. The current v1.0.0 candidate is the review target. No production support or response-time guarantee is offered.

## Report privately

Use **Security → Report a vulnerability** on the project repository if private reporting is enabled. Otherwise, use a private contact method explicitly listed by the maintainer. If neither is available, request a private channel without disclosing details in a public issue.

Include the revision, affected component, expected behavior, observed impact and a minimal fictional example. Omit personal logs, credentials, access tokens, real host details and model files. Do not test against public or third-party systems.

## Operating boundaries

- Keep the dashboard and API on loopback. The project has no user authentication. Use the supplied launcher and avoid forwarding ports.
- Keep AI optional, local and offline. Treat every model response as untrusted. Human review is mandatory for decisions.
- Import only project fixtures. Protect the local SQLite store, reports, private configuration and generated keys. Checksums detect changes relative to a trusted manifest.
- If data exposure is suspected, stop the local demo, keep affected files private and notify the maintainer. Revoke exposed credentials through their provider before any public release.
- The [Wazuh trial](docs/wazuh-integration.md) remains deferred. No live monitoring is included in the verified demo.

See [local safety rules](docs/security-policy.md) and [testing guidance](docs/testing-and-quality.md).
