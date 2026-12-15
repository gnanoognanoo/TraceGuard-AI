# Local lab security policy

Use only authorized local lab resources. Start with invented identities, fictional hosts and benign events. Never scan public systems, attempt real attacks, spray passwords or connect production log sources.

## Data handling

- Keep real logs, personal data, tokens and credentials out of samples, prompts, screenshots and commits. Never send sensitive logs or credentials to external AI services.
- Validate inputs and redact before storage and inference. Keep raw evidence separate from generated notes. Use local models only and fail closed if the endpoint is unavailable.
- Keep services on loopback. Do not open inbound firewall rules or publish lab ports externally. Treat logs and model output as untrusted text. Never grant the model command execution or remediation permissions.
- A person reviews every finding. No automatic blocking, account changes or other response actions.

## Unexpected data or exposure

Pause the exercise. Avoid copying or sharing the content. Record only the time, affected component and a non-sensitive description. Notify the project owner privately and agree on containment and cleanup before resuming. Ignore rules alone cannot protect already tracked files.
