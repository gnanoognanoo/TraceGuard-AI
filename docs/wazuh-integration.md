# Isolated Wazuh heartbeat lab

**Deferred for memory.** No Wazuh stack has been deployed. The existing offline samples remain the default. The configuration below is prepared for an approved trial. The only tested payload is the [handwritten contract fixture](../lab/wazuh/mock-alert.json), which is never imported by the normal dashboard.

## Preconditions and approval

The [official Docker guide](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) specifies four CPU cores, 8 GB RAM, 50 GB disk and a kernel mapping limit of at least 262,144 for the single-node deployment. TraceGuard additionally requires at least 12 GiB available on Windows, 60 GiB free on C and on the Docker filesystem, an idle Desktop Linux engine and at least 8 GiB assigned to it. Guest and Windows memory overlap. Run the resource check in PowerShell from the repository root.

```powershell
.\scripts\start-wazuh.ps1
```

Without the approval switch this checks resources only. Keep Ollama inference idle, avoid simultaneous VM workloads and review free memory again after image downloads. No setting changes are automated. Leave the offline demo in place if any check fails.

Before deployment, explicitly approve downloading the [upstream single-node release](https://github.com/wazuh/wazuh-docker/tree/v4.14.11/single-node), certificate tooling and images, creating private WSL state and Docker volumes, publishing dashboard HTTPS on 127.0.0.1:8443, and importing a single synthetic heartbeat into the project store. Once approved, use this PowerShell command.

```powershell
.\scripts\start-wazuh.ps1 -Approved
```

Stop only this Compose project with the following command. It retains containers, private configuration, images, volumes and stored evidence. Do not remove volumes to fix a failed first run.

```powershell
.\scripts\stop-wazuh.ps1
```

## Startup design

The [WSL helper](../backend/wazuh_lab.py) uses Ubuntu 24.04, the existing Python environment, Ubuntu system libcrypt and Docker Desktop integration. It checks the local Unix socket and renders the official Compose model to private JSON. The release tag and manager, dashboard and indexer image tags are 4.14.11. The certificate generator is 0.0.5. These are version pins. They do not guarantee immutable registry content.

Only the dashboard has a host port. The manager and indexer stay on the internal Compose network. Restart policies are disabled. No host log directory, Docker socket, endpoint agent or guest VM is attached to the stack. The [manager configuration](../lab/wazuh/manager.xml) limits the log input to a container-local fictional heartbeat. The [rule](../lab/wazuh/rule.xml) produces a level-three training alert. Active response, agent enrollment and inventory collection are disabled.

The helper generates unique random indexer admin, dashboard service and manager integration passwords using the [Wazuh credential configuration](https://documentation.wazuh.com/current/deployment-options/docker/changing-default-password.html). Only admin and the dashboard service user are included in the indexer user file. Passwords never enter tracked files or terminal output. Treat the entire Ubuntu directory `~/.local/share/traceguard15` as sensitive. The outer directory is owner-only and the private plan is mode 0600. Docker administrators can inspect container environment variables. Do not publish rendered plans or container inspection output. Confirm credential rotation, vendor-created accounts and certificate behavior during the approved trial. A partial setup must be reviewed before reuse.

## Evidence and verification

1. Startup checks the manager API locally, checks indexer cluster status over CA-verified TLS and queries the dashboard status inside its container. Container-local manager and dashboard readiness probes permit self-signed TLS. Yellow indexer status indicates a degraded cluster and should be recorded as such.
2. A random 32-hex run identifier correlates one JSON heartbeat. The helper reads only the manager's isolated alert file and returns the matching rule and nonce. No external listener, browser upload or arbitrary input path is provided.
3. The [adapter](../backend/app/wazuh.py) validates the manager, local agent 000, timestamp, ID, rule, fixed location, decoder and exact structured payload against full_log. Unknown fields fail closed. The fixture predicts the shape of a manager alert. If the pinned version differs, inspect only the sanitized synthetic event before revising validation.
4. SQLite keeps the original bounded bytes and nonce in wazuh_probe alongside the existing normalized alert. Manager and alert ID identify one record. A unique run ID prevents counting a second alert for the same probe. The transaction checks replay, and changed content fails. The digest excludes line endings. Report generation reparses the stored payload and verifies the normalized values and hash.
5. Start the dashboard with `npm.cmd start` from frontend against the same persistent store. Refresh **System health** for evidence counts. The most recent capture is historical evidence, never a live uptime indicator. Filter **Security alerts** or **Incident timeline** by Wazuh manager test. Generate a report and compare the ID, original timestamp and digest. A new disposable dashboard will lack the persistent capture.
6. During an approved trial record Windows free memory and Docker usage before, during and after. Stop the project if pressure grows or verification fails. Test Ollama only after shutdown and memory recovery. No inference is required to generate reports.

## Offline fallback

Use `npm.cmd start -- --temporary --samples` from frontend. The six Wazuh fixtures keep their offline labels and never create probe rows. Use this mode until the actual manager, indexer, dashboard and capture have been validated.
