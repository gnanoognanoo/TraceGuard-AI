# TraceGuard AI v1.0.0

**First portfolio release · Draft for review**

TraceGuard AI follows a fictional authentication alert from source events to a human-readable report. The main demonstration runs locally without a model or live security infrastructure.

## Try the investigation

1. Follow the [quick start](README.md#run-the-demo) and import the fixed samples.
2. Open the repeated authentication alert. Check the five linked failures and compare the conflicting device observations.
3. Compare the native detection with an offline Wazuh alert. Review the source identifiers and suspected ATT&CK techniques.
4. Export the investigation as JSON, HTML or PDF and verify its SHA-256 digest. PDF output requires Chrome.

Optional local Mistral investigations separate evidence, interpretation and missing information. Reviewers can record a decision without marking an incident as confirmed.

## Verification and scope

The release baseline covers 174 backend tests and 21 dashboard tests. See the [verification guide](docs/testing-and-quality.md) to repeat the checks. The supported demo uses Windows 11, WSL 2 with Ubuntu 24.04, Python 3.12 and Windows Node.js 22.

- The [held-out benchmark](README.md#evaluation) scored Mistral at 28/36 and the deterministic rule at 36/36. Seven rejected model outputs count as misses. The synthetic labels resemble the rule. Independent evaluation is still required.
- Live Wazuh integration is prepared and unverified. The dashboard uses fictional offline alerts. No endpoint monitoring or automatic response is enabled.
- Use the unauthenticated interface only on loopback with a trusted local user. Hosted CI is pending.
- v1.0.0 identifies the portfolio release. The API and dashboard package retain version 0.1.0.

Original material uses the [MIT license](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) for reference data, icons, fonts and dependencies.
