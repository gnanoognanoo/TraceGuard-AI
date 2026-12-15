# Offline setup plan

1. Use Windows 11 with Ubuntu 24.04 under WSL 2. The launcher expects the distribution name `Ubuntu-24.04`. Prepare Python 3.12 with virtual environment support in Ubuntu and Node.js 22 with npm on Windows.
2. Follow the [installation and launch instructions](../README.md#run-the-demo). Install from the two lock files. Start with temporary storage and AI disabled.
3. Import the synthetic samples. Confirm nine events, one grouped detection and six offline Wazuh alerts. Open a detection, inspect its evidence and export a report. Chrome is required for PDF output.
4. Repeat the [quality checks](testing-and-quality.md). Keep services on loopback and stop the demo when finished.

## Optional components

The [local AI client](ai-investigation-engine.md) requires a compatible local model and a verified offline listener. AI output requires human review. Review the [evaluation limitations](ai-evaluation.md) before drawing conclusions.

The [Wazuh trial](wazuh-integration.md) remains deferred. The offline workflow requires no Docker stack, real logs or virtual machines beyond WSL 2.
