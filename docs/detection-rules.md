# TG-AUTH-001 — Repeated Failed Authentication

The rule flags five or more Windows 4625 records for the same fictional account and source IPv4 address within five minutes. A match is a review prompt. It makes no claim about intent and triggers no response action.

1. Select only 4625 records. Sort by account, address, UTC time and stable event ID. Successful logons neither count nor reset the window.
2. Split each pair's failures into episodes wherever the gap exceeds 300 seconds.
3. Check whether any five consecutive failures in the episode span at most 300 seconds. Only a qualifying episode produces an alert.
4. Link every failure in that episode to one alert. Reuse the existing ID and first-seen time on later imports. See [alert grouping](alert-grouping.md) for overlapping windows and late records.

## ATT&CK interpretation

TraceGuard associates TG-AUTH-001 with [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) as a review hypothesis. A stale saved password can also produce repeated failures. The count alone cannot establish intent, a specific sub-technique or successful account use. Review the event IDs before drawing conclusions.

## Worked example

The [fixture](../data/samples/windows_auth_sample.jsonl) produces one alert for `lab-lumen` at `192.0.2.17` between 10:00 and 10:04 UTC on 1 January 2026. Evidence consists of demo-001, demo-004, demo-006, demo-007 and demo-008. Two successes, one different account and one different address are excluded.

The rule rechecks all stored failures on each import. It is designed for small synthetic sets and does not combine separate accounts, addresses or detection rules.
