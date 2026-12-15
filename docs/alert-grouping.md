# How TG-AUTH-001 groups alerts

Two checks use the same five-minute interval for different purposes.

| Check | Decision |
| --- | --- |
| Episode membership | Consecutive 4625 failures for the same rule, account and source address stay together when their gap is at most 300 seconds. |
| Alert threshold | At least one set of five consecutive failures in that episode must span at most 300 seconds. |

Six failures spaced 75 seconds apart produce two overlapping qualifying windows and one alert with six evidence IDs. Six failures spaced 100 seconds apart form one episode but never meet the threshold. Successes do not count, bridge gaps or close episodes. A new episode after a gap of 301 seconds must meet the threshold independently.

## Replay and late records

Each import orders all failures by account, source, UTC time and event ID. A new alert ID hashes the rule, account, address and first event ID. The first qualifying import records the episode start as first_seen. All failures in that episode are evidence, including failures outside the qualifying window.

On later imports, existing evidence links identify the alert. Its ID and first_seen stay fixed even if older evidence arrives. last_seen tracks the latest failure. The explanation and missing links update in the same transaction as ingestion. The summary counts only new alerts. Replaying identical input leaves the same results.

If a late failure joins two previously alerted episodes, the earliest first_seen wins, with alert ID as a deterministic tie-breaker. The winning alert gains the combined evidence. The list returns one alert for that episode. The other stored alert and its original evidence remain accessible by the old detail URL. No event or historical link is removed.

## Limits

An episode can last indefinitely if gaps stay short. A late event may predate the fixed first_seen value. IDs can differ across databases populated in different batch orders. Historical rows can outnumber listed alerts after a merge. This approach rechecks the stored failures on every import and targets small synthetic fixtures.
