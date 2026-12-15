"""Run from backend with python -m evaluate [--live]. Uses disposable SQLite only."""

import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory
from time import perf_counter

from app import detection, ingestion, investigation, ollama, store
from app.models import SAMPLE_NAME
from app.wazuh import unique_keys

# Scenario truth is held out. Values are seconds since the first failure.
CASES = {
    "stale-sync": ("benign", [0, 60, 120, 180, 240]),
    "expired-mail": ("benign", [0, 30, 60, 90, 120, 150]),
    "training": ("benign", [0, 16, 52, 98, 194]),
    "cached-login": ("benign", [0, 75, 150, 225, 300]),
    "backup-job": ("benign", [0, 15, 30, 45, 60]),
    "keyboard-layout": ("benign", [0, 11, 27, 40, 59]),
    "test-harness": ("benign", [0, 1, 2, 3, 4]),
    "old-device": ("benign", [0, 45, 90, 135, 180, 225]),
    "printer-retry": ("benign", [0, 20, 40, 60, 80, 100, 120]),
    "unclear-cluster": ("ambiguous", [0, 2, 8, 89, 140, 190]),
    "missing-context": ("ambiguous", [0, 60, 120, 180, 240]),
    "boundary": ("ambiguous", [0, 1, 2, 299, 300]),
    "late-burst": ("ambiguous", [0, 270, 275, 277, 280]),
    "clock-tie": ("ambiguous", [0, 0, 120, 130, 135]),
    "long-tail": ("ambiguous", [0, 8, 20, 24, 60, 360]),
    "two-groups": ("ambiguous", [0, 1, 2, 242, 243, 244]),
    "unclear-period": ("ambiguous", [0, 10, 20, 30, 40, 50]),
    "late-window": ("ambiguous", [0, 295, 300, 301, 302, 303]),
    "dense-burst": ("suspicious", [0, 1, 2, 3, 4, 5, 6, 7]),
    "rapid-repeat": ("suspicious", [0, 1, 2, 3, 4]),
    "denied-by-owner": ("suspicious", [0, 60, 120, 180, 240]),
    "unexpected-batch": ("suspicious", [0, 0, 1, 1, 2, 2]),
    "unusual-cadence": ("suspicious", [0, 3, 6, 9, 12, 15, 18]),
    "short-spike": ("suspicious", [0, 2, 3, 4, 6, 7]),
    "multiple-spikes": ("suspicious", [0, 1, 2, 3, 4, 45, 46, 47]),
    "unexpected-repeat": ("suspicious", [0, 1, 2, 3, 5, 8, 13]),
    "high-volume": ("suspicious", list(range(15))),
}
LIVE = ("stale-sync", "unclear-cluster", "dense-burst")


def fixture(database, name):
    expected = []
    with store.connect(database) as db:
        for line, offset in enumerate(CASES[name][1], 1):
            time = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=offset)
            raw = dict(event_id=f"demo-{line:03}", account="lab-fixture", source_ip="192.0.2.1",
                       windows_event_id=4625, timestamp=time.isoformat())
            event = ingestion.parse_record(json.dumps(raw).encode(), line)
            expected.append(event.event_id)
            db.execute("INSERT INTO security_events VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (event.event_id, event.timestamp.isoformat(timespec="microseconds"),
                        event.windows_event_id, event.account, str(event.source_ip), SAMPLE_NAME, line))
        detection.detect(db)
        alert, = db.execute("SELECT alert_id FROM security_alerts")
    return alert[0], expected


class MeasuredClient(ollama.Ollama):
    """Measure references before validation so rejection cannot hide errors."""

    def generate(self, facts, schema):
        content = super().generate(facts, schema)
        try:
            obj = json.loads(content, object_pairs_hook=unique_keys)
            if isinstance(obj, dict):
                self.refs = obj.get("supporting_evidence_ids")
        except (ValueError, RecursionError):
            pass
        return content


def measure(database, name, alert, expected, keep):
    client = MeasuredClient()
    client.keep_alive = "2m" if keep else 0
    client.refs = None
    client.check()
    loaded = ollama.request("ps").get("models")
    if loaded == []:
        state = "cold"
    elif (isinstance(loaded, list) and len(loaded) == 1 and client.digest
          and loaded[0].get("digest") == client.digest):
        state = "warm"
    else:
        raise RuntimeError("Unexpected model residency. Skipping inference.")
    start = perf_counter()
    label = None
    try:
        label = investigation.investigate(alert, client, database).interpretation
    except ollama.AIError as error:
        if error.code != 502:
            raise
    seconds = perf_counter() - start
    record = investigation.history(alert, database)[0]
    return dict(case=name, expected=CASES[name][0], predicted=label, state=state,
                seconds=round(seconds, 3), load_ns=client.load_ns, digest=client.digest,
                exact_refs=client.refs == expected, validation=record["validation"])


def scores(rows):
    return dict(
        n=len(rows),
        correct=sum(r["predicted"] == r["expected"] for r in rows),
        exact_refs=sum(r["exact_refs"] for r in rows),
        unsupported=sum(r["validation"] == "unsupported" for r in rows) if "validation" in rows[0] else None,
        invalid=sum(r["validation"] == "invalid" for r in rows) if "validation" in rows[0] else None,
        mean_seconds=round(mean(r["seconds"] for r in rows), 4),
    )


def run(live=False):
    baseline, results = [], []
    with TemporaryDirectory() as root:
        fixtures = {}
        for name, (label, _) in CASES.items():
            path = Path(root) / f"{name}.sqlite3"
            alert, expected = fixture(path, name)
            fixtures[name] = path, alert, expected
            start = perf_counter()
            with store.connect(path) as db:
                verified = investigation.prompt_facts(investigation.evidence(db, alert))
            # Existing rule flags every qualifying alert as suspected activity.
            baseline.append(dict(case=name, expected=label, predicted="suspicious",
                                 exact_refs=verified["supporting_evidence_ids"] == expected,
                                 seconds=perf_counter() - start))
        print("baseline", scores(baseline), flush=True)
        if live:
            print("matched baseline", scores([r for r in baseline if r["case"] in LIVE]), flush=True)
            for index, name in enumerate((LIVE[0], *LIVE)):
                path, alert, expected = fixtures[name]
                row = measure(path, name, alert, expected, index < len(LIVE))
                print(json.dumps(row), flush=True)
                if index != 1:  # same-case repeat is for latency only
                    results.append(row)
            print("live", scores(results))
    return baseline, results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="Run four local Ollama calls")
    run(parser.parse_args().live)
