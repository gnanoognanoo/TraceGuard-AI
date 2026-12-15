"""Reconstruct case inputs and verify the private log without calling a model."""
import argparse
import csv
import json
import math
import re
from pathlib import Path
from tempfile import TemporaryDirectory

import context_benchmark as bench
import evaluate
from app import context, investigation, store
from app.wazuh import unique_keys


def check(condition):
    if not condition:
        raise ValueError("Context benchmark verification failed")


def recount(rows, metrics):
    labels = ("benign", "ambiguous", "suspicious")
    counts = [[sum(r["expected"] == y and r["predicted"] == p for r in rows)
               for p in (*labels, None)] for y in labels]
    n = len(rows)
    check(counts == metrics["matrix"] and n == metrics["n"])
    correct = sum(r["expected"] == r["predicted"] for r in rows)
    decided = [r for r in rows if r["predicted"] in ("benign", "suspicious")]
    check(metrics["correct"] == correct and metrics["accuracy"] == correct / n)
    check(metrics["abstention"] == sum(r["predicted"] == "ambiguous" for r in rows) / n)
    check(metrics["coverage"] == len(decided) / n)
    check(metrics["exact_refs"] == sum(r["exact_refs"] for r in rows) / n)
    check(metrics["suspicious_recall"] == counts[2][2] / sum(counts[2]))
    check(metrics["decisive_accuracy"] == (
        sum(r["expected"] == r["predicted"] for r in decided) / len(decided) if decided else None))
    check(math.isclose(metrics["mean_seconds"], sum(r["seconds"] for r in rows) / n))
    f1 = 0
    for i, row in enumerate(counts):
        hits = row[i]
        misses = sum(row) - hits
        false_calls = sum(other[i] for j, other in enumerate(counts) if i != j)
        f1 += hits / (hits + (misses + false_calls) / 2)
    check(math.isclose(metrics["f1"], f1 / 3))


def verify(run):
    if not re.fullmatch(r"task14-[0-9]{8}T[0-9]{6}Z", run):
        raise ValueError("Expected timestamped Task 14 ID")
    base = store.DATA.parent / "reports" / run
    meta, *pairs = [json.loads(line, object_pairs_hook=unique_keys)
                    for line in base.with_suffix(".jsonl").read_text().splitlines()]
    summary = json.loads(base.with_suffix(".summary.json").read_text(), object_pairs_hook=unique_keys)
    check(meta == {**bench.protocol(), "started": summary["started"]})
    check(len(pairs) == 60 and re.fullmatch("[a-f0-9]{64}", summary["digest"]))
    with TemporaryDirectory() as tmp:
        for i, ((rule, ai), (_, code, _)) in enumerate(zip(pairs, bench.cases(), strict=True)):
            database = Path(tmp) / f"{i}.db"
            alert, ids = evaluate.fixture(database, "stale-sync")
            with store.connect(database) as db:
                data = context.attach(db, alert, bench.observations(code))
                facts = investigation.prompt_facts(investigation.evidence(db, alert))
            check(bench.b.fingerprint(facts) == rule["input_hash"] == ai["input_hash"])
            check(rule["predicted"] == context.baseline(data) and rule["exact_refs"])
            check(ids == facts["supporting_evidence_ids"])
            check(ai["digest"] == summary["digest"] and ai["state"] in {"cold", "warm"})
            check(ai["validation"] in {"invalid", "unsupported", "stale", "verified"})
            check((ai["validation"] == "verified") == (ai["predicted"] is not None))
            check(type(ai["exact_refs"]) is bool and (ai["predicted"] is None or ai["exact_refs"]))
            for r in (rule, ai):
                check(math.isfinite(r["seconds"]) and r["seconds"] > 0)
    rows = [r for pair in pairs for r in pair]
    check(summary == {**meta, "digest": summary["digest"], "scores": bench.summarize(rows)})
    for split, methods in summary["scores"].items():
        for model, metrics in methods.items():
            recount([r for r in rows if r["model"] == model and split in (r["split"], "all")], metrics)
    return base, pairs


def export(base, pairs):
    # Only validated columns and neutral row numbers. No scenario codes or raw model text.
    with base.with_suffix(".csv").open("x", encoding="utf8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["pair", "cohort", "method", "expected", "prediction", "validation",
                         "exact_refs", "seconds", "state", "input_sha256"])
        for i, pair in enumerate(pairs, 1):
            for row in pair:
                writer.writerow([i, row["split"], row["model"], row["expected"], row["predicted"],
                                 row.get("validation", ""), row["exact_refs"], row["seconds"],
                                 row.get("state", ""), row["input_hash"]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("run_id")
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()
    base, pairs = verify(args.run_id)
    if args.csv:
        export(base, pairs)
    print("Verified", len(pairs), "pairs and all six aggregate score sets")
