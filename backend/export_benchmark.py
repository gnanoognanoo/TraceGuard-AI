"""Verify and summarize a completed local benchmark without inference."""

import argparse
import csv
import json
import re
from pathlib import Path

from app import ollama, store
from benchmark import DEV, HOLDOUT, LABELS, MODELS, RULE, REFERENCE, V3, fingerprint, summary
from evaluate import CASES, LIVE


def checked_summary(run, reference=None):
    if (run["prompt"] != ollama.PROMPT_VERSION
            or run["prompt_sha256"] != fingerprint(ollama.SYSTEM_PROMPT)
            or run["options"] != ollama.OPTIONS
            or run["cases_sha256"] != fingerprint(CASES)
            or tuple(run["development"]) != DEV or tuple(run["held_out"]) != HOLDOUT
            or tuple(run["labels"]) != LABELS):
        raise ValueError("Protocol mismatch")
    rows = list(run["rows"])
    if reference is not None:
        meta, *extra = reference
        if (meta["prompt"] != "auth-review-v3" or meta["prompt_sha256"] != fingerprint(V3)
                or any(row["model"] != REFERENCE for row in extra)):
            raise ValueError("Invalid replay")
        rows.extend(extra)
    if len(rows) != len(CASES) * (1 + len(MODELS) + int(reference is not None)):
        raise ValueError("Unexpected observation count")
    digests = {}
    for row in rows:
        if (row["expected"] != CASES[row["case"]][0] or row["seconds"] < 0
                or row["predicted"] not in (*LABELS, None)):
            raise ValueError("Invalid observation")
        if row["model"] != RULE:
            model = row["model"]
            if (row["state"] not in ("cold", "warm")
                    or row["validation"] not in ("verified", "invalid", "unsupported", "stale")
                    or (row["validation"] == "verified") != (row["predicted"] is not None)
                    or not re.fullmatch("[a-f0-9]{64}", row["digest"])
                    or digests.setdefault(model, row["digest"]) != row["digest"]):
                raise ValueError("Invalid model observation")
    original = summary(run["rows"])
    if any(original[k] != run[k] for k in original):
        raise ValueError("Stored scores do not match paired observations")
    if reference and digests.get(REFERENCE) != digests["qwen3:8b"]:
        raise ValueError("Reference model digest mismatch")
    computed = summary(rows, include_reference=reference is not None)
    return {
        **{k: run[k] for k in ("started", "prompt", "prompt_sha256", "cases_sha256", "options", "labels")},
        "matched_v3_cases": list(LIVE), "digests": digests,
        "reference": reference[0] if reference else None, **computed,
    }


def export(source: Path):
    run = json.loads(source.read_text(encoding="utf8"))
    replay = source.with_suffix(".v3.jsonl")
    reference = ([json.loads(line) for line in replay.read_text(encoding="utf8").splitlines()]
                 if replay.exists() else None)
    aggregate = checked_summary(run, reference)
    target = source.with_suffix(".summary.json")
    target.write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf8")
    with source.with_suffix(".csv").open("w", encoding="utf8", newline="") as f:
        fields = ["model", "case", "split", "expected", "predicted", "exact_refs",
                  "validation", "seconds", "state", "load_ns", "vram_bytes", "digest"]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in run["rows"] + (reference[1:] if reference else []):
            writer.writerow({**row, "split": "development" if row["case"] in DEV else "held_out"})
    with source.with_suffix(".matrices.csv").open("w", encoding="utf8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["cohort", "model", "expected", *LABELS, "invalid_or_rejected"])
        for cohort, models in aggregate["scores"].items():
            for model, values in models.items():
                for label, counts in zip(LABELS, values["matrix"], strict=True):
                    writer.writerow([cohort, model, label, *counts])
    print("Verified", target.name, "Development selection:", aggregate["selected"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("run_id", help="Timestamped task13 run name without extension")
    args = parser.parse_args()
    if not re.fullmatch(r"task13-[0-9]{8}T[0-9]{6}Z", args.run_id):
        parser.error("Use a run name such as task13-YYYYMMDDTHHMMSSZ")
    export(store.DATA.parent / "reports" / (args.run_id + ".json"))
