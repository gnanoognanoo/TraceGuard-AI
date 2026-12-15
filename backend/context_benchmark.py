"""Paired local comparison using disposable stores. No labels enter the client."""
import argparse
import json
import random
import time
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import benchmark as b
import evaluate
from app import context, investigation, ollama, store
from context_cases import DEVELOPMENT, HELD_OUT

MODEL = "mistral:latest"
RULE = "context rule"


def cases():
    rng = random.Random(14)
    for group, split in (("development", DEVELOPMENT), ("held_out", HELD_OUT)):
        cohort = [(code, label) for label, codes in split.items() for code in codes.split()]
        rng.shuffle(cohort)
        for code, label in cohort:
            yield group, code, label


def observations(code):
    values = {}
    for (kind, source), mark in zip(context.SOURCES.items(), code, strict=True):
        if mark == "x" and kind == "device":
            values.update(device=source[2], secondary=source[3])
        elif mark != ".":
            values[kind] = source[2 + "+-0".index(mark)]
    return values


def score(rows):
    result = b.metrics(rows)
    matrix = result["matrix"]
    result.update(suspicious_recall=matrix[2][2] / max(1, sum(matrix[2])),
                  coverage=sum(row[0]+row[2] for row in matrix)/len(rows))
    return result


class Trial(b.LocalTrial):
    context_refs = None

    def generate(self, facts, schema):
        self.input_hash = b.fingerprint(facts)
        raw = super().generate(facts, schema)
        try:
            obj = json.loads(raw, object_pairs_hook=evaluate.unique_keys)
            if isinstance(obj, dict):
                self.context_refs = obj.get("context_ids")
        except (ValueError, RecursionError):
            pass
        return raw


def protocol():
    files = ["context_cases.py", "context_benchmark.py", "benchmark.py", "evaluate.py",
             "app/context.py", "app/ollama.py", "app/investigation.py"]
    return dict(prompt=ollama.CONTEXT_VERSION, prompt_sha256=b.fingerprint(ollama.CONTEXT_PROMPT),
                options=ollama.OPTIONS, cases_sha256=b.fingerprint(list(cases())),
                source_sha256=b.fingerprint([(Path(__file__).parent / f).read_text() for f in files]))


def summarize(rows):
    schedule = list(cases())
    if len(rows) != 2 * len(schedule) or len({r["digest"] for r in rows[1::2]}) != 1:
        raise ValueError("Incomplete run or model change")
    for i, (split, code, label) in enumerate(schedule):
        pair = rows[2*i:2*i+2]
        if (any((r["split"], r["case"], r["expected"]) != (split, code, label) for r in pair)
                or [r["model"] for r in pair] != [RULE, MODEL]
                or pair[0]["input_hash"] != pair[1]["input_hash"]):
            raise ValueError("Mismatched pair")
    return {group: {method: score([r for r in rows if r["model"] == method and
                                   (group == "all" or r["split"] == group)])
                    for method in (RULE, MODEL)}
            for group in ("development", "held_out", "all")}


def run():
    frozen = protocol()
    now = datetime.now(UTC)
    target = store.DATA.parent / "reports" / now.strftime("task14-%Y%m%dT%H%M%SZ.jsonl")
    target.parent.mkdir(exist_ok=True)
    meta = dict(**frozen, started=now.isoformat())
    schedule = list(cases())
    rows = []
    b.wait_idle()
    with TemporaryDirectory() as tmp, target.open("x") as log:
        print(target.name, meta, flush=True)
        print(json.dumps(meta), file=log, flush=True)
        for i, (split, code, label) in enumerate(schedule, 1):
            if protocol() != frozen:
                raise RuntimeError("Protocol changed")
            path = Path(tmp) / f"{i}.sqlite3"
            alert, ids = evaluate.fixture(path, "stale-sync")
            with store.connect(path) as db:
                data = context.attach(db, alert, observations(code))
            refs = [r["id"] for r in data["records"]]
            common = dict(split=split, case=code, expected=label)
            start = time.perf_counter()
            with store.connect(path) as db:
                snapshot = investigation.evidence(db, alert)
                facts = investigation.prompt_facts(snapshot)
                decision = context.baseline(snapshot["context"])
            rule = dict(**common, model=RULE, seconds=time.perf_counter()-start,
                        predicted=decision, input_hash=b.fingerprint(facts),
                        exact_refs=facts["supporting_evidence_ids"] == ids and facts["context_ids"] == refs)
            client = Trial()
            client.model = MODEL
            client.keep_alive = "2m" if i < len(schedule) else 0
            client.refs = None
            start = time.perf_counter()
            prediction = None
            try:
                prediction = investigation.investigate(alert, client, path).interpretation
            except ollama.AIError as error:
                if error.code != 502 or not hasattr(client, "state"):
                    raise
            elapsed = time.perf_counter()-start
            latest = investigation.history(alert, path)[0]
            ai = dict(**common, model=MODEL, seconds=elapsed, state=client.state,
                      predicted=prediction, digest=client.digest, validation=latest["validation"],
                      exact_refs=client.refs == ids and client.context_refs == refs,
                      input_hash=client.input_hash)
            if rule["input_hash"] != ai["input_hash"] or (rows and rows[-1]["digest"] != client.digest):
                raise RuntimeError("Unpaired observation")
            rows.extend([rule, ai])
            print(json.dumps([rule, ai]), file=log, flush=True)
            print(i, split, client.state, round(elapsed, 3), flush=True)
    b.wait_idle()
    summary = dict(**meta, digest=rows[-1]["digest"], scores=summarize(rows))
    target.with_suffix(".summary.json").write_text(json.dumps(summary, indent=2)+"\n")
    print("Completed", len(rows), "observations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", required=True)
    parser.parse_args()
    run()

