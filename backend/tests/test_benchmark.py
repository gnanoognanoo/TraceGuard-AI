"""Regression tests for the frozen protocol. Never call Ollama."""

import json
from collections import Counter

import pytest

import benchmark as b
import evaluate
from app import investigation, ollama
from export_benchmark import checked_summary


def test_disjoint_balanced_split():
    assert set(evaluate.LIVE) <= set(b.DEV)
    assert set(b.DEV).isdisjoint(b.HOLDOUT)
    assert set(b.DEV + b.HOLDOUT) == set(evaluate.CASES)
    for group, count in [(b.DEV, 3), (b.HOLDOUT, 6)]:
        assert Counter(evaluate.CASES[n][0] for n in group) == dict.fromkeys(b.LABELS, count)
    signals = lambda names: {tuple(evaluate.CASES[n][1]) for n in names}
    assert not signals(b.DEV) & signals(b.HOLDOUT)
    assert b.COLLISIONS == {"stale-sync", "missing-context", "denied-by-owner",
                            "test-harness", "rapid-repeat"}


def test_real_message_projection_without_labels(tmp_path, monkeypatch):
    database = tmp_path / "episodes.sqlite3"
    alert, ids = evaluate.fixture(database, "unclear-cluster")
    client = ollama.Ollama()
    monkeypatch.setattr(client, "check", lambda: None)

    def fake_chat(route, payload):
        assert route == "chat"
        user = json.loads(payload["messages"][1]["content"])
        assert set(user) == {"incident_summary", "supporting_evidence_ids", "elapsed_seconds",
                             "failure_offsets_seconds", "suspected_mitre_techniques"}
        assert user["failure_offsets_seconds"] == [0, 2, 8, 89, 140, 190]
        assert user["supporting_evidence_ids"] == ids
        assert "lab-fixture" not in str(payload)
        assert "unclear-cluster" not in str(payload)
        assert "2026-" not in str(payload)
        assert payload["options"] == ollama.OPTIONS
        assert "additionalProperties" in payload["format"]
        raise ollama.AIError(504, "mock timeout")

    monkeypatch.setattr(ollama, "request", fake_chat)
    with pytest.raises(ollama.AIError, match="mock timeout"):
        investigation.investigate(alert, client, database)


def test_v3_messages_omit_offsets():
    client = b.ReferenceTrial()
    client.offsets = [0, 2, 10]
    system, user = client.messages({"elapsed_seconds": 10})
    assert system["content"] == b.V3
    assert json.loads(user["content"]) == {"elapsed_seconds": 10}


def observation(model, case, prediction, seconds=1):
    return dict(model=model, case=case, expected=evaluate.CASES[case][0],
                predicted=prediction, seconds=seconds, exact_refs=prediction is not None,
                state="warm", digest="a" * 64, validation="verified" if prediction else "invalid")


def test_metrics_include_misses_and_separate_rejections():
    rows = [observation("test", "stale-sync", "benign"),
            observation("test", "unclear-cluster", "ambiguous"),
            observation("test", "dense-burst", "benign"),
            observation("test", "rapid-repeat", None)]
    rows[0].update(state="cold", seconds=4)
    results = b.metrics(rows)
    assert results["matrix"] == [[1,0,0,0], [0,1,0,0], [1,0,0,1]]
    assert results["accuracy"] == results["decisive_accuracy"] == 0.5
    assert results["abstention"] == results["invalid"] == 0.25
    assert results["precision"] == 0.5
    assert results["recall"] == pytest.approx(2/3)
    assert results["f1"] == pytest.approx(5/9)
    assert results["exact_refs"] == 0.75
    assert results["cold"] == {"n": 1, "seconds": 4}
    assert results["warm"] == {"n": 3, "seconds": 1}


def test_no_decisive_predictions():
    score = b.metrics([observation("test", n, "ambiguous") for n in b.DEV])
    assert score["decisive_accuracy"] is None
    assert score["abstention"] == 1
    assert score["accuracy"] == pytest.approx(1/3)


def test_selection_excludes_holdout_and_replay():
    rows = [observation(model, n, "ambiguous", i+1)
            for i, model in enumerate(b.MODELS) for n in b.DEV]
    assert b.select_model(rows) == b.MODELS[0]
    rows.extend(observation(b.MODELS[1], n, evaluate.CASES[n][0]) for n in b.HOLDOUT)
    rows.extend(observation(b.REFERENCE, n, evaluate.CASES[n][0]) for n in b.DEV)
    assert b.select_model(rows) == b.MODELS[0]
    rows[0].update(validation="unsupported", predicted=None)
    assert b.select_model(rows) == b.MODELS[1]


def test_export_rejects_unpaired_or_edited_input():
    rows = [observation(model, n, "ambiguous")
            for model in (b.RULE, *b.MODELS) for n in evaluate.CASES]
    run = dict(started="fixture", prompt=ollama.PROMPT_VERSION, options=ollama.OPTIONS,
               labels=b.LABELS, development=b.DEV, held_out=b.HOLDOUT,
               cases_sha256=b.fingerprint(evaluate.CASES),
               prompt_sha256=b.fingerprint(ollama.SYSTEM_PROMPT), rows=rows, **b.summary(rows))
    assert checked_summary(run)["selected"] in b.MODELS
    rows[0]["expected"] = "suspicious"
    with pytest.raises(ValueError):
        checked_summary(run)
    rows.pop()
    with pytest.raises(ValueError):
        b.summary(rows)


def test_residency_guard(monkeypatch):
    monkeypatch.setattr(ollama.Ollama, "check", lambda self: None)
    client = b.LocalTrial()
    client.digest = "a" * 64
    monkeypatch.setattr(ollama, "request", lambda route: {"models": [{"digest": "other"}]})
    with pytest.raises(RuntimeError, match="residency"):
        client.check()
