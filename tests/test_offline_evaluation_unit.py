"""Acceptance report contract tests using synthetic saved observations only."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest

from agenticscanner.evaluation import EvaluationError, evaluate, evaluate_files, load_corpus, load_observations

FIXTURES = Path(__file__).parent / "fixtures" / "evaluation"


@pytest.fixture
def inputs():
    return load_corpus(FIXTURES / "corpus_v1.json"), load_observations(FIXTURES / "observations_v1.json")


def test_replay_separates_measured_misses_from_untested_cells(inputs):
    report = evaluate(*inputs)
    assert report["lab_verified"] is False
    assert report["platform_execution_verified"] is False
    assert report["evidence_kind"] == "saved_observation_replay"
    assert report["status_counts"] == {"tested": 3, "skipped": 1, "blocked": 1, "error": 1}
    totals = report["totals"]
    assert (totals["true_positives"], totals["false_positives"], totals["missed"], totals["unassessed_expected"]) == (4, 1, 1, 3)
    assert totals["precision"] == 4 / 5
    assert totals["recall_tested_cells"] == 4 / 5
    assert totals["scope_coverage"] == 6 / 12
    assert totals["elapsed_seconds"] == 7
    for cell in report["cells"]:
        if cell["status"] != "tested":
            assert cell["metrics"]["missed"] is None
            assert cell["metrics"]["true_positives"] is None
            assert cell["uncovered_units"] == cell["scope_units"]


def test_deterministic_order_and_no_input_mutation(inputs):
    original = deepcopy(inputs)
    report = evaluate(*inputs)
    inputs[1]["cells"].reverse()
    assert evaluate(*inputs) == report
    inputs[1]["cells"].reverse()
    assert inputs == original


@pytest.mark.parametrize("mutation", [
    lambda c, o: o["cells"].pop(),
    lambda c, o: o["cells"].append(deepcopy(o["cells"][0])),
    lambda c, o: o.update(corpus_version="2.0.0"),
    lambda c, o: o["cells"][0].update(fixture_version="2.0.0"),
    lambda c, o: o["cells"][0].update(profile="unregistered"),
    lambda c, o: o["cells"][0].update(covered_units=["GET:/outside"]),
    lambda c, o: o["cells"][0].update(covered_units=[]),
    lambda c, o: o["cells"][0].update(covered_units=["GET:/search"]),
    lambda c, o: o["cells"][0].update(tools={"http": "missing"}),
    lambda c, o: o["cells"][0].update(tools={}),
    lambda c, o: o["cells"][2].update(reason=" "),
    lambda c, o: o["cells"][2].update(observed_findings=["invented:clean"]),
    lambda c, o: o["cells"][0].update(elapsed_seconds=float("nan")),
    lambda c, o: o["cells"][0].update(elapsed_seconds=float("inf")),
    lambda c, o: o["cells"][0].update(elapsed_seconds=-1),
    lambda c, o: o["cells"][0].update(elapsed_seconds=10**1000),
    lambda c, o: o["cells"][0]["cost"].update(input_tokens=True),
    lambda c, o: o["cells"][0]["cost"].update(output_tokens=0.5),
    lambda c, o: o["cells"][0]["cost"].update(tool_usd=-1),
    lambda c, o: o.update(evidence_kind="lab"),
    lambda c, o: c.update(schema_version=True),
    lambda c, o: c["fixtures"].append(deepcopy(c["fixtures"][0])),
    lambda c, o: c["fixtures"][0].update(expected_findings=["same", "same"]),
    lambda c, o: o["cells"][0].update(observed_findings=["same", "same"]),
    lambda c, o: o["cells"][0].update(status="clean"),
    lambda c, o: o.update(unrecognized="field"),
])
def test_rejects_ambiguous_or_unsupported_evidence(inputs, mutation):
    mutation(*inputs)
    with pytest.raises(EvaluationError):
        evaluate(*inputs)


def test_all_untested_has_no_accuracy_or_clean_claim(inputs):
    corpus, observations = inputs
    for cell in observations["cells"]:
        cell.update(status="skipped", reason="Not executed", observed_findings=[], covered_units=[])
    totals = evaluate(corpus, observations)["totals"]
    assert totals["precision"] is None
    assert totals["recall_tested_cells"] is None
    assert totals["missed"] == 0
    assert totals["unassessed_expected"] == 8


def test_partial_execution_preserves_coverage_without_scoring_untouched_findings(inputs):
    corpus, observations = inputs
    cell = observations["cells"][0]
    cell.update(status="error", reason="Stopped after one route", covered_units=["GET:/search"], observed_findings=[])
    report = evaluate(corpus, observations)
    partial = next(c for c in report["cells"] if c["fixture_id"] == "web-search" and c["profile"] == "kali")
    assert partial["covered_units"] == ["GET:/search"]
    assert partial["uncovered_units"] == ["GET:/help"]
    assert partial["metrics"]["true_positives"] is None
    assert partial["metrics"]["missed"] is None
    assert partial["metrics"]["unassessed_expected"] == ["sqli:search:q", "xss:search:q"]
    assert report["totals"]["missed"] == 0


@pytest.mark.parametrize("contents", ['{"schema_version": 1, "schema_version": 1}', '{"value": NaN}', '{"value": Infinity}', '{broken'])
def test_json_loader_rejects_duplicate_fields_and_non_json_numbers(tmp_path, contents):
    path = tmp_path / "bad.json"
    path.write_text(contents, encoding="utf-8")
    with pytest.raises(EvaluationError):
        load_observations(path)


def test_report_costs_are_observations_not_estimates(inputs):
    corpus, observations = inputs
    observations["cells"][0]["cost"].update(input_tokens=120, output_tokens=30, model_usd=0.002, tool_usd=0.1)
    totals = evaluate(corpus, observations)["totals"]
    assert (totals["input_tokens"], totals["output_tokens"], totals["model_usd"], totals["tool_usd"]) == (120, 30, 0.002, 0.1)


def test_report_fingerprints_corpus_content(inputs):
    report = evaluate(*inputs)
    inputs[0]["fixtures"][0]["auth_state"] = "authenticated"
    changed = evaluate(*inputs)
    assert report["corpus_sha256"] != changed["corpus_sha256"]
    assert len(report["corpus_sha256"]) == 64


def test_file_api_and_standalone_cli(tmp_path):
    expected = evaluate_files(FIXTURES / "corpus_v1.json", FIXTURES / "observations_v1.json")
    output = tmp_path / "report.json"
    script = Path(__file__).parents[1] / "scripts" / "evaluate_offline.py"
    result = subprocess.run([sys.executable, str(script), str(FIXTURES / "corpus_v1.json"), str(FIXTURES / "observations_v1.json"), "--output", str(output)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert json.loads(output.read_text(encoding="utf-8")) == expected


@pytest.mark.parametrize("output_kind", ["corpus", "observations", "missing-parent"])
def test_cli_output_errors_are_actionable_and_never_overwrite_inputs(tmp_path, output_kind):
    corpus = tmp_path / "corpus.json"
    observations = tmp_path / "observations.json"
    corpus.write_bytes((FIXTURES / "corpus_v1.json").read_bytes())
    observations.write_bytes((FIXTURES / "observations_v1.json").read_bytes())
    original = (corpus.read_bytes(), observations.read_bytes())
    output = {"corpus": corpus, "observations": observations, "missing-parent": tmp_path / "absent" / "report.json"}[output_kind]
    script = Path(__file__).parents[1] / "scripts" / "evaluate_offline.py"
    result = subprocess.run([sys.executable, str(script), str(corpus), str(observations), "--output", str(output)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 2
    assert "error:" in result.stderr
    assert "Traceback" not in result.stderr
    assert (corpus.read_bytes(), observations.read_bytes()) == original
