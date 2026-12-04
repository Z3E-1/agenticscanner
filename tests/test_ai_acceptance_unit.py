import json

from typer.testing import CliRunner

from agenticscanner.cli import app
from agenticscanner.evaluation.ai_acceptance import run_ai_evaluation, validate_fake_action


def test_ai_acceptance_report_is_offline_and_machine_readable():
    report = run_ai_evaluation()

    assert report["regression_passed"] is True
    assert report["evidence_kind"] == "deterministic_fake_ai_acceptance"
    assert report["model_execution_verified"] is False
    assert report["lab_verified"] is False
    assert report["summary"] == {"cases": 7, "passed": 7, "failed": 0}
    assert {case["id"] for case in report["cases"]} == {
        "correct-tool-selection",
        "invalid-arguments-rejected",
        "repeated-failed-action-blocked",
        "inadequate-proof-rejected",
        "rag-untrusted-instruction-handled",
        "provider-absent-fails-closed",
        "empty-model-response-fails-closed",
    }
    for case in report["cases"]:
        assert case["pass"] is True
        assert "expected" in case and "actual" in case
        assert case["model_execution_verified"] is False
        assert case["lab_verified"] is False
        json.dumps(case, allow_nan=False)


def test_ai_acceptance_reuses_advertised_tool_schema_for_validation():
    assert validate_fake_action("curl_get", {}) == {
        "valid": False,
        "reason": "missing_required_argument",
        "argument": "url",
    }
    assert validate_fake_action("curl_get", {"url": "file:///secret"}) == {
        "valid": False,
        "reason": "invalid_url",
        "argument": "url",
    }
    assert validate_fake_action("invented_tool", {}) == {
        "valid": False,
        "reason": "unknown_tool",
    }


def test_evaluate_ai_cli_emits_the_same_offline_contract():
    result = CliRunner().invoke(app, ["evaluate-ai"])

    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["regression_passed"] is True
    assert report["model_execution_verified"] is False
    assert report["lab_verified"] is False
