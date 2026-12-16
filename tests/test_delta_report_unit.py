import json

from agenticscanner.reporting.delta_report import generate_delta


def _write_report(path, report):
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def test_changed_evidence_and_severity_keep_the_finding_persistent(tmp_path):
    previous = {
        "target": "https://EXAMPLE.test:443/",
        "scan_time": "previous",
        "findings": [{
            "id": "old-id", "category": "SQLi", "url": "https://EXAMPLE.test:443/search?q=old",
            "severity": "medium", "title": "SQL injection", "detail": "old evidence fragment",
        }],
    }
    _write_report(tmp_path / "agentic_report_previous.json", previous)
    current = {
        "target": "https://example.test",
        "scan_time": "current",
        "findings": [{
            "id": "new-id", "category": "sqli", "url": "https://example.test/search?q=new",
            "severity": "high", "title": "SQL injection", "detail": "new proof and response",
        }],
    }

    delta = generate_delta(current, tmp_path)

    assert delta["new_count"] == 0
    assert delta["resolved_count"] == 0
    assert delta["persistent_count"] == 1
    assert delta["persistent_findings"][0]["severity"] == "high"
    assert delta["severity_change_count"] == 1
    change = delta["severity_changes"][0]
    assert change["previous_severity"] == "medium"
    assert change["current_severity"] == "high"


def test_parameter_names_separate_same_endpoint_findings(tmp_path):
    previous = {
        "target": "https://app.example.test",
        "findings": [{
            "category": "xss", "url": "https://app.example.test/search?q=one",
            "severity": "high", "detail": "proof",
        }],
    }
    _write_report(tmp_path / "agentic_report_previous.json", previous)
    current = {
        "target": "https://app.example.test",
        "findings": [{
            "category": "xss", "url": "https://app.example.test/search?term=two",
            "severity": "high", "detail": "proof",
        }],
    }

    delta = generate_delta(current, tmp_path)

    assert delta["new_count"] == 1
    assert delta["resolved_count"] == 1
    assert delta["persistent_count"] == 0


def test_duplicate_current_findings_do_not_duplicate_delta_entries(tmp_path):
    previous = {
        "target": "https://app.example.test",
        "findings": [{
            "category": "xss", "url": "https://app.example.test/search?q=one",
            "severity": "medium", "detail": "first proof",
        }],
    }
    _write_report(tmp_path / "agentic_report_previous.json", previous)
    current = {
        "target": "https://app.example.test",
        "findings": [
            {"category": "xss", "url": "https://app.example.test/search?q=two",
             "severity": "high", "detail": "current proof"},
            {"category": "xss", "url": "https://app.example.test/search?q=three",
             "severity": "low", "detail": "duplicate observation"},
        ],
    }

    delta = generate_delta(current, tmp_path)

    assert delta["new_count"] == 0
    assert delta["resolved_count"] == 0
    assert delta["persistent_count"] == 1


def test_target_matching_ignores_host_case_and_default_port_but_preserves_path_case(tmp_path):
    previous = {
        "target": "https://EXAMPLE.test:443/Case/",
        "findings": [],
    }
    _write_report(tmp_path / "agentic_report_previous.json", previous)

    same_target = generate_delta({"target": "https://example.test/Case", "findings": []}, tmp_path)
    different_path_case = generate_delta({"target": "https://example.test/case", "findings": []}, tmp_path)

    assert same_target["has_previous"]
    assert not different_path_case["has_previous"]


def test_incomplete_scan_suppresses_false_resolution(tmp_path):
    previous = {
        "target": "https://app.example.test",
        "findings": [{"category": "xss", "url": "https://app.example.test/search",
                     "severity": "high", "title": "XSS"}],
    }
    _write_report(tmp_path / "agentic_report_previous.json", previous)

    delta = generate_delta({
        "target": "https://app.example.test",
        "web_audit_coverage": [{"coverage": {"status": "incomplete"}}],
        "findings": [],
    }, tmp_path)

    assert delta["resolved_count"] == 0
    assert delta["resolution_suppressed"] is True
    assert len(delta["uncertain_absences"]) == 1
