import json

from agenticscanner.reporting.finding_lifecycle import (
    FindingLifecycleStore,
    update_finding_lifecycle,
)


TARGET = "https://app.example.test"


def finding(*, severity="high", evidence="proof", ref=None):
    value = {
        "category": "sqli",
        "title": "SQL injection",
        "url": "https://app.example.test/search?q=secret-value",
        "parameter": "q",
        "severity": severity,
        "evidence": evidence,
    }
    if ref:
        value["evidence_ref"] = ref
    return value


def report(value, *, scan_time, status="completed_configured_work"):
    return {
        "target": TARGET,
        "scan_time": scan_time,
        "status": status,
        "findings": value,
    }


def test_repeated_finding_becomes_persistent_and_uses_stable_signature(tmp_path):
    store_path = tmp_path / "lifecycle.sqlite3"
    first = update_finding_lifecycle(report([finding()], scan_time="2026-01-01T00:00:00Z"), store_path)
    second = update_finding_lifecycle(
        report([finding(evidence="different proof")], scan_time="2026-01-02T00:00:00Z"),
        store_path,
    )

    assert len(first["opened"]) == 1
    assert second["persistent"] == first["opened"]
    state = second["findings"][0]
    assert state["status"] == "persistent"
    assert state["first_seen"].startswith("2026-01-01")
    assert state["last_seen"].startswith("2026-01-02")
    assert len(state["signature"]) == 64
    assert "secret-value" not in store_path.read_bytes().decode("utf-8", errors="ignore")


def test_disappearance_resolves_and_reappearance_reopens(tmp_path):
    store_path = tmp_path / "lifecycle.sqlite3"
    update_finding_lifecycle(report([finding()], scan_time="2026-01-01T00:00:00Z"), store_path)
    absent = update_finding_lifecycle(report([], scan_time="2026-01-02T00:00:00Z"), store_path)
    again = update_finding_lifecycle(report([finding()], scan_time="2026-01-03T00:00:00Z"), store_path)

    assert absent["findings"][0]["status"] == "resolved"
    assert absent["resolved"] == [absent["findings"][0]["signature"]]
    assert again["findings"][0]["status"] == "reopened"
    assert again["reopened"] == [again["findings"][0]["signature"]]


def test_severity_transition_is_recorded_without_changing_identity(tmp_path):
    store_path = tmp_path / "lifecycle.sqlite3"
    first = update_finding_lifecycle(
        report([finding(severity="medium")], scan_time="2026-01-01T00:00:00Z"), store_path
    )
    second = update_finding_lifecycle(
        report([finding(severity="critical")], scan_time="2026-01-02T00:00:00Z"), store_path
    )

    assert second["findings"][0]["signature"] == first["findings"][0]["signature"]
    assert second["severity_changes"] == [{
        "signature": second["findings"][0]["signature"],
        "previous_severity": "medium",
        "current_severity": "critical",
    }]
    with FindingLifecycleStore(store_path) as store:
        history = store.history(second["findings"][0]["signature"], TARGET)
    assert [event["event_type"] for event in history] == [
        "observation", "observation", "severity_changed"
    ]


def test_blocked_or_incomplete_scan_does_not_resolve_absent_finding(tmp_path):
    store_path = tmp_path / "lifecycle.sqlite3"
    first = update_finding_lifecycle(report([finding()], scan_time="2026-01-01T00:00:00Z"), store_path)

    for index, status in enumerate(("incomplete", "blocked"), start=2):
        current = update_finding_lifecycle(
            report([], scan_time=f"2026-01-0{index}T00:00:00Z", status=status), store_path
        )
        assert current["resolved"] == []
        assert current["uncertain_absences"] == first["opened"]
        assert current["findings"][0]["status"] in {"open", "persistent"}

    nested = report([], scan_time="2026-01-04T00:00:00Z")
    nested["web_audit_coverage"] = [{
        "coverage": {"status": "completed_configured_work",
                     "active": {"points": [{"status": "blocked"}]}}
    }]
    current = update_finding_lifecycle(nested, store_path)
    assert current["resolved"] == []


def test_remediation_retest_records_explicit_resolution_without_raw_evidence(tmp_path):
    store_path = tmp_path / "lifecycle.sqlite3"
    update_finding_lifecycle(report([finding(ref="report-42")], scan_time="2026-01-01T00:00:00Z"), store_path)
    retested = update_finding_lifecycle(
        report([finding()], scan_time="2026-01-02T00:00:00Z"),
        store_path,
        retests=[{
            "finding": finding(evidence="secret remediation proof", ref="operator-retest-7"),
            "outcome": "resolved",
        }],
    )

    state = retested["findings"][0]
    assert state["status"] == "resolved"
    assert state["last_retest_outcome"] == "resolved"
    assert state["evidence_refs"]
    serialized = store_path.read_bytes().decode("utf-8", errors="ignore")
    assert "secret remediation proof" not in serialized
    assert "operator-retest-7" not in serialized
    with FindingLifecycleStore(store_path) as store:
        history = store.history(state["signature"], TARGET)
    assert history[-1]["event_type"] == "retest"
    json.dumps(retested, allow_nan=False)


def test_inconclusive_retest_preserves_open_state(tmp_path):
    store_path = tmp_path / "lifecycle.sqlite3"
    update_finding_lifecycle(report([finding()], scan_time="2026-01-01T00:00:00Z"), store_path)
    result = update_finding_lifecycle(
        report([finding()], scan_time="2026-01-02T00:00:00Z"),
        store_path,
        retests=[{"finding": finding(), "outcome": "inconclusive"}],
    )
    assert result["findings"][0]["status"] == "persistent"
    assert result["findings"][0]["last_retest_outcome"] == "inconclusive"
