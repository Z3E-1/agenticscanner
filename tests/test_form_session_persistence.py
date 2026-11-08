import json

from agenticscanner.intel.memory import ScanSession, SessionManager


def test_captured_form_metadata_survives_disk_roundtrip(tmp_path):
    manager = SessionManager(str(tmp_path))
    records = [{"method": "POST", "url": "https://lab.test/submit?mode=save",
                "source": "https://lab.test/edit/7",
                "fields": {"id": "7", "note": "Türkçe & + =", "empty": "",
                           "user_token": "csrf+token", "Submit": "Save"}}]
    manager.save(ScanSession(session_id="form-roundtrip", coverage_forms=records))
    loaded = manager.load("form-roundtrip")
    assert loaded is not None
    assert loaded.coverage_forms == records
    assert loaded.coverage_forms is not records


def test_old_sessions_without_form_metadata_remain_loadable(tmp_path):
    (tmp_path / "legacy.json").write_text(json.dumps({
        "session_id": "legacy", "forms_found": ["POST https://lab.test/submit"],
        "parameters_found": ["POST https://lab.test/submit -> id"]}), encoding="utf-8")
    loaded = SessionManager(str(tmp_path)).load("legacy")
    assert loaded is not None
    assert loaded.coverage_forms == []
    assert loaded.parameters_found == ["POST https://lab.test/submit -> id"]


def test_engine_capture_maps_survive_session_roundtrip(tmp_path):
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine

    original = object.__new__(AgenticPentestEngine)
    original._coverage_forms = {
        ("POST", "https://lab.test/save"): {
            "id": "7", "note": "Türkçe & + =", "empty": "",
            "user_token": "csrf+token", "Submit": "Save"},
        ("POST", "https://lab.test/search"): {"query": "books"},
    }
    original._coverage_form_sources = {
        "https://lab.test/save": "https://lab.test/edit/7",
        "https://lab.test/search": "https://lab.test/catalog",
    }
    manager = SessionManager(str(tmp_path))
    manager.save(ScanSession(session_id="engine-forms",
                             coverage_forms=original._persisted_coverage_forms()))
    loaded = manager.load("engine-forms")
    resumed = object.__new__(AgenticPentestEngine)
    resumed._restore_coverage_forms(loaded.coverage_forms)
    assert resumed._coverage_forms == original._coverage_forms
    assert resumed._coverage_form_sources == original._coverage_form_sources
    assert resumed._coverage_forms is not original._coverage_forms


def test_engine_restore_skips_malformed_records():
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine

    engine = object.__new__(AgenticPentestEngine)
    engine._coverage_forms = {("POST", "https://old.test/"): {"stale": "value"}}
    engine._coverage_form_sources = {"https://old.test/": "https://old.test/form"}
    engine._restore_coverage_forms([
        None, "invalid", {}, {"method": "GET", "url": "https://lab.test/", "fields": {}},
        {"method": "POST", "url": 42, "fields": {}},
        {"method": "POST", "url": "https://lab.test/bad", "fields": "bad"},
        {"method": "POST", "url": "https://lab.test/save", "fields": {"id": "7"},
         "source": ["invalid source"]},
    ])
    assert engine._coverage_forms == {("POST", "https://lab.test/save"): {"id": "7"}}
    assert engine._coverage_form_sources == {}
