import json

from agenticscanner import lab_preflight as preflight_lab


def test_wordlists_report_readable_empty_missing_and_directory(tmp_path):
    readable = tmp_path / "usable.txt"
    readable.write_text("entry\n", encoding="utf-8")
    empty = tmp_path / "empty.txt"
    empty.touch()
    results = preflight_lab.check_wordlists({"readable": readable, "empty": empty,
                                            "missing": tmp_path / "absent", "directory": tmp_path})
    assert [result["ok"] for result in results] == [True, False, False, False]
    assert not (tmp_path / "absent").exists()
    assert empty.stat().st_size == 0


def test_missing_package_never_starts_driver(monkeypatch):
    monkeypatch.setattr(preflight_lab.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(preflight_lab, "chromium_executable", lambda: (_ for _ in ()).throw(AssertionError()))
    assert preflight_lab.check_browser() == [{"name": "Playwright Python", "ok": False,
                                            "detail": "Package missing from this Python environment"}]


def test_browser_detects_missing_executable_and_driver_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(preflight_lab.importlib.util, "find_spec", lambda name: object())
    monkeypatch.setattr(preflight_lab, "chromium_executable", lambda: tmp_path / "missing-chromium")
    assert preflight_lab.check_browser()[-1]["ok"] is False
    def unavailable():
        raise RuntimeError("driver failed")
    monkeypatch.setattr(preflight_lab, "chromium_executable", unavailable)
    assert "RuntimeError" in preflight_lab.check_browser()[-1]["detail"]


def test_script_entrypoint_delegates_to_package_implementation():
    from scripts import preflight_lab as wrapper

    assert wrapper.main is preflight_lab.main
    assert wrapper.check_browser is preflight_lab.check_browser


def test_component_selection_json_and_exit_code(monkeypatch, capsys):
    monkeypatch.setattr(preflight_lab, "check_browser", lambda: (_ for _ in ()).throw(AssertionError()))
    monkeypatch.setattr(preflight_lab, "check_wordlists", lambda: [{"name": "list", "ok": False, "detail": "missing"}])
    assert preflight_lab.main(["--component", "wordlists", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    monkeypatch.setattr(preflight_lab, "check_wordlists", lambda: [{"name": "list", "ok": True, "detail": "readable"}])
    assert preflight_lab.main(["--component", "wordlists", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

