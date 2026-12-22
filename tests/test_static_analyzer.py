"""Unit tests for the deterministic StaticAnalyzer (SAST + Secrets + Dockerfile)."""
from __future__ import annotations

from agenticscanner.scanners.static_analyzer import StaticAnalyzer, scan_static_path


def test_detects_python_sast_sinks():
    code = """
import pickle, yaml, subprocess, hashlib, requests
def bad(user_input, cur):
    eval(user_input)
    pickle.loads(user_input)
    yaml.load(user_input)
    subprocess.run(user_input, shell=True)
    cur.execute(f"SELECT * FROM users WHERE name='{user_input}'")
    requests.get("https://example.test", verify=False)
    hashlib.md5(user_input.encode())
"""
    findings = StaticAnalyzer().scan_text(code, "app.py")
    rule_ids = {f.rule_id for f in findings}
    assert "PY-EVAL-EXEC" in rule_ids
    assert "PY-PICKLE-LOAD" in rule_ids
    assert "PY-YAML-LOAD" in rule_ids
    assert "PY-SUBPROCESS-SHELL" in rule_ids
    assert "PY-SQL-FSTRING" in rule_ids
    assert "PY-TLS-VERIFY-FALSE" in rule_ids
    assert "PY-WEAK-HASH" in rule_ids


def test_detects_js_and_php_sinks():
    js_findings = StaticAnalyzer().scan_text(
        "el.innerHTML = userInput; eval(code); const x = <div dangerouslySetInnerHTML={{__html: h}} />;",
        "view.jsx",
    )
    js_ids = {f.rule_id for f in js_findings}
    assert {"JS-INNERHTML", "JS-EVAL", "JS-DANGEROUS-HTML"}.issubset(js_ids)

    php_findings = StaticAnalyzer().scan_text(
        "<?php system($_GET['cmd']); unserialize($_POST['d']); include($page);",
        "index.php",
    )
    php_ids = {f.rule_id for f in php_findings}
    assert {"PHP-CMDI", "PHP-UNSERIALIZE", "PHP-INCLUDE-VAR"}.issubset(php_ids)


def test_detects_and_redacts_secrets_and_skips_placeholders():
    raw_aws = "AKIA1234567890ABCDEF"
    raw_pass = "SuperSecretProdPass99!"
    text = f'aws_key = "{raw_aws}"\npassword = "{raw_pass}"\npassword = "changeme"\n'
    findings = StaticAnalyzer().scan_text(text, "config.py")
    rule_ids = {f.rule_id for f in findings}
    assert "SECRET-AWS-ACCESS-KEY" in rule_ids
    assert "SECRET-GENERIC-ASSIGN" in rule_ids
    for f in findings:
        assert raw_aws not in f.evidence
        assert raw_pass not in f.evidence


def test_scans_dockerfile_checks():
    df = "FROM python:3.12:latest\nCOPY . /app\n"
    findings = StaticAnalyzer().scan_text(df, "Dockerfile")
    ids = {f.rule_id for f in findings}
    assert "DOCKER-ROOT-USER" in ids

    df_latest = "FROM python:latest\nUSER appuser\n"
    findings2 = StaticAnalyzer().scan_text(df_latest, "Dockerfile")
    ids2 = {f.rule_id for f in findings2}
    assert "DOCKER-LATEST-TAG" in ids2
    assert "DOCKER-ROOT-USER" not in ids2


def test_scan_path_ignores_excluded_dirs_and_summarizes(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.py").write_text("eval(x)\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("eval(y)\n", encoding="utf-8")

    result = scan_static_path(tmp_path)
    assert result["files_scanned"] == 1
    assert result["summary"]["total"] == 1
    assert result["summary"]["by_severity"]["high"] == 1
    assert result["findings"][0]["rule_id"] == "PY-EVAL-EXEC"


def test_export_static_sarif_and_severity_threshold(tmp_path):
    from agenticscanner.scanners.static_analyzer import (
        exceeds_severity_threshold,
        export_static_sarif,
    )

    src = tmp_path / "app.py"
    src.write_text("import pickle\npickle.loads(data)\n", encoding="utf-8")
    result = scan_static_path(tmp_path)

    assert exceeds_severity_threshold(result, "high") is True
    assert exceeds_severity_threshold(result, "critical") is False

    sarif_path = tmp_path / "report.sarif.json"
    sarif = export_static_sarif(result, sarif_path)
    assert sarif["version"] == "2.1.0"
    assert sarif_path.is_file()
    run = sarif["runs"][0]
    assert run["results"][0]["ruleId"] == "PY-PICKLE-LOAD"
    assert run["results"][0]["level"] == "error"
    assert run["tool"]["driver"]["rules"][0]["properties"]["tags"] == ["security", "CWE-502"]


def test_cli_static_scan_sarif_and_gate(tmp_path):
    from typer.testing import CliRunner
    from agenticscanner.cli import app

    src = tmp_path / "vuln.py"
    src.write_text("eval(user_input)\n", encoding="utf-8")
    out_file = tmp_path / "out.sarif.json"

    runner = CliRunner()
    res = runner.invoke(
        app,
        ["static-scan", str(tmp_path), "--format", "sarif", "--output", str(out_file), "--fail-on-severity", "high"],
    )
    assert res.exit_code == 1
    assert out_file.is_file()

    res_pass = runner.invoke(
        app,
        ["static-scan", str(tmp_path), "--format", "json", "--fail-on-severity", "critical"],
    )
    assert res_pass.exit_code == 0


def test_sca_requirements_and_package_json(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests>=2.31.0\nflask==3.0.0\n# comment\n", encoding="utf-8")

    pkg = tmp_path / "package.json"
    pkg.write_text(
        '{"dependencies": {"lodash": "*", "express": "4.19.2"}, "devDependencies": {"foo": "http://example.test/foo.tgz"}}',
        encoding="utf-8",
    )

    result = scan_static_path(tmp_path)
    rule_ids = [f["rule_id"] for f in result["findings"]]
    assert rule_ids.count("SCA-PY-UNPINNED") == 1
    assert rule_ids.count("SCA-JS-FLOATING-DEP") == 2


def test_python_ast_ignores_comments_and_strings():
    code = '''
"""Example showing eval(x) and pickle.loads(y) in a docstring."""
# subprocess.run(cmd, shell=True)
msg = "yaml.load(data)"
def safe_loader(data):
    import yaml
    return yaml.load(data, Loader=yaml.SafeLoader)
'''
    findings = StaticAnalyzer().scan_text(code, "safe.py")
    assert findings == []



