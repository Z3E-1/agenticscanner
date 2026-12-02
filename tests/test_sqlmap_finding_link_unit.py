"""Offline KB linkage tests using the real engine methods with minimal local fixtures."""

import ast
from datetime import datetime
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import parse_qs, urlparse


def _method(path, class_name, method_name):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    owner = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    return next(node for node in owner.body if isinstance(node, ast.FunctionDef) and node.name == method_name)


class Finding:
    def __init__(self, **values):
        self.__dict__.update(values)
        self.param = ""
        self.verified = False
        self.confirmed = False


def _engine_class():
    root = Path(__file__).resolve().parents[1] / "agenticscanner/agents"
    methods = [
        _method(root / "_engine.py", "AgenticPentestEngine", "_auto_detect_findings"),
        _method(root / "_engine.py", "AgenticPentestEngine", "_dump_action_allowed"),
        _method(root / "_engine_exploitation.py", "ExploitationMixin", "_attach_sqli_proof"),
    ]
    isolated = ast.fix_missing_locations(ast.Module(
        body=[ast.ClassDef(name="IsolatedEngine", bases=[], keywords=[], body=methods, decorator_list=[])],
        type_ignores=[],
    ))
    phase = type("ScanPhase", (), {"POST_EXPLOIT": "post-exploit"})
    namespace = {"Finding": Finding, "datetime": datetime, "re": re, "ScanPhase": phase,
                 "parse_qs": parse_qs, "urlparse": urlparse,
                 "_param_is_anti_csrf": lambda name: False}
    exec(compile(isolated, str(root / "_engine.py"), "exec"), namespace)
    return namespace["IsolatedEngine"]


class SqlmapFindingLinkTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.engine = _engine_class()()
        eng = self.engine
        eng.target = "http://test.invalid/"
        eng.output_dir = Path(self.temp.name)
        eng.kb = type("KB", (), {"findings": []})()
        eng._proven_finding_ids = set()
        eng.executor = type("Executor", (), {"_sqlmap_confirmed_hint": lambda self, url: None})()

        def add(finding, tool, args, output, **flags):
            finding.verified = flags.get("tool_confirmed_strong", False)
            eng.kb.findings.append(finding)
            return True

        eng._verify_and_add_finding = add

    def test_confirmed_dump_attaches_to_matching_finding(self):
        output = ("--- SQLMAP CONFIRMATION (id) ---\nParameter: id (GET)\n"
                  "Type: boolean-based blind\n--- DUMP app.users ---\n"
                  "Database: app\nTable: users\n[1 entry]\n| alice |\n")
        self.engine._auto_detect_findings("sqlmap_dump", {"url": "http://test.invalid/p?id=1"}, output)
        findings = self.engine.kb.findings
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].param, "id")
        self.assertTrue(findings[0].confirmed)
        self.assertTrue(findings[0].verified)
        self.assertIn("[PROVEN", findings[0].evidence)

    def test_same_path_different_parameter_is_not_linked(self):
        other = Finding(id="F1", category="sqli", url="http://test.invalid/p?mode=1",
                        evidence="original", title="SQLi", exploitable=False)
        self.engine.kb.findings.append(other)
        linked = self.engine._attach_sqli_proof(
            "test.invalid", "/p", "id", "Database: app\nTable: users\n[1 entry]", True)
        self.assertFalse(linked)
        self.assertEqual(other.evidence, "original")
        self.assertFalse(other.exploitable)

    def test_existing_confirmed_finding_is_reused(self):
        existing = Finding(id="F1", category="sqli", url="http://test.invalid/p?id=1",
                           evidence="original", title="SQLi in id", exploitable=False)
        existing.param = "id"
        existing.verified = True
        existing.confirmed = True
        self.engine.kb.findings.append(existing)
        output = "Type: boolean-based blind\navailable databases [1]:\n[*] app\n"

        self.engine._auto_detect_findings("sqlmap_dump", {"url": existing.url}, output)

        self.assertEqual(self.engine.kb.findings, [existing])
        self.assertTrue(existing.confirmed)
        self.assertIn("available databases", existing.evidence)
        self.assertFalse(existing.exploitable)

    def test_database_listing_alone_is_not_proof_of_row_extraction(self):
        output = ("Parameter: id (GET)\nType: boolean-based blind\n"
                  "available databases [1]:\n[*] app\n")
        self.engine._auto_detect_findings("sqlmap_dump", {"url": "http://test.invalid/p?id=1"}, output)
        finding = self.engine.kb.findings[0]
        self.assertTrue(finding.confirmed)
        self.assertNotIn(finding.id, self.engine._proven_finding_ids)

    def test_dump_is_only_available_in_post_exploitation(self):
        self.engine._current_phase = "exploitation"
        self.assertFalse(self.engine._dump_action_allowed("sqlmap_dump", {}))
        self.assertFalse(self.engine._dump_action_allowed(
            "multi_tool", {"tools": [{"tool": "sqlmap_dump", "args": {}}]}))
        self.assertTrue(self.engine._dump_action_allowed("sqlmap_url", {}))
        self.engine._current_phase = "post-exploit"
        self.assertTrue(self.engine._dump_action_allowed("sqlmap_dump", {}))


if __name__ == "__main__":
    unittest.main()
