"""Offline ordering tests for the real executor methods, without optional app dependencies."""

import ast
import os
from pathlib import Path
import re
import unittest
from urllib.parse import parse_qs, urlparse


def _executor_class():
    source = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    original = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    names = {"_tool_sqlmap_url", "_tool_sqlmap_dump", "_sqlmap_confirmed_hint", "_sqlmap_confirmed_flags"}
    methods = [node for node in original.body if isinstance(node, ast.FunctionDef) and node.name in names]
    isolated = ast.fix_missing_locations(ast.Module(
        body=[ast.ClassDef(name="IsolatedExecutor", bases=[], keywords=[], body=methods, decorator_list=[])],
        type_ignores=[],
    ))
    namespace = {"os": os, "re": re, "parse_qs": parse_qs, "urlparse": urlparse, "Optional": __import__("typing").Optional}
    exec(compile(isolated, str(source), "exec"), namespace)
    return namespace["IsolatedExecutor"]


class SqlmapDumpOrderTests(unittest.TestCase):
    def setUp(self):
        self.executor = _executor_class()()
        ex = self.executor
        ex._dumped_urls = set()
        ex._validate_url = lambda url, require_params=False: url if url.startswith("http://") else None
        ex._sanitize_shell_arg = lambda value: f"'{value}'"
        ex._sqlmap_auth_flags = lambda: ""
        ex._waf_sqlmap_tamper = lambda: ""
        ex._curl_sqli_probe = lambda url: ("clean", "no differential")
        ex._already_tested = lambda *args: False
        ex._truncate = lambda value: value
        self.commands = []

    def test_confirmation_precedes_enumeration(self):
        def ssh(command, timeout=300):
            self.commands.append(command)
            if "--dbs" not in command:
                return "Parameter: id (GET)\nType: boolean-based blind", "", 0
            return "[*] app", "", 0

        self.executor._ssh = ssh
        ok, _ = self.executor._tool_sqlmap_dump({"url": "http://test.invalid/p?id=1", "db": "app"})
        self.assertTrue(ok)
        self.assertIn("-p 'id'", self.commands[0])
        self.assertNotIn("--dbs", self.commands[0])
        self.assertIn("--dbs", self.commands[1])

    def test_failed_confirmation_prevents_dump_and_retry_remains_possible(self):
        def ssh(command, timeout=300):
            self.commands.append(command)
            return "no injection", "", 0

        self.executor._ssh = ssh
        for _ in range(2):
            ok, output = self.executor._tool_sqlmap_dump({"url": "http://test.invalid/p?id=1"})
            self.assertFalse(ok)
            self.assertIn("not confirmed", output)
        self.assertEqual(len(self.commands), 2)
        self.assertFalse(self.executor._dumped_urls)
        self.assertTrue(all("--dbs" not in command and "--dump" not in command for command in self.commands))

    def test_ambiguous_query_does_not_touch_ssh(self):
        self.executor._ssh = lambda *args, **kwargs: self.fail("SSH must not run")
        ok, output = self.executor._tool_sqlmap_dump({"url": "http://test.invalid/p?id=1&mode=2"})
        self.assertFalse(ok)
        self.assertIn("specify param", output)

    def test_existing_confirmation_must_match_selected_parameter(self):
        self.executor._confirmed_sqli = {("test.invalid", "/p"): {"mode": "boolean"}}

        def ssh(command, timeout=300):
            self.commands.append(command)
            if "--dbs" not in command:
                return "no injection", "", 0
            self.fail("enumeration must wait for id confirmation")

        self.executor._ssh = ssh
        ok, output = self.executor._tool_sqlmap_dump(
            {"url": "http://test.invalid/p?id=1&mode=2", "param": "id"})
        self.assertFalse(ok)
        self.assertIn("not confirmed", output)
        self.assertIn("-p 'id'", self.commands[0])


if __name__ == "__main__":
    unittest.main()
