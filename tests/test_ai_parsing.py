"""
Unit tests for AI response parsing logic.
"""
import pytest
import json
import re


def parse_ai_response(response: str) -> tuple:
    """Simplified version of the AI response parser from agentic_pentest.py."""
    thought = ""
    action = ""
    action_input = {}

    m = re.search(r"THOUGHT:\s*(.+?)(?=\nACTION:)", response, re.DOTALL)
    if m:
        thought = m.group(1).strip()

    m = re.search(r"ACTION:\s*(\S+)", response)
    if m:
        raw_action = m.group(1).strip().rstrip(",.:;()")
        if "{" in raw_action:
            brace_idx = raw_action.index("{")
            action = raw_action[:brace_idx]
        else:
            action = raw_action

    m = re.search(r"ACTION_INPUT:\s*(\{.+?\})", response, re.DOTALL)
    if m:
        try:
            raw = m.group(1).replace("'", '"')
            raw = re.sub(r',\s*}', '}', raw)
            action_input = json.loads(raw)
        except json.JSONDecodeError:
            pass

    return thought, action, action_input


class TestAIResponseParsing:
    """Test AI response parsing."""

    def test_standard_format(self):
        response = """THOUGHT: Let me scan for SQL injection in the login form.
ACTION: sqlmap_url
ACTION_INPUT: {"url": "http://example.com/login", "param": "username"}"""
        thought, action, action_input = parse_ai_response(response)
        assert "SQL injection" in thought
        assert action == "sqlmap_url"
        assert action_input["url"] == "http://example.com/login"

    def test_multiline_thought(self):
        response = """THOUGHT: First I need to check for XSS.
The parameter 'q' looks injectable.
Let me test it.
ACTION: xss_test
ACTION_INPUT: {"url": "http://example.com/search", "param": "q"}"""
        thought, action, action_input = parse_ai_response(response)
        assert "XSS" in thought
        assert action == "xss_test"

    def test_finish_action(self):
        response = """THOUGHT: All tests complete. No further vulnerabilities found.
ACTION: finish
ACTION_INPUT: {"summary": "Scan complete with 3 findings"}"""
        thought, action, action_input = parse_ai_response(response)
        assert action == "finish"
        assert "3 findings" in action_input.get("summary", "")

    def test_add_finding_action(self):
        response = """THOUGHT: Confirmed XSS vulnerability.
ACTION: add_finding
ACTION_INPUT: {"category": "xss", "severity": "high", "title": "Reflected XSS in search", "url": "http://example.com/search?q=test"}"""
        thought, action, action_input = parse_ai_response(response)
        assert action == "add_finding"
        assert action_input["category"] == "xss"
        assert action_input["severity"] == "high"

    def test_malformed_json_single_quotes(self):
        response = """THOUGHT: testing
ACTION: nmap_scan
ACTION_INPUT: {'target': 'example.com', 'ports': '80,443'}"""
        thought, action, action_input = parse_ai_response(response)
        assert action == "nmap_scan"
        assert action_input.get("target") == "example.com"

    def test_trailing_comma_json(self):
        response = """THOUGHT: testing
ACTION: gobuster_dir
ACTION_INPUT: {"url": "http://example.com", "wordlist": "common.txt",}"""
        thought, action, action_input = parse_ai_response(response)
        assert action == "gobuster_dir"
        assert action_input.get("url") == "http://example.com"

    def test_empty_action_input(self):
        response = """THOUGHT: checking headers
ACTION: security_headers
ACTION_INPUT: {}"""
        thought, action, action_input = parse_ai_response(response)
        assert action == "security_headers"
        assert action_input == {}

    def test_no_thought(self):
        response = """ACTION: nuclei_scan
ACTION_INPUT: {"target": "http://example.com"}"""
        thought, action, action_input = parse_ai_response(response)
        assert thought == ""
        assert action == "nuclei_scan"

    def test_action_with_punctuation(self):
        response = """THOUGHT: scan
ACTION: whatweb,
ACTION_INPUT: {"target": "http://example.com"}"""
        thought, action, action_input = parse_ai_response(response)
        assert action == "whatweb"


class TestAIResponseEdgeCases:
    """Edge cases in AI response parsing."""

    def test_completely_empty(self):
        thought, action, action_input = parse_ai_response("")
        assert thought == ""
        assert action == ""
        assert action_input == {}

    def test_gibberish(self):
        thought, action, action_input = parse_ai_response("laskdjf as;lkdfj asl;kdfj")
        assert action == ""

    def test_partial_response(self):
        """Partial response without ACTION line — thought may not parse since regex needs ACTION boundary."""
        thought, action, action_input = parse_ai_response("THOUGHT: I need to...\nACTION: ")
        assert "I need to" in thought
        assert action == ""


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
