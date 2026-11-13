from collections import Counter
from urllib.parse import parse_qsl, urlsplit

import pytest

from agenticscanner.agents._tool_executor import ToolExecutor


def probe(response, url="http://lab.test/item?id=1", param="id"):
    executor = object.__new__(ToolExecutor)
    requests = []
    counts = Counter()
    def curl(target, **kwargs):
        assert kwargs["follow"] is False and kwargs["include_response_headers"] is True
        assert kwargs["extra"] == "--max-time 8"
        requests.append(target)
        counts[target] += 1
        return response(target, counts[target])
    executor._curl = curl
    return executor._curl_sqli_probe(url, param), requests


def http(body, status=200):
    return f"HTTP/1.1 {status} Test\r\nContent-Type: text/html\r\n\r\n{body}", "", 0


def test_boolean_candidate_requires_repeatable_content_and_preserves_companions():
    url = "http://lab.test/item?mode=a%2Fb&tag=one&tag=two&id=a%2Bb+z&empty=&flag"
    def respond(target, count):
        value = dict(parse_qsl(urlsplit(target).query))["id"]
        return http("No records found" if value.endswith(" AND 1=2") else "Product records are available")
    (verdict, evidence), requests = probe(respond, url)
    assert verdict == "maybe" and "confirmation required" in evidence
    assert len(requests) == 8
    assert requests[:2] == [url, url]
    for target in requests[2:]:
        query = urlsplit(target).query
        assert query.startswith("mode=a%2Fb&tag=one&tag=two&id=")
        assert query.endswith("&empty=&flag")
        assert dict(parse_qsl(query))["id"].startswith("a+b z")


def test_reproducible_quote_error_is_candidate_not_confirmation():
    result, _ = probe(lambda url, count: http(
        "SQL syntax error near input" if dict(parse_qsl(urlsplit(url).query))["id"].endswith("'") else "Normal page"))
    assert result[0] == "maybe" and "confirmation required" in result[1]


@pytest.mark.parametrize("status", [302, 401, 403, 500])
def test_http_errors_and_redirects_are_inconclusive(status):
    result, requests = probe(lambda url, count: http("SQL syntax error", status))
    assert result[0] == "error" and len(requests) == 1


@pytest.mark.parametrize("body", ["", '<form><input type="password"></form>', "SQLSTATE baseline error"])
def test_empty_auth_and_existing_error_noise_never_become_candidates(body):
    result, _ = probe(lambda url, count: http(body))
    assert result[0] == "error"


def test_dynamic_baseline_is_inconclusive_even_at_equal_lengths():
    result, requests = probe(lambda url, count: http(f"dynamic nonce {count}"))
    assert result[0] == "error" and "dynamic" in result[1]
    assert len(requests) == 2


def test_unstable_false_response_is_not_a_candidate():
    result, _ = probe(lambda url, count: http(
        f"No records {count}" if "1%3D2" in url else "Records available"))
    assert result[0] == "error" and "unstable" in result[1]


def test_transport_failure_is_not_clean():
    result, _ = probe(lambda url, count: ("", "connection refused", 7))
    assert result[0] == "error"


def test_large_repetitive_body_uses_linear_similarity(monkeypatch):
    from difflib import SequenceMatcher
    def forbidden(*args, **kwargs):
        raise AssertionError("quadratic matching must not run")
    monkeypatch.setattr(SequenceMatcher, "ratio", forbidden)
    result, _ = probe(lambda url, count: http("A" * 19000 + ("B" * 1000 if "1%3D2" in url else "C" * 1000)))
    assert result[0] == "maybe"


@pytest.mark.parametrize("url,param", [("http://lab.test/item?id=1&id=2", "id"),
                                      ("http://lab.test/item?id=1", "absent")])
def test_ambiguous_or_missing_selected_parameter_sends_no_requests(url, param):
    result, requests = probe(lambda target, count: http("stable"), url, param)
    assert result[0] == "error" and requests == []
