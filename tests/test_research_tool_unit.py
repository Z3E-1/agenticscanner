"""Research requests use only HTTPX MockTransport; no real external services."""
import asyncio
import json

import httpx
import pytest

from agenticscanner.infra.execution_boundary import policy_session
from agenticscanner.tools import research_tool as module
from agenticscanner.tools.research_tool import ResearchError, WebResearchTool


def run(awaitable):
    return asyncio.run(awaitable)


@pytest.fixture
def mock_http(monkeypatch):
    original = httpx.AsyncClient
    requests, constructed = [], []
    state = {"handler": lambda request: httpx.Response(200, json={})}

    def handle(request):
        requests.append(request)
        return state["handler"](request)

    def client(**kwargs):
        constructed.append(kwargs)
        return original(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(module.httpx, "AsyncClient", client)
    return state, requests, constructed


@pytest.mark.parametrize("method,args", [
    ("search_cve", ("CVE-2026-12345",)), ("search_exploitdb", ("query",)),
    ("search_github_exploits", ("query",)), ("fetch_url", ("https://example.test",)),
    ("search_cvetrends", ()), ("search_vulnerability", ("query",)),
    ("get_security_headers", ("https://example.test",)),
])
def test_every_direct_api_denies_protected_ambient_before_client_creation(mock_http, method, args):
    tool = WebResearchTool()
    with policy_session(object()):
        with pytest.raises(ResearchError) as error:
            run(getattr(tool, method)(*args))
    assert error.value.reason == "protected_execution_blocked"
    assert mock_http[1:] == ([], [])


@pytest.mark.parametrize("cve", ["CVE-2026-1", "CVE-2026-12345&apiKey=secret", "CVE-2026-12345 extra", "xCVE-2026-12345", None])
def test_cve_validation_rejects_full_input_before_io(mock_http, cve):
    with pytest.raises(ResearchError, match="invalid_input"):
        run(WebResearchTool().search_cve(cve))
    assert not mock_http[2]


def test_cve_success_shape_and_parameter_encoding(mock_http):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, json={"vulnerabilities": [{"cve": {
        "id": "CVE-2026-12345", "descriptions": [{"lang": "en", "value": "Description"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
        "references": [{"url": "https://docs.example.test/advisory"}],
    }}]})
    result = run(WebResearchTool().search_cve("cve-2026-12345"))
    assert result == {"cve_id": "CVE-2026-12345", "description": "Description", "cvss_score": 7.5,
                      "references": ["https://docs.example.test/advisory"]}
    assert dict(mock_http[1][0].url.params) == {"cveId": "CVE-2026-12345"}


def test_real_empty_nvd_result_distinct_from_failure(mock_http):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, json={"vulnerabilities": []})
    assert run(WebResearchTool().search_cve("CVE-2026-12345")) == {"cve_id": "CVE-2026-12345", "found": False}


@pytest.mark.parametrize("payload", [{}, {"vulnerabilities": None}, {"vulnerabilities": [{}]},
    {"vulnerabilities": [{"cve": {"id": "CVE-2026-99999", "descriptions": []}}]},
    {"vulnerabilities": [{"cve": {"id": "CVE-2026-12345", "descriptions": "secret"}}]},
])
def test_nvd_malformed_or_mismatched_data_is_not_a_clean_lookup(mock_http, payload):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, json=payload)
    with pytest.raises(ResearchError, match="invalid_response"):
        run(WebResearchTool().search_cve("CVE-2026-12345"))


@pytest.mark.parametrize("method,args", [
    ("search_cve", ("CVE-2026-12345",)), ("search_exploitdb", ("query",)),
    ("search_github_exploits", ("query",)), ("fetch_url", ("https://example.test/?token=secret",)),
    ("search_cvetrends", ()), ("get_security_headers", ("https://example.test/?token=secret",)),
])
@pytest.mark.parametrize("status", [403, 429, 500])
def test_http_failures_are_typed_not_clean_results(mock_http, method, args, status):
    mock_http[0]["handler"] = lambda req: httpx.Response(status, text="secret remote body")
    with pytest.raises(ResearchError) as error:
        run(getattr(WebResearchTool(), method)(*args))
    assert error.value.reason == "http_error"
    assert error.value.status_code == status
    assert "secret" not in str(error.value) + json.dumps(error.value.to_dict())


@pytest.mark.parametrize("factory", [
    lambda req: httpx.ConnectError("URL https://user:secret@example.test?q=private", request=req),
    lambda req: RuntimeError("secret transport setup detail"),
])
def test_transport_errors_sanitized(mock_http, factory):
    def handler(request):
        raise factory(request)
    mock_http[0]["handler"] = handler
    with pytest.raises(ResearchError) as error:
        run(WebResearchTool().fetch_url("https://example.test"))
    assert "secret" not in str(error.value)
    assert error.value.reason in {"transport_error", "unexpected_error"}
    assert error.value.__suppress_context__


@pytest.mark.parametrize("body", [{}, {"items": None}, {"items": [{}]}, {"items": [], "incomplete_results": True}, []])
def test_github_invalid_or_partial_payload_not_empty_success(mock_http, body):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, json=body)
    with pytest.raises(ResearchError, match="invalid_response"):
        run(WebResearchTool().search_github_exploits("query"))


def test_github_success_shape_empty_and_query_metacharacters(mock_http):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, json={"items": [{
        "full_name": "owner/repo", "html_url": "https://github.com/owner/repo", "description": None,
        "stargazers_count": 10, "language": "Python",
    }]})
    query = "product &per_page=999 # +"
    result = run(WebResearchTool().search_github_exploits(query))
    assert result == [{"name": "owner/repo", "url": "https://github.com/owner/repo", "description": None, "stars": 10, "language": "Python"}]
    assert dict(mock_http[1][0].url.params) == {"q": query + " exploit poc", "sort": "stars", "per_page": "10"}
    mock_http[0]["handler"] = lambda req: httpx.Response(200, json={"items": []})
    assert run(WebResearchTool().search_github_exploits("query")) == []


@pytest.mark.parametrize("html", ["<html>captcha</html>", "<table><tbody></tbody></table>", "<table><tbody><tr><td>bad</td></tr></tbody></table>"])
def test_exploitdb_unavailable_structure_not_empty_success(mock_http, html):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, text=html)
    with pytest.raises(ResearchError, match="invalid_response"):
        run(WebResearchTool().search_exploitdb("query"))


def test_exploitdb_explicit_empty_and_success_shape(mock_http):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, text='<table><tbody><tr><td class="dataTables_empty">No data available</td></tr></tbody></table>')
    assert run(WebResearchTool().search_exploitdb("x &q=other")) == []
    assert dict(mock_http[1][-1].url.params) == {"q": "x &q=other"}
    mock_http[0]["handler"] = lambda req: httpx.Response(200, text='<table><tbody><tr><td>123</td><td>a</td><td>b</td><td>c</td><td>Description</td><td>web</td><td>linux</td></tr></tbody></table>')
    assert run(WebResearchTool().search_exploitdb("query")) == [{"id": "123", "description": "Description", "type": "web", "platform": "linux"}]


def test_aggregate_preserves_partial_success_and_per_source_errors(mock_http):
    def handler(request):
        if request.url.host == "api.github.com":
            return httpx.Response(200, json={"items": []})
        return httpx.Response(429, text="secret failure")
    mock_http[0]["handler"] = handler
    result = run(WebResearchTool().search_vulnerability("CVE-2026-12345"))
    assert result["status"] == "partial"
    assert result["source_status"]["github"] == {"status": "success", "count": 0}
    for source in ("nvd", "exploitdb"):
        assert result["source_status"][source] == {"status": "error", "error": {"source": source, "reason": "http_error", "status_code": 429}}
    assert "secret" not in json.dumps(result)


def test_aggregate_all_error_and_non_cve_skips_nvd(mock_http):
    mock_http[0]["handler"] = lambda req: httpx.Response(500)
    result = run(WebResearchTool().search_vulnerability("CVE-2026-12345 trailing"))
    assert result["status"] == "error"
    assert result["source_status"]["nvd"]["status"] == "skipped"
    assert len(mock_http[1]) == 2


def test_aggregate_successful_empty_sources_are_explicit(mock_http):
    def handler(request):
        if request.url.host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"vulnerabilities": []})
        if request.url.host == "api.github.com":
            return httpx.Response(200, json={"items": []})
        return httpx.Response(200, text='<table><tbody><tr><td class="dataTables_empty">No results</td></tr></tbody></table>')
    mock_http[0]["handler"] = handler
    result = run(WebResearchTool().search_vulnerability("CVE-2026-12345"))
    assert result["status"] == "success"
    assert all(value == {"status": "success", "count": 0} for value in result["source_status"].values())


def test_fetch_and_headers_success_legacy_shapes(mock_http):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, text="x" * 12000, headers={"Server": "fixture", "X-Frame-Options": "DENY"})
    tool = WebResearchTool()
    assert len(run(tool.fetch_url("https://example.test"))) == 10000
    report = run(tool.get_security_headers("https://example.test"))
    assert report["score"] == "1/10"
    assert report["present_headers"] == {"X-Frame-Options": "DENY"}
    assert report["server"] == "fixture"


@pytest.mark.parametrize("payload,valid", [({"data": []}, True), ({"data": [{"id": "fixture"}]}, True), ({}, False), ({"data": ["bad"]}, False)])
def test_trends_empty_success_distinct_from_invalid_schema(mock_http, payload, valid):
    mock_http[0]["handler"] = lambda req: httpx.Response(200, json=payload)
    if valid:
        assert run(WebResearchTool().search_cvetrends()) == payload["data"]
    else:
        with pytest.raises(ResearchError, match="invalid_response"):
            run(WebResearchTool().search_cvetrends())


def test_aggregate_does_not_swallow_cancellation(monkeypatch):
    async def cancelled(query):
        raise asyncio.CancelledError()
    async def empty(query):
        return []
    tool = WebResearchTool()
    monkeypatch.setattr(tool, "search_exploitdb", cancelled)
    monkeypatch.setattr(tool, "search_github_exploits", empty)
    with pytest.raises(asyncio.CancelledError):
        run(tool.search_vulnerability("product"))


@pytest.mark.parametrize("url", ["file:///etc/passwd", "https://user:secret@example.test", "https://example.test:bad", "https://example.test\nsecret"])
def test_invalid_fetch_urls_do_not_create_client(mock_http, url):
    with pytest.raises(ResearchError, match="invalid_input"):
        run(WebResearchTool().fetch_url(url))
    assert not mock_http[2]
