"""Real detector regressions against invalid in-memory HTTP observations.

These transports never open sockets. Raw responses deliberately carry plausible
oracle text so transport failures and rejection pages cannot masquerade as proof.
"""
import asyncio
import re
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from agenticscanner.scanners.web_audit import ActiveAuditor, InsertionPoint, Request, Response


URL = "https://fixture.invalid/search?q=seed"


def point():
    return InsertionPoint(kind="query", name="q", base=Request(url=URL), original="seed")


def response(text="normal page", status=200, error="", content_type="text/html"):
    return Response(status=status, text=text, error=error, headers={"content-type": content_type}, url=URL)


def value(req):
    return unquote(unquote(parse_qs(urlsplit(req.url).query, keep_blank_values=True)["q"][0]))


class ConstantTransport:
    def __init__(self, reply):
        self.reply = reply
        self.requests = []

    async def send(self, req, follow_redirects=None):
        self.requests.append(req)
        return self.reply


def test_sqli_valid_baseline_and_new_sql_error_remain_detectable():
    transport = ConstantTransport(response("You have an error in your SQL syntax"))
    findings = asyncio.run(ActiveAuditor(transport, time_checks=False)._sqli(point(), response()))
    assert any(f.verified and f.category == "sqli" for f in findings)


@pytest.mark.parametrize("mime", ["application/json; charset=html", "text/plain; name=javascript"])
def test_xss_mime_parameters_cannot_turn_non_executable_content_into_html(mime):
    class ReflectingTransport:
        async def send(self, req, follow_redirects=None):
            return response("<html><p>" + value(req) + "</p></html>", content_type=mime)
    auditor = ActiveAuditor(ReflectingTransport(), time_checks=False)
    assert not asyncio.run(auditor._xss(point(), response()))


@pytest.mark.parametrize("status,error", [(0, "connection failed"), (403, ""), (429, ""), (200, "incomplete read")])
def test_sqli_invalid_baseline_cannot_confirm_new_sql_error(status, error):
    transport = ConstantTransport(response("You have an error in your SQL syntax"))
    auditor = ActiveAuditor(transport, time_checks=False)
    findings = asyncio.run(auditor._sqli(point(), response(status=status, error=error)))
    assert not any(f.verified for f in findings), "invalid baseline must not support a verified SQLi oracle"


@pytest.mark.parametrize("status,error", [(403, ""), (429, ""), (200, "incomplete read")])
def test_sqli_rejected_or_failed_probe_is_not_verified_by_sql_error_text(status, error):
    transport = ConstantTransport(response("You have an error in your SQL syntax", status=status, error=error))
    auditor = ActiveAuditor(transport, time_checks=False)
    findings = asyncio.run(auditor._sqli(point(), response()))
    assert not any(f.verified for f in findings), "SQL text in an invalid probe is not confirmation"


@pytest.mark.parametrize("baseline_status,quote_status,restore_status", [(429, 403, 429), (200, 403, 200)])
def test_sqli_quote_size_changes_from_rejection_pages_do_not_confirm(baseline_status, quote_status, restore_status):
    # Natural words survive the detector's volatile long-hex token stripping.
    baseline_body = "public catalog row with stable application content " * 40

    class QuoteRejectionTransport:
        async def send(self, req, follow_redirects=None):
            if value(req).endswith("''"):
                return response(baseline_body, status=restore_status)
            return response("request blocked", status=quote_status)

    auditor = ActiveAuditor(QuoteRejectionTransport(), time_checks=False)
    findings = asyncio.run(auditor._sqli(point(), response(baseline_body, status=baseline_status)))
    assert not any(f.verified for f in findings), "blocked quote responses must not become a quote-diff oracle"


@pytest.mark.parametrize("scenario", ["valid", "baseline403", "baseline0", "baseline_error", "probe403", "probe0", "probe_error", "probe_json", "probe_plain"])
def test_xss_requires_valid_executable_responses_at_baseline_and_confirmation(scenario):
    class ReflectingTransport:
        async def send(self, req, follow_redirects=None):
            reflected = value(req)
            # Phase A's alphanumeric marker can succeed while the actual breakout
            # is rejected or changes MIME. Check every confirmation response.
            # Evasion variants can encode all structural characters, but the
            # alphanumeric canary still has a nonempty confirmation suffix.
            breakout = bool(re.search(r"zqxj\d+z.+", reflected, re.S))
            status, error, content_type = 200, "", "text/html"
            if breakout:
                if scenario == "probe403":
                    status = 403
                elif scenario == "probe0":
                    status = 0
                elif scenario == "probe_error":
                    error = "incomplete read"
                elif scenario == "probe_json":
                    content_type = "application/json"
                elif scenario == "probe_plain":
                    content_type = "text/plain"
            return response(f"<html><body>{reflected}</body></html>", status=status, error=error, content_type=content_type)

    baseline = response()
    if scenario == "baseline403":
        baseline.status = 403
    elif scenario == "baseline0":
        baseline.status, baseline.error = 0, "connection failed"
    elif scenario == "baseline_error":
        baseline.error = "incomplete read"
    auditor = ActiveAuditor(ReflectingTransport(), time_checks=False)
    findings = asyncio.run(auditor._xss(point(), baseline))
    assert any(f.verified for f in findings) == (scenario == "valid"), f"unexpected verified reflected XSS for {scenario}"
