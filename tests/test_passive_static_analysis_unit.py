from agenticscanner.scanners.web_audit import PassiveAuditor, Request, Response


def analyze(body="", headers=None, url="https://app.example.test/account"):
    request = Request(url=url, headers={"Cookie": "session=fixed"})
    response = Response(status=200, text=body, headers={
        "content-type": "text/html; charset=utf-8",
        **(headers or {}),
    }, url=url)
    return PassiveAuditor().analyze(request, response)


def categories(findings):
    return {(finding.category, finding.technique) for finding in findings}


def test_passive_static_analysis_reports_high_signal_client_and_transport_risks():
    findings = analyze(
        body="""
        <script src="https://cdn.example.net/app.js"></script>
        <script>
          const value = location.hash.slice(1);
          document.body.innerHTML = value;
        </script>
        //# sourceMappingURL=/assets/app.js.map
        <h1>Private account dashboard</h1>
        """,
        headers={
            "access-control-allow-origin": "null",
            "access-control-allow-credentials": "true",
            "strict-transport-security": "max-age=3600",
            "set-cookie": "__Host-session=value; Path=/",
            "cache-control": "public, max-age=3600",
        },
    )
    found = categories(findings)

    assert ("cors", "passive") in found
    assert ("subresource_integrity", "passive") in found
    assert ("info_disclosure", "source-map") in found
    assert ("dom_xss", "static-dom-flow") in found
    assert ("headers", "cookie-prefix") in found
    assert ("cache_control", "passive") in found
    assert any(f.category == "headers" and "HSTS max-age" in f.evidence for f in findings)


def test_passive_static_analysis_does_not_report_hardened_controls():
    findings = analyze(
        body="""
        <script src="https://cdn.example.net/app.js" integrity="sha384-fixture"
                crossorigin="anonymous"></script>
        <script>document.body.textContent = location.hash;</script>
        <p>Private account dashboard</p>
        """,
        headers={
            "access-control-allow-origin": "https://trusted.example",
            "access-control-allow-credentials": "true",
            "vary": "Origin",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "set-cookie": "__Host-session=value; Secure; Path=/; HttpOnly; SameSite=Strict",
            "cache-control": "private, no-store",
            "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=(), microphone=()",
        },
    )
    disallowed = {
        "subresource_integrity", "info_disclosure", "dom_xss", "cache_control",
    }

    assert not any(finding.category in disallowed for finding in findings)
    assert not any(finding.technique == "cookie-prefix" for finding in findings)


def test_cors_specific_origin_without_vary_is_separately_reported():
    findings = analyze(headers={
        "access-control-allow-origin": "https://trusted.example",
        "access-control-allow-credentials": "true",
    })

    assert any(f.category == "cors" and f.technique == "cors-cache-vary" for f in findings)
