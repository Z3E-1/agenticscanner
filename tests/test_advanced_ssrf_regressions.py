"""Regression tests for advanced_ssrf.py - baseline-aware SSRF detection.

These tests verify:
1. Normal DVWA-like pages produce ZERO findings (false positive regression)
2. True metadata/internal-service responses produce verified findings
3. Baseline subtraction works: signatures present in baseline do NOT trigger
4. Generic markers (id, label, http, server, images, login, 220) never trigger alone
5. OAST sends alone produce NO findings without callback correlation
6. All checks are target-parameter based (no direct host scans)
"""
import asyncio
import json
import pytest

from agenticscanner.scanners.advanced_ssrf import (
    AdvancedSSRFScanner,
    AdvancedSSRFFinding,
    scan_advanced_ssrf,
)

# ────────────────────────────── Fixtures ──────────────────────────────

# Realistic DVWA login page content - contains many terms that previously caused FPs
DVWA_LOGIN_HTML = """<!DOCTYPE html>
<html>
<head>
    <title>DVWA - Login</title>
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
    <link rel="stylesheet" type="text/css" href="css/main.css">
    <script src="js/jquery-1.11.3.min.js"></script>
</head>
<body>
    <div id="container">
        <div id="header">
            <h1>Damn Vulnerable Web App (DVWA)</h1>
            <p>Login :: Username: admin Password: password</p>
        </div>
        <div id="main_body">
            <form action="login.php" method="POST">
                <fieldset>
                    <legend>Login</legend>
                    <label for="username">Username:</label>
                    <input type="text" name="username" id="username" size="30" value="admin"><br>
                    <label for="password">Password:</label>
                    <input type="password" name="password" id="password" size="30" value="password"><br>
                    <input type="submit" value="Login" name="Login">
                </fieldset>
            </form>
        </div>
        <div id="footer">
            <p>DVWA v1.10 | <a href="http://www.dvwa.co.uk">www.dvwa.co.uk</a></p>
        </div>
    </div>
</body>
</html>"""

# DVWA page that also contains some internal-like terms but NOT the strong signatures
DVWA_WITH_NOISE_HTML = """<!DOCTYPE html>
<html>
<head><title>DVWA - Home</title></head>
<body>
    <div id="container">
        <h1>Welcome to DVWA</h1>
        <p>Server: Apache/2.4.41 (Ubuntu)</p>
        <p>HTTP/1.1 200 OK</p>
        <div id="images">
            <img src="/dvwa/hackable/uploads/test.jpg" alt="Image 1">
            <img src="/dvwa/hackable/uploads/test2.png" alt="Image 2">
        </div>
        <p>User ID: 1, Label: admin</p>
        <p>Internal network: 192.168.1.0/24</p>
        <p>Metadata service: http://169.254.169.254/</p>
        <p>FTP banner: 220 Welcome to FTP server</p>
        <p>Login form below:</p>
        <form method="POST"><input name="user"><input name="pass" type="password"></form>
    </div>
</body>
</html>"""

# True AWS IMDSv2 metadata response (what a real SSRF would return)
AWS_IMDS_TOKEN_RESPONSE = "AQIDAHj..."  # Mock token
AWS_IMDS_METADATA_RESPONSE = """instance-id
ami-id
iam/security-credentials/
placement/availability-zone
local-ipv4
public-ipv4
hostname
mac
"""

AWS_IMDS_INSTANCE_ID = "i-0abc123def456ghi7"
AWS_IMDS_AMI_ID = "ami-0123456789abcdef0"
AWS_IMDS_IAM_CREDS = """{
  "Code": "Success",
  "LastUpdated": "2024-01-01T00:00:00Z",
  "Type": "AWS-HMAC",
  "AccessKeyId": "ASIA...",
  "SecretAccessKey": "...",
  "Token": "...",
  "Expiration": "2024-01-01T06:00:00Z"
}"""

# True Redis INFO response
REDIS_INFO_RESPONSE = """# Server
redis_version:7.2.0
redis_mode:standalone
os:Linux 5.15.0-1037-azure x86_64
arch_bits:64
# Clients
connected_clients:1
# Memory
used_memory:1048576
"""

# True Elasticsearch response
ES_RESPONSE = json.dumps({
    "cluster_name": "elasticsearch",
    "cluster_uuid": "abc123-uuid",
    "version": {"number": "8.10.0", "build_flavor": "default"}
})

# True Docker API response
DOCKER_RESPONSE = json.dumps({
    "Containers": 5,
    "Images": 10,
    "Driver": "overlay2",
    "DriverStatus": [["Backing Filesystem", "extfs"]]
})

# True Kubernetes API response
K8S_RESPONSE = json.dumps({
    "kind": "APIVersions",
    "apiVersion": "v1",
    "versions": ["v1"],
    "serverAddressByClientCIDRs": []
})

# ────────────────────────────── Mock Transport ──────────────────────────────

class MockTransport:
    """Mock HTTP client that returns predefined responses based on request."""
    
    def __init__(self, baseline_response: str, probe_responses: dict = None):
        self.baseline_response = baseline_response
        self.probe_responses = probe_responses or {}
        self.requests = []
        self.call_count = 0

    async def send(self, method: str = "GET", url: str = "", data: dict = None, headers: dict = None, **kwargs):
        self.call_count += 1
        self.requests.append({"method": method, "url": url, "data": data, "headers": headers})
        
        # Baseline request (GET to target URL)
        if method == "GET" and not data:
            return MockResponse(200, self.baseline_response, url=url)
        
        # Probe requests - match by payload in data (dict or string)
        if data:
            payloads = []
            if isinstance(data, dict):
                payloads = list(data.values())
            elif isinstance(data, str):
                payloads = [data]
            else:
                payloads = [str(data)]
            
            for payload in payloads:
                # Check exact payload match
                if payload in self.probe_responses:
                    return MockResponse(200, self.probe_responses[payload], url=url)
                # Check partial match for metadata URLs
                for key, resp in self.probe_responses.items():
                    if key in payload or payload in key:
                        return MockResponse(200, resp, url=url)
        
        # Default: return baseline (simulates app echoing/ignoring)
        return MockResponse(200, self.baseline_response, url=url)


class MockResponse:
    def __init__(self, status: int, text: str, url: str = ""):
        self.status = status
        self.text = text
        self.url = url
        self.headers = {"content-type": "text/html"}


# ────────────────────────────── Test Helpers ──────────────────────────────

async def run_scan(transport: MockTransport, url: str = "http://dvwa.local/vulnerable.php", param: str = "url"):
    """Run the scanner against a mock transport."""
    scanner = AdvancedSSRFScanner(transport)
    return await scanner.scan_target(url, param, baseline=transport.baseline_response)


def has_verified_finding(findings: list[AdvancedSSRFFinding], technique: str = None) -> bool:
    """Check if any verified finding exists, optionally filtered by technique."""
    for f in findings:
        if f.verified and (technique is None or technique in f.technique):
            return True
    return False


def get_verified_findings(findings: list[AdvancedSSRFFinding]) -> list[AdvancedSSRFFinding]:
    return [f for f in findings if f.verified]


# ────────────────────────────── False Positive Regression Tests ──────────────────────────────

@pytest.mark.asyncio
async def test_dvwa_login_page_produces_zero_findings():
    """DVWA login page must produce ZERO findings - regression for 37 verified FPs."""
    transport = MockTransport(baseline_response=DVWA_LOGIN_HTML)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    assert len(verified) == 0, f"Expected 0 findings on DVWA login, got {len(verified)}: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_dvwa_with_noise_terms_produces_zero_findings():
    """DVWA page with 'server', 'http', 'images', 'login', 'id', 'label', '220', 'metadata' terms must produce ZERO findings."""
    transport = MockTransport(baseline_response=DVWA_WITH_NOISE_HTML)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    assert len(verified) == 0, f"Expected 0 findings on noisy DVWA page, got {len(verified)}: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_generic_markers_never_trigger_alone():
    """Generic terms 'id', 'label', 'http', 'server', 'images', 'login', '220' must never trigger findings alone."""
    # Page with ONLY generic terms, no strong signatures
    generic_page = """<html><body>
        <p>id: 123</p>
        <p>label: test</p>
        <p>http://example.com</p>
        <p>server: nginx</p>
        <p>images: photo.jpg</p>
        <p>login form</p>
        <p>220 FTP banner</p>
        <p>internal network</p>
        <p>metadata service</p>
    </body></html>"""
    
    transport = MockTransport(baseline_response=generic_page)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    assert len(verified) == 0, f"Generic markers triggered findings: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_payload_reflection_not_treated_as_ssrf():
    """If the app merely reflects the payload in response, it must NOT be treated as SSRF."""
    baseline = "<html><body>Enter URL:</body></html>"
    # App echoes the payload back
    probe_responses = {
        "http://169.254.169.254/latest/meta-data/": 
            "<html><body>You requested: http://169.254.169.254/latest/meta-data/</body></html>",
        "http://127.0.0.1:6379/": 
            "<html><body>Invalid URL: http://127.0.0.1:6379/</body></html>",
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    assert len(verified) == 0, f"Payload reflection triggered findings: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_oast_sends_alone_produce_no_findings():
    """OAST payload sends without callback correlation must produce ZERO findings."""
    transport = MockTransport(baseline_response=DVWA_LOGIN_HTML)
    scanner = AdvancedSSRFScanner(transport)
    findings = await scanner.scan_blind_ssrf_oast("http://dvwa.local/", "url", "oast.example.com")
    assert len(findings) == 0, "OAST sends alone must not create findings"


# ────────────────────────────── True Positive Recall Tests ──────────────────────────────

@pytest.mark.asyncio
async def test_aws_imdsv2_true_positive():
    """Real AWS IMDSv2 metadata response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://169.254.169.254/latest/api/token": AWS_IMDS_TOKEN_RESPONSE,
        "http://169.254.169.254/latest/meta-data/": AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    assert len(verified) >= 1, f"Expected IMDSv2 finding, got {len(verified)}"
    imds_findings = [f for f in verified if "imds" in f.technique.lower()]
    assert len(imds_findings) >= 1, f"No IMDS finding: {[f.to_dict() for f in verified]}"
    assert imds_findings[0].verified
    assert imds_findings[0].confidence >= 0.85
    assert "instance-id" in imds_findings[0].evidence or "ami-id" in imds_findings[0].evidence


@pytest.mark.asyncio
async def test_aws_imdsv1_fallback_true_positive():
    """Real AWS IMDSv1 metadata response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://169.254.169.254/latest/meta-data/": AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    imds_findings = [f for f in verified if "imds" in f.technique.lower() or "cloud_metadata" in f.technique.lower()]
    assert len(imds_findings) >= 1, f"No IMDS finding: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_gcp_metadata_true_positive():
    """Real GCP metadata response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://metadata.google.internal/computeMetadata/v1/": 
            "project/project-id\nproject/numeric-project-id\ninstance/id\ninstance/zone\ninstance/service-accounts/",
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    gcp_findings = [f for f in verified if "cloud_metadata" in f.technique.lower()]
    assert len(gcp_findings) >= 1, f"No GCP finding: {[f.to_dict() for f in verified]}"
    assert gcp_findings[0].verified


@pytest.mark.asyncio
async def test_azure_imds_true_positive():
    """Real Azure IMDS response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01":
            '{"vmId":"abc","subscriptionId":"sub","resourceGroupName":"rg","location":"eastus","vmScaleSetName":"vmss"}',
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    azure_findings = [f for f in verified if "cloud_metadata" in f.technique.lower()]
    assert len(azure_findings) >= 1, f"No Azure finding: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_redis_internal_service_true_positive():
    """Real Redis INFO response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "redis://127.0.0.1:6379/": REDIS_INFO_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    redis_findings = [f for f in verified if "internal_service" in f.technique.lower() and "redis" in f.evidence.lower()]
    assert len(redis_findings) >= 1, f"No Redis finding: {[f.to_dict() for f in verified]}"
    assert redis_findings[0].verified
    assert "redis_version:" in redis_findings[0].evidence


@pytest.mark.asyncio
async def test_elasticsearch_internal_service_true_positive():
    """Real Elasticsearch response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://127.0.0.1:9200/": ES_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    es_findings = [f for f in verified if "internal_service" in f.technique.lower() and "9200" in f.payload]
    assert len(es_findings) >= 1, f"No Elasticsearch finding: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_docker_api_true_positive():
    """Real Docker API response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://127.0.0.1:2375/": DOCKER_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    docker_findings = [f for f in verified if "internal_service" in f.technique.lower() and "2375" in f.payload]
    assert len(docker_findings) >= 1, f"No Docker finding: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_kubernetes_api_true_positive():
    """Real Kubernetes API response via target parameter must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "https://127.0.0.1:6443/": K8S_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    k8s_findings = [f for f in verified if "internal_service" in f.technique.lower() and "6443" in f.payload]
    assert len(k8s_findings) >= 1, f"No Kubernetes finding: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_protocol_smuggling_gopher_redis_true_positive():
    """Gopher protocol smuggling to Redis must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "gopher://127.0.0.1:6379/_*1%0d%0a$4%0d%0aINFO%0d%0a": REDIS_INFO_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    smuggle_findings = [f for f in verified if "protocol_smuggling" in f.technique.lower() and "redis" in f.evidence.lower()]
    assert len(smuggle_findings) >= 1, f"No protocol smuggling finding: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_protocol_smuggling_file_read_true_positive():
    """File protocol smuggling reading /etc/passwd must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    passwd_content = "root:x:0:0:root:/root:/bin/bash\n"
    probe_responses = {
        "file:///etc/passwd": passwd_content,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    file_findings = [f for f in verified if "protocol_smuggling" in f.technique.lower() and "file" in f.payload]
    assert len(file_findings) >= 1, f"No file read finding: {[f.to_dict() for f in verified]}"
    assert file_findings[0].severity == "critical"


@pytest.mark.asyncio
async def test_url_validation_bypass_true_positive():
    """URL validation bypass reaching internal metadata must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://2130706433/": AWS_IMDS_METADATA_RESPONSE,  # Decimal IP bypass
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    bypass_findings = [f for f in verified if "url_validation_bypass" in f.technique.lower()]
    assert len(bypass_findings) >= 1, f"No URL bypass finding: {[f.to_dict() for f in verified]}"


@pytest.mark.asyncio
async def test_xxe_document_ssrf_true_positive():
    """XXE via document upload fetching metadata must produce verified finding."""
    baseline = DVWA_LOGIN_HTML
    xxe_payload = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><foo>&xxe;</foo>'
    probe_responses = {
        xxe_payload: AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    scanner = AdvancedSSRFScanner(transport)
    findings = await scanner.scan_ssrf_via_documents("http://dvwa.local/upload", "xml", baseline)
    verified = get_verified_findings(findings)
    xxe_findings = [f for f in verified if "xxe" in f.technique.lower() or "document" in f.technique.lower()]
    assert len(xxe_findings) >= 1, f"No XXE finding: {[f.to_dict() for f in verified]}"


# ────────────────────────────── Baseline Subtraction Tests ──────────────────────────────

@pytest.mark.asyncio
async def test_baseline_subtraction_suppresses_known_signatures():
    """Signatures already present in baseline must NOT trigger findings."""
    # Baseline already contains instance-id
    baseline = DVWA_LOGIN_HTML + "\n<!-- instance-id: i-0abc123 -->"
    probe_responses = {
        "http://169.254.169.254/latest/meta-data/": AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    # Should still find OTHER signatures not in baseline (ami-id, iam/, etc.)
    # But the specific 'instance-id' should not be the sole trigger
    imds_findings = [f for f in verified if "imds" in f.technique.lower() or "cloud_metadata" in f.technique.lower()]
    # The finding should still trigger because OTHER signatures (ami-id, iam/) are new
    assert len(imds_findings) >= 1, "Should still find other new signatures"


@pytest.mark.asyncio
async def test_baseline_contains_all_signatures_no_finding():
    """If baseline contains ALL signatures that probe returns, no finding should be created."""
    # Baseline contains ALL the metadata signatures
    full_metadata_baseline = DVWA_LOGIN_HTML + AWS_IMDS_METADATA_RESPONSE
    # Provide responses for both token and metadata endpoints
    probe_responses = {
        "http://169.254.169.254/latest/api/token": "fake-token-12345",
        "http://169.254.169.254/latest/meta-data/": AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=full_metadata_baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    imds_findings = [f for f in verified if "imds" in f.technique.lower() or "cloud_metadata" in f.technique.lower()]
    assert len(imds_findings) == 0, f"Baseline subtraction failed: {[f.to_dict() for f in imds_findings]}"


@pytest.mark.asyncio
async def test_ftp_220_banner_in_baseline_no_finding():
    """FTP '220' banner in baseline must not trigger finding on probe with same banner."""
    baseline = "220 Welcome to FTP server\n<html><body>Page</body></html>"
    probe_responses = {
        "ftp://127.0.0.1:21/": "220 Welcome to FTP server\n230 Login successful",
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    ftp_findings = [f for f in verified if "internal_service" in f.technique.lower() and "ftp" in f.evidence.lower()]
    assert len(ftp_findings) == 0, f"FTP 220 in baseline triggered false positive: {[f.to_dict() for f in ftp_findings]}"


# ────────────────────────────── Entry Point Tests ──────────────────────────────

@pytest.mark.asyncio
async def test_scan_advanced_ssrf_entry_point():
    """Main entry point scan_advanced_ssrf works with multiple targets."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://169.254.169.254/latest/meta-data/": AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    targets = [
        ("http://dvwa.local/page1", "url"),
        ("http://dvwa.local/page2", "link"),
    ]
    findings = await scan_advanced_ssrf(transport, targets)
    verified = get_verified_findings(findings)
    # Should find on both targets
    assert len(verified) >= 2, f"Expected findings on both targets, got {len(verified)}"


# ────────────────────────────── No Direct Host Scan Tests ──────────────────────────────

@pytest.mark.asyncio
async def test_no_direct_host_metadata_requests():
    """Scanner must NOT make direct requests to metadata endpoints (169.254.169.254, etc.)."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://169.254.169.254/latest/meta-data/": AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    await run_scan(transport)
    
    # Verify all requests went to target URL, not metadata endpoints directly
    for req in transport.requests:
        assert "169.254.169.254" not in req["url"], f"Direct metadata request detected: {req['url']}"
        assert "metadata.google.internal" not in req["url"], f"Direct GCP metadata request: {req['url']}"
        assert req["url"] == "http://dvwa.local/vulnerable.php", f"Request not to target: {req['url']}"
        # For metadata-related probes, payload should contain metadata URL
        if req["data"]:
            payloads = list(req["data"].values()) if isinstance(req["data"], dict) else [req["data"]]
            for payload in payloads:
                # Skip DNS rebinding probes (they use rebind.it etc.)
                if any(domain in str(payload) for domain in ["rebind.it", "lock.cmpxchg8b.com", "dnsrebind.io"]):
                    continue
                # Metadata/cloud/internal probes should contain target endpoint
                if any(ep in str(payload) for ep in ["169.254.169.254", "metadata.google.internal", "127.0.0.1", "[::1]", "metadata.azure.com"]):
                    assert any(ep in str(payload) for ep in ["169.254.169.254", "metadata.google.internal", "metadata.azure.com", "127.0.0.1", "[::1]"]), \
                        f"Metadata probe payload missing endpoint: {payload}"


# ────────────────────────────── Confidence & Metadata Tests ──────────────────────────────

@pytest.mark.asyncio
async def test_findings_have_realistic_metadata():
    """Verified findings must have realistic metadata (confidence, severity, technique)."""
    baseline = DVWA_LOGIN_HTML
    probe_responses = {
        "http://169.254.169.254/latest/meta-data/": AWS_IMDS_METADATA_RESPONSE,
    }
    transport = MockTransport(baseline_response=baseline, probe_responses=probe_responses)
    findings = await run_scan(transport)
    verified = get_verified_findings(findings)
    
    for f in verified:
        assert 0.7 <= f.confidence <= 1.0, f"Confidence out of range: {f.confidence}"
        assert f.severity in ("critical", "high", "medium", "low"), f"Invalid severity: {f.severity}"
        assert f.technique in (
            "dns_rebinding", "imdsv2_bypass", "imdsv1_fallback", "cloud_metadata",
            "internal_service", "protocol_smuggling", "url_validation_bypass",
            "blind_ssrf_oast", "xxe_document", "svg_ssrf"
        ), f"Unknown technique: {f.technique}"
        assert f.payload, "Payload must be present"
        assert f.evidence, "Evidence must be present"
        assert "baseline" in f.evidence.lower() or "absent from baseline" in f.evidence.lower(), \
            f"Evidence should mention baseline: {f.evidence}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])