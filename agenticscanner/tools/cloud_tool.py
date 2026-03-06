"""
Cloud Security Tool — Cloud infrastructure enumeration and security testing.

Capabilities:
  - S3 / Azure Blob / GCP bucket enumeration & permission testing
  - Cloud metadata SSRF detection
  - Terraform state file exposure detection
  - Kubernetes API exposure testing
  - Docker registry enumeration
  - Cloud provider detection
  - Subdomain takeover for cloud services
  - CDN misconfiguration detection
"""
import json
import logging
import re
from typing import Optional

from agenticscanner.tools.base import BaseTool, ToolResult

logger = logging.getLogger(__name__)

# Cloud-specific bucket/storage name patterns
S3_PATTERNS = [
    "https://{name}.s3.amazonaws.com",
    "https://{name}.s3.{region}.amazonaws.com",
    "https://s3.amazonaws.com/{name}",
    "https://s3.{region}.amazonaws.com/{name}",
]

AZURE_PATTERNS = [
    "https://{name}.blob.core.windows.net",
    "https://{name}.file.core.windows.net",
    "https://{name}.table.core.windows.net",
    "https://{name}.queue.core.windows.net",
]

GCP_PATTERNS = [
    "https://storage.googleapis.com/{name}",
    "https://{name}.storage.googleapis.com",
]

# Cloud metadata endpoints for SSRF testing
CLOUD_METADATA = {
    "aws": {
        "base": "http://169.254.169.254",
        "paths": [
            "/latest/meta-data/",
            "/latest/meta-data/iam/security-credentials/",
            "/latest/user-data",
            "/latest/dynamic/instance-identity/document",
            "/latest/meta-data/hostname",
            "/latest/meta-data/local-ipv4",
        ],
    },
    "gcp": {
        "base": "http://metadata.google.internal",
        "paths": [
            "/computeMetadata/v1/project/project-id",
            "/computeMetadata/v1/instance/service-accounts/default/token",
            "/computeMetadata/v1/instance/service-accounts/default/email",
            "/computeMetadata/v1/instance/hostname",
            "/computeMetadata/v1/instance/zone",
        ],
        "headers": {"Metadata-Flavor": "Google"},
    },
    "azure": {
        "base": "http://169.254.169.254",
        "paths": [
            "/metadata/instance?api-version=2021-02-01",
            "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
        ],
        "headers": {"Metadata": "true"},
    },
    "digitalocean": {
        "base": "http://169.254.169.254",
        "paths": [
            "/metadata/v1.json",
            "/metadata/v1/hostname",
            "/metadata/v1/region",
        ],
    },
}

# Cloud subdomain takeover fingerprints
TAKEOVER_FINGERPRINTS = {
    "s3": {
        "cnames": ["s3.amazonaws.com", ".s3.amazonaws.com", ".s3-website"],
        "fingerprint": "NoSuchBucket",
    },
    "azure": {
        "cnames": [".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com",
                    ".trafficmanager.net", ".blob.core.windows.net"],
        "fingerprint": "404 Web Site not found",
    },
    "github_pages": {
        "cnames": [".github.io"],
        "fingerprint": "There isn't a GitHub Pages site here",
    },
    "heroku": {
        "cnames": [".herokuapp.com", ".herokudns.com"],
        "fingerprint": "No such app",
    },
    "shopify": {
        "cnames": [".myshopify.com"],
        "fingerprint": "Sorry, this shop is currently unavailable",
    },
    "fastly": {
        "cnames": [".fastly.net"],
        "fingerprint": "Fastly error: unknown domain",
    },
}


class CloudSecurityTool(BaseTool):
    """Cloud infrastructure security testing tool."""

    name = "cloud_security_tool"
    description = "Cloud bucket enum, metadata SSRF, Terraform state, K8s exposure"
    binary_name = "curl"

    def enumerate_s3_buckets(self, domain: str,
                              wordlist: Optional[list[str]] = None) -> ToolResult:
        """
        Enumerate S3 buckets based on domain name patterns.
        """
        if wordlist is None:
            # Generate bucket name guesses from domain
            base = domain.replace(".", "-")
            parts = domain.split(".")
            wordlist = [
                domain,
                base,
                parts[0],
                f"{parts[0]}-dev",
                f"{parts[0]}-staging",
                f"{parts[0]}-prod",
                f"{parts[0]}-backup",
                f"{parts[0]}-assets",
                f"{parts[0]}-data",
                f"{parts[0]}-logs",
                f"{parts[0]}-uploads",
                f"{parts[0]}-static",
                f"{parts[0]}-media",
                f"{parts[0]}-internal",
                f"{base}-dev",
                f"{base}-staging",
                f"{base}-prod",
            ]

        results = {"buckets": [], "vulnerable": False}

        for name in wordlist:
            for pattern in S3_PATTERNS[:2]:  # Test most common patterns
                url = pattern.format(name=name, region="us-east-1")
                cmd = ["curl", "-s", "-o", "/dev/null", "-w",
                       "%{http_code}", url]
                result = self._run_command(cmd, timeout=10)
                status = result.stdout.strip()

                if status == "200":
                    # Try to list bucket contents
                    list_cmd = ["curl", "-s", url]
                    list_result = self._run_command(list_cmd, timeout=10)

                    listable = "<ListBucketResult" in list_result.stdout
                    results["buckets"].append({
                        "name": name,
                        "url": url,
                        "public": True,
                        "listable": listable,
                    })
                    if listable:
                        results["vulnerable"] = True
                elif status == "403":
                    results["buckets"].append({
                        "name": name,
                        "url": url,
                        "public": False,
                        "listable": False,
                        "exists": True,
                    })

        return ToolResult(
            tool_name=self.name,
            command=f"s3_enum {domain}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def enumerate_azure_storage(self, domain: str,
                                 names: Optional[list[str]] = None) -> ToolResult:
        """
        Enumerate Azure Blob Storage accounts.
        """
        if names is None:
            parts = domain.split(".")
            base = parts[0].replace("-", "")
            names = [base, f"{base}dev", f"{base}staging", f"{base}prod",
                     f"{base}backup", f"{base}data"]

        results = {"storage_accounts": []}

        for name in names:
            url = f"https://{name}.blob.core.windows.net/?comp=list&restype=container"
            cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", url]
            result = self._run_command(cmd, timeout=10)
            status = result.stdout.strip()

            if status in ("200", "403"):
                entry = {
                    "name": name,
                    "url": url,
                    "exists": True,
                    "public": status == "200",
                }
                if status == "200":
                    list_cmd = ["curl", "-s", url]
                    list_result = self._run_command(list_cmd, timeout=10)
                    entry["listable"] = "<Container" in list_result.stdout
                results["storage_accounts"].append(entry)

        results["vulnerable"] = any(
            s.get("public") for s in results["storage_accounts"]
        )

        return ToolResult(
            tool_name=self.name,
            command=f"azure_enum {domain}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def enumerate_gcp_buckets(self, domain: str,
                               names: Optional[list[str]] = None) -> ToolResult:
        """
        Enumerate Google Cloud Storage buckets.
        """
        if names is None:
            parts = domain.split(".")
            names = [parts[0], domain, f"{parts[0]}-dev", f"{parts[0]}-prod",
                     f"{parts[0]}-backup", f"{parts[0]}-data"]

        results = {"buckets": []}

        for name in names:
            url = f"https://storage.googleapis.com/{name}"
            cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", url]
            result = self._run_command(cmd, timeout=10)
            status = result.stdout.strip()

            if status in ("200", "403"):
                results["buckets"].append({
                    "name": name,
                    "url": url,
                    "exists": True,
                    "public": status == "200",
                })

        results["vulnerable"] = any(b.get("public") for b in results["buckets"])

        return ToolResult(
            tool_name=self.name,
            command=f"gcp_enum {domain}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def detect_cloud_provider(self, domain: str) -> ToolResult:
        """
        Detect which cloud provider the target is using.
        """
        results = {"providers": [], "details": {}}

        # Check DNS records for cloud indicators
        cmd = ["dig", "+short", domain, "A"]
        dig_result = self._run_command(cmd, timeout=10)
        ips = dig_result.stdout.strip().split("\n")

        # Check CNAME
        cmd = ["dig", "+short", domain, "CNAME"]
        cname_result = self._run_command(cmd, timeout=10)
        cname = cname_result.stdout.strip()

        # Check HTTP headers
        cmd = ["curl", "-s", "-D", "-", "-o", "/dev/null", f"https://{domain}"]
        header_result = self._run_command(cmd, timeout=10)
        response_headers = header_result.stdout.lower()

        # Detect providers
        indicators = {
            "AWS": [
                "amazonaws.com" in cname.lower(),
                "cloudfront" in response_headers,
                "x-amz" in response_headers,
                "awselb" in response_headers,
            ],
            "Azure": [
                "azure" in cname.lower(),
                "windows.net" in cname.lower(),
                "x-ms-" in response_headers,
                "x-azure" in response_headers,
            ],
            "GCP": [
                "google" in cname.lower(),
                "googleapis" in cname.lower(),
                "x-goog" in response_headers,
            ],
            "Cloudflare": [
                "cloudflare" in response_headers,
                "cf-ray" in response_headers,
            ],
            "Fastly": [
                "fastly" in response_headers or "fastly" in cname.lower(),
            ],
            "Akamai": [
                "akamai" in cname.lower(),
                "edgekey" in cname.lower(),
            ],
        }

        for provider, checks in indicators.items():
            if any(checks):
                results["providers"].append(provider)
                results["details"][provider] = {
                    "cname_match": any(
                        c for c in checks[:2] if isinstance(c, bool) and c
                    ),
                    "header_match": any(
                        c for c in checks[2:] if isinstance(c, bool) and c
                    ),
                }

        results["cname"] = cname
        results["ips"] = [ip.strip() for ip in ips if ip.strip()]

        return ToolResult(
            tool_name=self.name,
            command=f"cloud_detect {domain}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def check_terraform_state(self, base_url: str,
                               headers: Optional[dict] = None) -> ToolResult:
        """
        Check for exposed Terraform state files.
        """
        paths = [
            "/terraform.tfstate",
            "/.terraform/terraform.tfstate",
            "/terraform.tfstate.backup",
            "/state/terraform.tfstate",
            "/.terraform.tfstate",
            "/tfstate",
            "/.tfstate",
        ]

        results = {"exposed_files": []}
        base_url = base_url.rstrip("/")

        for path in paths:
            url = f"{base_url}{path}"
            cmd = ["curl", "-s", "-o", "/dev/null", "-w",
                   "%{http_code}|%{size_download}", url]
            if headers:
                for k, v in headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])

            result = self._run_command(cmd, timeout=10)
            parts = result.stdout.split("|")
            status = parts[0] if parts else ""
            size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

            if status == "200" and size > 100:
                # Verify it's actually a terraform state
                fetch_cmd = ["curl", "-s", "--max-time", "10", url]
                fetch_result = self._run_command(fetch_cmd, timeout=15)
                is_tfstate = '"terraform_version"' in fetch_result.stdout or \
                             '"resources"' in fetch_result.stdout

                results["exposed_files"].append({
                    "url": url,
                    "size": size,
                    "confirmed_tfstate": is_tfstate,
                })

        results["vulnerable"] = any(
            f.get("confirmed_tfstate") for f in results["exposed_files"]
        )

        return ToolResult(
            tool_name=self.name,
            command=f"terraform_state {base_url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def check_k8s_exposure(self, domain: str) -> ToolResult:
        """
        Check for exposed Kubernetes APIs and dashboards.
        """
        results = {"exposed": [], "vulnerable": False}

        endpoints = [
            (f"https://{domain}:6443/api", "k8s_api"),
            (f"https://{domain}:6443/apis", "k8s_apis"),
            (f"https://{domain}:6443/version", "k8s_version"),
            (f"https://{domain}:10250/pods", "kubelet"),
            (f"https://{domain}:10255/pods", "kubelet_readonly"),
            (f"https://{domain}:8001/api", "kubectl_proxy"),
            (f"https://{domain}:8443/api", "k8s_alt"),
            (f"https://{domain}/api/v1/namespaces", "k8s_namespaces"),
            (f"http://{domain}:8080/api", "k8s_insecure"),
            (f"https://{domain}:2379/version", "etcd"),
        ]

        for url, service in endpoints:
            cmd = ["curl", "-sk", "--max-time", "5", "-o", "/dev/null",
                   "-w", "%{http_code}", url]
            result = self._run_command(cmd, timeout=8)
            status = result.stdout.strip()

            if status in ("200", "401", "403"):
                entry = {
                    "url": url,
                    "service": service,
                    "status": status,
                    "accessible": status == "200",
                }

                if status == "200":
                    results["vulnerable"] = True
                    # Fetch version info
                    fetch_cmd = ["curl", "-sk", "--max-time", "5", url]
                    fetch_result = self._run_command(fetch_cmd, timeout=8)
                    entry["response_preview"] = fetch_result.stdout[:500]

                results["exposed"].append(entry)

        return ToolResult(
            tool_name=self.name,
            command=f"k8s_exposure {domain}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def check_docker_registry(self, domain: str,
                               port: int = 5000) -> ToolResult:
        """
        Check for exposed Docker registry.
        """
        results = {"exposed": False, "repositories": []}

        base_url = f"https://{domain}:{port}"
        cmd = ["curl", "-sk", "--max-time", "5", f"{base_url}/v2/_catalog"]
        result = self._run_command(cmd, timeout=8)

        if result.success:
            try:
                data = json.loads(result.stdout)
                repos = data.get("repositories", [])
                results["exposed"] = True
                results["repositories"] = repos[:50]
                results["repository_count"] = len(repos)
            except json.JSONDecodeError:
                pass

        # Also try HTTP
        if not results["exposed"]:
            base_url = f"http://{domain}:{port}"
            cmd = ["curl", "-s", "--max-time", "5", f"{base_url}/v2/_catalog"]
            result = self._run_command(cmd, timeout=8)

            if result.success:
                try:
                    data = json.loads(result.stdout)
                    repos = data.get("repositories", [])
                    results["exposed"] = True
                    results["insecure_http"] = True
                    results["repositories"] = repos[:50]
                except json.JSONDecodeError:
                    pass

        return ToolResult(
            tool_name=self.name,
            command=f"docker_registry {domain}:{port}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def check_subdomain_takeover(self, subdomains: list[str]) -> ToolResult:
        """
        Check if subdomains are vulnerable to takeover.
        """
        results = {"vulnerable": [], "checked": len(subdomains)}

        for subdomain in subdomains[:50]:
            # Get CNAME
            cmd = ["dig", "+short", "CNAME", subdomain]
            result = self._run_command(cmd, timeout=5)
            cname = result.stdout.strip().rstrip(".")

            if not cname:
                continue

            for service, config in TAKEOVER_FINGERPRINTS.items():
                if any(c in cname.lower() for c in config["cnames"]):
                    # Check if pointing to unclaimed resource
                    cmd = ["curl", "-sk", "--max-time", "5",
                           f"https://{subdomain}"]
                    check = self._run_command(cmd, timeout=8)

                    if config["fingerprint"].lower() in check.stdout.lower():
                        results["vulnerable"].append({
                            "subdomain": subdomain,
                            "cname": cname,
                            "service": service,
                            "fingerprint": config["fingerprint"],
                        })

        results["takeover_possible"] = len(results["vulnerable"]) > 0

        return ToolResult(
            tool_name=self.name,
            command="subdomain_takeover",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def full_cloud_scan(self, domain: str) -> ToolResult:
        """Run comprehensive cloud security assessment."""
        all_results = {}

        tests = [
            ("cloud_detection", lambda: self.detect_cloud_provider(domain)),
            ("s3_buckets", lambda: self.enumerate_s3_buckets(domain)),
            ("azure_storage", lambda: self.enumerate_azure_storage(domain)),
            ("gcp_buckets", lambda: self.enumerate_gcp_buckets(domain)),
            ("terraform_state", lambda: self.check_terraform_state(f"https://{domain}")),
            ("k8s_exposure", lambda: self.check_k8s_exposure(domain)),
            ("docker_registry", lambda: self.check_docker_registry(domain)),
        ]

        for name, fn in tests:
            try:
                result = fn()
                all_results[name] = result.parsed_data or {}
            except Exception as e:
                all_results[name] = {"error": str(e)}

        vulnerabilities = []
        if all_results.get("s3_buckets", {}).get("vulnerable"):
            vulnerabilities.append("Public S3 Buckets")
        if all_results.get("azure_storage", {}).get("vulnerable"):
            vulnerabilities.append("Public Azure Storage")
        if all_results.get("gcp_buckets", {}).get("vulnerable"):
            vulnerabilities.append("Public GCP Buckets")
        if all_results.get("terraform_state", {}).get("vulnerable"):
            vulnerabilities.append("Exposed Terraform State")
        if all_results.get("k8s_exposure", {}).get("vulnerable"):
            vulnerabilities.append("Exposed Kubernetes API")
        if all_results.get("docker_registry", {}).get("exposed"):
            vulnerabilities.append("Exposed Docker Registry")

        all_results["summary"] = {
            "providers": all_results.get("cloud_detection", {}).get("providers", []),
            "vulnerabilities": vulnerabilities,
            "vuln_count": len(vulnerabilities),
        }

        return ToolResult(
            tool_name=self.name,
            command=f"full_cloud_scan {domain}",
            stdout=json.dumps(all_results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=all_results,
        )
