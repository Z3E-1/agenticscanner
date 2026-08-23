"""
Burp Suite Professional REST API Integration.

Requires Burp Suite Professional with REST API enabled.
Settings → REST API → Enable, set port (default 1337).

Supports:
  - Site map/crawl
  - Active scanning
  - Issue retrieval
  - Configuration export
"""
import json
import logging
import time
from typing import Optional

import requests

logger = logging.getLogger(__name__)


class BurpScanner:
    """Burp Suite Professional REST API client."""

    def __init__(
        self,
        base_url: str = "http://192.168.1.77:1337",
        api_key: str = "",
        timeout: int = 30,
    ):
        # Burp Pro REST API: key goes in URL path → http://host:port/{api_key}/v0.1
        base = base_url.rstrip("/")
        if api_key:
            self.base_url = f"{base}/{api_key}/v0.1"
        else:
            self.base_url = f"{base}/v0.1"
        self.api_key = api_key
        self.timeout = timeout
        self._session = requests.Session()

    def _get(self, endpoint: str) -> dict:
        """GET request to Burp API."""
        try:
            resp = self._session.get(
                f"{self.base_url}/{endpoint}",
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                return resp.json() if resp.content else {}
            return {"error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
        except requests.ConnectionError:
            return {"error": f"Cannot connect to Burp at {self.base_url}. "
                   f"Enable REST API in Burp: Settings → REST API → Enable (port 1337)"}
        except Exception as e:
            return {"error": str(e)}

    def _post(self, endpoint: str, data: dict = None) -> dict:
        """POST request to Burp API."""
        try:
            resp = self._session.post(
                f"{self.base_url}/{endpoint}",
                json=data or {},
                timeout=self.timeout,
            )
            if resp.status_code in (200, 201):
                body = resp.json() if resp.content else {}
                if not isinstance(body, dict):
                    body = {"result": body}
                # Burp's REST API returns the new scan's id in the Location header (the body is
                # empty on 201) — surface it as task_id, otherwise get_issues_summary("0") fetches
                # the wrong/empty scan and no issues ever come back.
                loc = resp.headers.get("Location", "")
                if loc and "task_id" not in body:
                    body["task_id"] = loc.rstrip("/").split("/")[-1]
                return body or {"status": "ok"}
            return {"error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
        except requests.ConnectionError:
            return {"error": f"Cannot connect to Burp at {self.base_url}"}
        except Exception as e:
            return {"error": str(e)}

    def is_available(self) -> bool:
        """Check if Burp API is accessible."""
        try:
            result = self._get("scan")
            return "error" not in result or "Cannot connect" not in result.get("error", "")
        except Exception:
            return False

    # ═══ SCANNING ═══

    def start_scan(
        self,
        target_url: str,
        scan_config: str = "Crawl and audit - balanced",
        credentials: dict = None,
    ) -> dict:
        """Start a Burp scan against a target."""
        scan_data = {
            "urls": [target_url],
            "scan_configurations": [{"name": scan_config, "type": "NamedConfiguration"}],
        }
        
        if credentials:
            scan_data["application_logins"] = [credentials]
        
        result = self._post("scan", scan_data)
        
        if "error" in result:
            return result
        
        # Get scan task ID from Location header or response
        task_id = result.get("task_id", "0")
        logger.info(f"[Burp] Scan started: {target_url} (task={task_id})")
        
        return {"task_id": task_id, "status": "started"}

    def get_scan_status(self, task_id: str) -> dict:
        """Get scan progress."""
        return self._get(f"scan/{task_id}")

    def wait_for_scan(self, task_id: str, timeout: int = 3600) -> dict:
        """Wait for a scan to complete."""
        start = time.time()
        
        while time.time() - start < timeout:
            status = self.get_scan_status(task_id)
            if "error" in status:
                return status
            
            scan_status = status.get("scan_status", "")
            
            if scan_status in ("succeeded", "failed", "paused"):
                return status
            
            logger.info(f"[Burp] Scan {task_id}: {scan_status}")
            time.sleep(15)
        
        return {"error": f"Scan timed out after {timeout}s"}

    # ═══ ISSUES ═══

    def get_issues(self, task_id: str = "") -> list[dict]:
        """Get scan issues/findings."""
        if task_id:
            result = self.get_scan_status(task_id)
            return result.get("issue_events", [])
        
        # Get from all scans
        result = self._get("scan")
        issues = []
        for scan in result if isinstance(result, list) else []:
            issues.extend(scan.get("issue_events", []))
        return issues

    def get_issues_summary(self, task_id: str) -> dict:
        """Get issues grouped by severity."""
        issues = self.get_issues(task_id)
        
        summary = {
            "total": len(issues),
            "high": [],
            "medium": [],
            "low": [],
            "info": [],
        }
        
        for event in issues:
            issue = event.get("issue", {})
            severity = issue.get("severity", "info").lower()
            
            entry = {
                "name": issue.get("name", ""),
                "type_index": issue.get("type_index", ""),
                "path": issue.get("path", ""),
                "origin": issue.get("origin", ""),
                "confidence": issue.get("confidence", ""),
                "description": issue.get("description", "")[:200],
                "remediation": issue.get("remediation", "")[:200],
            }
            
            if severity in summary:
                summary[severity].append(entry)
            else:
                summary["info"].append(entry)
        
        return summary

    # ═══ SITEMAP ═══

    def get_sitemap(self, target: str = "") -> list[str]:
        """Get discovered sitemap URLs."""
        result = self._get("sitemap")
        if isinstance(result, list):
            if target:
                return [u for u in result if target in u]
            return result
        return []

    # ═══ FORMAT FOR AGENT ═══

    def format_for_agent(self, issues_summary: dict) -> str:
        """Format Burp results for agentic engine consumption."""
        lines = [f"=== BURP SUITE RESULTS ({issues_summary['total']} issues) ==="]
        
        for sev in ["high", "medium", "low", "info"]:
            items = issues_summary.get(sev, [])
            if items:
                lines.append(f"\n[{sev.upper()}] ({len(items)} issues):")
                for item in items[:10]:
                    lines.append(f"  - {item['name']}")
                    if item.get('path'):
                        lines.append(f"    Path: {item['path']}")
                    if item.get('confidence'):
                        lines.append(f"    Confidence: {item['confidence']}")
        
        return "\n".join(lines)
