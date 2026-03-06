"""
OWASP ZAP API Integration - Remote ZAP proxy scanner.

Supports:
  - Spider (crawling)
  - Active Scan (injection testing)
  - Passive Scan (header/cookie analysis)
  - Ajax Spider (SPA/JavaScript apps)
  - Alert retrieval and filtering
  - Authentication handling

ZAP can run on:
  - Local: http://localhost:8080 (docker run -p 8080:8080 zaproxy/zap-stable)
  - Kali VM: via SSH port forward or direct access
  - Docker: zaproxy/zap-stable with API enabled
"""
import json
import logging
import time
from typing import Optional
from urllib.parse import urljoin

import requests

logger = logging.getLogger(__name__)


class ZAPScanner:
    """OWASP ZAP REST API client for automated scanning."""

    def __init__(
        self,
        base_url: str = "http://localhost:8080",
        api_key: str = "",
        timeout: int = 30,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._session = requests.Session()

    def _api(self, endpoint: str, params: dict = None) -> dict:
        """Make a ZAP API call."""
        url = f"{self.base_url}/{endpoint}"
        params = params or {}
        if self.api_key:
            params["apikey"] = self.api_key
        
        try:
            resp = self._session.get(url, params=params, timeout=self.timeout)
            resp.raise_for_status()
            return resp.json()
        except requests.ConnectionError:
            return {"error": f"Cannot connect to ZAP at {self.base_url}. "
                   f"Start ZAP with: docker run -p 8080:8080 -p 8090:8090 zaproxy/zap-stable "
                   f"zap.sh -daemon -port 8080 -host 0.0.0.0 -config api.key={self.api_key or 'changeme'} "
                   f"-config api.addrs.addr.name=.* -config api.addrs.addr.regex=true"}
        except Exception as e:
            return {"error": str(e)}

    def is_available(self) -> bool:
        """Check if ZAP is running and accessible."""
        try:
            result = self._api("JSON/core/view/version/")
            return "version" in result
        except Exception:
            return False

    def get_version(self) -> str:
        """Get ZAP version."""
        result = self._api("JSON/core/view/version/")
        return result.get("version", "unknown")

    # ═══ SPIDER ═══

    def spider_scan(self, target: str, max_depth: int = 5, max_children: int = 10, timeout: int = 600) -> dict:
        """Start a spider (crawl) scan."""
        result = self._api("JSON/spider/action/scan/", {
            "url": target,
            "maxChildren": str(max_children),
            "recurse": "true",
            "subtreeOnly": "false",
        })
        
        if "error" in result:
            return result
        
        scan_id = result.get("scan", "0")
        logger.info(f"[ZAP] Spider started: {target} (id={scan_id})")
        
        # Wait for completion with timeout
        start = time.time()
        while time.time() - start < timeout:
            status = self._api("JSON/spider/view/status/", {"scanId": scan_id})
            progress = int(status.get("status", "100"))
            if progress >= 100:
                break
            time.sleep(2)
        else:
            logger.warning(f"[ZAP] Spider timed out after {timeout}s")
        
        # Get results
        urls_result = self._api("JSON/spider/view/results/", {"scanId": scan_id})
        urls = urls_result.get("results", [])
        
        return {
            "scan_id": scan_id,
            "urls_found": len(urls),
            "urls": urls[:200],  # Limit
        }

    def ajax_spider(self, target: str, max_duration: int = 120) -> dict:
        """Start Ajax Spider for JavaScript-heavy sites."""
        result = self._api("JSON/ajaxSpider/action/scan/", {
            "url": target,
            "inScope": "false",
        })
        
        if "error" in result:
            return result
        
        # Wait with timeout
        start = time.time()
        while time.time() - start < max_duration:
            status = self._api("JSON/ajaxSpider/view/status/")
            if status.get("status") == "stopped":
                break
            time.sleep(5)
        else:
            self._api("JSON/ajaxSpider/action/stop/")
        
        # Get results
        results = self._api("JSON/ajaxSpider/view/results/", {"start": "0", "count": "500"})
        
        return {
            "status": "completed",
            "results_count": len(results.get("results", [])),
        }

    # ═══ ACTIVE SCAN ═══

    def active_scan(self, target: str, policy: str = "", scan_policy_strength: str = "MEDIUM", timeout: int = 1800) -> dict:
        """Start an active vulnerability scan."""
        params = {"url": target, "recurse": "true"}
        if policy:
            params["scanPolicyName"] = policy
        
        result = self._api("JSON/ascan/action/scan/", params)
        
        if "error" in result:
            return result
        
        scan_id = result.get("scan", "0")
        logger.info(f"[ZAP] Active scan started: {target} (id={scan_id})")
        
        # Wait for completion with timeout
        start = time.time()
        while time.time() - start < timeout:
            status = self._api("JSON/ascan/view/status/", {"scanId": scan_id})
            progress = int(status.get("status", "100"))
            if progress >= 100:
                break
            logger.info(f"[ZAP] Active scan progress: {progress}%")
            time.sleep(10)
        else:
            logger.warning(f"[ZAP] Active scan timed out after {timeout}s")
        
        return {
            "scan_id": scan_id,
            "status": "completed",
        }

    # ═══ ALERTS ═══

    def get_alerts(self, base_url: str = "", risk_threshold: str = "") -> list[dict]:
        """Get all alerts (findings) from ZAP."""
        params = {"start": "0", "count": "500"}
        if base_url:
            params["baseurl"] = base_url
        if risk_threshold:
            params["riskId"] = risk_threshold
        
        result = self._api("JSON/alert/view/alerts/", params)
        return result.get("alerts", [])

    def get_alerts_summary(self, target: str = "") -> dict:
        """Get a summary of alerts by risk level."""
        alerts = self.get_alerts(base_url=target)
        
        summary = {
            "total": len(alerts),
            "high": [],
            "medium": [],
            "low": [],
            "informational": [],
        }
        
        for alert in alerts:
            risk = alert.get("risk", "Informational").lower()
            entry = {
                "name": alert.get("name", ""),
                "url": alert.get("url", ""),
                "param": alert.get("param", ""),
                "evidence": alert.get("evidence", "")[:200],
                "cweid": alert.get("cweid", ""),
                "wascid": alert.get("wascid", ""),
                "description": alert.get("description", "")[:200],
                "solution": alert.get("solution", "")[:200],
            }
            
            if risk == "high":
                summary["high"].append(entry)
            elif risk == "medium":
                summary["medium"].append(entry)
            elif risk == "low":
                summary["low"].append(entry)
            else:
                summary["informational"].append(entry)
        
        return summary

    # ═══ AUTHENTICATION ═══

    def set_form_auth(
        self,
        context_name: str,
        login_url: str,
        login_body: str,
        username_field: str = "username",
        password_field: str = "password",
        logged_in_indicator: str = "",
        logged_out_indicator: str = "",
    ) -> dict:
        """Configure form-based authentication for a context."""
        # Create context
        ctx = self._api("JSON/context/action/newContext/", {"contextName": context_name})
        context_id = ctx.get("contextId", "1")
        
        # Set auth method
        auth_params = (
            f"loginUrl={login_url}&"
            f"loginRequestData={login_body}&"
        )
        self._api("JSON/authentication/action/setAuthenticationMethod/", {
            "contextId": context_id,
            "authMethodName": "formBasedAuthentication",
            "authMethodConfigParams": auth_params,
        })
        
        # Set indicators
        if logged_in_indicator:
            self._api("JSON/authentication/action/setLoggedInIndicator/", {
                "contextId": context_id,
                "loggedInIndicatorRegex": logged_in_indicator,
            })
        if logged_out_indicator:
            self._api("JSON/authentication/action/setLoggedOutIndicator/", {
                "contextId": context_id,
                "loggedOutIndicatorRegex": logged_out_indicator,
            })
        
        return {"context_id": context_id, "status": "configured"}

    # ═══ FULL SCAN ═══

    def full_scan(self, target: str, include_ajax: bool = False) -> dict:
        """Run a complete scan: spider → active scan → get alerts."""
        results = {"target": target}
        
        # Spider
        spider = self.spider_scan(target)
        results["spider"] = spider
        
        # Ajax spider if requested
        if include_ajax:
            ajax = self.ajax_spider(target)
            results["ajax_spider"] = ajax
        
        # Active scan
        active = self.active_scan(target)
        results["active_scan"] = active
        
        # Get alerts
        alerts = self.get_alerts_summary(target)
        results["alerts"] = alerts
        
        return results

    def format_for_agent(self, alerts_summary: dict) -> str:
        """Format ZAP results for agentic engine consumption."""
        lines = [f"=== ZAP SCAN RESULTS ({alerts_summary['total']} alerts) ==="]
        
        for risk in ["high", "medium", "low", "informational"]:
            items = alerts_summary.get(risk, [])
            if items:
                lines.append(f"\n[{risk.upper()}] ({len(items)} findings):")
                for item in items[:10]:
                    lines.append(f"  - {item['name']}")
                    lines.append(f"    URL: {item['url']}")
                    if item['param']:
                        lines.append(f"    Param: {item['param']}")
                    if item['evidence']:
                        lines.append(f"    Evidence: {item['evidence'][:100]}")
        
        return "\n".join(lines)
