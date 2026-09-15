"""
CI/CD Integration — SARIF output, GitHub Actions & GitLab CI pipeline generation,
Jira/webhook notifications.
"""
import json
import logging
import os
import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)


# ──────────────── SARIF Output ────────────────

@dataclass
class SARIFLocation:
    uri: str
    start_line: int = 0
    end_line: int = 0
    snippet: str = ""


@dataclass
class SARIFRule:
    rule_id: str
    name: str
    short_description: str
    full_description: str = ""
    severity: str = "warning"       # "error", "warning", "note"
    help_uri: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class SARIFResult:
    rule_id: str
    message: str
    level: str = "warning"          # "error", "warning", "note", "none"
    location: Optional[SARIFLocation] = None
    fingerprint: str = ""
    properties: dict = field(default_factory=dict)


class SARIFReport:
    """Generate SARIF v2.1.0 report from scan findings."""

    SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
    VERSION = "2.1.0"
    TOOL_NAME = "AgenticScanner"
    TOOL_VERSION = "7.2"

    def __init__(self):
        self.rules: list[SARIFRule] = []
        self.results: list[SARIFResult] = []
        self._rule_index: dict[str, int] = {}

    def add_rule(self, rule: SARIFRule):
        if rule.rule_id not in self._rule_index:
            self._rule_index[rule.rule_id] = len(self.rules)
            self.rules.append(rule)

    def add_finding(self, finding: dict):
        """Add a scan finding as a SARIF result."""
        rule_id = self._make_rule_id(finding)

        # Auto-register rule
        if rule_id not in self._rule_index:
            self.add_rule(SARIFRule(
                rule_id=rule_id,
                name=finding.get("type", "unknown"),
                short_description=finding.get("title", ""),
                severity=self._map_severity(finding.get("severity", "medium")),
                tags=finding.get("tags", []),
            ))

        location = None
        if finding.get("url"):
            location = SARIFLocation(
                uri=finding["url"],
                snippet=finding.get("evidence", ""),
            )

        fingerprint = hashlib.sha256(
            f"{rule_id}:{finding.get('url', '')}:{finding.get('parameter', '')}".encode()
        ).hexdigest()[:32]

        result = SARIFResult(
            rule_id=rule_id,
            message=finding.get("description", finding.get("title", "")),
            level=self._map_severity(finding.get("severity", "medium")),
            location=location,
            fingerprint=fingerprint,
            properties={
                "confidence": finding.get("confidence", 0),
                "cvss": finding.get("cvss", 0),
                "cwe": finding.get("cwe", ""),
                "remediation": finding.get("remediation", ""),
            },
        )
        self.results.append(result)

    def to_sarif(self) -> dict:
        """Generate complete SARIF JSON."""
        rules_json = []
        for r in self.rules:
            rule = {
                "id": r.rule_id,
                "name": r.name,
                "shortDescription": {"text": r.short_description},
                "defaultConfiguration": {"level": r.severity},
            }
            if r.full_description:
                rule["fullDescription"] = {"text": r.full_description}
            if r.help_uri:
                rule["helpUri"] = r.help_uri
            if r.tags:
                rule["properties"] = {"tags": r.tags}
            rules_json.append(rule)

        results_json = []
        for res in self.results:
            result = {
                "ruleId": res.rule_id,
                "ruleIndex": self._rule_index.get(res.rule_id, 0),
                "level": res.level,
                "message": {"text": res.message},
            }
            if res.fingerprint:
                result["fingerprints"] = {"agenticscanner/v1": res.fingerprint}
            if res.location:
                loc: dict[str, Any] = {
                    "physicalLocation": {
                        "artifactLocation": {"uri": res.location.uri},
                    }
                }
                if res.location.start_line:
                    loc["physicalLocation"]["region"] = {
                        "startLine": res.location.start_line,
                        "endLine": res.location.end_line or res.location.start_line,
                    }
                if res.location.snippet:
                    loc["physicalLocation"]["region"] = loc["physicalLocation"].get("region", {})
                    loc["physicalLocation"]["region"]["snippet"] = {"text": res.location.snippet}
                result["locations"] = [loc]
            if res.properties:
                result["properties"] = res.properties
            results_json.append(result)

        return {
            "$schema": self.SCHEMA,
            "version": self.VERSION,
            "runs": [{
                "tool": {
                    "driver": {
                        "name": self.TOOL_NAME,
                        "version": self.TOOL_VERSION,
                        "informationUri": "https://github.com/agenticscanner",
                        "rules": rules_json,
                    }
                },
                "results": results_json,
            }],
        }

    def save(self, path: str):
        """Save SARIF to file."""
        with open(path, "w") as f:
            json.dump(self.to_sarif(), f, indent=2)
        logger.info(f"[SARIF] Saved {len(self.results)} results to {path}")

    def _make_rule_id(self, finding: dict) -> str:
        vuln_type = finding.get("type", "unknown").upper().replace(" ", "_")
        return f"ASCAN-{vuln_type}"

    def _map_severity(self, severity: str) -> str:
        mapping = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
        return mapping.get(severity.lower(), "warning")


# ──────────────── Pipeline Generators ────────────────

class PipelineGenerator:
    """Generate CI/CD pipeline configs for security scanning."""

    @staticmethod
    def github_actions(
        target: str = "",
        scan_depth: str = "standard",
        schedule: str = "0 2 * * 1",           # Weekly Monday 2am
        fail_on_severity: str = "high",
        sarif_upload: bool = True,
    ) -> str:
        """Generate GitHub Actions workflow YAML."""
        fail_condition = ""
        if fail_on_severity:
            fail_condition = f"""
      - name: Check severity threshold
        run: |
          python -c "
          import json, sys
          sarif = json.load(open('results/scan.sarif'))
          errors = [r for r in sarif['runs'][0]['results'] if r['level'] == 'error']
          if errors:
              print(f'FAIL: {{len(errors)}} high/critical findings')
              sys.exit(1)
          print('PASS: No high/critical findings')
          "
"""

        sarif_step = ""
        if sarif_upload:
            sarif_step = """
      - name: Upload SARIF to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results/scan.sarif
"""

        return f"""name: AgenticScanner Security Scan

on:
  schedule:
    - cron: '{schedule}'
  workflow_dispatch:
    inputs:
      target:
        description: 'Target URL to scan'
        required: true
        default: '{target}'
      depth:
        description: 'Scan depth'
        required: false
        default: '{scan_depth}'
        type: choice
        options:
          - light
          - standard
          - deep
          - stealth

permissions:
  security-events: write
  contents: read

jobs:
  security-scan:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'

      - name: Install AgenticScanner
        run: |
          pip install -r requirements.txt

      - name: Run security scan
        env:
          SCAN_TARGET: ${{{{ github.event.inputs.target || '{target}' }}}}
          SCAN_DEPTH: ${{{{ github.event.inputs.depth || '{scan_depth}' }}}}
          GEMINI_API_KEY: ${{{{ secrets.GEMINI_API_KEY }}}}
        run: |
          mkdir -p results
          python -m agenticscanner scan \\
            --target "$SCAN_TARGET" \\
            --depth "$SCAN_DEPTH" \\
            --output-sarif results/scan.sarif \\
            --output-json results/scan.json
{fail_condition}{sarif_step}
      - name: Upload artifacts
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: scan-results
          path: results/
          retention-days: 30
"""

    @staticmethod
    def gitlab_ci(
        target: str = "",
        scan_depth: str = "standard",
        fail_on_severity: str = "high",
    ) -> str:
        """Generate GitLab CI config YAML."""
        return f"""stages:
  - scan
  - report

variables:
  SCAN_TARGET: "{target}"
  SCAN_DEPTH: "{scan_depth}"

security-scan:
  stage: scan
  image: python:3.12-slim
  before_script:
    - pip install -r requirements.txt
  script:
    - mkdir -p results
    - python -m agenticscanner scan
        --target "$SCAN_TARGET"
        --depth "$SCAN_DEPTH"
        --output-sarif results/scan.sarif
        --output-json results/scan.json
  artifacts:
    paths:
      - results/
    reports:
      sast: results/scan.sarif
    expire_in: 30 days
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
    - if: $CI_PIPELINE_SOURCE == "web"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

severity-gate:
  stage: report
  image: python:3.12-slim
  needs: ["security-scan"]
  script:
    - |
      python -c "
      import json, sys
      sarif = json.load(open('results/scan.sarif'))
      results = sarif['runs'][0]['results']
      errors = [r for r in results if r['level'] == 'error']
      warnings = [r for r in results if r['level'] == 'warning']
      print(f'Critical/High: {{len(errors)}}')
      print(f'Medium: {{len(warnings)}}')
      if errors and '{fail_on_severity}' in ('high', 'critical'):
          sys.exit(1)
      "
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
"""


# ──────────────── Notification / Webhooks ────────────────

class CICDNotifier:
    """Send scan results to external systems."""

    def __init__(self):
        self._webhook_urls: list[str] = []
        self._jira_config: Optional[dict] = None
        self._slack_webhook: Optional[str] = None

    def configure_webhook(self, url: str):
        self._webhook_urls.append(url)

    def configure_jira(self, base_url: str, project_key: str,
                       email: str, api_token: str):
        self._jira_config = {
            "base_url": base_url.rstrip("/"),
            "project_key": project_key,
            "email": email,
            "api_token": api_token,
        }

    def configure_slack(self, webhook_url: str):
        self._slack_webhook = webhook_url

    def notify_findings(self, findings: list[dict], scan_meta: Optional[dict] = None) -> dict:
        """Send findings to all configured notification channels."""
        results = {}

        if self._webhook_urls:
            results["webhooks"] = self._send_webhooks(findings, scan_meta)

        if self._jira_config:
            results["jira"] = self._create_jira_issues(findings)

        if self._slack_webhook:
            results["slack"] = self._send_slack(findings, scan_meta)

        return results

    def _send_webhooks(self, findings: list[dict], meta: Optional[dict] = None) -> list[dict]:
        results = []
        payload = {
            "scanner": "AgenticScanner",
            "timestamp": datetime.utcnow().isoformat(),
            "total_findings": len(findings),
            "severity_counts": self._count_severities(findings),
            "findings": findings[:50],  # Cap at 50
            "meta": meta or {},
        }
        for url in self._webhook_urls:
            try:
                with httpx.Client(timeout=10) as client:
                    resp = client.post(url, json=payload)
                    results.append({"url": url, "status": resp.status_code})
            except Exception as e:
                results.append({"url": url, "error": str(e)})
        return results

    def _create_jira_issues(self, findings: list[dict]) -> list[dict]:
        """Create Jira issues for high/critical findings."""
        if not self._jira_config:
            return []

        results = []
        cfg = self._jira_config
        critical_findings = [f for f in findings if f.get("severity", "").lower() in ("critical", "high")]

        for finding in critical_findings[:20]:  # Max 20 issues
            issue = {
                "fields": {
                    "project": {"key": cfg["project_key"]},
                    "summary": f"[Security] {finding.get('title', 'Vulnerability')}",
                    "description": self._jira_description(finding),
                    "issuetype": {"name": "Bug"},
                    "priority": {"name": "Critical" if finding.get("severity") == "critical" else "High"},
                    "labels": ["security", "agenticscanner"],
                }
            }

            try:
                with httpx.Client(timeout=15) as client:
                    resp = client.post(
                        f"{cfg['base_url']}/rest/api/3/issue",
                        json=issue,
                        auth=(cfg["email"], cfg["api_token"]),
                        headers={"Content-Type": "application/json"},
                    )
                    resp.raise_for_status()
                    data = resp.json()
                    results.append({"key": data.get("key"), "finding": finding.get("title")})
            except Exception as e:
                results.append({"error": str(e), "finding": finding.get("title")})

        return results

    def _send_slack(self, findings: list[dict], meta: Optional[dict] = None) -> dict:
        """Send Slack notification."""
        counts = self._count_severities(findings)
        target = (meta or {}).get("target", "unknown")

        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": "AgenticScanner Results"},
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Target:* {target}\n"
                        f"*Total:* {len(findings)} findings\n"
                        f":red_circle: Critical: {counts.get('critical', 0)} | "
                        f":large_orange_circle: High: {counts.get('high', 0)} | "
                        f":large_yellow_circle: Medium: {counts.get('medium', 0)} | "
                        f":white_circle: Low: {counts.get('low', 0)}"
                    ),
                },
            },
        ]

        # Top 5 critical/high findings
        critical = [f for f in findings if f.get("severity", "").lower() in ("critical", "high")][:5]
        if critical:
            items = "\n".join(f"• [{f.get('severity', '').upper()}] {f.get('title', '?')}" for f in critical)
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Top Findings:*\n{items}"},
            })

        try:
            with httpx.Client(timeout=10) as client:
                resp = client.post(self._slack_webhook or "", json={"blocks": blocks})
                return {"status": resp.status_code}
        except Exception as e:
            return {"error": str(e)}

    def _jira_description(self, finding: dict) -> str:
        return (
            f"h2. {finding.get('title', 'Vulnerability')}\n\n"
            f"*Severity:* {finding.get('severity', 'medium')}\n"
            f"*URL:* {finding.get('url', 'N/A')}\n"
            f"*Type:* {finding.get('type', 'unknown')}\n\n"
            f"h3. Description\n{finding.get('description', 'N/A')}\n\n"
            f"h3. Evidence\n{{code}}\n{finding.get('evidence', 'N/A')}\n{{code}}\n\n"
            f"h3. Remediation\n{finding.get('remediation', 'N/A')}\n\n"
            f"_Reported by AgenticScanner_"
        )

    @staticmethod
    def _count_severities(findings: list[dict]) -> dict:
        counts = {}
        for f in findings:
            sev = f.get("severity", "unknown").lower()
            counts[sev] = counts.get(sev, 0) + 1
        return counts
