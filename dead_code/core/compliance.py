"""
Compliance Mapping — Map vulnerability findings to compliance frameworks:
PCI DSS 4.0, SOC 2, ISO 27001, OWASP Top 10, NIST 800-53, HIPAA, GDPR.
"""
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class ComplianceControl:
    """A single compliance control/requirement."""
    framework: str              # "PCI_DSS", "SOC2", "ISO27001", etc.
    control_id: str             # e.g. "6.2.4", "CC6.1"
    title: str
    description: str = ""
    severity_weight: float = 1.0
    category: str = ""


@dataclass
class ComplianceViolation:
    """A finding mapped to a compliance control."""
    finding_id: str
    finding_title: str
    finding_severity: str
    controls: list[ComplianceControl] = field(default_factory=list)
    risk_score: float = 0.0
    remediation_priority: int = 0


# ═══════════════════ Control Databases ═══════════════════

# Vulnerability type → applicable controls
VULN_TO_CONTROLS: dict[str, list[dict]] = {
    "sql_injection": [
        {"framework": "PCI_DSS", "control_id": "6.2.4", "title": "Prevention of common software attacks", "severity_weight": 3.0, "category": "Secure Development"},
        {"framework": "PCI_DSS", "control_id": "6.5.1", "title": "Injection flaws", "severity_weight": 3.0},
        {"framework": "SOC2", "control_id": "CC6.1", "title": "Logical and physical access controls", "severity_weight": 2.5},
        {"framework": "ISO27001", "control_id": "A.14.2.5", "title": "Secure system engineering principles", "severity_weight": 2.0},
        {"framework": "NIST", "control_id": "SI-10", "title": "Information Input Validation", "severity_weight": 2.5},
        {"framework": "OWASP", "control_id": "A03:2021", "title": "Injection", "severity_weight": 3.0},
    ],
    "xss": [
        {"framework": "PCI_DSS", "control_id": "6.2.4", "title": "Prevention of common software attacks", "severity_weight": 2.5},
        {"framework": "PCI_DSS", "control_id": "6.5.7", "title": "Cross-site scripting (XSS)", "severity_weight": 2.5},
        {"framework": "SOC2", "control_id": "CC6.1", "title": "Logical and physical access controls", "severity_weight": 2.0},
        {"framework": "ISO27001", "control_id": "A.14.2.5", "title": "Secure system engineering principles", "severity_weight": 2.0},
        {"framework": "OWASP", "control_id": "A03:2021", "title": "Injection", "severity_weight": 2.5},
    ],
    "ssrf": [
        {"framework": "PCI_DSS", "control_id": "6.2.4", "title": "Prevention of common software attacks", "severity_weight": 3.0},
        {"framework": "OWASP", "control_id": "A10:2021", "title": "Server-Side Request Forgery", "severity_weight": 3.0},
        {"framework": "NIST", "control_id": "SC-7", "title": "Boundary Protection", "severity_weight": 2.5},
        {"framework": "ISO27001", "control_id": "A.13.1.1", "title": "Network controls", "severity_weight": 2.0},
    ],
    "ssti": [
        {"framework": "PCI_DSS", "control_id": "6.2.4", "title": "Prevention of common software attacks", "severity_weight": 3.0},
        {"framework": "OWASP", "control_id": "A03:2021", "title": "Injection", "severity_weight": 3.0},
        {"framework": "NIST", "control_id": "SI-10", "title": "Information Input Validation", "severity_weight": 2.5},
    ],
    "lfi": [
        {"framework": "PCI_DSS", "control_id": "6.5.8", "title": "Improper access control", "severity_weight": 2.5},
        {"framework": "OWASP", "control_id": "A01:2021", "title": "Broken Access Control", "severity_weight": 2.5},
        {"framework": "NIST", "control_id": "AC-3", "title": "Access Enforcement", "severity_weight": 2.0},
        {"framework": "ISO27001", "control_id": "A.9.4.1", "title": "Information access restriction", "severity_weight": 2.0},
    ],
    "broken_auth": [
        {"framework": "PCI_DSS", "control_id": "8.3", "title": "Strong authentication for users and administrators", "severity_weight": 3.0},
        {"framework": "PCI_DSS", "control_id": "8.6", "title": "Authentication mechanisms", "severity_weight": 2.5},
        {"framework": "SOC2", "control_id": "CC6.1", "title": "Logical and physical access controls", "severity_weight": 3.0},
        {"framework": "SOC2", "control_id": "CC6.2", "title": "User authentication", "severity_weight": 3.0},
        {"framework": "ISO27001", "control_id": "A.9.2.4", "title": "Management of secret authentication information", "severity_weight": 2.5},
        {"framework": "OWASP", "control_id": "A07:2021", "title": "Identification and Authentication Failures", "severity_weight": 3.0},
        {"framework": "NIST", "control_id": "IA-5", "title": "Authenticator Management", "severity_weight": 2.5},
        {"framework": "HIPAA", "control_id": "164.312(d)", "title": "Person or entity authentication", "severity_weight": 3.0},
    ],
    "broken_access_control": [
        {"framework": "PCI_DSS", "control_id": "7.2", "title": "Access to system components is appropriately defined", "severity_weight": 3.0},
        {"framework": "SOC2", "control_id": "CC6.3", "title": "Role-based access and least privilege", "severity_weight": 2.5},
        {"framework": "ISO27001", "control_id": "A.9.4.1", "title": "Information access restriction", "severity_weight": 2.5},
        {"framework": "OWASP", "control_id": "A01:2021", "title": "Broken Access Control", "severity_weight": 3.0},
        {"framework": "NIST", "control_id": "AC-3", "title": "Access Enforcement", "severity_weight": 2.5},
    ],
    "crypto_failure": [
        {"framework": "PCI_DSS", "control_id": "4.2", "title": "PAN is protected with strong cryptography during transmission", "severity_weight": 3.0},
        {"framework": "PCI_DSS", "control_id": "3.5", "title": "PAN is secured wherever it is stored", "severity_weight": 3.0},
        {"framework": "SOC2", "control_id": "CC6.7", "title": "Encryption of data in transit", "severity_weight": 2.5},
        {"framework": "ISO27001", "control_id": "A.10.1.1", "title": "Policy on the use of cryptographic controls", "severity_weight": 2.0},
        {"framework": "OWASP", "control_id": "A02:2021", "title": "Cryptographic Failures", "severity_weight": 2.5},
        {"framework": "HIPAA", "control_id": "164.312(a)(2)(iv)", "title": "Encryption and decryption", "severity_weight": 3.0},
        {"framework": "GDPR", "control_id": "Art.32", "title": "Security of processing — encryption", "severity_weight": 2.5},
    ],
    "security_misconfiguration": [
        {"framework": "PCI_DSS", "control_id": "2.2", "title": "System components are configured and managed securely", "severity_weight": 2.0},
        {"framework": "SOC2", "control_id": "CC7.1", "title": "Detection and monitoring of changes", "severity_weight": 2.0},
        {"framework": "ISO27001", "control_id": "A.12.6.1", "title": "Management of technical vulnerabilities", "severity_weight": 2.0},
        {"framework": "OWASP", "control_id": "A05:2021", "title": "Security Misconfiguration", "severity_weight": 2.0},
        {"framework": "NIST", "control_id": "CM-6", "title": "Configuration Settings", "severity_weight": 2.0},
    ],
    "cors": [
        {"framework": "PCI_DSS", "control_id": "6.2.4", "title": "Prevention of common software attacks", "severity_weight": 2.0},
        {"framework": "OWASP", "control_id": "A05:2021", "title": "Security Misconfiguration", "severity_weight": 2.0},
        {"framework": "NIST", "control_id": "SC-7", "title": "Boundary Protection", "severity_weight": 1.5},
    ],
    "open_redirect": [
        {"framework": "PCI_DSS", "control_id": "6.2.4", "title": "Prevention of common software attacks", "severity_weight": 1.5},
        {"framework": "OWASP", "control_id": "A01:2021", "title": "Broken Access Control", "severity_weight": 1.5},
    ],
    "data_exposure": [
        {"framework": "PCI_DSS", "control_id": "3.4", "title": "PAN is rendered unreadable during storage", "severity_weight": 3.0},
        {"framework": "SOC2", "control_id": "CC6.5", "title": "Data disposal", "severity_weight": 2.0},
        {"framework": "ISO27001", "control_id": "A.18.1.4", "title": "Privacy and protection of PII", "severity_weight": 2.5},
        {"framework": "OWASP", "control_id": "A02:2021", "title": "Cryptographic Failures", "severity_weight": 2.5},
        {"framework": "GDPR", "control_id": "Art.5(1)(f)", "title": "Integrity and confidentiality", "severity_weight": 3.0},
        {"framework": "HIPAA", "control_id": "164.312(e)(1)", "title": "Transmission security", "severity_weight": 3.0},
    ],
    "xxe": [
        {"framework": "PCI_DSS", "control_id": "6.2.4", "title": "Prevention of common software attacks", "severity_weight": 2.5},
        {"framework": "OWASP", "control_id": "A05:2021", "title": "Security Misconfiguration", "severity_weight": 2.5},
        {"framework": "NIST", "control_id": "SI-10", "title": "Information Input Validation", "severity_weight": 2.0},
    ],
    "csrf": [
        {"framework": "PCI_DSS", "control_id": "6.5.9", "title": "Cross-site request forgery", "severity_weight": 2.0},
        {"framework": "OWASP", "control_id": "A01:2021", "title": "Broken Access Control", "severity_weight": 2.0},
    ],
    "jwt_vulnerability": [
        {"framework": "PCI_DSS", "control_id": "8.3", "title": "Strong authentication", "severity_weight": 3.0},
        {"framework": "SOC2", "control_id": "CC6.1", "title": "Logical and physical access controls", "severity_weight": 2.5},
        {"framework": "OWASP", "control_id": "A07:2021", "title": "Identification and Authentication Failures", "severity_weight": 3.0},
    ],
    "bola": [
        {"framework": "PCI_DSS", "control_id": "7.2", "title": "Appropriate access defined", "severity_weight": 3.0},
        {"framework": "OWASP", "control_id": "A01:2021", "title": "Broken Access Control", "severity_weight": 3.0},
        {"framework": "NIST", "control_id": "AC-3", "title": "Access Enforcement", "severity_weight": 2.5},
    ],
}

# Alias mappings
_ALIASES = {
    "sqli": "sql_injection",
    "reflected_xss": "xss",
    "stored_xss": "xss",
    "dom_xss": "xss",
    "path_traversal": "lfi",
    "file_inclusion": "lfi",
    "idor": "bola",
    "insecure_direct_object_reference": "bola",
    "authentication_bypass": "broken_auth",
    "session_fixation": "broken_auth",
    "weak_crypto": "crypto_failure",
    "tls_misconfiguration": "crypto_failure",
    "information_disclosure": "data_exposure",
    "sensitive_data": "data_exposure",
    "header_misconfiguration": "security_misconfiguration",
    "directory_listing": "security_misconfiguration",
}


class ComplianceMapper:
    """
    Map scan findings to compliance frameworks.

    Usage:
        mapper = ComplianceMapper(frameworks=["PCI_DSS", "SOC2", "OWASP"])
        violations = mapper.map_findings(findings)
        report = mapper.generate_report(violations)
    """

    ALL_FRAMEWORKS = ["PCI_DSS", "SOC2", "ISO27001", "OWASP", "NIST", "HIPAA", "GDPR"]

    def __init__(self, frameworks: Optional[list[str]] = None):
        self.frameworks = [f.upper().replace(" ", "_") for f in (frameworks or self.ALL_FRAMEWORKS)]

    def map_findings(self, findings: list[dict]) -> list[ComplianceViolation]:
        """Map a list of scan findings to compliance violations."""
        violations = []

        for finding in findings:
            vuln_type = self._normalize_type(finding.get("type", ""))
            controls_data = VULN_TO_CONTROLS.get(vuln_type, [])

            # Filter by selected frameworks
            controls = []
            for cd in controls_data:
                if cd["framework"] in self.frameworks:
                    controls.append(ComplianceControl(
                        framework=cd["framework"],
                        control_id=cd["control_id"],
                        title=cd["title"],
                        severity_weight=cd.get("severity_weight", 1.0),
                        category=cd.get("category", ""),
                    ))

            if controls:
                risk_score = self._calculate_risk(finding, controls)
                violation = ComplianceViolation(
                    finding_id=finding.get("id", ""),
                    finding_title=finding.get("title", ""),
                    finding_severity=finding.get("severity", "medium"),
                    controls=controls,
                    risk_score=risk_score,
                    remediation_priority=self._priority_rank(risk_score),
                )
                violations.append(violation)

        # Sort by risk score descending
        violations.sort(key=lambda v: v.risk_score, reverse=True)
        return violations

    def generate_report(self, violations: list[ComplianceViolation],
                        scan_meta: dict = None) -> dict:
        """Generate structured compliance report."""
        by_framework: dict[str, list] = {}
        for v in violations:
            for c in v.controls:
                fw = c.framework
                if fw not in by_framework:
                    by_framework[fw] = []
                by_framework[fw].append({
                    "control_id": c.control_id,
                    "control_title": c.title,
                    "finding": v.finding_title,
                    "severity": v.finding_severity,
                    "risk_score": round(v.risk_score, 2),
                    "priority": v.remediation_priority,
                })

        # Framework summaries
        summaries = {}
        for fw in self.frameworks:
            items = by_framework.get(fw, [])
            unique_controls = set(i["control_id"] for i in items)
            summaries[fw] = {
                "total_violations": len(items),
                "unique_controls_violated": len(unique_controls),
                "max_risk_score": max((i["risk_score"] for i in items), default=0),
                "controls": sorted(items, key=lambda x: x["risk_score"], reverse=True),
            }

        # Overall risk
        all_scores = [v.risk_score for v in violations]
        overall_risk = sum(all_scores) / len(all_scores) if all_scores else 0

        return {
            "report_type": "compliance_mapping",
            "generated_at": datetime.utcnow().isoformat(),
            "frameworks": self.frameworks,
            "scan_meta": scan_meta or {},
            "summary": {
                "total_findings": len(violations),
                "overall_risk_score": round(overall_risk, 2),
                "risk_level": self._risk_level(overall_risk),
                "frameworks_violated": [fw for fw in self.frameworks if by_framework.get(fw)],
            },
            "by_framework": summaries,
            "remediation_priorities": self._remediation_plan(violations),
        }

    def generate_markdown(self, violations: list[ComplianceViolation],
                          scan_meta: dict = None) -> str:
        """Generate Markdown compliance report."""
        report = self.generate_report(violations, scan_meta)
        lines = [
            "# Compliance Mapping Report",
            f"\n**Generated:** {report['generated_at']}",
            f"**Frameworks:** {', '.join(report['frameworks'])}",
            f"\n## Executive Summary",
            f"\n- **Total Findings:** {report['summary']['total_findings']}",
            f"- **Overall Risk Score:** {report['summary']['overall_risk_score']:.1f} / 10.0",
            f"- **Risk Level:** {report['summary']['risk_level']}",
            f"- **Frameworks Violated:** {', '.join(report['summary']['frameworks_violated'])}",
        ]

        for fw, data in report["by_framework"].items():
            if not data["controls"]:
                continue
            lines.append(f"\n## {fw}")
            lines.append(f"\n- Violations: {data['total_violations']}")
            lines.append(f"- Unique Controls: {data['unique_controls_violated']}")
            lines.append(f"\n| Control | Title | Finding | Severity | Risk |")
            lines.append("|---------|-------|---------|----------|------|")
            for item in data["controls"][:25]:
                lines.append(
                    f"| {item['control_id']} | {item['control_title'][:40]} | "
                    f"{item['finding'][:40]} | {item['severity']} | {item['risk_score']:.1f} |"
                )

        # Remediation priorities
        plan = report.get("remediation_priorities", [])
        if plan:
            lines.append("\n## Remediation Priorities")
            lines.append("\n| # | Finding | Risk | Frameworks |")
            lines.append("|---|---------|------|------------|")
            for i, item in enumerate(plan[:20], 1):
                lines.append(
                    f"| {i} | {item['finding'][:50]} | {item['risk_score']:.1f} | "
                    f"{', '.join(item['frameworks'])} |"
                )

        return "\n".join(lines)

    def _normalize_type(self, vuln_type: str) -> str:
        """Normalize vulnerability type to match control database keys."""
        normalized = vuln_type.lower().strip().replace("-", "_").replace(" ", "_")
        return _ALIASES.get(normalized, normalized)

    def _calculate_risk(self, finding: dict, controls: list[ComplianceControl]) -> float:
        """Calculate composite risk score (0-10)."""
        severity_score = {
            "critical": 10.0,
            "high": 8.0,
            "medium": 5.0,
            "low": 2.0,
            "info": 0.5,
        }.get(finding.get("severity", "medium").lower(), 5.0)

        confidence = finding.get("confidence", 80) / 100.0
        avg_weight = sum(c.severity_weight for c in controls) / len(controls) if controls else 1.0
        framework_count_bonus = min(len(set(c.framework for c in controls)) / 3.0, 1.0)

        risk = severity_score * confidence * (0.5 + 0.5 * avg_weight / 3.0) * (0.8 + 0.2 * framework_count_bonus)
        return min(round(risk, 2), 10.0)

    def _priority_rank(self, risk_score: float) -> int:
        """Map risk score to priority (1=highest)."""
        if risk_score >= 8.0:
            return 1
        elif risk_score >= 6.0:
            return 2
        elif risk_score >= 4.0:
            return 3
        elif risk_score >= 2.0:
            return 4
        else:
            return 5

    def _risk_level(self, score: float) -> str:
        if score >= 8.0:
            return "CRITICAL"
        elif score >= 6.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        elif score >= 2.0:
            return "LOW"
        else:
            return "INFORMATIONAL"

    def _remediation_plan(self, violations: list[ComplianceViolation]) -> list[dict]:
        """Generate prioritized remediation plan."""
        plan = []
        for v in sorted(violations, key=lambda x: x.risk_score, reverse=True):
            frameworks = sorted(set(c.framework for c in v.controls))
            plan.append({
                "finding": v.finding_title,
                "severity": v.finding_severity,
                "risk_score": v.risk_score,
                "priority": v.remediation_priority,
                "frameworks": frameworks,
                "controls": [f"{c.framework}:{c.control_id}" for c in v.controls],
            })
        return plan
