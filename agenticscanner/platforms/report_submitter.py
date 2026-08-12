"""
Report Submitter — Submits verified findings to bug bounty platforms.

Features:
  - Finding → platform-specific format conversion
  - Dry-run mode (default) — preview before submitting
  - Interactive confirmation before each submission
  - Severity filtering
  - Only submits verified findings (verifier-approved)
  - Submission tracking (avoids re-submitting)
"""
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, Union

logger = logging.getLogger(__name__)


@dataclass
class SubmissionRecord:
    """Tracks a single submission to a platform."""
    finding_id: str
    platform: str
    program: str
    title: str
    severity: str
    submitted_at: str = ""
    report_id: str = ""
    report_url: str = ""
    dry_run: bool = True
    status: str = "pending"  # pending, submitted, dry_run

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "platform": self.platform,
            "program": self.program,
            "title": self.title,
            "severity": self.severity,
            "submitted_at": self.submitted_at,
            "report_id": self.report_id,
            "report_url": self.report_url,
            "dry_run": self.dry_run,
            "status": self.status,
        }


class ReportSubmitter:
    """
    Submits findings to HackerOne or BugCrowd.

    Usage:
        submitter = ReportSubmitter(api, platform="hackerone")
        results = submitter.submit_findings(findings, program="paypal",
                                            severity_filter=["critical", "high"])
    """

    def __init__(
        self,
        platform_api,
        platform: str = "auto",
        output_dir: str = "./reports",
    ):
        self.api = platform_api
        self.platform = platform if platform != "auto" else self._detect_platform()
        self.output_dir = Path(output_dir)
        self.submissions: list[SubmissionRecord] = []
        self._submitted_finding_ids: set[str] = set()

    def _detect_platform(self) -> str:
        cls_name = type(self.api).__name__
        if "HackerOne" in cls_name:
            return "hackerone"
        elif "BugCrowd" in cls_name:
            return "bugcrowd"
        return "unknown"

    def finding_to_submission_data(self, finding: Union[dict, object]) -> dict:
        """
        Convert a Finding (dict or dataclass) to a flat submission dict.
        """
        if hasattr(finding, "to_dict"):
            f = finding.to_dict()
        elif isinstance(finding, dict):
            f = finding
        else:
            f = {"title": str(finding)}

        return {
            "title": f.get("title", "Security Finding"),
            "severity": f.get("severity", "medium"),
            "category": f.get("category", "info"),
            "description": f.get("description", ""),
            "impact": (
                f"This {f.get('severity', 'medium')} severity "
                f"{f.get('category', '')} vulnerability could allow "
                f"an attacker to compromise the target application."
            ),
            "evidence": f.get("evidence", ""),
            "url": f.get("url", ""),
            "remediation": f.get("remediation", ""),
            "finding_id": f.get("id", ""),
            "verified": f.get("verified", False),
            "exploitable": f.get("exploitable", False),
            "cvss_score": f.get("cvss_score", 0),
            "cwe_id": f.get("cwe_id", ""),
        }

    def submit_finding(
        self,
        finding: Union[dict, object],
        program: str,
        *,
        dry_run: bool = True,
        require_verified: bool = True,
        confirm_callback: Optional[callable] = None,
        allow_unattended: bool = False,
    ) -> SubmissionRecord:
        """
        Submit a single finding to the platform.

        Args:
            finding: Finding dict or dataclass
            program: Program handle (H1) or UUID (BC)
            dry_run: If True, only preview (default)
            require_verified: If True, skip unverified findings
            confirm_callback: Optional callback(title, severity) -> bool
                              for interactive confirmation
            allow_unattended: Must be explicitly True to allow a LIVE (dry_run=False)
                              submission WITHOUT a confirm_callback. Defaults to False
                              so live reports are never sent to a real platform without
                              either a human confirmation or a deliberate opt-in
                              (Y5 fail-closed safety gate).

        Returns:
            SubmissionRecord with status
        """
        data = self.finding_to_submission_data(finding)

        # Check if already submitted
        if data["finding_id"] and data["finding_id"] in self._submitted_finding_ids:
            logger.info(f"[Submit] Already submitted: {data['title']}")
            return SubmissionRecord(
                finding_id=data["finding_id"],
                platform=self.platform,
                program=program,
                title=data["title"],
                severity=data["severity"],
                status="already_submitted",
            )

        # Check verification
        if require_verified and not data["verified"]:
            logger.info(f"[Submit] Skipping unverified: {data['title']}")
            return SubmissionRecord(
                finding_id=data["finding_id"],
                platform=self.platform,
                program=program,
                title=data["title"],
                severity=data["severity"],
                status="skipped_unverified",
            )

        # Fail-closed safety gate (Y5): never send a LIVE report to a real platform
        # without an explicit human confirmation callback — unless the caller has
        # deliberately opted into unattended submission. This stops a programmatic
        # caller from silently filing reports just by passing dry_run=False, and it
        # blunts the "verified false-positive -> auto-submit spam" risk.
        if not dry_run and confirm_callback is None and not allow_unattended:
            logger.error(
                f"[Submit] BLOCKED live submission of '{data['title']}' — no confirm_callback "
                f"provided and allow_unattended=False. Refusing to submit unattended. Pass a "
                f"confirm_callback for interactive use, or allow_unattended=True to opt in."
            )
            return SubmissionRecord(
                finding_id=data["finding_id"],
                platform=self.platform,
                program=program,
                title=data["title"],
                severity=data["severity"],
                status="blocked_no_confirmation",
            )

        # Interactive confirmation
        if confirm_callback and not dry_run:
            if not confirm_callback(data["title"], data["severity"]):
                logger.info(f"[Submit] User rejected: {data['title']}")
                return SubmissionRecord(
                    finding_id=data["finding_id"],
                    platform=self.platform,
                    program=program,
                    title=data["title"],
                    severity=data["severity"],
                    status="user_rejected",
                )

        # Submit
        result = self._platform_submit(data, program, dry_run)

        record = SubmissionRecord(
            finding_id=data["finding_id"],
            platform=self.platform,
            program=program,
            title=data["title"],
            severity=data["severity"],
            submitted_at=datetime.now().isoformat(),
            report_id=result.get("report_id", "") or result.get("submission_id", ""),
            report_url=result.get("url", ""),
            dry_run=dry_run,
            status="dry_run" if dry_run else "submitted",
        )

        self.submissions.append(record)
        if data["finding_id"]:
            self._submitted_finding_ids.add(data["finding_id"])

        return record

    def _platform_submit(self, data: dict, program: str, dry_run: bool) -> dict:
        """Call the correct platform API submit method."""
        if self.platform == "hackerone":
            return self.api.submit_report(
                program_handle=program,
                title=data["title"],
                severity=data["severity"],
                category=data["category"],
                description=data["description"],
                impact=data["impact"],
                evidence=data["evidence"],
                url=data["url"],
                remediation=data["remediation"],
                dry_run=dry_run,
            )
        elif self.platform == "bugcrowd":
            return self.api.submit_report(
                program_id=program,
                title=data["title"],
                severity=data["severity"],
                category=data["category"],
                description=data["description"],
                impact=data["impact"],
                evidence=data["evidence"],
                url=data["url"],
                remediation=data["remediation"],
                dry_run=dry_run,
            )
        else:
            raise ValueError(f"Unknown platform: {self.platform}")

    def submit_findings(
        self,
        findings: list,
        program: str,
        *,
        dry_run: bool = True,
        severity_filter: Optional[list[str]] = None,
        require_verified: bool = True,
        confirm_callback: Optional[callable] = None,
        allow_unattended: bool = False,
    ) -> list[SubmissionRecord]:
        """
        Submit multiple findings to a platform.

        Args:
            findings: List of Finding dicts/objects
            program: Program handle/UUID
            dry_run: Default True — preview only
            severity_filter: e.g. ["critical", "high"] — only submit these
            require_verified: Skip unverified findings
            confirm_callback: Interactive confirmation

        Returns:
            List of SubmissionRecords
        """
        results = []

        for finding in findings:
            data = self.finding_to_submission_data(finding)

            # Severity filter
            if severity_filter:
                if data["severity"].lower() not in [s.lower() for s in severity_filter]:
                    logger.debug(f"[Submit] Filtered out by severity: {data['title']}")
                    continue

            record = self.submit_finding(
                finding, program,
                dry_run=dry_run,
                require_verified=require_verified,
                confirm_callback=confirm_callback,
                allow_unattended=allow_unattended,
            )
            results.append(record)

        # Summary
        submitted = sum(1 for r in results if r.status in ("submitted", "dry_run"))
        skipped = sum(1 for r in results if r.status.startswith("skipped"))
        rejected = sum(1 for r in results if r.status == "user_rejected")

        logger.info(
            f"[Submit] {submitted} submitted, {skipped} skipped, {rejected} rejected "
            f"(dry_run={dry_run})"
        )
        return results

    def save_submission_log(self, filepath: Optional[str] = None):
        """Save submission log to JSON."""
        path = Path(filepath) if filepath else self.output_dir / "submissions.json"
        path.parent.mkdir(parents=True, exist_ok=True)

        with open(path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "platform": self.platform,
                    "total_submissions": len(self.submissions),
                    "timestamp": datetime.now().isoformat(),
                    "submissions": [s.to_dict() for s in self.submissions],
                },
                f, indent=2, ensure_ascii=False,
            )
        logger.info(f"[Submit] Log saved: {path}")

    def get_summary(self) -> str:
        """Human-readable submission summary."""
        total = len(self.submissions)
        by_status = {}
        for s in self.submissions:
            by_status[s.status] = by_status.get(s.status, 0) + 1

        lines = [
            f"=== Submission Summary ({self.platform}) ===",
            f"Total: {total}",
        ]
        for status, count in sorted(by_status.items()):
            lines.append(f"  {status}: {count}")
        return "\n".join(lines)
