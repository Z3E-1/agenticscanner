"""
AgenticScanner Notification System (M8)
Sends alerts on finding critical vulnerabilities via webhooks and email.
"""
import json
import logging
import os
import smtplib
from html import escape
from dataclasses import dataclass, field
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class NotificationConfig:
    """Notification settings loaded from environment."""
    # Webhook (Slack/Discord/Teams)
    webhook_url: str = os.getenv("NOTIFY_WEBHOOK_URL", "")
    
    # Email
    smtp_host: str = os.getenv("NOTIFY_SMTP_HOST", "")
    smtp_port: int = int(os.getenv("NOTIFY_SMTP_PORT", "587"))
    smtp_user: str = os.getenv("NOTIFY_SMTP_USER", "")
    smtp_pass: str = os.getenv("NOTIFY_SMTP_PASS", "")
    email_to: str = os.getenv("NOTIFY_EMAIL_TO", "")
    email_from: str = os.getenv("NOTIFY_EMAIL_FROM", "agenticscanner@localhost")
    
    # Thresholds
    notify_on_critical: bool = True
    notify_on_high: bool = True
    notify_on_scan_complete: bool = True
    
    @property
    def is_configured(self) -> bool:
        return bool(self.webhook_url or (self.smtp_host and self.email_to))


class NotificationManager:
    """Sends scan notifications via webhook or email."""
    
    def __init__(self, config: Optional[NotificationConfig] = None):
        self.config = config or NotificationConfig()
        self._sent_count = 0
    
    def notify_finding(self, finding_dict: dict, target: str):
        """Send notification for a critical/high finding."""
        severity = str(finding_dict.get("severity", "info")).lower()
        
        if severity == "critical" and self.config.notify_on_critical:
            pass
        elif severity == "high" and self.config.notify_on_high:
            pass
        else:
            return
        
        title = finding_dict.get("title", "Unknown Finding")
        cvss = finding_dict.get("cvss_score", "N/A")
        cwe = finding_dict.get("cwe_id", "")
        url = finding_dict.get("url", "")
        
        message = (
            f"🚨 [{severity.upper()}] Vulnerability Found!\n"
            f"Target: {target}\n"
            f"Title: {title}\n"
            f"CVSS: {cvss}\n"
            f"CWE: {cwe}\n"
            f"URL: {url}\n"
        )
        
        self._send(f"AgenticScanner Alert: {title}", message)
    
    def notify_scan_complete(self, report: dict):
        """Send notification when scan completes."""
        if not self.config.notify_on_scan_complete:
            return
        
        target = report.get("target", "")
        total = report.get("findings_count", {}).get("total", 0)
        critical = report.get("findings_count", {}).get("critical", 0)
        high = report.get("findings_count", {}).get("high", 0)
        duration = report.get("scan_time", "")
        
        interrupted = bool(report.get("interrupted"))
        state = "Scan Incomplete" if interrupted else "Scan Complete"
        message = (
            f"{state}: {target}\n"
            f"Duration: {duration}\n"
            f"Findings: {total} total, {critical} critical, {high} high\n"
            f"Iterations: {report.get('iterations', 0)}\n"
        )

        if critical > 0:
            message += "\nCRITICAL findings recorded! Review their verification evidence immediately."
        if interrupted:
            message += "\nThe scan was interrupted; coverage is incomplete and absence of findings is not a clean result."

        self._send(f"AgenticScanner: {state} - {target}", message)
    
    def _send(self, subject: str, message: str) -> int:
        """Send through configured channels and count only confirmed deliveries."""
        if not self.config.is_configured:
            return 0
        delivered = 0
        if self.config.webhook_url:
            delivered += int(self._send_webhook(subject, message))
        if self.config.smtp_host and self.config.email_to:
            delivered += int(self._send_email(subject, message))
        self._sent_count += delivered
        return delivered

    def _send_webhook(self, subject: str, message: str) -> bool:
        """Send webhook notification (Slack/Discord/Teams compatible)."""
        try:
            import httpx
            url = self.config.webhook_url
            
            # Detect webhook type and format accordingly
            if "discord" in url:
                payload = {
                    "content": f"**{subject}**\n```\n{message}\n```"
                }
            elif "hooks.slack.com" in url:
                payload = {
                    "text": f"*{subject}*\n```\n{message}\n```"
                }
            elif "webhook.office.com" in url or "teams" in url:
                payload = {
                    "@type": "MessageCard",
                    "summary": subject,
                    "sections": [{
                        "activityTitle": escape(subject),
                        "text": escape(message).replace("\n", "<br>"),
                    }]
                }
            else:
                # Generic webhook
                payload = {
                    "title": subject,
                    "message": message,
                    "timestamp": __import__("datetime").datetime.now().isoformat(),
                }
            
            resp = httpx.post(url, json=payload, timeout=10.0)
            resp.raise_for_status()
            logger.info(f"[Notify] Webhook sent: {resp.status_code}")
            return True
        except Exception as e:
            logger.error(f"[Notify] Webhook error: {e}")
            return False
    
    def _send_email(self, subject: str, message: str) -> bool:
        """Send an escaped, bounded email with plain-text and HTML alternatives."""
        try:
            def header(value):
                return str(value or "").replace("\r", " ").replace("\n", " ").strip()

            sender = header(self.config.email_from)
            recipients = [item.strip() for item in header(self.config.email_to).split(",") if item.strip()]
            if not sender or not recipients:
                raise ValueError("Invalid notification email configuration")
            msg = MIMEMultipart("alternative")
            msg["From"] = sender
            msg["To"] = ", ".join(recipients)
            msg["Subject"] = header(subject)[:500]
            msg.attach(MIMEText(message, "plain", "utf-8"))
            html_body = f"""
            <html><body style="font-family:monospace;background:#1a1a2e;color:#e0e0e0;padding:20px;">
            <h2 style="color:#ff6b6b;">{escape(header(subject))}</h2>
            <pre style="background:#16213e;padding:15px;border-radius:8px;white-space:pre-wrap;">{escape(message)}</pre>
            <hr style="border-color:#333;">
            <p style="color:#888;">AgenticScanner Notification System</p>
            </body></html>
            """
            msg.attach(MIMEText(html_body, "html", "utf-8"))

            with smtplib.SMTP(self.config.smtp_host, self.config.smtp_port, timeout=15) as server:
                server.ehlo()
                if self.config.smtp_port == 587:
                    server.starttls()
                    server.ehlo()
                if self.config.smtp_user:
                    server.login(self.config.smtp_user, self.config.smtp_pass)
                server.sendmail(sender, recipients, msg.as_string())
            logger.info("[Notify] Email delivered to %d recipient(s)", len(recipients))
            return True
        except Exception as e:
            logger.error(f"[Notify] Email error: {e}")
            return False
