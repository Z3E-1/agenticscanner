"""Evidence classes for reports.

A report must not present every recorded observation as an exploited
vulnerability.  Three classes are used, in decreasing evidence order:

``confirmed_exploit``
    Exploitation was demonstrated: a PoC/tool extracted concrete data, a
    payload-backed confirmation was returned, or a stored payload surfaced
    unescaped.  Only these findings drive the headline risk.

``active_unconfirmed``
    An active finding that still needs manual confirmation.  ``verified`` or
    ``exploitable`` booleans on their own are NOT accepted as proof: legacy
    records and hand-written dicts may carry stale flags.

``passive_perimeter``
    Site-wide hygiene observations (headers, CSP, TLS, technology, ...).
"""
from collections import Counter

PASSIVE_CATEGORIES = frozenset({
    "headers", "security_headers", "missing_headers", "info_disclosure",
    "csp", "ssl", "tls", "ssl_tls", "cookie_flags", "technology", "server_info",
})

CLASS_ORDER = ("confirmed_exploit", "active_unconfirmed", "passive_perimeter")
CLASS_LABELS = {
    "confirmed_exploit": "Confirmed exploitation",
    "active_unconfirmed": "Active — needs confirmation",
    "passive_perimeter": "Passive / perimeter observations",
}

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def classify_finding(finding: dict) -> str:
    """Return the evidence class of one finding dict.

    ``exploitation_proof`` must be a non-empty string written by the engine at
    the moment exploitation succeeded; a boolean ``verified``/``exploitable``
    pair is deliberately ignored.
    """
    if str(finding.get("category", "")).lower() in PASSIVE_CATEGORIES:
        return "passive_perimeter"
    proof = finding.get("exploitation_proof")
    if isinstance(proof, str) and proof.strip():
        return "confirmed_exploit"
    return "active_unconfirmed"


def headline_risk(findings: list[dict]) -> dict:
    """Derive the headline from confirmed exploitation only."""
    confirmed = [f for f in findings if f.get("finding_class") == "confirmed_exploit"]
    severity = "none"
    for finding in confirmed:
        candidate = str(finding.get("severity", "info")).lower()
        if _SEVERITY_RANK.get(candidate, 0) > _SEVERITY_RANK.get(severity, -1):
            severity = candidate
    return {
        "basis": "confirmed_exploit",
        "confirmed_count": len(confirmed),
        "highest_confirmed_severity": severity,
        "has_confirmed_exploitation": bool(confirmed),
    }


def annotate_report(report: dict) -> dict:
    """Return a copy with evidence classes, counts and a confirmed-only headline."""
    findings = [dict(f, finding_class=classify_finding(f)) for f in report.get("findings", [])]
    counts = dict.fromkeys(CLASS_ORDER, 0)
    counts.update(Counter(f["finding_class"] for f in findings))
    severity_by_class = {name: dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
                         for name in CLASS_ORDER}
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        if severity in severity_by_class[finding["finding_class"]]:
            severity_by_class[finding["finding_class"]][severity] += 1
    return dict(report, findings=findings, finding_class_counts=counts,
                finding_class_severity=severity_by_class,
                headline=headline_risk(findings),
                verification_counts={
                    "verified": sum(f.get("verified") is True for f in findings),
                    "exploitable_flag": sum(f.get("exploitable") is True for f in findings),
                })
