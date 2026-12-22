"""Dynamic Security Probes: Business Logic & 403/Auth-Bypass (Paket B2 & B3).

Bounded, non-destructive probes for:
  - B2: Numeric price/quantity/amount/discount tampering (negative, zero, huge)
        and privilege field manipulation (`role`, `plan`, `isAdmin`).
  - B3: 403/401 access-control bypass headers (`X-Original-URL`, `X-Rewrite-URL`,
        `X-Forwarded-For`, `X-Custom-IP-Authorization`) and path normalization
        (`..;/`, `//`, `/./`).
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit, urlunsplit


_NUMERIC_BIZ_RE = re.compile(
    r"^(?:price|amount|total|cost|qty|quantity|count|discount|credit|balance|points|fee|rate)$",
    re.IGNORECASE,
)
_PRIV_FIELD_RE = re.compile(
    r"^(?:role|plan|tier|is_?admin|admin|privilege|permissions|account_?type)$",
    re.IGNORECASE,
)

_BYPASS_HEADERS = (
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Custom-IP-Authorization", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
)


@dataclass
class ProbeFinding:
    category: str
    severity: str
    url: str
    param: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _path_variants(url: str) -> list[tuple[str, str]]:
    """Generate path-normalization bypass variants for a blocked URL."""
    parts = urlsplit(url)
    path = parts.path or "/"
    if path == "/":
        return []
    stripped = path.lstrip("/")
    variants = [
        ("double_slash", f"//{stripped}"),
        ("dot_slash", f"/./{stripped}"),
        ("semicolon_traversal", f"/..;/{stripped}"),
        ("trailing_slash", path.rstrip("/") + "/"),
        ("trailing_dot_slash", path.rstrip("/") + "/."),
    ]
    out: list[tuple[str, str]] = []
    seen = {path}
    for name, new_path in variants:
        if new_path in seen:
            continue
        seen.add(new_path)
        out.append((name, urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))))
    return out


async def probe_business_logic(client, insertion_points: list, *, max_points: int = 12) -> list[ProbeFinding]:
    """Run bounded business-logic tampering probes against plausible numeric/privilege fields."""
    findings: list[ProbeFinding] = []
    tested = 0

    for ip in insertion_points:
        if tested >= max_points:
            break
        name = str(getattr(ip, "name", "") or "")
        is_num = bool(_NUMERIC_BIZ_RE.match(name))
        is_priv = bool(_PRIV_FIELD_RE.match(name))
        if not (is_num or is_priv):
            continue
        tested += 1

        try:
            base = await client.send(ip.base)
        except Exception:
            continue
        base_status = getattr(base, "status", 0)
        base_text = str(getattr(base, "text", "") or "")
        if not (200 <= base_status < 300):
            continue

        if is_num:
            probes = [("-1", "negative_value"), ("0", "zero_value"), ("99999999", "extreme_value")]
            for val, tech in probes:
                try:
                    resp = await client.send(ip.mutate(val, mode="replace"))
                except Exception:
                    continue
                status = getattr(resp, "status", 0)
                text = str(getattr(resp, "text", "") or "")
                # Flag when server accepts negative value with HTTP 200 and echoes it without error words
                if (
                    tech == "negative_value"
                    and 200 <= status < 300
                    and val in text
                    and val not in base_text
                    and not re.search(r"(?i)\b(?:invalid|error|must be positive|cannot be negative|rejected)\b", text)
                ):
                    findings.append(ProbeFinding(
                        category="business_logic",
                        severity="high",
                        url=ip.base.url,
                        param=name,
                        evidence=f"Negative value '{val}' accepted with HTTP {status} and reflected without rejection.",
                        technique=f"business_logic_{tech}",
                        confidence=0.72,
                        verified=False,
                    ))
                    break
        elif is_priv:
            for val in ("admin", "true", "enterprise"):
                try:
                    resp = await client.send(ip.mutate(val, mode="replace"))
                except Exception:
                    continue
                status = getattr(resp, "status", 0)
                text = str(getattr(resp, "text", "") or "")
                if (
                    200 <= status < 300
                    and val in text.lower()
                    and val not in base_text.lower()
                    and not re.search(r"(?i)\b(?:unauthorized|forbidden|invalid|denied)\b", text)
                ):
                    findings.append(ProbeFinding(
                        category="business_logic",
                        severity="high",
                        url=ip.base.url,
                        param=name,
                        evidence=f"Privilege/plan manipulation {name}='{val}' accepted with HTTP {status} and reflected.",
                        technique="business_logic_privilege_tampering",
                        confidence=0.7,
                        verified=False,
                    ))
                    break

    return findings


async def probe_access_control_bypass(client, urls: list[str], *, max_urls: int = 10) -> list[ProbeFinding]:
    """Probe HTTP 401/403 endpoints with override headers and path normalization variants."""
    from agenticscanner.scanners.web_audit import Request

    findings: list[ProbeFinding] = []
    for url in list(urls)[:max_urls]:
        try:
            base = await client.send(Request(method="GET", url=url, headers={}))
        except Exception:
            continue
        base_status = getattr(base, "status", 0)
        if base_status not in (401, 403):
            continue
        base_len = len(str(getattr(base, "text", "") or ""))
        path = urlsplit(url).path or "/"
        bypassed = False

        # 1. X-Original-URL / X-Rewrite-URL pointed at the root path
        for hdr in ("X-Original-URL", "X-Rewrite-URL"):
            root_url = urlunsplit((urlsplit(url).scheme, urlsplit(url).netloc, "/", "", ""))
            try:
                resp = await client.send(Request(method="GET", url=root_url, headers={hdr: path}))
            except Exception:
                continue
            status = getattr(resp, "status", 0)
            body = str(getattr(resp, "text", "") or "")
            if 200 <= status < 300 and abs(len(body) - base_len) > 20:
                findings.append(ProbeFinding(
                    category="auth_bypass",
                    severity="high",
                    url=url,
                    param=hdr,
                    evidence=f"HTTP {base_status} bypassed using header '{hdr}: {path}' -> HTTP {status} ({len(body)} bytes).",
                    technique="header_override_403_bypass",
                    confidence=0.82,
                    verified=True,
                ))
                bypassed = True
                break
        if bypassed:
            continue

        # 2. IP spoofing headers
        for hdr, val in _BYPASS_HEADERS:
            try:
                resp = await client.send(Request(method="GET", url=url, headers={hdr: val}))
            except Exception:
                continue
            status = getattr(resp, "status", 0)
            if 200 <= status < 300:
                findings.append(ProbeFinding(
                    category="auth_bypass",
                    severity="high",
                    url=url,
                    param=hdr,
                    evidence=f"HTTP {base_status} bypassed using header '{hdr}: {val}' -> HTTP {status}.",
                    technique="ip_spoof_header_403_bypass",
                    confidence=0.8,
                    verified=True,
                ))
                bypassed = True
                break
        if bypassed:
            continue

        # 3. Path normalization bypasses
        for tech, variant_url in _path_variants(url):
            try:
                resp = await client.send(Request(method="GET", url=variant_url, headers={}))
            except Exception:
                continue
            status = getattr(resp, "status", 0)
            if 200 <= status < 300:
                findings.append(ProbeFinding(
                    category="auth_bypass",
                    severity="high",
                    url=url,
                    param="path",
                    evidence=f"HTTP {base_status} bypassed via path variant ({tech}): {variant_url} -> HTTP {status}.",
                    technique=f"path_norm_{tech}_bypass",
                    confidence=0.82,
                    verified=True,
                ))
                break

    return findings
