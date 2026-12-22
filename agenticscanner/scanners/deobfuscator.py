"""Multi-language static deobfuscation, source analysis, and asset extraction.

Strictly static (NEVER executes or evals untrusted code). Supports iterative,
size-bounded decoding across:
  - JavaScript / TypeScript: \\xHH, \\uHHHH, \\u{H+}, atob(), Buffer.from(),
    String.fromCharCode(), Dean Edwards Packer unpacker
  - PHP: base64_decode(), gzinflate/gzuncompress(base64_decode()), str_rot13(),
    strrev(), hex2bin(), chr() chains
  - Python: base64.b64decode(), zlib.decompress(base64.b64decode()),
    bytes.fromhex(), codecs.decode(..., 'rot_13')
  - PowerShell / .NET / Shell: [Convert]::FromBase64String(), UTF-16LE
    -EncodedCommand / -enc blobs
  - Universal: heavy URL percent-encoding, Shannon entropy & obfuscation score,
    route/URL/subdomain extraction, and StaticAnalyzer integration.
"""
from __future__ import annotations

import base64
import codecs
import math
import re
import zlib
from dataclasses import asdict, dataclass, field
from urllib.parse import unquote, urlsplit

from agenticscanner.infra.asset_graph import is_subdomain_of, normalize_hostname
from agenticscanner.scanners.static_analyzer import StaticAnalyzer


_MAX_DECODED_BYTES = 1_500_000
_MAX_DECODE_LEN = 200_000

_HEX_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_UNI_BRACE_RE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}")
_PERCENT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")

# Cross-language Base64 call patterns
_B64_CALL_RE = re.compile(
    r"""(?i)\b(?:atob|base64_decode|b64decode|FromBase64String)\s*\(\s*['"]([A-Za-z0-9+/=\s]{8,})['"]\s*\)"""
)
_NODE_B64_RE = re.compile(
    r"""Buffer\.from\s*\(\s*['"]([A-Za-z0-9+/=\s]{8,})['"]\s*,\s*['"]base64['"]\s*\)"""
)
_PS_ENC_RE = re.compile(
    r"""(?i)-(?:enc|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{16,})['"]?"""
)

# PHP wrappers
_PHP_GZ_B64_RE = re.compile(
    r"""(?i)\b(gzinflate|gzuncompress)\s*\(\s*base64_decode\s*\(\s*['"]([A-Za-z0-9+/=\s]{8,})['"]\s*\)\s*\)"""
)
_PHP_ROT13_RE = re.compile(r"""(?i)\bstr_rot13\s*\(\s*['"]([^'"]{4,})['"]\s*\)""")
_PHP_REV_RE = re.compile(r"""(?i)\bstrrev\s*\(\s*['"]([^'"]{4,})['"]\s*\)""")
_HEX2BIN_RE = re.compile(
    r"""(?i)\b(?:hex2bin|bytes\.fromhex)\s*\(\s*['"]([0-9a-fA-F\s]{6,})['"]\s*\)"""
)

# Python wrappers
_PY_ZLIB_B64_RE = re.compile(
    r"""zlib\.decompress\s*\(\s*(?:base64\.)?b64decode\s*\(\s*b?['"]([A-Za-z0-9+/=\s]{8,})['"]\s*\)\s*\)"""
)
_PY_ROT13_RE = re.compile(
    r"""codecs\.decode\s*\(\s*['"]([^'"]{4,})['"]\s*,\s*['"]rot[_-]?13['"]\s*\)"""
)

# Char-code builders
_JS_CHARCODE_RE = re.compile(
    r"""String\.fromCharCode\s*\(\s*((?:\d{1,3}\s*,\s*){3,}\d{1,3})\s*\)"""
)
_CHR_CHAIN_RE = re.compile(
    r"""(?i)(?:chr\s*\(\s*\d{1,3}\s*\)\s*[.+]\s*){3,}chr\s*\(\s*\d{1,3}\s*\)"""
)

# Dean Edwards Packer: eval(function(p,a,c,k,e,d){...}('payload',a,c,'k1|k2'.split('|'),0,{}))
_PACKER_RE = re.compile(
    r"""eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\).*?"""
    r"""\}\s*\(\s*(['"])((?:\\.|(?!\1).)*)\1\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(['"])((?:\\.|(?!\5).)*)\5\.split\(\s*['"]\|['"]\s*\)""",
    re.DOTALL,
)

# Endpoint & asset extraction patterns
_ROUTE_RE = re.compile(
    r"""['"](/(?:api|rest|graphql|v[0-9]+|admin|internal|auth|oauth|webhook|ws)[A-Za-z0-9_./:?&=%-]{0,120})['"]"""
)
_ABS_URL_RE = re.compile(r"""https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[^\s'"<>`)]*)?""")
_WS_URL_RE = re.compile(r"""wss?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[^\s'"<>`)]*)?""")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    sample = text[:50_000]
    counts: dict[str, int] = {}
    for ch in sample:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(sample)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_mostly_printable(data: bytes) -> bool:
    if not data:
        return False
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(data)) >= 0.85


def _safe_b64_decode(blob: str) -> str | None:
    cleaned = re.sub(r"\s+", "", blob)
    if len(cleaned) < 8 or len(cleaned) > _MAX_DECODE_LEN:
        return None
    pad = (-len(cleaned)) % 4
    try:
        raw = base64.b64decode(cleaned + ("=" * pad), validate=False)
    except Exception:
        return None
    if not raw or len(raw) > _MAX_DECODE_LEN or not _is_mostly_printable(raw):
        return None
    return raw.decode("utf-8", errors="ignore")


def _safe_zlib_b64_decode(blob: str, *, mode: str = "auto") -> str | None:
    cleaned = re.sub(r"\s+", "", blob)
    if len(cleaned) < 8 or len(cleaned) > _MAX_DECODE_LEN:
        return None
    pad = (-len(cleaned)) % 4
    try:
        compressed = base64.b64decode(cleaned + ("=" * pad), validate=False)
        if mode == "gzinflate":
            raw = zlib.decompress(compressed, -zlib.MAX_WBITS)
        elif mode == "gzuncompress":
            raw = zlib.decompress(compressed)
        else:
            try:
                raw = zlib.decompress(compressed)
            except zlib.error:
                raw = zlib.decompress(compressed, -zlib.MAX_WBITS)
    except Exception:
        return None
    if not raw or len(raw) > _MAX_DECODE_LEN or not _is_mostly_printable(raw):
        return None
    return raw.decode("utf-8", errors="ignore")


def _base_n(num: int, radix: int) -> str:
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if radix < 2 or radix > len(alphabet):
        return str(num)
    if num == 0:
        return "0"
    digits = []
    n = num
    while n > 0:
        n, rem = divmod(n, radix)
        digits.append(alphabet[rem])
    return "".join(reversed(digits))


def _unpack_js_packer(payload: str, radix: int, count: int, symtab_raw: str) -> str | None:
    if radix < 2 or radix > 62 or count < 0 or count > 20_000:
        return None
    symtab = symtab_raw.split("|")
    lookup = {}
    for idx in range(count):
        if idx < len(symtab) and symtab[idx]:
            lookup[_base_n(idx, radix)] = symtab[idx]

    def _replace(match: re.Match[str]) -> str:
        tok = match.group(0)
        return lookup.get(tok, tok)

    unpacked = re.sub(r"\b\w+\b", _replace, payload)
    unpacked = unpacked.replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")
    return unpacked if len(unpacked) <= _MAX_DECODE_LEN else None


def _decode_single_pass(text: str) -> tuple[str, list[str]]:
    """Run one safe static deobfuscation pass across all supported languages."""
    techniques: list[str] = []
    current = text

    def _mark(name: str) -> None:
        if name not in techniques:
            techniques.append(name)

    # 1. Dean Edwards JS Packer
    def _packer_sub(m: re.Match[str]) -> str:
        unpacked = _unpack_js_packer(m.group(2), int(m.group(3)), int(m.group(4)), m.group(6))
        if unpacked is not None:
            _mark("js_packer")
            return unpacked
        return m.group(0)

    current = _PACKER_RE.sub(_packer_sub, current)

    # 2. PHP gzinflate/gzuncompress(base64_decode(...))
    def _php_gz_sub(m: re.Match[str]) -> str:
        mode = m.group(1).lower()
        decoded = _safe_zlib_b64_decode(m.group(2), mode=mode)
        if decoded is not None:
            _mark(f"php_{mode}_base64")
            return repr(decoded)
        return m.group(0)

    current = _PHP_GZ_B64_RE.sub(_php_gz_sub, current)

    # 3. Python zlib.decompress(base64.b64decode(...))
    def _py_zlib_sub(m: re.Match[str]) -> str:
        decoded = _safe_zlib_b64_decode(m.group(1), mode="auto")
        if decoded is not None:
            _mark("python_zlib_base64")
            return repr(decoded)
        return m.group(0)

    current = _PY_ZLIB_B64_RE.sub(_py_zlib_sub, current)

    # 4. Cross-language Base64 calls
    def _b64_sub(m: re.Match[str]) -> str:
        decoded = _safe_b64_decode(m.group(1))
        if decoded is not None:
            _mark("base64_decode")
            return repr(decoded)
        return m.group(0)

    current = _B64_CALL_RE.sub(_b64_sub, current)
    current = _NODE_B64_RE.sub(_b64_sub, current)

    # 5. PowerShell UTF-16LE -EncodedCommand
    def _ps_sub(m: re.Match[str]) -> str:
        cleaned = re.sub(r"\s+", "", m.group(1))
        pad = (-len(cleaned)) % 4
        try:
            raw = base64.b64decode(cleaned + ("=" * pad), validate=False)
            decoded = raw.decode("utf-16le", errors="ignore")
            if decoded and len(decoded) >= 4 and _is_mostly_printable(decoded.encode("utf-8", "ignore")):
                _mark("powershell_utf16_b64")
                return decoded
        except Exception:
            pass
        return m.group(0)

    current = _PS_ENC_RE.sub(_ps_sub, current)

    # 6. PHP str_rot13 / strrev & Python codecs rot13
    def _rot13_sub(m: re.Match[str]) -> str:
        _mark("rot13")
        return repr(codecs.decode(m.group(1), "rot_13"))

    current = _PHP_ROT13_RE.sub(_rot13_sub, current)
    current = _PY_ROT13_RE.sub(_rot13_sub, current)

    def _rev_sub(m: re.Match[str]) -> str:
        _mark("strrev")
        return repr(m.group(1)[::-1])

    current = _PHP_REV_RE.sub(_rev_sub, current)

    # 7. hex2bin / bytes.fromhex
    def _hex_bin_sub(m: re.Match[str]) -> str:
        raw_hex = re.sub(r"\s+", "", m.group(1))
        if len(raw_hex) % 2 != 0 or len(raw_hex) > _MAX_DECODE_LEN:
            return m.group(0)
        try:
            raw = bytes.fromhex(raw_hex)
            if _is_mostly_printable(raw):
                _mark("hex2bin")
                return repr(raw.decode("utf-8", errors="ignore"))
        except Exception:
            pass
        return m.group(0)

    current = _HEX2BIN_RE.sub(_hex_bin_sub, current)

    # 8. String.fromCharCode(...) & chr(...) chains
    def _charcode_sub(m: re.Match[str]) -> str:
        nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip().isdigit()]
        if nums and all(32 <= n <= 126 or n in (9, 10, 13) for n in nums):
            _mark("fromCharCode")
            return repr("".join(chr(n) for n in nums))
        return m.group(0)

    current = _JS_CHARCODE_RE.sub(_charcode_sub, current)

    def _chr_chain_sub(m: re.Match[str]) -> str:
        nums = [int(n) for n in re.findall(r"\d{1,3}", m.group(0))]
        if nums and all(32 <= n <= 126 or n in (9, 10, 13) for n in nums):
            _mark("chr_chain")
            return repr("".join(chr(n) for n in nums))
        return m.group(0)

    current = _CHR_CHAIN_RE.sub(_chr_chain_sub, current)

    # 9. Hex / Unicode escape sequences (only decode printable ASCII/UTF-8)
    def _hex_esc_sub(m: re.Match[str]) -> str:
        val = int(m.group(1), 16)
        if 32 <= val <= 126 or val in (9, 10, 13):
            _mark("hex_escape")
            return chr(val)
        return m.group(0)

    def _uni_esc_sub(m: re.Match[str]) -> str:
        val = int(m.group(1), 16)
        if 32 <= val <= 0x10FFFF:
            _mark("unicode_escape")
            return chr(val)
        return m.group(0)

    if len(_HEX_ESC_RE.findall(current)) >= 3:
        current = _HEX_ESC_RE.sub(_hex_esc_sub, current)
    if len(_UNI_ESC_RE.findall(current)) >= 3:
        current = _UNI_ESC_RE.sub(_uni_esc_sub, current)
    if len(_UNI_BRACE_RE.findall(current)) >= 2:
        current = _UNI_BRACE_RE.sub(_uni_esc_sub, current)

    # 10. Heavy URL percent-encoding clusters
    def _pct_sub(m: re.Match[str]) -> str:
        decoded = unquote(m.group(0))
        if decoded != m.group(0):
            _mark("url_percent_decode")
            return decoded
        return m.group(0)

    current = _PERCENT_RUN_RE.sub(_pct_sub, current)

    if len(current) > _MAX_DECODED_BYTES:
        current = current[:_MAX_DECODED_BYTES]
    return current, techniques


@dataclass
class DeobfuscationResult:
    """Output of iterative static deobfuscation and obfuscation scoring."""

    decoded_text: str
    rounds: int
    techniques: list[str] = field(default_factory=list)
    entropy: float = 0.0
    obfuscated: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def deobfuscate_text(text: str, *, max_rounds: int = 5) -> DeobfuscationResult:
    """Iteratively deobfuscate multi-language source without executing code."""
    raw = text or ""
    entropy = round(_shannon_entropy(raw), 3)
    current = raw
    all_techniques: list[str] = []
    rounds_run = 0

    for _ in range(max(1, min(int(max_rounds), 8))):
        next_text, techs = _decode_single_pass(current)
        if not techs or next_text == current:
            break
        rounds_run += 1
        for t in techs:
            if t not in all_techniques:
                all_techniques.append(t)
        current = next_text

    obfuscated = bool(all_techniques) or entropy >= 5.2
    return DeobfuscationResult(
        decoded_text=current,
        rounds=rounds_run,
        techniques=all_techniques,
        entropy=entropy,
        obfuscated=obfuscated,
    )


def extract_endpoints_and_assets(text: str, *, root_domain: str = "") -> dict:
    """Extract relative API routes, absolute HTTP/WS URLs, and hostnames."""
    routes: set[str] = set()
    urls: set[str] = set()
    hosts: set[str] = set()

    for m in _ROUTE_RE.finditer(text or ""):
        routes.add(m.group(1))
    for m in _ABS_URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;)")
        urls.add(u)
        try:
            host = normalize_hostname(urlsplit(u).hostname or "")
        except ValueError:
            host = ""
        if host and (not root_domain or is_subdomain_of(host, root_domain)):
            hosts.add(host)
    for m in _WS_URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;)")
        urls.add(u)
        try:
            host = normalize_hostname(urlsplit(u).hostname or "")
        except ValueError:
            host = ""
        if host and (not root_domain or is_subdomain_of(host, root_domain)):
            hosts.add(host)

    return {
        "routes": sorted(routes),
        "urls": sorted(urls),
        "hosts": sorted(hosts),
    }


def analyze_obfuscated_source(
    content: str,
    file_path: str = "<memory>",
    *,
    root_domain: str = "",
    max_rounds: int = 5,
) -> dict:
    """Full pipeline: deobfuscate -> StaticAnalyzer -> endpoint/asset extraction."""
    deob = deobfuscate_text(content, max_rounds=max_rounds)
    analyzer = StaticAnalyzer()

    seen: set[tuple[str, int, str]] = set()
    findings: list[dict] = []
    for text_variant, origin in ((content, "original"), (deob.decoded_text, "deobfuscated")):
        if origin == "deobfuscated" and deob.decoded_text == content:
            continue
        for sf in analyzer.scan_text(text_variant, file_path):
            key = (sf.rule_id, sf.line, sf.evidence)
            if key in seen:
                continue
            seen.add(key)
            item = sf.to_dict()
            item["source_layer"] = origin
            findings.append(item)

    assets = extract_endpoints_and_assets(
        (content or "") + "\n" + (deob.decoded_text if deob.decoded_text != content else ""),
        root_domain=root_domain,
    )
    return {
        "file_path": file_path,
        "deobfuscation": {
            "rounds": deob.rounds,
            "techniques": deob.techniques,
            "entropy": deob.entropy,
            "obfuscated": deob.obfuscated,
        },
        "findings": findings,
        "assets": assets,
    }
