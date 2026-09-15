"""
Evaluation / benchmark harness (A.1).

You cannot improve what you cannot measure. This module runs the autonomous engine
against targets whose vulnerabilities are KNOWN, and scores:

  * COVERAGE   — did it find the vulnerabilities it was supposed to find?
  * VERIFIED   — how many findings survived the verifier (real, not FP)?
  * EXTRA      — findings outside the known set (bonus real vulns OR false positives)

Run it after every change so "smarter" stops being a guess and becomes a number.

Targets here are the public, intentionally-vulnerable Acunetix test sites (reachable
from the Kali box). You can add self-hosted DVWA / OWASP Juice Shop entries the same way.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


# ── Benchmark definitions ───────────────────────────────────────────────────
# Each benchmark lists the vulnerability CATEGORIES the scanner is EXPECTED to find,
# at the level the engine reports them (sqli, xss, lfi, ...). `where` is a human hint.
BENCHMARKS: list[dict] = [
    {
        "name": "testphp.vulnweb.com",
        "target": "http://testphp.vulnweb.com",
        "tech": ["php", "nginx"],
        "expected": [
            {"category": "sqli", "where": "listproducts.php?cat= , artists.php?artist= , product.php?pic="},
            {"category": "xss",  "where": "search.php?test= (reflected), guestbook (stored)"},
        ],
    },
    {
        "name": "testaspnet.vulnweb.com",
        "target": "http://testaspnet.vulnweb.com",
        "tech": ["dotnet", "iis", "mssql"],
        "expected": [
            {"category": "sqli", "where": "ReadNews.aspx?id= , Comments.aspx?id="},
            {"category": "xss",  "where": "comment / search fields"},
        ],
    },
    {
        "name": "testasp.vulnweb.com",
        "target": "http://testasp.vulnweb.com",
        "tech": ["asp", "iis", "mssql"],
        "expected": [
            {"category": "sqli", "where": "showforum.asp?id= , showthread.asp?id= (known real SQLi)"},
            {"category": "xss",  "where": "search / comment fields"},
        ],
    },
    {
        "name": "testphp.vulnweb.com (headers baseline)",
        "target": "http://testphp.vulnweb.com",
        "tech": ["php"],
        "expected": [
            {"category": "headers", "where": "missing security headers (low-severity sanity check)"},
        ],
    },
]

# Category synonyms so scoring is robust to how the engine labels a finding.
_SYNONYMS = {
    "sqli": {"sqli", "sql_injection", "sqlinjection", "sql"},
    "xss": {"xss", "cross_site_scripting", "reflected_xss", "stored_xss", "dom_xss"},
    "lfi": {"lfi", "path_traversal", "file_inclusion"},
    "headers": {"headers", "missing_headers", "security_headers", "info"},
    "idor": {"idor", "bola"},
    "ssrf": {"ssrf"},
    "rce": {"rce", "command_injection", "os_command_injection"},
    "ssti": {"ssti", "template_injection"},
}


def _canon(cat: str) -> str:
    c = (cat or "").lower().strip()
    for canon, alts in _SYNONYMS.items():
        if c in alts or c == canon:
            return canon
    return c


@dataclass
class BenchResult:
    name: str
    target: str
    coverage: float
    expected: list[str]
    hits: list[str]
    missed: list[str]
    extra: list[str]
    verified: int
    total_findings: int
    error: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()

    def line(self) -> str:
        if self.error:
            return f"  {self.name:<34} ERROR: {self.error[:60]}"
        pct = f"{self.coverage*100:>3.0f}%"
        return (f"  {self.name:<34} coverage {pct}  "
                f"hits={self.hits} missed={self.missed}  "
                f"verified={self.verified}/{self.total_findings}  extra={self.extra}")


def score(findings: list[dict], expected: list[dict]) -> dict:
    """Score a set of engine findings against a benchmark's expected categories."""
    found = {_canon(f.get("category", "")) for f in findings if f.get("category")}
    exp = {_canon(e["category"]) for e in expected}
    hits = exp & found
    return {
        "coverage": (len(hits) / len(exp)) if exp else 0.0,
        "expected": sorted(exp),
        "hits": sorted(hits),
        "missed": sorted(exp - found),
        "extra": sorted(found - exp),
        "verified": sum(1 for f in findings if f.get("verified")),
        "total_findings": len(findings),
    }


async def run_benchmark(bench: dict, iterations: int = 12) -> BenchResult:
    """Run the autonomous engine against one benchmark target and score it."""
    # Local import to avoid a heavy import chain when the harness is only inspected.
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
    try:
        eng = AgenticPentestEngine(
            target=bench["target"], max_iterations=iterations,
            output_dir="./reports/eval", enable_rag=False,
        )
        result = await eng.run()
        findings = result.get("findings", []) or []
        # normalise: findings may be Finding objects or dicts
        norm = []
        for f in findings:
            if isinstance(f, dict):
                norm.append(f)
            else:
                norm.append({"category": getattr(f, "category", ""),
                             "verified": getattr(f, "verified", False),
                             "severity": getattr(f, "severity", "")})
        s = score(norm, bench["expected"])
        return BenchResult(name=bench["name"], target=bench["target"], **s)
    except Exception as e:  # keep the harness alive across targets
        logger.error(f"[Eval] {bench['name']} failed: {e}", exc_info=True)
        return BenchResult(name=bench["name"], target=bench["target"], coverage=0.0,
                           expected=[], hits=[], missed=[], extra=[], verified=0,
                           total_findings=0, error=str(e))


async def run_all(iterations: int = 12, only: str = "") -> dict:
    """Run every benchmark (optionally filtered by substring `only`) and print a scorecard."""
    benches = [b for b in BENCHMARKS if not only or only.lower() in b["name"].lower()]
    results: list[BenchResult] = []
    print(f"\n{'='*78}\n  EVAL HARNESS — {len(benches)} benchmark(s), {iterations} iterations each\n{'='*78}")
    for b in benches:
        print(f"\n[eval] running: {b['name']}  (expected: {[e['category'] for e in b['expected']]})")
        r = await run_benchmark(b, iterations=iterations)
        results.append(r)
        print(r.line())

    cov = [r.coverage for r in results if not r.error]
    avg = (sum(cov) / len(cov)) if cov else 0.0
    print(f"\n{'='*78}\n  SCORECARD")
    for r in results:
        print(r.line())
    print(f"\n  AVERAGE COVERAGE: {avg*100:.0f}%  "
          f"({sum(len(r.hits) for r in results)} known vulns found across {len(results)} targets)")
    print(f"{'='*78}\n")

    summary = {"iterations": iterations, "average_coverage": avg,
               "results": [r.to_dict() for r in results]}
    try:
        out = Path("./reports/eval"); out.mkdir(parents=True, exist_ok=True)
        (out / "eval_scorecard.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"  Scorecard saved: reports/eval/eval_scorecard.json")
    except Exception:
        pass
    return summary


if __name__ == "__main__":
    import sys
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 12
    only = sys.argv[2] if len(sys.argv) > 2 else ""
    asyncio.run(run_all(iterations=iters, only=only))
