"""
Internet research tool - Web scraping, CVE lookup, ExploitDB search.
"""
import asyncio
import logging
import re
from typing import Optional
import httpx
from bs4 import BeautifulSoup
from .base import BaseTool, ToolResult

logger = logging.getLogger(__name__)


class WebResearchTool:
    """Internet research capabilities for security research."""

    name = "web_research"
    description = "Search the internet for security information, CVEs, exploits, and documentation"

    def __init__(self):
        self.headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
        }

    async def search_cve(self, cve_id: str) -> dict:
        """Look up CVE details from NVD."""
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        async with httpx.AsyncClient(timeout=30) as client:
            try:
                resp = await client.get(url, headers=self.headers)
                if resp.status_code == 200:
                    data = resp.json()
                    vulns = data.get("vulnerabilities", [])
                    if vulns:
                        cve_data = vulns[0].get("cve", {})
                        descriptions = cve_data.get("descriptions", [])
                        desc = next(
                            (d["value"] for d in descriptions if d["lang"] == "en"),
                            "No description",
                        )
                        metrics = cve_data.get("metrics", {})
                        cvss_score = None
                        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                            if key in metrics:
                                cvss_score = metrics[key][0].get("cvssData", {}).get("baseScore")
                                break
                        return {
                            "cve_id": cve_id,
                            "description": desc,
                            "cvss_score": cvss_score,
                            "references": [
                                ref.get("url") for ref in cve_data.get("references", [])
                            ],
                        }
            except Exception as e:
                logger.warning(f"CVE lookup failed: {e}")
        return {"cve_id": cve_id, "error": "Lookup failed"}

    async def search_exploitdb(self, query: str) -> list[dict]:
        """Search ExploitDB for exploits."""
        url = f"https://exploit-db.com/search?q={query}"
        async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
            try:
                resp = await client.get(url, headers=self.headers)
                soup = BeautifulSoup(resp.text, "html.parser")
                results = []
                for row in soup.select("table tbody tr")[:10]:
                    cols = row.find_all("td")
                    if len(cols) >= 5:
                        results.append({
                            "id": cols[0].get_text(strip=True),
                            "description": cols[4].get_text(strip=True),
                            "type": cols[5].get_text(strip=True) if len(cols) > 5 else "",
                            "platform": cols[6].get_text(strip=True) if len(cols) > 6 else "",
                        })
                return results
            except Exception as e:
                logger.warning(f"ExploitDB search failed: {e}")
        return []

    async def search_github_exploits(self, query: str) -> list[dict]:
        """Search GitHub for PoC exploits."""
        url = f"https://api.github.com/search/repositories?q={query}+exploit+poc&sort=stars&per_page=10"
        async with httpx.AsyncClient(timeout=30) as client:
            try:
                resp = await client.get(url, headers=self.headers)
                if resp.status_code == 200:
                    data = resp.json()
                    results = []
                    for item in data.get("items", []):
                        results.append({
                            "name": item["full_name"],
                            "url": item["html_url"],
                            "description": item.get("description", ""),
                            "stars": item["stargazers_count"],
                            "language": item.get("language", ""),
                        })
                    return results
            except Exception as e:
                logger.warning(f"GitHub search failed: {e}")
        return []

    async def fetch_url(self, url: str) -> str:
        """Fetch raw content from a URL."""
        async with httpx.AsyncClient(timeout=30, follow_redirects=True) as client:
            try:
                resp = await client.get(url, headers=self.headers)
                return resp.text[:10000]  # Limit to 10K chars
            except Exception as e:
                return f"Error fetching URL: {e}"

    async def search_cvetrends(self) -> list[dict]:
        """Get trending CVEs from cvetrends.com."""
        url = "https://cvetrends.com/api/cves/24hrs"
        async with httpx.AsyncClient(timeout=30) as client:
            try:
                resp = await client.get(url, headers=self.headers)
                if resp.status_code == 200:
                    data = resp.json()
                    return data.get("data", [])[:10]
            except Exception as e:
                logger.warning(f"CVE trends failed: {e}")
        return []

    async def search_vulnerability(self, query: str) -> dict:
        """General vulnerability research combining multiple sources."""
        results = {
            "query": query,
            "cve_results": [],
            "exploitdb_results": [],
            "github_pocs": [],
        }

        # Check if query is a CVE ID
        cve_match = re.match(r"CVE-\d{4}-\d+", query, re.IGNORECASE)
        if cve_match:
            cve_data = await self.search_cve(cve_match.group())
            results["cve_results"] = [cve_data]

        # Search ExploitDB and GitHub in parallel
        exploitdb_task = self.search_exploitdb(query)
        github_task = self.search_github_exploits(query)

        exploitdb_results, github_results = await asyncio.gather(
            exploitdb_task, github_task, return_exceptions=True
        )

        if isinstance(exploitdb_results, list):
            results["exploitdb_results"] = exploitdb_results
        if isinstance(github_results, list):
            results["github_pocs"] = github_results

        return results

    async def get_security_headers(self, url: str) -> dict:
        """Check security headers of a URL."""
        security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "X-XSS-Protection",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Embedder-Policy",
            "Cross-Origin-Opener-Policy",
            "Cross-Origin-Resource-Policy",
        ]

        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            try:
                resp = await client.get(url, headers=self.headers)
                found = {}
                missing = []
                for header in security_headers:
                    value = resp.headers.get(header)
                    if value:
                        found[header] = value
                    else:
                        missing.append(header)
                return {
                    "url": url,
                    "status_code": resp.status_code,
                    "server": resp.headers.get("Server", "Not disclosed"),
                    "present_headers": found,
                    "missing_headers": missing,
                    "score": f"{len(found)}/{len(security_headers)}",
                }
            except Exception as e:
                return {"url": url, "error": str(e)}
