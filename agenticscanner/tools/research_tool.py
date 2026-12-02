"""Legacy research clients with explicit failures and protected-session denial."""
import asyncio
import re
from urllib.parse import urlsplit

import httpx
from bs4 import BeautifulSoup

from agenticscanner.infra.ssh_policy import ssh_policy_active


class ResearchError(RuntimeError):
    """Source/reason-only failure; no URLs, queries or credentials in errors."""
    SOURCES = frozenset({"nvd", "exploitdb", "github", "cvetrends", "url", "headers", "research"})
    REASONS = frozenset({"protected_execution_blocked", "invalid_input", "http_error",
                         "transport_error", "invalid_response", "unexpected_error"})

    def __init__(self, source, reason, status_code=None):
        self.source = source if source in self.SOURCES else "research"
        self.reason = reason if reason in self.REASONS else "unexpected_error"
        self.status_code = status_code if type(status_code) is int and 100 <= status_code <= 599 else None
        super().__init__(f"{self.source}: {self.reason}")

    def to_dict(self):
        result = {"source": self.source, "reason": self.reason}
        if self.status_code is not None:
            result["status_code"] = self.status_code
        return result


def _guard(source):
    if ssh_policy_active():
        raise ResearchError(source, "protected_execution_blocked")


def _query(value, source):
    if not isinstance(value, str) or not value.strip() or len(value) > 2000 or any(ord(c) < 32 for c in value):
        raise ResearchError(source, "invalid_input")
    return value.strip()


def _url(value, source):
    if not isinstance(value, str) or len(value) > 8192 or any(ord(c) < 32 for c in value):
        raise ResearchError(source, "invalid_input")
    try:
        parsed = urlsplit(value)
        valid = parsed.scheme in {"http", "https"} and parsed.hostname and not parsed.username and not parsed.password
        parsed.port
    except ValueError:
        valid = False
    if not valid:
        raise ResearchError(source, "invalid_input")
    return value


class WebResearchTool:
    """Research services have no reviewed protected control-plane policy yet."""
    name = "web_research"
    description = "Search the internet for security information, CVEs, exploits, and documentation"

    def __init__(self):
        self.headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"}

    async def _get(self, source, url, *, params=None, follow_redirects=False, timeout=30):
        _guard(source)
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=follow_redirects) as client:
                response = await client.get(url, params=params, headers=self.headers)
                if not 200 <= response.status_code < 300:
                    raise ResearchError(source, "http_error", response.status_code)
                return response
        except ResearchError:
            raise
        except httpx.HTTPError:
            raise ResearchError(source, "transport_error") from None
        except Exception:
            raise ResearchError(source, "unexpected_error") from None

    @staticmethod
    def _json(response, source):
        try:
            result = response.json()
            if not isinstance(result, dict):
                raise ValueError("invalid object")
            return result
        except Exception:
            raise ResearchError(source, "invalid_response") from None

    async def search_cve(self, cve_id: str) -> dict:
        _guard("nvd")
        if not isinstance(cve_id, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve_id, re.IGNORECASE):
            raise ResearchError("nvd", "invalid_input")
        cve_id = cve_id.upper()
        response = await self._get("nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve_id})
        data = self._json(response, "nvd")
        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise ResearchError("nvd", "invalid_response")
        if not vulns:
            return {"cve_id": cve_id, "found": False}
        try:
            cve = vulns[0]["cve"]
            if cve["id"].upper() != cve_id:
                raise ValueError("mismatched identity")
            descriptions = cve["descriptions"]
            if not isinstance(descriptions, list) or any(not isinstance(d, dict) or not isinstance(d.get("lang"), str) or not isinstance(d.get("value"), str) for d in descriptions):
                raise ValueError("invalid descriptions")
            description = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description")
            metrics = cve.get("metrics", {})
            if not isinstance(metrics, dict):
                raise ValueError("invalid metrics")
            score = None
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics:
                    score = metrics[key][0]["cvssData"]["baseScore"]
                    if type(score) not in (int, float) or not 0 <= score <= 10:
                        raise ValueError("invalid score")
                    break
            refs = cve.get("references", [])
            if not isinstance(refs, list) or any(not isinstance(ref, dict) or not isinstance(ref.get("url"), str) for ref in refs):
                raise ValueError("invalid references")
            return {"cve_id": cve_id, "description": description, "cvss_score": score,
                    "references": [ref["url"] for ref in refs]}
        except (KeyError, TypeError, ValueError, IndexError, AttributeError):
            raise ResearchError("nvd", "invalid_response") from None

    async def search_exploitdb(self, query: str) -> list[dict]:
        _guard("exploitdb")
        query = _query(query, "exploitdb")
        response = await self._get("exploitdb", "https://exploit-db.com/search", params={"q": query}, follow_redirects=True)
        try:
            soup = BeautifulSoup(response.text, "html.parser")
            table = soup.select_one("table tbody")
            if table is None:
                raise ValueError("missing results table")
            rows = table.find_all("tr", recursive=False)
            if len(rows) == 1 and rows[0].select_one("td.dataTables_empty"):
                return []
            if not rows:
                raise ValueError("unpopulated JavaScript table is not an empty result")
            results = []
            for row in rows[:10]:
                cols = row.find_all("td", recursive=False)
                if len(cols) < 5:
                    raise ValueError("invalid result row")
                results.append({"id": cols[0].get_text(strip=True), "description": cols[4].get_text(strip=True),
                                "type": cols[5].get_text(strip=True) if len(cols) > 5 else "",
                                "platform": cols[6].get_text(strip=True) if len(cols) > 6 else ""})
            return results
        except Exception:
            raise ResearchError("exploitdb", "invalid_response") from None

    async def search_github_exploits(self, query: str) -> list[dict]:
        _guard("github")
        query = _query(query, "github")
        response = await self._get("github", "https://api.github.com/search/repositories",
                                   params={"q": query + " exploit poc", "sort": "stars", "per_page": 10})
        data = self._json(response, "github")
        try:
            items = data["items"]
            if not isinstance(items, list) or data.get("incomplete_results", False) is not False:
                raise ValueError("incomplete results")
            result = []
            for item in items[:10]:
                if (not isinstance(item, dict) or not isinstance(item["full_name"], str)
                        or not isinstance(item["html_url"], str) or type(item["stargazers_count"]) is not int
                        or item["stargazers_count"] < 0
                        or item.get("description") is not None and not isinstance(item.get("description"), str)
                        or item.get("language") is not None and not isinstance(item.get("language"), str)):
                    raise ValueError("invalid repository")
                result.append({"name": item["full_name"], "url": item["html_url"],
                               "description": item.get("description", ""), "stars": item["stargazers_count"],
                               "language": item.get("language", "")})
            return result
        except (KeyError, TypeError, ValueError):
            raise ResearchError("github", "invalid_response") from None

    async def fetch_url(self, url: str) -> str:
        _guard("url")
        response = await self._get("url", _url(url, "url"), follow_redirects=True)
        return response.text[:10000]

    async def search_cvetrends(self) -> list[dict]:
        _guard("cvetrends")
        response = await self._get("cvetrends", "https://cvetrends.com/api/cves/24hrs")
        data = self._json(response, "cvetrends").get("data")
        if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
            raise ResearchError("cvetrends", "invalid_response")
        return data[:10]

    async def search_vulnerability(self, query: str) -> dict:
        _guard("research")
        query = _query(query, "research")
        results = {"query": query, "cve_results": [], "exploitdb_results": [], "github_pocs": [], "source_status": {}}
        tasks = [("exploitdb", "exploitdb_results", self.search_exploitdb(query)),
                 ("github", "github_pocs", self.search_github_exploits(query))]
        if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", query, re.IGNORECASE):
            tasks.insert(0, ("nvd", "cve_results", self.search_cve(query)))
        else:
            results["source_status"]["nvd"] = {"status": "skipped", "reason": "query_is_not_cve_id"}
        values = await asyncio.gather(*(task for _source, _field, task in tasks), return_exceptions=True)
        for (source, field, _task), value in zip(tasks, values):
            if isinstance(value, asyncio.CancelledError):
                raise value
            if isinstance(value, BaseException):
                error = value if isinstance(value, ResearchError) else ResearchError(source, "unexpected_error")
                results["source_status"][source] = {"status": "error", "error": error.to_dict()}
            else:
                results[field] = ([] if value.get("found") is False else [value]) if source == "nvd" else value
                results["source_status"][source] = {"status": "success", "count": len(results[field])}
        states = [state["status"] for state in results["source_status"].values() if state["status"] != "skipped"]
        results["status"] = "success" if all(state == "success" for state in states) else "error" if all(state == "error" for state in states) else "partial"
        return results

    async def get_security_headers(self, url: str) -> dict:
        _guard("headers")
        url = _url(url, "headers")
        response = await self._get("headers", url, follow_redirects=True, timeout=15)
        names = ("Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
                 "X-Frame-Options", "X-XSS-Protection", "Referrer-Policy", "Permissions-Policy",
                 "Cross-Origin-Embedder-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy")
        found = {header: response.headers[header] for header in names if response.headers.get(header)}
        return {"url": url, "status_code": response.status_code,
                "server": response.headers.get("Server", "Not disclosed"), "present_headers": found,
                "missing_headers": [header for header in names if header not in found],
                "score": f"{len(found)}/{len(names)}"}
