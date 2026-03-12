"""
Tool Registry - Discovers and registers all available pentesting tools.
Provides LangChain-compatible tool wrappers for the agent system.
"""
import asyncio
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

from .nmap_tool import NmapTool
from .web_tools import (
    NiktoTool, GobusterTool, FeroxbusterTool,
    WhatWebTool, SQLMapTool, WPScanTool, CurlTool,
)
from .network_tools import (
    HydraTool, JohnTool, HashcatTool, NetcatTool,
    Enum4LinuxTool, SMBClientTool, MetasploitTool, SearchsploitTool,
)
from .osint_tools import (
    SubfinderTool, AmassTool, TheHarvesterTool,
    DNSReconTool, WhoisTool, WayfindTool, NucleiTool, HttpxTool,
)
from .research_tool import WebResearchTool
from .race_condition_tool import RaceConditionTool
from .cache_poisoning_tool import CachePoisoningTool
from .file_upload_tool import FileUploadTool
from .http_smuggling_tool import HTTPSmugglingTool
from .business_logic_tool import BusinessLogicTool
from .cors_tool import CORSTool
from .dns_tool import DNSTool

logger = logging.getLogger(__name__)

_async_executor = ThreadPoolExecutor(max_workers=4)


def _run_async(coro):
    """Run an async coroutine safely, even inside an already-running event loop."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # Already inside an event loop (e.g., agent framework) — run in a thread
        import concurrent.futures
        future = _async_executor.submit(asyncio.run, coro)
        return future.result(timeout=120)
    else:
        return asyncio.run(coro)


# ====== Pydantic Input Schemas for LangChain Tools ======

class TargetInput(BaseModel):
    target: str = Field(description="Target IP, hostname, or URL")

class TargetPortInput(BaseModel):
    target: str = Field(description="Target IP, hostname, or URL")
    ports: str = Field(default="", description="Port(s) to scan, e.g. '80,443,8080' or '1-1000'")

class URLInput(BaseModel):
    url: str = Field(description="Full URL to test")

class DomainInput(BaseModel):
    domain: str = Field(description="Domain name to enumerate")

class QueryInput(BaseModel):
    query: str = Field(description="Search query")

class DirScanInput(BaseModel):
    target: str = Field(description="Target URL")
    wordlist: str = Field(default="/usr/share/wordlists/dirb/common.txt", description="Wordlist path")
    extensions: str = Field(default="php,html,txt,js", description="File extensions")

class SQLMapInput(BaseModel):
    url: str = Field(description="URL with parameter to test, e.g. http://target.com/page?id=1")
    level: int = Field(default=3, description="SQLMap test level (1-5)")
    risk: int = Field(default=2, description="SQLMap risk level (1-3)")

class BruteForceInput(BaseModel):
    target: str = Field(description="Target IP or hostname")
    service: str = Field(description="Service to brute-force (ssh, ftp, http-post-form, etc)")
    userlist: str = Field(description="Path to username wordlist")
    passlist: str = Field(description="Path to password wordlist")

class CustomNmapInput(BaseModel):
    target: str = Field(description="Target IP, hostname, or URL")
    args: str = Field(description="Custom nmap arguments as a string")

class NucleiScanInput(BaseModel):
    target: str = Field(description="Target URL")
    severity: str = Field(default="critical,high,medium", description="Severity filter")


class ConcurrencyTestInput(BaseModel):
    url: str = Field(description="URL to test for race conditions")
    method: str = Field(default="POST", description="HTTP method")
    concurrency: int = Field(default=20, description="Number of concurrent requests")

class CachePoisonInput(BaseModel):
    url: str = Field(description="URL to test for cache poisoning")

class FileUploadTestInput(BaseModel):
    upload_url: str = Field(description="URL of the file upload endpoint")
    field_name: str = Field(default="file", description="Form field name for file upload")

class SmugglingTestInput(BaseModel):
    url: str = Field(description="URL to test for HTTP request smuggling")

class CORSTestInput(BaseModel):
    url: str = Field(description="URL to test for CORS misconfigurations")

class DNSTestInput(BaseModel):
    domain: str = Field(description="Domain to test for DNS security issues")

class BusinessLogicTestInput(BaseModel):
    url: str = Field(description="URL of the endpoint to test")
    method: str = Field(default="POST", description="HTTP method")


class ToolRegistry:
    """Registry that discovers available tools and provides LangChain wrappers."""

    def __init__(self):
        self._tool_instances: dict[str, Any] = {}
        self._langchain_tools: list[StructuredTool] = []
        self._research = WebResearchTool()
        # Pure-Python attack tools (no binary dependency)
        self._race_tool = RaceConditionTool()
        self._cache_tool = CachePoisoningTool()
        self._upload_tool = FileUploadTool()
        self._smuggling_tool = HTTPSmugglingTool()
        self._biz_tool = BusinessLogicTool()
        self._cors_tool = CORSTool()
        self._dns_tool = DNSTool()
        self._discover_tools()
        self._build_langchain_tools()

    def _discover_tools(self):
        """Discover which tools are available on the system."""
        tool_classes = [
            NmapTool, NiktoTool, GobusterTool, FeroxbusterTool,
            WhatWebTool, SQLMapTool, WPScanTool, CurlTool,
            HydraTool, JohnTool, HashcatTool, NetcatTool,
            Enum4LinuxTool, SMBClientTool, MetasploitTool, SearchsploitTool,
            SubfinderTool, AmassTool, TheHarvesterTool,
            DNSReconTool, WhoisTool, WayfindTool, NucleiTool, HttpxTool,
        ]

        for cls in tool_classes:
            instance = cls()
            self._tool_instances[instance.name] = instance
            if instance.is_available:
                logger.info(f"[Registry] Tool available: {instance.name}")
            else:
                logger.debug(f"[Registry] Tool not found: {instance.name} ({instance.binary_name})")

    def _build_langchain_tools(self):
        """Build LangChain tool wrappers for all available tools."""
        tools = []

        # === NMAP ===
        nmap = self._tool_instances.get("nmap")
        if nmap and nmap.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target: nmap.quick_scan(target).summary(),
                name="nmap_quick_scan",
                description="Quick TCP scan of top 1000 ports",
                args_schema=TargetInput,
            ))
            tools.append(StructuredTool.from_function(
                func=lambda target: nmap.full_scan(target).summary(),
                name="nmap_full_scan",
                description="Full port scan with service/version detection and OS fingerprinting",
                args_schema=TargetInput,
            ))
            tools.append(StructuredTool.from_function(
                func=lambda target, ports="": nmap.vuln_scan(target, ports).summary(),
                name="nmap_vuln_scan",
                description="Run NSE vulnerability scripts against target",
                args_schema=TargetPortInput,
            ))
            tools.append(StructuredTool.from_function(
                func=lambda target, args: nmap.custom_scan(target, args).summary(),
                name="nmap_custom",
                description="Run nmap with custom arguments",
                args_schema=CustomNmapInput,
            ))

        # === WEB TOOLS ===
        nikto = self._tool_instances.get("nikto")
        if nikto and nikto.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target: nikto.scan(target).summary(),
                name="nikto_scan",
                description="Web server vulnerability scan with Nikto",
                args_schema=TargetInput,
            ))

        gobuster = self._tool_instances.get("gobuster")
        if gobuster and gobuster.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target, wordlist="/usr/share/wordlists/dirb/common.txt", extensions="php,html,txt,js": gobuster.dir_scan(target, wordlist, extensions).summary(),
                name="gobuster_dir",
                description="Directory brute-force with Gobuster",
                args_schema=DirScanInput,
            ))
            tools.append(StructuredTool.from_function(
                func=lambda domain: gobuster.dns_scan(domain).summary(),
                name="gobuster_dns",
                description="DNS subdomain brute-force with Gobuster",
                args_schema=DomainInput,
            ))

        feroxbuster = self._tool_instances.get("feroxbuster")
        if feroxbuster and feroxbuster.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target, wordlist="/usr/share/wordlists/dirb/common.txt", extensions="php,html,txt,js": feroxbuster.scan(target, wordlist, extensions).summary(),
                name="feroxbuster_scan",
                description="Fast recursive content discovery with Feroxbuster",
                args_schema=DirScanInput,
            ))

        whatweb = self._tool_instances.get("whatweb")
        if whatweb and whatweb.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target: whatweb.scan(target).summary(),
                name="whatweb_scan",
                description="Web technology fingerprinting",
                args_schema=TargetInput,
            ))

        sqlmap = self._tool_instances.get("sqlmap")
        if sqlmap and sqlmap.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda url, level=3, risk=2: sqlmap.test_url(url, level, risk).summary(),
                name="sqlmap_test",
                description="Test URL for SQL injection vulnerabilities",
                args_schema=SQLMapInput,
            ))
            tools.append(StructuredTool.from_function(
                func=lambda target: sqlmap.test_forms(target).summary(),
                name="sqlmap_forms",
                description="Crawl and test all forms on a target for SQL injection",
                args_schema=TargetInput,
            ))

        wpscan = self._tool_instances.get("wpscan")
        if wpscan and wpscan.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target: wpscan.scan(target).summary(),
                name="wpscan_scan",
                description="WordPress security scan",
                args_schema=TargetInput,
            ))

        # === NETWORK TOOLS ===
        hydra = self._tool_instances.get("hydra")
        if hydra and hydra.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target, service, userlist, passlist: hydra.brute_force(target, service, userlist, passlist).summary(),
                name="hydra_bruteforce",
                description="Online password brute-force attack",
                args_schema=BruteForceInput,
            ))

        searchsploit = self._tool_instances.get("searchsploit")
        if searchsploit and searchsploit.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda query: searchsploit.search(query).summary(),
                name="searchsploit_search",
                description="Search ExploitDB for known exploits",
                args_schema=QueryInput,
            ))

        enum4linux = self._tool_instances.get("enum4linux")
        if enum4linux and enum4linux.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target: enum4linux.full_enum(target).summary(),
                name="enum4linux_scan",
                description="Full SMB/NetBIOS enumeration",
                args_schema=TargetInput,
            ))

        metasploit = self._tool_instances.get("metasploit")
        if metasploit and metasploit.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda query: metasploit.search_exploit(query).summary(),
                name="metasploit_search",
                description="Search Metasploit for exploit modules",
                args_schema=QueryInput,
            ))

        # === OSINT TOOLS ===
        subfinder = self._tool_instances.get("subfinder")
        if subfinder and subfinder.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda domain: subfinder.enumerate(domain).summary(),
                name="subfinder_enum",
                description="Passive subdomain enumeration",
                args_schema=DomainInput,
            ))

        amass = self._tool_instances.get("amass")
        if amass and amass.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda domain: amass.enum_passive(domain).summary(),
                name="amass_enum",
                description="In-depth DNS enumeration with Amass",
                args_schema=DomainInput,
            ))

        theharvester = self._tool_instances.get("theharvester")
        if theharvester and theharvester.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda domain: theharvester.harvest(domain).summary(),
                name="theharvester_scan",
                description="Harvest emails, subdomains, and names from public sources",
                args_schema=DomainInput,
            ))

        dnsrecon = self._tool_instances.get("dnsrecon")
        if dnsrecon and dnsrecon.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda domain: dnsrecon.standard(domain).summary(),
                name="dnsrecon_scan",
                description="DNS enumeration and zone transfer testing",
                args_schema=DomainInput,
            ))

        whois = self._tool_instances.get("whois")
        if whois and whois.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target: whois.lookup(target).summary(),
                name="whois_lookup",
                description="WHOIS domain/IP lookup",
                args_schema=TargetInput,
            ))

        nuclei = self._tool_instances.get("nuclei")
        if nuclei and nuclei.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda target, severity="critical,high,medium": nuclei.scan(target, severity).summary(),
                name="nuclei_scan",
                description="Fast template-based vulnerability scanner",
                args_schema=NucleiScanInput,
            ))

        waybackurls = self._tool_instances.get("waybackurls")
        if waybackurls and waybackurls.is_available:
            tools.append(StructuredTool.from_function(
                func=lambda domain: waybackurls.fetch(domain).summary(),
                name="waybackurls_fetch",
                description="Fetch historical URLs from the Wayback Machine",
                args_schema=DomainInput,
            ))

        # === RESEARCH TOOLS (always available - no binary dependency) ===

        tools.append(StructuredTool.from_function(
            func=lambda query: _run_async(self._research.search_cve(query)),
            name="cve_lookup",
            description="Look up CVE details from NVD (National Vulnerability Database)",
            args_schema=QueryInput,
        ))
        tools.append(StructuredTool.from_function(
            func=lambda query: _run_async(self._research.search_vulnerability(query)),
            name="vulnerability_research",
            description="Research vulnerabilities across multiple sources (NVD, ExploitDB, GitHub)",
            args_schema=QueryInput,
        ))
        tools.append(StructuredTool.from_function(
            func=lambda url: _run_async(self._research.get_security_headers(url)),
            name="security_headers_check",
            description="Check security headers of a URL",
            args_schema=URLInput,
        ))
        tools.append(StructuredTool.from_function(
            func=lambda url: _run_async(self._research.fetch_url(url)),
            name="fetch_webpage",
            description="Fetch and read content from a URL",
            args_schema=URLInput,
        ))
        tools.append(StructuredTool.from_function(
            func=lambda query: _run_async(self._research.search_github_exploits(query)),
            name="github_exploit_search",
            description="Search GitHub for PoC exploits and security tools",
            args_schema=QueryInput,
        ))

        # === PURE-PYTHON ATTACK TOOLS (always available) ===

        tools.append(StructuredTool.from_function(
            func=lambda url, method="POST", concurrency=20: _run_async(
                self._race_tool.test_race_condition(url, method, concurrency=concurrency)
            ),
            name="race_condition_test",
            description="Test an endpoint for race conditions by sending concurrent requests",
            args_schema=ConcurrencyTestInput,
        ))

        tools.append(StructuredTool.from_function(
            func=lambda url: _run_async(self._cache_tool.test_unkeyed_headers(url)),
            name="cache_poisoning_test",
            description="Test for web cache poisoning via unkeyed headers",
            args_schema=CachePoisonInput,
        ))

        tools.append(StructuredTool.from_function(
            func=lambda upload_url, field_name="file": _run_async(
                self._upload_tool.test_extension_bypass(upload_url, field_name)
            ),
            name="file_upload_test",
            description="Test file upload endpoint for extension bypass and path traversal",
            args_schema=FileUploadTestInput,
        ))

        tools.append(StructuredTool.from_function(
            func=lambda url: _run_async(self._smuggling_tool.test_all(url)),
            name="http_smuggling_test",
            description="Test for HTTP request smuggling (CL.TE, TE.CL, TE.TE desync)",
            args_schema=SmugglingTestInput,
        ))

        tools.append(StructuredTool.from_function(
            func=lambda url: _run_async(self._cors_tool.test_all(url)),
            name="cors_test",
            description="Test for CORS misconfigurations (null origin, regex bypass, wildcard)",
            args_schema=CORSTestInput,
        ))

        tools.append(StructuredTool.from_function(
            func=lambda domain: _run_async(self._dns_tool.test_all(domain)),
            name="dns_security_test",
            description="Test DNS security: zone transfers, subdomain takeover, DNSSEC, rebinding",
            args_schema=DNSTestInput,
        ))

        self._langchain_tools = tools
        logger.info(f"[Registry] {len(tools)} LangChain tools registered")

    def get_langchain_tools(self) -> list[StructuredTool]:
        """Get all available LangChain tools for agent use."""
        return self._langchain_tools

    def get_tool(self, name: str):
        """Get a raw tool instance by name."""
        return self._tool_instances.get(name)

    def list_available(self) -> list[str]:
        """List names of available tools."""
        return [name for name, tool in self._tool_instances.items() if tool.is_available]

    def list_all(self) -> dict[str, bool]:
        """List all tools and their availability."""
        return {name: tool.is_available for name, tool in self._tool_instances.items()}

    def status(self) -> str:
        """Pretty-print tool availability."""
        lines = ["=== Tool Availability ==="]
        for name, available in self.list_all().items():
            mark = "+" if available else "-"
            lines.append(f"  {mark} {name}")
        lines.append(f"\n  {len(self.list_available())} / {len(self._tool_instances)} tools available")
        lines.append(f"  {len(self._langchain_tools)} LangChain tools registered (includes research tools)")
        return "\n".join(lines)


# Global registry
tool_registry = ToolRegistry()
