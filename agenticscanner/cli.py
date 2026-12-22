"""
AgenticScanner CLI v7 - Full-featured command-line interface.

Commands:
  hunt       - Multi-target bug bounty scan (wildcard, file, batch)
  bounty     - HackerOne / BugCrowd platform integration
  scan       - Single target agentic pentest (v7 engine)
  resume     - Resume interrupted scan session
  sessions   - List saved scan sessions
  ai         - Interactive AI chat (ask anything, AI decides tools)
  scope      - Scope management (resolve wildcards, probe alive)
  rag-seed   - Seed RAG knowledge base
  rag-ingest - Ingest files / URLs into RAG
  rag-bootstrap - Ingest the versioned local repository corpus
  rag-ingest-scans - Import historical JSON scan reports into RAG
  evaluate-rag - Run deterministic retrieval/trust regression benchmark
  rag-status - Show RAG initialization and collection status
  rag-query  - Search the local RAG knowledge base
  ai-test    - Test AI provider connectivity
  status     - System status (tools, AI, SSH, features)
  tools      - List available tools
  zap        - OWASP ZAP integration
  burp       - Burp Suite integration

Usage:
  agenticscanner hunt targets.txt --name vodafone-bounty --legacy
  agenticscanner hunt "*.vodafone.com" "*.vodacom.co.za" --concurrent 3 --legacy
  agenticscanner scan http://target.com --iterations 50 --rag --legacy
  agenticscanner resume
  agenticscanner sessions
  agenticscanner ai
  agenticscanner scope "*.example.com" --legacy
  agenticscanner zap http://target.com --legacy
"""
import asyncio
import json
import os
import signal
import sys
import logging
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Optional
from agenticscanner.infra.session_runtime import own_cli_resources, track_cli_resource

# #17: never crash on emoji (⚠, ✓, …) hitting a legacy Windows console (cp1254). Keep the
# console encoding but substitute unencodable chars instead of raising UnicodeEncodeError.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass
# Load .env for EVERY CLI command up front. Without this, commands that don't import the
# engine/config (rag-fetch, rag-ingest) ignored .env settings like RAG_EMBEDDER=cpu — so
# rag-fetch wasted minutes probing an unreachable Ollama embedder before falling back to CPU.
try:
    from dotenv import load_dotenv as _load_dotenv
    _load_dotenv()
except Exception:
    pass
# #17: silence chromadb/posthog telemetry so it does not throw an atexit traceback on shutdown.
os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")
os.environ.setdefault("CHROMA_TELEMETRY_IMPL", "none")
try:
    import posthog as _posthog
    _posthog.disabled = True
except Exception:
    pass

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Prompt, Confirm
from rich.markdown import Markdown
from rich.markup import escape
from rich import print as rprint

app = typer.Typer(
    name="agenticscanner",
    help="AgenticScanner - Autonomous AI Pentester & Bug Bounty Hunter",
    add_completion=False,
)
console = Console()

BANNER = """
[bold red]
    ___                   __  _      _____                                 
   /   |____ ____  ____  / /_(_)____/ ___/_________ _____  ____  ___  _____
  / /| / __ `/ _ \\/ __ \\/ __/ / ___/\\__ \\/ ___/ __ `/ __ \\/ __ \\/ _ \\/ ___/
 / ___ / /_/ /  __/ / / / /_/ / /__ ___/ / /__/ /_/ / / / / / / /  __/ /    
/_/  |_\\__, /\\___/_/ /_/\\__/_/\\___//____/\\___/\\__,_/_/ /_/_/ /_/\\___/_/     
      /____/                                                                
[/bold red]
[bold cyan]  Autonomous AI Pentester v7[/bold cyan]
[dim]  Engine v7 | Verification | OOB Detection | CVE Intel | WAF Evasion | Browser | RAG[/dim]
"""


def setup_logging(level: str = "INFO"):
    """Configure logging."""
    # Use UTF-8 for file handler and a safe stream handler to avoid
    # UnicodeEncodeError on Windows consoles (cp1252 can't handle →, — etc.)
    stream_handler = logging.StreamHandler(
        open(sys.stdout.fileno(), mode="w", encoding="utf-8", closefd=False)
    )
    file_handler = logging.FileHandler(
        "agenticscanner.log", mode="a", encoding="utf-8"
    )
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        handlers=[stream_handler, file_handler],
    )
    # Suppress noisy library loggers that dump full request payloads
    for noisy in ("openai", "httpx", "httpcore", "paramiko", "urllib3", "groq"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _ensure_ssh(*, connect: bool = True):
    """Configure the selected SSH runner; optionally establish the connection."""
    from agenticscanner.tools.ssh_executor import ssh_executor, SSHConfig
    from agenticscanner.config import config
    
    if not ssh_executor.is_configured:
        ssh_cfg = SSHConfig(
            enabled=config.ssh.enabled, host=config.ssh.host,
            port=config.ssh.port, username=config.ssh.username,
            password=config.ssh.password, key_file=config.ssh.key_file,
            timeout=config.ssh.timeout,
            runner_profile=config.ssh.runner_profile,
        )
        ssh_executor.configure(ssh_cfg)
    if connect:
        ssh_executor.connect()


def _startup_health_check(verbose: bool = False):
    """Run startup health check — validate config and report module availability."""
    from agenticscanner.config import config as app_config

    # Config validation
    warnings = app_config.validate()
    if warnings:
        console.print(f"[yellow]Config warnings ({len(warnings)}):[/yellow]")
        for w in warnings:
            console.print(f"  [yellow]⚠ {w}[/yellow]")

    # Module availability check
    _modules = {
        "Context Compressor": "agenticscanner.infra.context_compressor.ContextCompressor",
        "Exploit Chain": "agenticscanner.scanners.exploit_chain.ExploitChain",
        "Bounty Report": "agenticscanner.reporting.bounty_report.BountyReportGenerator",
        "Deduplicator": "agenticscanner.infra.deduplicator.FindingDeduplicator",
        "OOB Server": "agenticscanner.infra.oob_server.OOBServer",
        "Finding Verifier": "agenticscanner.scanners.verifier.FindingVerifier",
        "CVE Lookup": "agenticscanner.intel.cve_lookup.CVELookup",
        "Browser Automation": "agenticscanner.tools.browser_automation.ModernWebScanner",
        "API Security": "agenticscanner.tools.api_security_tool.APISecurityTool",
        "Auth Attack": "agenticscanner.tools.auth_attack_tool.AuthAttackTool",
        "RAG System": "agenticscanner.intel.rag.RAGSystem",
        "Secret Manager": "agenticscanner.infra.secret_manager.SecretManager",
        "Exporter": "agenticscanner.reporting.exporter.export_report",
    }

    available = []
    missing = []
    for name, import_path in _modules.items():
        module_path, _, attr = import_path.rpartition(".")
        try:
            mod = __import__(module_path, fromlist=[attr])
            if getattr(mod, attr, None) is not None:
                available.append(name)
            else:
                missing.append(name)
        except (ImportError, Exception):
            missing.append(name)

    if verbose:
        console.print(f"[green]Active modules ({len(available)}):[/green] {', '.join(available)}")
    if missing:
        console.print(f"[dim]Inactive modules ({len(missing)}): {', '.join(missing)}[/dim]")

    # SecretManager status
    if app_config.secret_manager:
        console.print("[green]SecretManager: Active — credentials will be masked in logs/reports[/green]")
    else:
        console.print("[yellow]⚠ SecretManager: Inactive — credentials may appear in plaintext[/yellow]")


# ═══════════════════════════════════════════════════════════════
# HUNT - Multi-target bug bounty scanning
# ═══════════════════════════════════════════════════════════════

@app.command()
def hunt(
    targets: list[str] = typer.Argument(..., help="Targets: URLs, domains, wildcards (*.example.com), or path to targets.txt file"),
    name: str = typer.Option("", "--name", "-n", help="Bug bounty program name"),
    concurrent: int = typer.Option(2, "--concurrent", "-c", help="Max concurrent scans"),
    iterations: int = typer.Option(30, "--iterations", "-i", help="Max iterations per target"),
    output: str = typer.Option("./reports", "--output", "-o", help="Output directory"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    legacy: bool = typer.Option(False, "--legacy", help="Explicit unprotected compatibility mode"),
):
    """
    Multi-target bug bounty scan.
    
    Supports: domains, wildcards (*.example.com), URLs, IPs, CIDR, target files.
    
    Examples:\n
      agenticscanner hunt targets.txt --legacy\n
      agenticscanner hunt "*.vodafone.com" --name vodafone --concurrent 3 --legacy\n
      agenticscanner hunt http://target1.com http://target2.com -i 50 --legacy\n
      agenticscanner hunt 10.0.0.0/24 --iterations 20 --legacy
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)

    # Check if first target is a file
    all_targets = []
    for t in targets:
        if Path(t).exists() and Path(t).is_file():
            console.print(f"[cyan]Loading targets from: {t}[/cyan]")
            try:
                for line in Path(t).read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        all_targets.append(line)
            except Exception as e:
                console.print(f"[red]Error reading {t}: {e}[/red]")
                raise typer.Exit(1)
        else:
            all_targets.append(t)

    if not all_targets:
        console.print("[red]No targets provided![/red]")
        raise typer.Exit(1)

    # Display config
    console.print(Panel(
        f"[bold]Targets:[/bold] {len(all_targets)}\n"
        f"[bold]Name:[/bold] {name or 'auto'}\n"
        f"[bold]Concurrent:[/bold] {concurrent}\n"
        f"[bold]Iterations/target:[/bold] {iterations}\n"
        f"[bold]Output:[/bold] {output}\n\n"
        + "\n".join(f"  - {t}" for t in all_targets[:20])
        + (f"\n  ... and {len(all_targets)-20} more" if len(all_targets) > 20 else ""),
        title="[bold yellow]Bug Bounty Hunt[/bold yellow]",
        border_style="yellow",
    ))

    if not Confirm.ask("[bold red]Do you have AUTHORIZATION to test these targets?[/bold red]"):
        console.print("[bold red]Cancelled.[/bold red]")
        raise typer.Exit(1)

    # Run pipeline
    from agenticscanner.infra.pipeline import BountyPipeline

    def status_cb(msg):
        console.print(f"  {msg}")

    pipeline = BountyPipeline(
        name=name or None,
        max_concurrent=concurrent,
        iterations_per_target=iterations,
        output_dir=output,
        on_status=status_cb,
    )

    try:
        result = asyncio.run(pipeline.run_from_targets(all_targets))
        if result.get("findings"):
            console.print(Panel(
                f"[bold green]Hunt complete![/bold green]\n"
                f"Targets: {result.get('targets_scanned', 0)}\n"
                f"Findings: {result.get('findings_unique', 0)} unique",
                title="Results",
                border_style="green",
            ))
    except KeyboardInterrupt:
        console.print("\n[yellow]Hunt interrupted. Partial results saved.[/yellow]")
    except Exception as e:
        console.print(f"[red]Hunt failed: {e}[/red]")
        raise typer.Exit(1)


# ═══════════════════════════════════════════════════════════════
# SCAN - Single target agentic pentest
# ═══════════════════════════════════════════════════════════════

@app.command()
@own_cli_resources
def scan(
    target: str = typer.Argument(..., help="Target URL, domain, or IP"),
    iterations: int = typer.Option(50, "--iterations", "-i", help="Max iterations"),
    output: str = typer.Option("./reports", "--output", "-o", help="Output directory"),
    provider: str = typer.Option("", "--provider", "-p", help="AI provider: gemini, groq, ollama, openrouter"),
    profile: str = typer.Option("", "--profile", help="Scan profile: quick, deep, stealth, api, wp"),
    rag: bool = typer.Option(True, "--rag/--no-rag", help="Enable RAG knowledge system"),
    session_id: str = typer.Option("", "--session", "-s", help="Custom session ID"),
    cookies: str = typer.Option("", "--cookies", help="Auth cookies: 'key1=val1; key2=val2'"),
    auth_header: str = typer.Option("", "--auth-header", help="Auth header: 'Authorization: Bearer xxx'"),
    login_url: str = typer.Option("", "--login-url", help="Login form URL — logs in (CSRF-aware) at scan start and STORES creds so the session auto-relogins if it expires mid-scan"),
    login_user: str = typer.Option("", "--login-user", help="Username for --login-url"),
    login_pass: str = typer.Option("", "--login-pass", help="Password for --login-url"),
    login_user_field: str = typer.Option("username", "--login-user-field", help="Login form username field name"),
    login_pass_field: str = typer.Option("password", "--login-pass-field", help="Login form password field name"),
    login_verify_url: str = typer.Option("", "--login-verify-url", help="Same-origin protected page used to verify login"),
    login_success_marker: str = typer.Option("", "--login-success-marker", help="Literal identity signal present only after login"),
    login_role: str = typer.Option("user", "--login-role", help="Declared identity label for verified login"),
    scope: str = typer.Option("", "--scope", help="Extra scope targets: 'host1,host2,*.example.com'"),
    language: str = typer.Option("", "--language", "--lang", help="Report language: tr, en, de, fr, es, ja, zh"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip initial authorization confirmation"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    legacy: bool = typer.Option(False, "--legacy", help="Deprecated compatibility flag; scans are always legacy"),
):
    """
    Single target agentic pentest v7. AI decides everything autonomously.
    
    Features: WAF evasion, RAG knowledge, session persistence, multi-phase strategy,
    CVSS/CWE scoring, compliance mapping, authenticated scanning.
    
    Examples:\n
      agenticscanner scan http://target.com --legacy\n
      agenticscanner scan http://target.com --provider ollama --legacy\n
      agenticscanner scan http://target.com --cookies "PHPSESSID=abc123" --legacy\n
      agenticscanner scan http://target.com --auth-header "Authorization: Bearer eyJ..." --legacy\n
      agenticscanner scan http://target.com --scope "*.target.com,api.target.com" --legacy\n
      agenticscanner scan 10.0.0.1 --iterations 100 -p gemini --rag --legacy\n
      agenticscanner scan example.com -o ./my-reports --session myscan1 --legacy
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)

    # Startup health check - validate config and modules
    _startup_health_check(verbose=verbose)

    # Apply language override from CLI
    from agenticscanner.config import config as _cfg
    if language:
        _cfg.scanner.report_language = language

    ai_label = provider if provider else "default (fallback chain)"
    report_lang = _cfg.scanner.report_language if hasattr(_cfg.scanner, 'report_language') else "tr"
    console.print(Panel(
        f"[bold]Target:[/bold] {target}\n"
        f"[bold]Engine:[/bold] Agentic PenTest v7 (autonomous AI)\n"
        f"[bold]AI Provider:[/bold] {ai_label}\n"
        f"[bold]Profile:[/bold] {profile or 'default'}\n"
        f"[bold]Iterations:[/bold] {iterations}\n"
        f"[bold]RAG Knowledge:[/bold] {'Enabled' if rag else 'Disabled'}\n"
        f"[bold]Auth Cookies:[/bold] {'Set' if cookies else 'None'}\n"
        f"[bold]Auth Header:[/bold] {'Set' if auth_header else 'None'}\n"
        f"[bold]Extra Scope:[/bold] {scope or 'Auto'}\n"
        f"[bold]Report Language:[/bold] {report_lang}\n"
        f"[bold]Output:[/bold] {output}",
        title="[bold yellow]Agentic Scan v7[/bold yellow]",
        border_style="yellow",
    ))

    if not yes and not Confirm.ask("[bold red]Do you have AUTHORIZATION to test this target?[/bold red]"):
        console.print("[bold red]Cancelled.[/bold red]")
        raise typer.Exit(1)

    if not target.startswith("http"):
        target = f"http://{target}"

    try:
        if login_url:
            from agenticscanner.infra.auth_verification import validate_login_verification
            validate_login_verification(login_url, login_verify_url, login_success_marker, login_role)
    except ValueError as error:
        console.print(f"[red]Invalid login verification: {escape(str(error))}[/red]")
        raise typer.Exit(1)

    # Keep a persistent OS lock inode until every startup/run/cleanup path exits.
    from urllib.parse import urlparse
    from agenticscanner.intel.memory import SessionManager
    from agenticscanner.infra.target_lock import TargetLock
    lock_name = urlparse(target).hostname or target
    lock_id = "target_" + hashlib.sha256(lock_name.encode("utf-8")).hexdigest()
    try:
        target_lock = TargetLock(SessionManager(), lock_id)
    except RuntimeError as error:
        console.print(f"[red]Cannot acquire target lock: {escape(str(error))}[/red]")
        raise typer.Exit(1)
    track_cli_resource(target_lock.close)

    _ensure_ssh(connect=True)

    # ── Scan Profiles ──
    SCAN_PROFILES = {
        "quick": {"iterations": 15, "desc": "Quick recon + nuclei + headers only"},
        "deep": {"iterations": 100, "desc": "Full scan, all tools, maximum coverage"},
        "stealth": {"iterations": 30, "desc": "Low-speed WAF-evasion scan"},
        "api": {"iterations": 50, "desc": "API-focused: GraphQL, REST, JWT, CORS"},
        "wp": {"iterations": 40, "desc": "WordPress-specific: wpscan + nuclei wp templates"},
    }
    if profile:
        profile = profile.lower().strip()
        if profile not in SCAN_PROFILES:
            console.print(f"[red]Unknown profile '{profile}'. Available: {', '.join(SCAN_PROFILES.keys())}[/red]")
            raise typer.Exit(1)
        prof = SCAN_PROFILES[profile]
        # Only override iterations if user didn't explicitly set them
        if iterations == 50:  # default value
            iterations = prof["iterations"]
        console.print(f"[cyan]Profile: {profile} — {prof['desc']} ({iterations} iterations)[/cyan]")

    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
    from agenticscanner.ai.provider import AIProvider
    from agenticscanner.config import AppConfig

    # Create AI provider with specific provider preference
    ai_instance = None
    if provider:
        ai_instance = AIProvider(AppConfig())
        # Override: force the specified provider as primary
        if provider in ai_instance._providers:
            ai_instance._provider_order = [provider] + [
                p for p in ai_instance._provider_order if p != provider
            ]
            console.print(f"[cyan]AI Provider: {provider} (forced primary)[/cyan]")
        else:
            console.print(f"[red]Provider '{provider}' not available. Available: {ai_instance.available_providers}[/red]")
            raise typer.Exit(1)

    engine = AgenticPentestEngine(
        target=target,
        max_iterations=iterations,
        output_dir=output,
        ai=ai_instance,
        enable_rag=rag,
        session_id=session_id if session_id else None,
    )
    track_cli_resource(getattr(engine, "close_session", None))

    # Apply profile settings to engine
    if profile:
        engine._scan_profile = profile

    # M12: Authenticated scanning - set cookies/headers
    if cookies:
        for cookie in cookies.split(";"):
            cookie = cookie.strip()
            if "=" in cookie:
                k, v = cookie.split("=", 1)
                engine._auth_cookies[k.strip()] = v.strip()
                engine.executor._auth_cookies[k.strip()] = v.strip()
        console.print(f"[cyan]Auth cookies set: {len(engine._auth_cookies)}[/cyan]")
    
    if auth_header:
        if ":" in auth_header:
            k, v = auth_header.split(":", 1)
            engine._auth_headers[k.strip()] = v.strip()
            engine.executor._auth_headers[k.strip()] = v.strip()
            console.print(f"[cyan]Auth header set: {k.strip()}[/cyan]")

    # Extra scope augments the primary target and must be installed before login.
    if scope and engine._scope:
        extra = [s.strip() for s in scope.split(",") if s.strip()]
        engine._scope.load_from_args([*engine._scope.scope.includes, *extra])
        console.print(f"[cyan]Extra scope: {', '.join(extra)}[/cyan]")

    # Credential login: establish the session AND store creds so the session guard can transparently
    # RE-LOGIN if the app expires/drops the session mid-scan (the --cookies-only path cannot — a stale
    # cookie just dies). CSRF-aware via the executor's _tool_login.
    if login_url and login_user:
        try:
            ok, msg = engine.executor.execute("login", {
                "url": login_url, "username": login_user, "password": login_pass,
                "user_field": login_user_field, "pass_field": login_pass_field,
                "verify_url": login_verify_url, "success_marker": login_success_marker, "role": login_role,
                # recrawl=true: map the AUTHENTICATED surface right after login so the post-login
                # vuln endpoints (the app's menu → e.g. /vulnerabilities/*) enter the KB and the
                # coverage planner (ORCH-4) actually has them as targets. Without this the planner
                # only ever sees the pre-login surface (login.php) and never the real vulns.
                "recrawl": "true",
            })
            engine._auth_cookies.update(getattr(engine.executor, "_auth_cookies", {}) or {})
            console.print(f"[cyan]Login {'OK' if ok else 'FAILED'} @ {login_url} "
                          f"(creds stored for auto-relogin): {msg[:120]}[/cyan]")
        except Exception as e:
            console.print(f"[yellow]Login step error: {e}[/yellow]")

    try:
        result = asyncio.run(engine.run())
        findings = result.get("findings", [])
        console.print(f"\n[bold green]Scan complete: {len(findings)} findings[/bold green]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted. Session saved.[/yellow]")
    except typer.Exit:
        raise
    except Exception as e:
        console.print(f"[red]Scan failed: {e}[/red]")
        raise typer.Exit(1)


# ═══════════════════════════════════════════════════════════════
# RESUME - Resume interrupted scan session (P8)
# ═══════════════════════════════════════════════════════════════

@app.command()
@own_cli_resources
def resume(
    session_id: str = typer.Argument("", help="Session ID to resume (leave empty for latest)"),
    iterations: int = typer.Option(50, "--iterations", "-i", help="Max additional iterations"),
    output: str = typer.Option("./reports", "--output", "-o", help="Output directory"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    legacy: bool = typer.Option(False, "--legacy", help="Deprecated compatibility flag; resume is always legacy"),
):
    """
    Resume an interrupted scan session.
    
    Examples:\n
      agenticscanner resume\n
      agenticscanner resume my_session_20240101_120000 -i 30
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)

    try:
        from agenticscanner.intel.memory import SessionManager
        mgr = SessionManager()
        sessions = mgr.list_sessions()
        
        resumable = [s for s in sessions if s["status"] in ("running", "paused")]
        if not resumable:
            console.print("[yellow]No resumable sessions found. Use 'agenticscanner sessions' to see all.[/yellow]")
            raise typer.Exit(0)

        if not session_id:
            # Pick latest
            latest = resumable[0]
            session_id = latest["session_id"]
            console.print(f"[cyan]Resuming latest session: {session_id}[/cyan]")
            console.print(f"  Target: {latest['target']} | Iter: {latest['iteration']} | Findings: {latest.get('finding_count', 0)}")
        
        loaded = mgr.load(session_id)
        if not loaded:
            console.print(f"[red]Session not found: {session_id}[/red]")
            raise typer.Exit(1)


        from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
        engine = AgenticPentestEngine(
            target=loaded.target,
            max_iterations=iterations,
            output_dir=output,
            session_id=session_id,
            resume=True,
        )
        track_cli_resource(getattr(engine, "close_session", None))

        try:
            result = asyncio.run(engine.run())
            findings = result.get("findings", [])
            console.print(f"\n[bold green]Resume complete: {len(findings)} findings[/bold green]")
        except KeyboardInterrupt:
            console.print("\n[yellow]Scan interrupted. Session saved.[/yellow]")
    except ImportError:
        console.print("[red]Session system not available (missing core/memory.py)[/red]")
    except typer.Exit:
        raise
    except Exception as e:
        console.print(f"[red]Resume failed: {e}[/red]")
        raise typer.Exit(1)


# ═══════════════════════════════════════════════════════════════
# SESSIONS - List scan sessions (P8)
# ═══════════════════════════════════════════════════════════════

@app.command()
def sessions(
    target: str = typer.Option("", "--target", "-t", help="Filter by target"),
    status_filter: str = typer.Option("", "--status", "-s", help="Filter by status: running, paused, completed"),
):
    """
    List saved scan sessions.
    
    Examples:\n
      agenticscanner sessions\n
      agenticscanner sessions --target testphp.vulnweb.com\n
      agenticscanner sessions --status paused
    """
    console.print(BANNER)

    try:
        from agenticscanner.intel.memory import SessionManager
        mgr = SessionManager()
        all_sessions = mgr.list_sessions(target=target if target else None)
        
        if status_filter:
            all_sessions = [s for s in all_sessions if s["status"] == status_filter]

        if not all_sessions:
            console.print("[yellow]No sessions found.[/yellow]")
            return

        table = Table(title=f"Scan Sessions ({len(all_sessions)})")
        table.add_column("Session ID", style="cyan", max_width=45)
        table.add_column("Target", style="yellow", max_width=30)
        table.add_column("Status", style="bold")
        table.add_column("Iter", justify="right")
        table.add_column("Findings", justify="right")
        table.add_column("Started", style="dim")

        for s in all_sessions[:20]:
            status_style = {
                "running": "[yellow]running[/yellow]",
                "paused": "[red]paused[/red]",
                "completed": "[green]completed[/green]",
            }.get(s["status"], s["status"])
            
            table.add_row(
                s["session_id"][:45],
                s["target"][:30],
                status_style,
                str(s.get("iteration", 0)),
                str(s.get("finding_count", 0)),
                s.get("started_at", "")[:16],
            )
        console.print(table)
    except ImportError:
        console.print("[red]Session system not available (missing core/memory.py)[/red]")
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")


# ═══════════════════════════════════════════════════════════════
# AI - Interactive AI chat with tool access
# ═══════════════════════════════════════════════════════════════

def _build_ai_chat_prompt(
    history: list[tuple[str, str]],
    user_input: str,
    ssh_host: str = "",
    ssh_configured: bool = False,
    ssh_connected: bool = False,
) -> str:
    """Build a bounded prompt that preserves recent chat context without unrelated tool output."""
    recent_turns = history[-10:]
    transcript = []
    for user_text, assistant_text in recent_turns:
        transcript.append(f"User: {user_text[:1000]}")
        transcript.append(f"Assistant: {assistant_text[:1500]}")

    sections = []
    if transcript:
        sections.append("Recent conversation:\n" + "\n".join(transcript))
    if ssh_host:
        sections.append(
            f"Scanner SSH host: {ssh_host}. Its operating system is not implied by this address."
        )
    sections.append(
        "SSH executor status: "
        f"{'configured' if ssh_configured else 'not configured'}; "
        f"{'connected' if ssh_connected else 'not connected'}."
    )
    sections.append(
        "Available chat tools: test_ssh_connection checks the configured remote scanner; "
        "ssh_command runs a command there after the user confirms it. Use a tool when the "
        "user directly asks to inspect or operate the remote scanner."
    )
    sections.append(f"Current user message (respond to this directly):\n{user_input[:4000]}")
    return "\n\n".join(sections)


_AI_CHAT_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "test_ssh_connection",
            "description": "Check whether the configured remote scanner is reachable over SSH and report its system information.",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ssh_command",
            "description": "Run a command on the configured remote scanner only when the user explicitly requested that operation. The user must confirm the exact command before it runs.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "The exact remote command needed to fulfill the user's request.",
                    },
                },
                "required": ["command"],
                "additionalProperties": False,
            },
        },
    },
]


def _parse_ai_chat_tool_decision(response: str) -> Optional[tuple[str, dict]]:
    """Parse the JSON tool decision requested from providers without function calling."""
    text = response.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3].rstrip()
        if text.lower().startswith("json\n"):
            text = text[5:]
    try:
        decision = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(decision, dict):
        return None
    tool_name = decision.get("tool")
    arguments = decision.get("arguments", {})
    if tool_name not in {"test_ssh_connection", "ssh_command"} or not isinstance(arguments, dict):
        return None
    return tool_name, arguments


def _ai_chat_router_response(response: str) -> Optional[str]:
    """Extract a normal assistant response from the text-only router's JSON response."""
    text = response.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3].rstrip()
        if text.lower().startswith("json\n"):
            text = text[5:]
    try:
        result = json.loads(text)
    except json.JSONDecodeError:
        return None
    if isinstance(result, dict) and result.get("tool") is None:
        answer = result.get("response")
        return answer.strip() if isinstance(answer, str) and answer.strip() else None
    return None


def _infer_ai_chat_tool_decision(user_input: str) -> Optional[tuple[str, dict]]:
    """Route common remote-machine requests without relying on model tool-call support."""
    message = user_input.casefold()
    connection_terms = (
        "ssh", "connection", "connect", "reach", "ulaş", "bağlan", "bağlantı",
    )
    connection_actions = ("test", "check", "kontrol", "den", "dene", "çalışıyor")
    if any(term in message for term in connection_terms) and any(
        action in message for action in connection_actions
    ):
        return "test_ssh_connection", {}

    process_terms = ("process", "processes", "proccess", "processler", "süreç", "işlem")
    process_actions = (
        "running", "working", "active", "show", "list", "check", "what", "which",
        "çalışan", "çalışıyor", "göster", "listele", "bak",
    )
    if any(term in message for term in process_terms) and any(
        action in message for action in process_actions
    ):
        return "ssh_command", {
            "command": "ps -eo pid,ppid,stat,%cpu,%mem,comm --sort=-%cpu | head -20"
        }

    connection_list_terms = (
        "connections", "connection list", "network connection", "active connection",
        "sockets", "bağlantıları", "bağlantıları listele", "ağ bağlantısı",
    )
    if any(term in message for term in connection_list_terms):
        return "ssh_command", {"command": "ss -tunap"}
    return None


def _execute_ai_chat_tool(
    tool_name: str,
    arguments: dict,
    ssh_executor,
    tool_executor,
    confirm=None,
) -> str:
    """Execute an approved chat tool and return an observation for the assistant."""
    if not ssh_executor.is_configured:
        return "SSH tool failed: the remote scanner is not configured."

    if tool_name == "test_ssh_connection":
        result = ssh_executor.test_connection()
        return json.dumps(result, ensure_ascii=False, indent=2)

    if tool_name != "ssh_command":
        return f"SSH tool failed: unsupported tool '{tool_name}'."

    command = arguments.get("command")
    if not isinstance(command, str) or not command.strip():
        return "SSH tool failed: no valid command was provided."
    command = command.strip()
    if len(command) > 1000:
        return "SSH tool failed: command exceeds the 1000-character limit."
    if any(ord(char) < 32 or ord(char) == 127 for char in command):
        return "SSH tool failed: command must be a single line without control characters."

    host = f"{ssh_executor.config.host}:{ssh_executor.config.port}"
    if confirm is None:
        answer = Prompt.ask(
            f"Run this command on remote scanner {escape(host)}?\n{escape(command)} [y/N]",
            default="n",
        )
        approved = answer.strip().casefold() in {"y", "yes"}
    else:
        approved = confirm(
            f"Run this command on remote scanner {escape(host)}?\n{escape(command)}",
            default=False,
        )
    if not approved:
        return "SSH command was cancelled; it was not executed."

    succeeded, output = tool_executor.execute(
        "ssh_command",
        {"command": command, "timeout": 120},
    )
    status = "completed" if succeeded else "failed"
    return f"Remote command {status} (host {host}):\n{output or '(no output)'}"


def _remember_ai_chat_turn(
    history: list[tuple[str, str]],
    user_input: str,
    assistant_response: str,
) -> None:
    """Keep only a bounded number of concise turns for the lifetime of this chat process."""
    history.append((user_input[:1000], assistant_response[:1500]))
    del history[:-10]


@app.command(name="ai")
def ai_chat(
    verbose: bool = typer.Option(False, "--verbose", "-v"),
):
    """
    Interactive assistant chat with scanner commands.
    
    Ask questions naturally. Use the explicit scan/ssh commands below to run actions.
    
    Quick commands inside chat:\n
      scan <target>  - Start agentic pentest\n
      ssh <command>  - Run command on the configured remote scanner\n
      run <command>  - Run command on the configured remote scanner\n
      status         - Show system status\n
      tools          - List available tools\n
      exit           - Quit
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)
    console.print("[bold cyan]Interactive AgenticScanner Assistant[/bold cyan]")
    console.print("[dim]Commands: 'exit', 'status', 'tools', 'scan <target>', 'ssh <cmd>'[/dim]")
    console.print("[dim]Ask naturally; recent turns are remembered until you exit.[/dim]\n")

    from agenticscanner.ai.provider import ai_provider
    from agenticscanner.tools.ssh_executor import ssh_executor
    
    _ensure_ssh()

    AI_CHAT_SYSTEM = """You are AgenticScanner's conversational assistant.
Your primary job is to understand and answer the user's latest message, using the recent
conversation included in the prompt when relevant.

Conversation behavior:
- Reply in the language and tone the user uses. For a greeting, greet them back naturally.
- Answer direct questions directly. If asked what they said earlier, use only the supplied
  conversation transcript; briefly recall the relevant messages instead of suggesting log searches.
- Do not repeat SSH, scan, or pentest instructions unless the user asks for them or they are
  necessary to answer the question.
- Do not claim to have run a command, checked a target, or observed a system unless that action
  was actually performed and its result is present in the conversation.
- When the user asks to check the SSH connection, call `test_ssh_connection`.
- When the user explicitly asks to inspect or run something on the remote scanner, call
  `ssh_command` with the simplest suitable command. The CLI will show the exact command and ask
  the user to confirm before execution. Never tell the user to re-enter an AI-selected command
  with an `ssh` or `run` prefix.
- Do not run commands that change or delete data, install software, change accounts or permissions,
  shut down/reboot systems, or perform offensive scans unless the user explicitly requested that
  exact operation.
- After a tool call, base your answer on its returned result. Report failures honestly.
- Use the SSH executor status supplied in the current prompt to describe the connection accurately.
  Do not say that a connection succeeded unless its status is connected.
- The configured SSH destination is a remote scanner host. Do not call it Kali or assume its
  operating system unless the supplied evidence identifies the OS.
- If the request is ambiguous, ask one concise clarifying question. Otherwise keep the answer
  focused and avoid unsolicited menus or follow-up offers.

The CLI handles explicit `scan <target>`, `ssh <command>`, `status`, and `tools` commands itself.
Use the available chat tools for explicitly requested remote actions."""
    AI_CHAT_ROUTER_SYSTEM = """You route a user message to one of the available remote scanner tools.
Use recent conversation only when needed to interpret the current request.

Return exactly one JSON object and no markdown:
- For a direct request to check whether SSH works or identify the remote machine:
  {"tool":"test_ssh_connection","arguments":{}}
- For a direct request to inspect or run something on the remote scanner:
  {"tool":"ssh_command","arguments":{"command":"<minimal suitable command>"}}
- Otherwise answer normally in the user's language:
  {"tool":null,"response":"<concise answer>"}

Do not select a tool unless the user asks for an action. Never select commands that change or
delete data, install software, change accounts or permissions, reboot/shut down systems, or
perform offensive scans unless the user explicitly requested that exact operation. Commands
selected for execution are shown to the user for confirmation first."""
    chat_history: list[tuple[str, str]] = []
    while True:
        try:
            user_input = Prompt.ask("[bold green]You[/bold green]")
            
            if user_input.lower() in ("exit", "quit", "q", "cikis"):
                console.print("[bold yellow]Bye![/bold yellow]")
                break
            if user_input.lower() == "status":
                _show_status()
                _remember_ai_chat_turn(chat_history, user_input, "Displayed the scanner status.")
                continue
            if user_input.lower() == "tools":
                _show_tools()
                _remember_ai_chat_turn(chat_history, user_input, "Displayed the available tools.")
                continue
            if not user_input.strip():
                continue

            # Quick-scan: "scan <target>"
            if user_input.lower().startswith("scan ") or user_input.lower().startswith("tara "):
                prefix_len = 5 if user_input.lower().startswith("scan ") else 5
                scan_target = user_input[prefix_len:].strip()
                if scan_target:
                    console.print(f"[cyan]Starting agentic scan: {scan_target}[/cyan]")
                    if not scan_target.startswith("http"):
                        scan_target = f"http://{scan_target}"
                    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
                    engine = AgenticPentestEngine(
                        target=scan_target, max_iterations=30,
                        output_dir="./reports",
                    )
                    try:
                        result = asyncio.run(engine.run())
                        summary = f"Scan completed with {len(result.get('findings', []))} findings."
                        console.print(f"\n[green]Done: {len(result.get('findings', []))} findings[/green]")
                        _remember_ai_chat_turn(chat_history, user_input, summary)
                    except KeyboardInterrupt:
                        console.print("\n[yellow]Scan interrupted.[/yellow]")
                        _remember_ai_chat_turn(chat_history, user_input, "The scan was interrupted.")
                    continue

            # SSH command: "ssh <cmd>" or "run <cmd>"
            if user_input.lower().startswith("ssh ") or user_input.lower().startswith("run "):
                cmd = user_input.split(" ", 1)[1] if " " in user_input else ""
                if cmd:
                    console.print(f"[dim]$ {cmd}[/dim]")
                    out, err, code = ssh_executor.execute(cmd, timeout=120)
                    output = out or err or "[dim]No output[/dim]"
                    console.print(output[:5000])
                    _remember_ai_chat_turn(
                        chat_history,
                        user_input,
                        f"Remote command finished with exit code {code}; output was shown in the console.",
                    )
                    continue

            # AI chat
            ssh_config = ssh_executor.config
            ssh_host = ssh_config.host if ssh_config else ""
            context = _build_ai_chat_prompt(
                chat_history,
                user_input,
                ssh_host,
                ssh_executor.is_configured,
                ssh_executor.is_connected,
            )
            inferred_call = _infer_ai_chat_tool_decision(user_input)
            selected_tool = inferred_call[0] if inferred_call else None
            selected_arguments = inferred_call[1] if inferred_call else {}
            tool_result = {}

            if not selected_tool:
                console.print("[dim]Thinking...[/dim]")
                tool_result = asyncio.run(ai_provider.chat_with_tools(
                    prompt=context,
                    system_prompt=AI_CHAT_SYSTEM,
                    tools=_AI_CHAT_TOOL_SCHEMAS,
                ))
                tool_calls = tool_result.get("tool_calls", [])
                if tool_calls:
                    first_call = tool_calls[0]
                    selected_tool = first_call.get("name")
                    selected_arguments = first_call.get("args") or {}
                    if not isinstance(selected_arguments, dict):
                        selected_arguments = {}
                else:
                    routed_response = asyncio.run(ai_provider.chat(
                        prompt=context,
                        system_prompt=AI_CHAT_ROUTER_SYSTEM,
                    ))
                    parsed_call = _parse_ai_chat_tool_decision(routed_response)
                    if parsed_call:
                        selected_tool, selected_arguments = parsed_call
                    else:
                        response = _ai_chat_router_response(routed_response)
                        if response is None:
                            content = tool_result.get("content", "")
                            unparsed_text = f"{content}\n{routed_response}".casefold()
                            if any(term in unparsed_text for term in (
                                "i'll run", "i will run", "let me check", "i'll check",
                                "run a command", "çalıştıracağım", "kontrol edeyim",
                            )):
                                response = (
                                    "The model described an action but did not call a tool. "
                                    "No remote command was run. Try asking for a specific "
                                    "remote check again."
                                )
                            else:
                                response = content or routed_response

            if selected_tool:
                chat_tool_executor = None
                if selected_tool == "ssh_command":
                    from agenticscanner.agents._tool_executor import ToolExecutor
                    chat_tool_executor = ToolExecutor()
                observation = _execute_ai_chat_tool(
                    selected_tool,
                    selected_arguments,
                    ssh_executor,
                    chat_tool_executor,
                )
                response = observation
                console.print(
                    f"\n[bold cyan]Agent:[/bold cyan] {response}\n"
                    if "cancelled" in observation.casefold() or "failed" in observation.casefold()
                    else f"\n[bold cyan]Tool result:[/bold cyan]\n{response}\n"
                )
                _remember_ai_chat_turn(chat_history, user_input, response)
                continue

            console.print(f"\n[bold cyan]Agent:[/bold cyan] {response}\n")
            _remember_ai_chat_turn(chat_history, user_input, response)

        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted. Type 'exit' to quit.[/yellow]")
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")


# ═══════════════════════════════════════════════════════════════
# BOUNTY - Bug Bounty Platform Integration (HackerOne / BugCrowd)
# ═══════════════════════════════════════════════════════════════

@app.command()
def bounty(
    platform: str = typer.Option(..., "--platform", "-p", help="Platform: hackerone or bugcrowd"),
    program: str = typer.Option("", "--program", help="Program handle (H1) or code/UUID (BC)"),
    list_programs: bool = typer.Option(False, "--list", help="List available programs"),
    resolve_scope: bool = typer.Option(True, "--resolve-scope/--no-resolve-scope", help="Auto-resolve wildcard subdomains"),
    concurrent: int = typer.Option(2, "--concurrent", "-c", help="Max concurrent target scans"),
    iterations: int = typer.Option(30, "--iterations", "-i", help="Max iterations per target"),
    output: str = typer.Option("./reports", "--output", "-o", help="Output directory"),
    auto_submit: bool = typer.Option(False, "--auto-submit", help="Auto-submit verified findings (USE WITH CAUTION)"),
    dry_run: bool = typer.Option(True, "--dry-run/--no-dry-run", help="Preview submissions without sending (default: true)"),
    severity_filter: str = typer.Option("critical,high", "--severity", help="Only submit these severities (comma-separated)"),
    token: str = typer.Option("", "--token", help="API token (overrides env var)"),
    username: str = typer.Option("", "--username", "-u", help="HackerOne username (overrides H1_USERNAME env var)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    legacy: bool = typer.Option(False, "--legacy", help="Explicit unprotected compatibility mode"),
):
    """
    Bug bounty platform integration: HackerOne & BugCrowd.

    Fetch program scope, resolve targets, scan, and optionally submit findings.

    Examples:\n
      agenticscanner bounty -p hackerone --list\n
      agenticscanner bounty -p hackerone --program paypal -i 50 --legacy\n
      agenticscanner bounty -p bugcrowd --program tesla -i 100 --concurrent 3 --legacy\n
      agenticscanner bounty -p hackerone --program shopify --auto-submit --no-dry-run --severity critical,high --legacy\n
      agenticscanner bounty -p hackerone --program paypal --no-resolve-scope --legacy
    """
    if not list_programs:
        setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)

    platform = platform.lower().strip()
    if platform not in ("hackerone", "bugcrowd"):
        console.print(f"[red]Unknown platform '{platform}'. Use 'hackerone' or 'bugcrowd'.[/red]")
        raise typer.Exit(1)

    # ── Initialize platform API ──
    try:
        if platform == "hackerone":
            from agenticscanner.platforms.hackerone import HackerOneAPI

            h1_user = username or os.getenv("H1_USERNAME", "")
            h1_token = token or os.getenv("H1_API_TOKEN", "")
            if not h1_user or not h1_token:
                console.print(Panel(
                    "[bold red]HackerOne credentials required![/bold red]\n\n"
                    "Set environment variables:\n"
                    "  H1_USERNAME=your_hackerone_username\n"
                    "  H1_API_TOKEN=your_api_token\n\n"
                    "Or pass via CLI:\n"
                    "  --username your_user --token your_token\n\n"
                    "Generate token at: https://hackerone.com/settings/api_token/edit",
                    title="HackerOne Auth", border_style="red",
                ))
                raise typer.Exit(1)

            api = HackerOneAPI(username=h1_user, api_token=h1_token)
            console.print(f"[green]HackerOne API initialized (user: {h1_user})[/green]")

        else:  # bugcrowd
            from agenticscanner.platforms.bugcrowd import BugCrowdAPI

            bc_token = token or os.getenv("BC_API_TOKEN", "")
            if not bc_token:
                console.print(Panel(
                    "[bold red]BugCrowd API token required![/bold red]\n\n"
                    "Set environment variable:\n"
                    "  BC_API_TOKEN=your_bugcrowd_token\n\n"
                    "Or pass via CLI:\n"
                    "  --token your_token\n\n"
                    "Generate at: https://bugcrowd.com/settings/api",
                    title="BugCrowd Auth", border_style="red",
                ))
                raise typer.Exit(1)

            api = BugCrowdAPI(api_token=bc_token)
            console.print(f"[green]BugCrowd API initialized[/green]")

    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)

    # ── List programs ──
    if list_programs:
        with console.status(f"[cyan]Fetching {platform} programs...[/cyan]"):
            try:
                programs = api.get_programs()
            except Exception as e:
                console.print(f"[red]API error: {e}[/red]")
                raise typer.Exit(1)

        if not programs:
            console.print("[yellow]No programs found. Check your API credentials.[/yellow]")
            raise typer.Exit(0)

        table = Table(title=f"{platform.title()} Programs ({len(programs)})")

        if platform == "hackerone":
            table.add_column("#", style="dim")
            table.add_column("Handle", style="cyan")
            table.add_column("Name", style="yellow")
            table.add_column("State", style="green")
            table.add_column("Bounties")
            table.add_column("URL", style="dim")

            for i, p in enumerate(programs[:50], 1):
                table.add_row(
                    str(i), p.handle, p.name[:40],
                    p.state[:20],
                    "[green]Yes[/green]" if p.offers_bounties else "[dim]No[/dim]",
                    p.url[:50],
                )
        else:  # bugcrowd
            table.add_column("#", style="dim")
            table.add_column("Code", style="cyan")
            table.add_column("Name", style="yellow")
            table.add_column("Organization", style="green")
            table.add_column("Reward Range")
            table.add_column("Category", style="dim")

            for i, p in enumerate(programs[:50], 1):
                reward = f"${p.min_reward:.0f}–${p.max_reward:.0f}" if p.max_reward else "VDP"
                table.add_row(
                    str(i), p.code[:25], p.name[:35],
                    p.organization[:25], reward, p.category[:15],
                )

        console.print(table)

        if len(programs) > 50:
            console.print(f"[dim]... and {len(programs) - 50} more programs[/dim]")
        return

    # ── Program scan ──
    if not program:
        console.print("[red]--program is required. Use --list to see available programs.[/red]")
        raise typer.Exit(1)

    # Fetch scope
    with console.status(f"[cyan]Fetching scope for '{program}'...[/cyan]"):
        try:
            scope_data = api.get_scope_summary(program)
        except LookupError:
            console.print(f"[red]Program '{program}' not found on {platform}.[/red]")
            raise typer.Exit(1)
        except PermissionError as e:
            console.print(f"[red]{e}[/red]")
            raise typer.Exit(1)
        except Exception as e:
            console.print(f"[red]Error fetching scope: {e}[/red]")
            raise typer.Exit(1)

    in_scope = scope_data.get("in_scope", [])
    out_of_scope = scope_data.get("out_of_scope", [])
    bounty_range = scope_data.get("bounty_range", {})

    # Display scope
    console.print(Panel(
        f"[bold]Platform:[/bold] {platform}\n"
        f"[bold]Program:[/bold] {program}\n"
        f"[bold]In-scope targets:[/bold] {len(in_scope)}\n"
        f"[bold]Out-of-scope:[/bold] {len(out_of_scope)}\n"
        f"[bold]Bounty range:[/bold] {json.dumps(bounty_range, default=str) if bounty_range else 'N/A'}\n"
        f"[bold]Concurrent:[/bold] {concurrent}\n"
        f"[bold]Iterations/target:[/bold] {iterations}\n"
        f"[bold]Auto-submit:[/bold] {auto_submit}\n"
        f"[bold]Dry-run:[/bold] {dry_run}\n\n"
        + "[bold green]In-scope:[/bold green]\n"
        + "\n".join(f"  + {t}" for t in in_scope[:20])
        + (f"\n  ... and {len(in_scope) - 20} more" if len(in_scope) > 20 else "")
        + ("\n\n[bold red]Out-of-scope:[/bold red]\n"
           + "\n".join(f"  - {t}" for t in out_of_scope[:10])
           if out_of_scope else ""),
        title=f"[bold yellow]Bounty Scope: {program}[/bold yellow]",
        border_style="yellow",
    ))

    if not in_scope:
        console.print("[red]No in-scope targets found for this program.[/red]")
        raise typer.Exit(1)

    if not Confirm.ask("[bold red]Do you have AUTHORIZATION to test these targets?[/bold red]"):
        console.print("[bold red]Cancelled.[/bold red]")
        raise typer.Exit(1)

    _ensure_ssh()

    # ── Run scope resolver + pipeline ──
    from agenticscanner.platforms.scope_resolver import BountyScopeResolver
    from agenticscanner.platforms.report_submitter import ReportSubmitter

    severity_list = [s.strip().lower() for s in severity_filter.split(",") if s.strip()]

    def status_cb(msg):
        console.print(f"  {msg}")

    resolver = BountyScopeResolver(api, on_status=status_cb)

    # Set up auto-submit if enabled
    submitter = None
    if auto_submit:
        submitter = ReportSubmitter(api, platform=platform, output_dir=output)

        if dry_run:
            console.print("[yellow]Auto-submit is in DRY-RUN mode. No reports will actually be sent.[/yellow]")
        else:
            console.print("[bold red]⚠ AUTO-SUBMIT IS LIVE! Reports will be sent to the platform.[/bold red]")
            if not Confirm.ask("[bold red]Are you SURE you want live auto-submit?[/bold red]"):
                console.print("[yellow]Switched to dry-run mode.[/yellow]")
                dry_run = True

    def on_finding_callback(finding):
        """Called for each finding during the scan."""
        if not submitter:
            return
        data = submitter.finding_to_submission_data(finding)
        if data["severity"].lower() not in severity_list:
            return
        if not data.get("verified", False) and os.getenv("AUTO_SUBMIT_VERIFIED_ONLY", "true").lower() in ("true", "1"):
            return

        def confirm(title, severity):
            if dry_run:
                return True
            return Confirm.ask(
                f"[bold]Submit [{severity.upper()}] {title} to {platform}?[/bold]"
            )

        record = submitter.submit_finding(
            finding, program,
            dry_run=dry_run,
            require_verified=os.getenv("AUTO_SUBMIT_VERIFIED_ONLY", "true").lower() in ("true", "1"),
            confirm_callback=confirm if not dry_run else None,
        )
        status = "DRY-RUN" if record.dry_run else "SUBMITTED"
        console.print(
            f"  [{'yellow' if record.dry_run else 'green'}]"
            f"[{status}] {record.title} ({record.severity})[/]"
        )

    try:
        result = asyncio.run(resolver.resolve_and_scan(
            program,
            output_dir=output,
            iterations=iterations,
            concurrent=concurrent,
            on_finding=on_finding_callback if auto_submit else None,
        ))

        # Final summary
        findings = result.get("findings", [])
        console.print(Panel(
            f"[bold green]Bounty scan complete![/bold green]\n"
            f"Platform: {platform}\n"
            f"Program: {program}\n"
            f"Targets scanned: {result.get('targets_scanned', 0)}\n"
            f"Unique findings: {result.get('findings_unique', 0)}\n"
            f"Critical: {result.get('severity_summary', {}).get('critical', 0)}\n"
            f"High: {result.get('severity_summary', {}).get('high', 0)}\n"
            f"Medium: {result.get('severity_summary', {}).get('medium', 0)}",
            title="Results",
            border_style="green",
        ))

        # Save submission log
        if submitter and submitter.submissions:
            submitter.save_submission_log(
                f"{output}/{platform}/{program}/submissions.json"
            )
            console.print(f"\n{submitter.get_summary()}")

    except KeyboardInterrupt:
        console.print("\n[yellow]Bounty scan interrupted. Partial results saved.[/yellow]")
    except Exception as e:
        console.print(f"[red]Bounty scan failed: {e}[/red]")
        if verbose:
            import traceback
            traceback.print_exc()
        raise typer.Exit(1)


# ═══════════════════════════════════════════════════════════════
# SCOPE - Scope resolution
# ═══════════════════════════════════════════════════════════════

@app.command(name="rag-ingest")
def rag_ingest(
    sources: list[str] = typer.Argument(..., help="Files, directories, or URLs to ingest into RAG"),
    collection: str = typer.Option("methodology", "--collection", "-c", help="RAG collection to store into"),
):
    """Ingest external knowledge into the RAG knowledge base so the agent retrieves it during scans.

    Feed it methodology, advisories, or notes — files, directories (.md/.txt/.html/.json/.pdf),
    or URLs. This grows the KB beyond the hardcoded seed.

    Examples:\n
      agenticscanner rag-ingest ./docs/methodology/\n
      agenticscanner rag-ingest notes.md https://portswigger.net/web-security/ssrf
    """
    from agenticscanner.intel.rag import RAGSystem
    rag = RAGSystem()
    rag.initialize()
    if not getattr(rag, "_initialized", False):
        console.print(f"[red]RAG unavailable: {rag.stats.get('error', 'initialization failed')}[/red]")
        raise typer.Exit(1)
    total = 0
    failures = 0
    for src in sources:
        n = rag.ingest_url(src, collection=collection) if src.startswith(("http://", "https://")) \
            else rag.ingest_path(src, collection=collection)
        if rag._last_error:
            failures += 1
            console.print(f"  [red]Failed[/red] [cyan]{src}[/cyan]: {rag._last_error}")
        else:
            console.print(f"  [green]+{n}[/green] chunks from [cyan]{src}[/cyan]")
        total += n
    cnt = rag._collections[collection].count() if collection in rag._collections else 0
    console.print(f"[bold green]Ingested {total} chunks. Collection '{collection}' now holds {cnt} documents.[/bold green]")
    if failures:
        raise typer.Exit(1)


@app.command(name="rag-ingest-scans")
def rag_ingest_scans(
    sources: list[str] = typer.Argument(..., help="JSON scan reports or directories containing reports"),
):
    """Import historical JSON scan reports into the searchable RAG scan-results collection."""
    from agenticscanner.intel.rag import RAGSystem

    rag = RAGSystem()
    rag.initialize()
    if not rag._initialized:
        console.print(f"[red]RAG unavailable: {rag.stats.get('error', 'initialization failed')}[/red]")
        raise typer.Exit(1)

    reports = []
    for source in sources:
        path = Path(source)
        if path.is_dir():
            reports.extend(sorted(path.rglob("*.json")))
        elif path.is_file() and path.suffix.lower() == ".json":
            reports.append(path)
        else:
            console.print(f"[yellow]Skipping unsupported scan report path: {source}[/yellow]")

    if not reports:
        console.print("[red]No JSON scan reports found in the supplied paths.[/red]")
        raise typer.Exit(1)

    total = 0
    failures = 0
    for report in reports:
        chunks = rag.ingest_scan_report(str(report))
        total += chunks
        if rag._last_error:
            failures += 1
            console.print(f"  [red]Failed[/red] [cyan]{report}[/cyan]: {rag._last_error}")
        else:
            console.print(f"  [green]+{chunks}[/green] chunks from [cyan]{report}[/cyan]")
    console.print(
        f"[bold green]Imported {len(reports)} report(s), {total} chunks. "
        f"scan_results now holds {rag._collections['scan_results'].count()} chunks.[/bold green]"
    )
    if failures:
        raise typer.Exit(1)


@app.command(name="rag-bootstrap")
def rag_bootstrap(
    manifest: Path = typer.Option(
        None, "--manifest", help="Corpus manifest; defaults to the repository knowledge manifest"
    ),
):
    """Ingest the versioned repository knowledge corpus with trust metadata."""
    from agenticscanner.intel.rag import RAGSystem

    root = Path(__file__).resolve().parents[1]
    selected = manifest or root / "knowledge" / "corpus_manifest.json"
    rag = RAGSystem()
    rag.initialize()
    if not rag._initialized:
        console.print(f"[red]RAG unavailable: {rag.stats.get('error', 'initialization failed')}[/red]")
        raise typer.Exit(1)
    try:
        result = rag.ingest_local_manifest(str(selected), str(root))
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        console.print(f"[red]Corpus bootstrap failed: {type(exc).__name__}: {exc}[/red]")
        raise typer.Exit(1)
    console.print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))


@app.command(name="rag-status")
def rag_status():
    """Show RAG initialization, embedder, collection counts, and the last query/ingest error."""
    from agenticscanner.intel.rag import RAGSystem

    rag = RAGSystem()
    rag.initialize()
    stats = rag.stats
    table = Table(title="RAG Status")
    table.add_column("Property", style="cyan")
    table.add_column("Value")
    for key, value in stats.items():
        table.add_row(str(key), str(value))
    console.print(table)
    if stats.get("status") != "active":
        raise typer.Exit(1)


@app.command(name="evaluate-rag")
def evaluate_rag():
    """Run deterministic retrieval ranking and trust-boundary checks without AI/network."""
    from agenticscanner.evaluation.rag_benchmark import run_rag_evaluation

    result = run_rag_evaluation()
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    if not result["regression_passed"]:
        raise typer.Exit(2)


@app.command(name="evaluate-ai")
def evaluate_ai():
    """Run deterministic fake-provider AI acceptance checks without model, network or target."""
    from agenticscanner.evaluation.ai_acceptance import run_ai_evaluation

    result = run_ai_evaluation()
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    if not result["regression_passed"]:
        raise typer.Exit(2)


@app.command(name="rag-query")
def rag_query(
    question: str = typer.Argument(..., help="Natural-language query"),
    limit: int = typer.Option(5, "--limit", "-n", min=1, max=20),
):
    """Query all non-empty RAG collections and display source-cited matches."""
    from agenticscanner.intel.rag import RAGSystem

    rag = RAGSystem()
    rag.initialize()
    if not rag._initialized:
        console.print(f"[red]RAG unavailable: {rag.stats.get('error', 'initialization failed')}[/red]")
        raise typer.Exit(1)
    results = rag.query_all(question, n_results=limit)
    if not results:
        console.print("[yellow]No relevant documents found.[/yellow]")
        if rag._last_error:
            console.print(f"[red]{rag._last_error}[/red]")
        return
    for collection, entries in results.items():
        console.print(f"\n[bold cyan]{collection}[/bold cyan]")
        for entry in entries:
            metadata = entry.get("metadata") or {}
            source = metadata.get("title") or metadata.get("source") or "unknown source"
            page = f", p. {metadata['page']}" if metadata.get("page") else ""
            console.print(f"[dim]{source}{page} | distance={entry.get('distance')}[/dim]")
            console.print((entry.get("text") or "").replace("\n", " ")[:500])


# Curated, high-value security knowledge corpora (public GitHub repos of markdown) — owner/repo.
_RAG_SOURCES = {
    "hacktricks": "HackTricks-wiki/hacktricks",
    "payloads": "swisskyrepo/PayloadsAllTheThings",
    "owasp-cheatsheets": "OWASP/CheatSheetSeries",
    "owasp-wstg": "OWASP/wstg",
}


@app.command(name="rag-fetch")
def rag_fetch(
    sources: list[str] = typer.Argument(None, help=f"Corpora to fetch: {' '.join(_RAG_SOURCES)} (default: all)"),
    max_files: int = typer.Option(1500, "--max-files", help="Maximum markdown files to ingest per source"),
    refresh: bool = typer.Option(False, "--refresh", help="Re-download the tarball even if cached on disk"),
):
    """Download curated security knowledge (HackTricks, PayloadsAllTheThings, OWASP CheatSheets/WSTG)
    and ingest its markdown into RAG — 'download, load, run' in one command. Uses the GitHub tarball
    (NOT git clone) so Windows-invalid filenames in these repos can't break the checkout; only .md
    files are read (in memory) and embedded. Processing time depends on the selected provider and
    corpus size; bound it with --max-files or fetch one source (e.g. `rag-fetch hacktricks --max-files 500`).

    Re-runs are cheap: the tarball is cached under ./rag_corpus (pass --refresh to re-download), and
    files already ingested are skipped (not re-embedded) — so re-running or resuming an interrupted
    fetch only does the NEW work.
    """
    import io
    import tarfile
    import httpx
    from pathlib import Path
    from agenticscanner.intel.rag import RAGSystem
    cache_dir = Path(__file__).resolve().parents[1] / "rag_corpus"
    cache_dir.mkdir(parents=True, exist_ok=True)
    picks = sources or list(_RAG_SOURCES.keys())
    rag = RAGSystem()
    rag.initialize()
    if not getattr(rag, "_initialized", False):
        console.print("[red]RAG unavailable — install chromadb + sentence-transformers (or set RAG_EMBEDDER=cpu).[/red]")
        raise typer.Exit(1)
    total = 0
    corpus_manifest = {
        "schema_version": 1,
        "created_at": datetime.now().isoformat(),
        "embedding": rag._embedding_name,
        "sources": [],
    }
    for s in picks:
        repo = _RAG_SOURCES.get(s)
        if not repo:
            console.print(f"[yellow]unknown source '{s}' — known: {', '.join(_RAG_SOURCES)}[/yellow]")
            continue
        data = None
        cache_file = cache_dir / f"{s}.tar.gz"
        if cache_file.exists() and not refresh:
            data = cache_file.read_bytes()
            console.print(f"[cyan]{s}: using cached tarball ({len(data) // (1024 * 1024)} MB) "
                          f"— pass --refresh to re-download[/cyan]")
        else:
            for branch in ("master", "main"):
                try:
                    console.print(f"[cyan]{s}: downloading {branch} tarball...[/cyan]")
                    r = httpx.get(f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}",
                                  timeout=300.0, follow_redirects=True)
                    if r.status_code == 200:
                        data = r.content
                        try:
                            cache_file.write_bytes(data)
                        except Exception:
                            pass
                        break
                except Exception as e:
                    console.print(f"[yellow]  {branch} download failed: {type(e).__name__}[/yellow]")
        if not data:
            console.print(f"[red]{s}: could not download tarball[/red]")
            continue
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
            archive_sha256 = hashlib.sha256(data).hexdigest()
            mds = sorted(
                (m for m in tf.getmembers() if m.isfile() and m.name.lower().endswith(".md")),
                key=lambda item: item.name,
            )[:max_files]
        except Exception as e:
            console.print(f"[red]{s}: bad archive: {e}[/red]")
            continue
        import time as _time
        console.print(f"[cyan]{s}: ingesting {len(mds)} markdown files (embedding may take a while; "
                      f"progress + rate shown below)...[/cyan]")
        n = 0
        t0 = _time.time()
        for i, m in enumerate(mds):
            try:
                text = tf.extractfile(m).read().decode("utf-8", "replace")
            except Exception:
                continue
            n += rag.ingest_document(text, source=f"{repo}/{m.name}",
                                     title=m.name.split("/")[-1], collection="methodology",
                                     metadata={
                                         "corpus": s,
                                         "repository": repo,
                                         "trust_level": "untrusted_reference",
                                         "source_type": "external_corpus",
                                         "archive_sha256": archive_sha256,
                                         "license": "requires_operator_review",
                                     })
            if (i + 1) % 15 == 0 or (i + 1) == len(mds):
                el = _time.time() - t0
                rate = (i + 1) / el if el > 0 else 0
                eta = (len(mds) - (i + 1)) / rate if rate > 0 else 0
                console.print(f"  {i + 1}/{len(mds)} files | {n} chunks | {rate:.1f} files/s | "
                              f"~{eta / 60:.0f} min left", highlight=False)
        console.print(f"[green]{s}: +{n} chunks from {len(mds)} files in {(_time.time() - t0) / 60:.1f} min[/green]")
        corpus_manifest["sources"].append({
            "id": s,
            "repository": repo,
            "archive_sha256": archive_sha256,
            "markdown_files": len(mds),
            "chunks_added": n,
            "trust_level": "untrusted_reference",
            "license": "requires_operator_review",
        })
        total += n
    (cache_dir / "manifest.json").write_text(
        json.dumps(corpus_manifest, indent=2, ensure_ascii=True, allow_nan=False),
        encoding="utf-8",
    )
    cnt = rag._collections["methodology"].count() if "methodology" in rag._collections else 0
    console.print(f"[bold green]Done. Ingested {total} chunks. 'methodology' now holds {cnt} documents.[/bold green]")


@app.command()
def scope(
    targets: list[str] = typer.Argument(..., help="Targets to resolve (wildcards, domains, files)"),
    output: str = typer.Option("", "--output", "-o", help="Save alive targets to file"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    legacy: bool = typer.Option(False, "--legacy", help="Explicit unprotected compatibility mode"),
):
    """
    Resolve scope: wildcards -> subdomains -> httpx alive check.
    
    Examples:\n
      agenticscanner scope "*.vodafone.com" --legacy\n
      agenticscanner scope targets.txt -o alive.txt --legacy\n
      agenticscanner scope "*.example.com" "!staging.example.com" --legacy
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)

    from agenticscanner.infra.scope import ScopeManager

    _ensure_ssh()

    mgr = ScopeManager()
    
    all_targets = []
    for t in targets:
        if Path(t).exists():
            raw = mgr.load_from_file(t)
            all_targets.extend(raw)
        else:
            all_targets.append(t)
    
    mgr.load_from_args(all_targets)
    console.print(f"[cyan]Resolving {len(mgr.scope.includes)} scope entries...[/cyan]")

    def cb(msg):
        console.print(f"  {msg}")

    resolved = asyncio.run(mgr.resolve_all(callback=cb))

    table = Table(title=f"Alive Targets ({len(resolved)})")
    table.add_column("#", style="dim")
    table.add_column("URL", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Title", style="yellow")
    table.add_column("Tech", style="magenta")
    table.add_column("Type", style="dim")

    for i, t in enumerate(resolved[:100], 1):
        table.add_row(
            str(i), t.resolved[:60], str(t.status_code),
            t.title[:30], ", ".join(t.technologies[:3]),
            t.target_type,
        )
    console.print(table)

    if output:
        Path(output).write_text(
            "\n".join(t.resolved for t in resolved), encoding="utf-8",
        )
        console.print(f"[green]Saved {len(resolved)} targets to {output}[/green]")

    console.print(f"\n{mgr.get_summary()}")


# ═══════════════════════════════════════════════════════════════
# ZAP - OWASP ZAP integration
# ═══════════════════════════════════════════════════════════════

@app.command()
def zap(
    target: str = typer.Argument(..., help="Target URL to scan"),
    zap_url: str = typer.Option("http://localhost:8080", "--zap-url", help="ZAP API URL"),
    api_key: str = typer.Option("", "--api-key", "-k", help="ZAP API key"),
    ajax: bool = typer.Option(False, "--ajax", help="Include Ajax Spider for JS apps"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    legacy: bool = typer.Option(False, "--legacy", help="Explicit unprotected compatibility mode"),
):
    """
    Scan with OWASP ZAP (spider + active scan + alerts).
    
    Start ZAP first:\n
      docker run -p 8080:8080 zaproxy/zap-stable zap.sh -daemon -port 8080 -host 0.0.0.0 -config api.key=changeme
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)

    from agenticscanner.tools.zap_tool import ZAPScanner

    scanner = ZAPScanner(base_url=zap_url, api_key=api_key)

    if not scanner.is_available():
        console.print(Panel(
            "[bold red]ZAP is not running![/bold red]\n\n"
            "Start with Docker:\n"
            f"  docker run -p 8080:8080 zaproxy/zap-stable zap.sh -daemon -port 8080 "
            f"-host 0.0.0.0 -config api.key={api_key or 'changeme'}",
            title="ZAP Not Found", border_style="red",
        ))
        raise typer.Exit(1)

    console.print(f"[green]ZAP v{scanner.get_version()} connected[/green]")

    if not Confirm.ask(f"[bold red]Scan {target} with ZAP?[/bold red]"):
        raise typer.Exit(1)

    with console.status("[cyan]ZAP scanning...[/cyan]"):
        result = scanner.full_scan(target, include_ajax=ajax)

    alerts = result.get("alerts", {})
    console.print(scanner.format_for_agent(alerts))

    table = Table(title="ZAP Summary")
    table.add_column("Severity", style="bold")
    table.add_column("Count")
    table.add_row("[red]High[/red]", str(len(alerts.get("high", []))))
    table.add_row("[yellow]Medium[/yellow]", str(len(alerts.get("medium", []))))
    table.add_row("[blue]Low[/blue]", str(len(alerts.get("low", []))))
    table.add_row("[dim]Info[/dim]", str(len(alerts.get("informational", []))))
    console.print(table)


# ═══════════════════════════════════════════════════════════════
# BURP - Burp Suite integration
# ═══════════════════════════════════════════════════════════════

@app.command()
def burp(
    target: str = typer.Argument(..., help="Target URL to scan"),
    burp_url: str = typer.Option("http://localhost:1337", "--burp-url", help="Burp API URL"),
    api_key: str = typer.Option("", "--api-key", "-k", help="Burp API key"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    legacy: bool = typer.Option(False, "--legacy", help="Explicit unprotected compatibility mode"),
):
    """
    Scan with Burp Suite Professional API.
    
    Enable Burp REST API: Settings -> REST API -> Enable (port 1337).
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)

    from agenticscanner.tools.burp_tool import BurpScanner

    scanner = BurpScanner(base_url=burp_url, api_key=api_key)

    if not scanner.is_available():
        console.print(Panel(
            "[bold red]Burp API not accessible![/bold red]\n\n"
            "Enable REST API: Settings -> REST API -> Enable (port 1337)\n"
            "Requires Burp Suite Professional.",
            title="Burp Not Found", border_style="red",
        ))
        raise typer.Exit(1)

    if not Confirm.ask(f"[bold red]Scan {target} with Burp?[/bold red]"):
        raise typer.Exit(1)

    console.print("[cyan]Starting Burp scan...[/cyan]")
    result = scanner.start_scan(target)

    if "error" in result:
        console.print(f"[red]Error: {result['error']}[/red]")
        raise typer.Exit(1)

    task_id = result["task_id"]
    console.print(f"[green]Scan started (task: {task_id})[/green]")

    with console.status("[cyan]Waiting for scan...[/cyan]"):
        final = scanner.wait_for_scan(task_id)

    issues = scanner.get_issues_summary(task_id)
    console.print(scanner.format_for_agent(issues))


# ═══════════════════════════════════════════════════════════════
# RAG-SEED — Seed RAG knowledge base
# ═══════════════════════════════════════════════════════════════

@app.command(name="rag-seed")
def rag_seed(
    verbose: bool = typer.Option(False, "--verbose", "-v"),
):
    """
    Seed the RAG knowledge base with common vulnerability techniques.

    Populates ChromaDB with SQLi, XSS, SSTI, SSRF, CORS, IDOR, RCE,
    file upload, JWT, XXE payloads and patterns for AI-augmented testing.

    Requires Ollama running (nomic-embed-text model).
    """
    setup_logging("DEBUG" if verbose else "INFO")
    console.print(BANNER)
    console.print("[cyan]Seeding RAG knowledge base...[/cyan]")

    try:
        from agenticscanner.intel.rag import RAGSystem
        rag = RAGSystem()
        rag.initialize()
        if not rag._initialized:
            console.print(f"[red]RAG initialization failed: {rag.stats.get('error', 'unknown error')}[/red]")
            console.print("[dim]Install project dependencies, then run `agenticscanner rag-status`.[/dim]")
            raise typer.Exit(1)

        rag.seed_knowledge_base()
        stats = rag.stats
        console.print(f"[green]RAG seeded successfully![/green]")
        for name, count in stats.items():
            console.print(f"  {name}: {count}")
    except ImportError:
        console.print("[red]RAG system not available (missing chromadb or ollama)[/red]")
    except Exception as e:
        console.print(f"[red]RAG seed failed: {e}[/red]")
        raise typer.Exit(1)


# ═══════════════════════════════════════════════════════════════
# AI-TEST — Test AI providers
# ═══════════════════════════════════════════════════════════════

@app.command(name="ai-test")
def ai_test(
    provider: str = typer.Option("", "--provider", "-p", help="Test specific provider: gemini, groq, ollama, openrouter, huggingface"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
):
    """
    Test AI provider connectivity and response quality.

    Sends a simple prompt to each configured provider and shows
    response time and status. Useful for verifying API keys work.
    """
    setup_logging("DEBUG" if verbose else "WARNING")
    console.print(BANNER)
    console.print("[cyan]Testing AI providers...[/cyan]\n")

    from agenticscanner.ai.provider import ai_provider

    status_info = ai_provider.status()

    providers_to_test = [provider] if provider else status_info["available"]

    test_prompt = "Respond with exactly: HELLO. Nothing else."

    table = Table(title="AI Provider Test Results")
    table.add_column("Provider", style="cyan")
    table.add_column("Status")
    table.add_column("Response Time")
    table.add_column("Response Preview")

    import time as _time

    for prov in providers_to_test:
        if prov not in status_info["available"]:
            table.add_row(prov, "[red]No API key[/red]", "-", "-")
            continue

        try:
            start = _time.time()
            # Force specific provider
            original_order = ai_provider._provider_order[:]
            ai_provider._provider_order = [prov] + [p for p in original_order if p != prov]

            response = asyncio.run(ai_provider.chat(
                prompt=test_prompt,
                system_prompt="You are a test assistant. Follow instructions exactly.",
            ))

            elapsed = _time.time() - start
            ai_provider._provider_order = original_order

            preview = response.strip()[:60] if response else "(empty)"
            table.add_row(
                prov,
                "[green]OK[/green]",
                f"{elapsed:.1f}s",
                preview,
            )
        except Exception as e:
            ai_provider._provider_order = original_order
            table.add_row(
                prov,
                "[red]FAILED[/red]",
                "-",
                str(e)[:60],
            )

    console.print(table)
    console.print(f"\n[dim]Primary: {status_info['primary']} | Available: {', '.join(status_info['available'])}[/dim]")


# ═══════════════════════════════════════════════════════════════
# STATUS & TOOLS
# ═══════════════════════════════════════════════════════════════

@app.command(name="runner-preflight")
def runner_preflight(
    profile: str = typer.Option("kali", "--profile", help="kali, blackarch or generic-ssh"),
    observations: Optional[Path] = typer.Option(None, "--observations", exists=True, dir_okay=False,
                                                help="Saved JSON outputs; no SSH commands are executed"),
    tools: Optional[str] = typer.Option(None, "--tools", help="Comma-separated preflight tool names"),
):
    """Print a read-only command plan or assess saved output, entirely offline."""
    from agenticscanner.infra.runner_profiles import build_preflight_plan, build_preflight_report, get_runner_profile
    selected = None if tools is None else [item.strip() for item in tools.split(",")]
    try:
        if observations is None:
            result = {
                "schema_version": 1, "profile": get_runner_profile(profile).to_dict(),
                "evidence_kind": "unexecuted_preflight_plan", "lab_verified": False,
                "checks": [check.to_dict() for check in build_preflight_plan(profile, selected)],
            }
        else:
            if observations.stat().st_size > 2_000_000:
                raise ValueError("Observation file exceeds 2 MB")
            def unique_keys(pairs):
                data = {}
                for key, value in pairs:
                    if key in data:
                        raise ValueError("Duplicate observation JSON key")
                    data[key] = value
                return data
            supplied = json.loads(observations.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
            result = build_preflight_report(profile, supplied, selected)
    except (OSError, ValueError, RecursionError) as exc:
        typer.echo(f"Invalid preflight input: {exc}", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))


@app.command(name="evaluate-offline")
def evaluate_offline(
    corpus: Path = typer.Argument(..., exists=True, dir_okay=False),
    observations: Path = typer.Argument(..., exists=True, dir_okay=False),
):
    """Score saved synthetic acceptance observations; never start a scan or AI."""
    from agenticscanner.evaluation import EvaluationError, evaluate_files
    try:
        result = evaluate_files(corpus, observations)
    except (EvaluationError, OSError) as exc:
        typer.echo(f"Invalid evaluation input: {exc}", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))


@app.command(name="evaluate-local")
def evaluate_local(
    expanded: bool = typer.Option(False, "--expanded", help="Use expanded test matrix for cross-application benchmarks"),
    human_summary: bool = typer.Option(False, "--human-summary", help="Print a human-readable metrics summary after JSON"),
):
    """Run native web detectors against built-in in-memory application fixtures."""
    from agenticscanner.evaluation.local_runner import run_local_evaluation
    from agenticscanner.evaluation.local_fixtures import make_expanded_cases
    if expanded:
        result = asyncio.run(run_local_evaluation(make_expanded_cases()))
    else:
        result = asyncio.run(run_local_evaluation())
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))

    if human_summary:
        # Print human-readable precision/recall/scope metrics summary
        totals = result.get("totals", {})
        status_counts = result.get("status_counts", {})
        precision = totals.get("precision")
        recall = totals.get("recall_tested_cells")
        scope_cov = totals.get("scope_coverage")
        tp = totals.get("true_positives", 0)
        fp = totals.get("false_positives", 0)
        missed = totals.get("missed", 0)
        covered = totals.get("covered_units", 0)
        declared = totals.get("declared_scope_units", 0)

        typer.echo("\n" + "=" * 60)
        typer.echo("DETECT-1 Metrics Summary")
        typer.echo("=" * 60)
        typer.echo(f"  Status:        tested={status_counts.get('tested', 0)} "
                   f"blocked={status_counts.get('blocked', 0)} "
                   f"error={status_counts.get('error', 0)}")
        typer.echo(f"  True Positives: {tp}")
        typer.echo(f"  False Positives: {fp}")
        typer.echo(f"  Missed:         {missed}")
        typer.echo(f"  Precision:      {precision:.3f}" if precision is not None else "  Precision:      N/A")
        typer.echo(f"  Recall:         {recall:.3f}" if recall is not None else "  Recall:         N/A")
        typer.echo(f"  Scope Coverage: {scope_cov:.3f} ({covered}/{declared})"
                   if scope_cov is not None else "  Scope Coverage: N/A")
        typer.echo("=" * 60)

    if not result["regression_passed"]:
        raise typer.Exit(2)


@app.command(name="evaluate-auth")
def evaluate_auth():
    """Exercise login proof for isolated user/admin fixture identities, without network."""
    from agenticscanner.evaluation.auth_runner import run_auth_evaluation
    result = asyncio.run(run_auth_evaluation())
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    if not result["regression_passed"]:
        raise typer.Exit(2)


@app.command(name="evaluate-identities")
def evaluate_identities():
    """Run the built-in role/endpoint/method acceptance matrix without network."""
    from agenticscanner.evaluation.identity_runner import run_identity_evaluation
    result = asyncio.run(run_identity_evaluation())
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    if not result["regression_passed"]:
        raise typer.Exit(2)


@app.command(name="evaluate-api-spec")
def evaluate_api_spec(version: str = typer.Option("openapi3", "--version", help="openapi3 or swagger2 fixture")):
    """Compare API declarations and real in-memory observations; no target connections."""
    from agenticscanner.evaluation.api_spec_runner import run_api_spec_evaluation
    try:
        result = asyncio.run(run_api_spec_evaluation(version))
    except ValueError:
        typer.echo("Unsupported or invalid API fixture configuration", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    if not result["regression_passed"]:
        raise typer.Exit(2)


@app.command(name="evaluate-template")
def evaluate_template(kind: str = typer.Option("xss", "--kind", help="xss fixture or all-template static checks")):
    """Run pinned local fixtures: XSS only, or every registered template in all mode."""
    from agenticscanner.evaluation.template_runner import run_template_evaluation
    try:
        result = asyncio.run(run_template_evaluation(kind))
    except ValueError:
        typer.echo("Unsupported or invalid canonical template fixture", err=True)
        raise typer.Exit(1)
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    if not result["regression_passed"]:
        raise typer.Exit(2)


# ═══════════════════════════════════════════════════════════════
# FINDING LIFECYCLE - Triage / owner workflow (FIND-1)
# ═══════════════════════════════════════════════════════════════

@app.command(name="finding-lifecycle")
def finding_lifecycle(
    action: str = typer.Argument(..., help="snapshot | history | retest"),
    target: str = typer.Option("", "--target", "-t", help="Target URL for snapshot/retest"),
    signature: str = typer.Option("", "--signature", "-s", help="Finding signature for history"),
    store: str = typer.Option("finding_lifecycle.sqlite3", "--store", help="Lifecycle store path"),
    finding_json: str = typer.Option("", "--finding-json", help="Finding JSON for retest"),
    outcome: str = typer.Option("", "--outcome", help="Retest outcome: resolved|still_vulnerable|inconclusive|blocked|error"),
    scan_id: str = typer.Option("", "--scan-id", help="Scan ID for retest"),
):
    """Manage the finding lifecycle store: snapshot, history, and retest."""
    import json as _json
    from datetime import datetime as _dt
    from pathlib import Path
    from agenticscanner.reporting.finding_lifecycle import (
        FindingLifecycleStore, update_finding_lifecycle, finding_signature,
    )

    store_path = Path(store)

    if action == "snapshot":
        if not target:
            typer.echo("ERROR: --target is required for snapshot", err=True)
            raise typer.Exit(1)
        with FindingLifecycleStore(store_path) as st:
            states = st.snapshot(target)
        typer.echo(_json.dumps({"target": target, "findings": states}, indent=2, ensure_ascii=True))

    elif action == "history":
        if not signature:
            typer.echo("ERROR: --signature is required for history", err=True)
            raise typer.Exit(1)
        with FindingLifecycleStore(store_path) as st:
            events = st.history(signature, target if target else None)
        typer.echo(_json.dumps({"signature": signature, "events": events}, indent=2, ensure_ascii=True))

    elif action == "retest":
        if not target:
            typer.echo("ERROR: --target is required for retest", err=True)
            raise typer.Exit(1)
        if not finding_json:
            typer.echo("ERROR: --finding-json is required for retest", err=True)
            raise typer.Exit(1)
        if outcome not in {"resolved", "still_vulnerable", "inconclusive", "blocked", "error"}:
            typer.echo("ERROR: --outcome must be one of: resolved, still_vulnerable, inconclusive, blocked, error", err=True)
            raise typer.Exit(1)
        try:
            finding = _json.loads(finding_json)
        except _json.JSONDecodeError as e:
            typer.echo(f"ERROR: Invalid --finding-json: {e}", err=True)
            raise typer.Exit(1)
        report = {
            "target": target,
            "scan_time": _dt.now().isoformat(),
            "status": "completed",
            "findings": [finding],
        }
        result = update_finding_lifecycle(
            report,
            store_path,
            scan_id=scan_id or None,
            retests=[{"finding": finding, "outcome": outcome}],
        )
        typer.echo(_json.dumps(result, indent=2, ensure_ascii=True))

    else:
        typer.echo(f"ERROR: Unknown action '{action}'. Use: snapshot, history, retest", err=True)
        raise typer.Exit(1)


@app.command(name="api-coverage-view")
def api_coverage_view(
    report_file: str = typer.Argument(..., help="Saved scan, API fixture or API coverage JSON"),
    spec: str = typer.Option("", "--spec", help="Optional local JSON contract; explicitly display declared path templates"),
    base_url: str = typer.Option("", "--base-url", help="Scoped base URL used when the contract was imported"),
    output_format: str = typer.Option("markdown", "--format", help="markdown, html or json"),
    output: str = typer.Option("", "--output", help="Optional destination file; otherwise stdout"),
    row_limit: int = typer.Option(200, "--row-limit", min=1, max=1000),
):
    """Read API operation coverage offline; never scan, authenticate or restore a session."""
    from pathlib import Path
    from agenticscanner.infra.api_session import parse_api_spec_json
    from agenticscanner.reporting.api_coverage import (build_api_coverage_view,
        render_api_coverage_html, render_api_coverage_markdown)
    try:
        if output_format not in {"markdown", "html", "json"} or bool(spec) != bool(base_url):
            raise ValueError("Invalid view options")
        def read_json(path, limit):
            with open(path, "rb") as stream:
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("View input exceeds size limit")
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("Ambiguous JSON")
                    result[key] = value
                return result
            def invalid_constant(_):
                raise ValueError("Invalid JSON number")
            return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
        document = read_json(report_file, 20_000_000)
        if not isinstance(document, dict):
            raise ValueError("Invalid coverage input")
        if "api_coverage" in document:
            data = document["api_coverage"]
        elif "operations" in document:
            data = {"current": [document], "historical": []}
        elif "target" in document and "findings" in document:
            data = None  # Old scan reports have no API contract records.
        else:
            data = document
        options = {"row_limit": row_limit}
        if spec:
            with open(spec, "rb") as stream:
                raw = stream.read(2_000_001)
            if len(raw) > 2_000_000:
                raise ValueError("Contract input exceeds size limit")
            options.update(contract=parse_api_spec_json(raw.decode("utf-8")), base_url=base_url)
        view = build_api_coverage_view(data, **options)
        if output_format == "json":
            rendered = json.dumps(view, indent=2, ensure_ascii=True, allow_nan=False)
        elif output_format == "html":
            rendered = '<!DOCTYPE html><html lang="en"><meta charset="utf-8"><title>API operation coverage</title><body>' + render_api_coverage_html(data, **options) + '</body></html>'
        else:
            rendered = render_api_coverage_markdown(data, **options)
        if output:
            destination = Path(output)
            input_paths = {Path(report_file).resolve()}
            if spec:
                input_paths.add(Path(spec).resolve())
            if destination.resolve() in input_paths:
                raise ValueError("Output would overwrite an input")
            # A view export must not silently replace an existing operator file.
            with destination.open("x", encoding="utf-8") as stream:
                stream.write(rendered)
        else:
            typer.echo(rendered)
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        typer.echo("API coverage view failed: check input, matching contract/base URL, format and destination.", err=True)
        raise typer.Exit(1)


@app.command()
def status():
    """Show system status - tools, AI providers, SSH, ZAP, Burp."""
    setup_logging("WARNING")
    console.print(BANNER)
    _show_status()


@app.command()
def tools():
    """List all available pentesting tools."""
    setup_logging("WARNING")
    console.print(BANNER)
    _show_tools()


def _show_status():
    """Display full system status."""
    from agenticscanner.ai.provider import ai_provider
    from agenticscanner.tools.registry import tool_registry
    from agenticscanner.tools.ssh_executor import ssh_executor
    from agenticscanner.config import config as app_config

    # SSH / Kali VM
    ssh_cfg = app_config.ssh
    if ssh_cfg.enabled and ssh_cfg.host:
        from agenticscanner.tools.ssh_executor import SSHConfig as SSHCfgClass
        ssh_executor.configure(SSHCfgClass(
            host=ssh_cfg.host, port=ssh_cfg.port,
            username=ssh_cfg.username, password=ssh_cfg.password,
            key_file=ssh_cfg.key_file, timeout=ssh_cfg.timeout,
            enabled=ssh_cfg.enabled,
            runner_profile=ssh_cfg.runner_profile,
        ))

        console.print(f"\n[bold cyan]SSH runner ({escape(ssh_cfg.runner_profile)})[/bold cyan] ({escape(ssh_cfg.host)}:{ssh_cfg.port})")
        info = ssh_executor.test_connection()
        if info["connected"]:
            console.print(f"  [green]Connected[/green] as [bold]{info['user']}[/bold]")
            console.print(f"  {info['system_info'][:120]}")
            console.print(f"  [bold]{info['tools_available']}[/bold] / {info['tools_total']} tools")

            kali_table = Table(title="SSH Runner Tools")
            kali_table.add_column("Tool", style="cyan")
            kali_table.add_column("Status")
            for tname, tavail in info["tools"].items():
                kali_table.add_row(tname, "[green]OK[/green]" if tavail else "[red]Missing[/red]")
            console.print(kali_table)
        else:
            console.print(f"  [red]Connection failed[/red] - {info.get('error', '')}")
    else:
        console.print("\n[dim]SSH not configured (SCANNER_SSH_HOST; legacy KALI_SSH_HOST)[/dim]")

    # AI Providers
    ai_status = ai_provider.status()
    ai_table = Table(title="AI Providers")
    ai_table.add_column("Provider", style="cyan")
    ai_table.add_column("Status")
    ai_table.add_column("Primary")

    for p in ai_status["order"]:
        is_available = p in ai_status["available"]
        is_primary = p == ai_status["primary"]
        ai_table.add_row(
            p,
            "[green]OK[/green]" if is_available else "[red]No key[/red]",
            "[yellow]<<<[/yellow]" if is_primary else "",
        )
    console.print(ai_table)

    # ZAP/Burp status
    try:
        from agenticscanner.tools.zap_tool import ZAPScanner
        zap = ZAPScanner(
            base_url=os.environ.get("ZAP_API_URL", "http://localhost:8080"),
            api_key=os.environ.get("ZAP_API_KEY", ""),
        )
        if zap.is_available():
            console.print(f"\n[green]OWASP ZAP: Connected (v{zap.get_version()})[/green]")
        else:
            console.print(f"\n[dim]OWASP ZAP: Not running[/dim]")
    except Exception:
        console.print("\n[dim]OWASP ZAP: Not configured[/dim]")

    try:
        from agenticscanner.tools.burp_tool import BurpScanner
        burp_s = BurpScanner(
            base_url=os.environ.get("BURP_API_URL", "http://localhost:1337"),
            api_key=os.environ.get("BURP_API_KEY", ""),
        )
        if burp_s.is_available():
            console.print(f"[green]Burp Suite: Connected[/green]")
        else:
            console.print(f"[dim]Burp Suite: Not running[/dim]")
    except Exception:
        console.print("[dim]Burp Suite: Not configured[/dim]")

    console.print(f"\n{tool_registry.status()}")

    # Available modes
    console.print(Panel(
        "[bold]Commands:[/bold]\n"
        "  [cyan]hunt[/cyan]      - Multi-target bug bounty (wildcards, batch, concurrent)\n"
        "  [cyan]bounty[/cyan]    - HackerOne / BugCrowd platform integration\n"
        "  [cyan]scan[/cyan]      - Single target autonomous pentest (v7 engine)\n"
        "  [cyan]resume[/cyan]    - Resume interrupted scan session\n"
        "  [cyan]sessions[/cyan]  - List saved scan sessions\n"
        "  [cyan]ai[/cyan]        - Interactive AI chat with tool access\n"
        "  [cyan]scope[/cyan]     - Resolve wildcards, discover subdomains\n"
        "  [cyan]rag-seed[/cyan]  - Seed RAG knowledge base\n"
        "  [cyan]ai-test[/cyan]   - Test AI provider connectivity\n"
        "  [cyan]zap[/cyan]       - OWASP ZAP integration\n"
        "  [cyan]burp[/cyan]      - Burp Suite Pro integration\n"
        "  [cyan]status[/cyan]    - This status page\n"
        "  [cyan]tools[/cyan]     - List all tools",
        title="[bold]Available Commands[/bold]",
        border_style="cyan",
    ))

    # v7 features
    features = []
    try:
        from agenticscanner.scanners.verifier import FindingVerifier
        features.append("[green]Finding Verification (FP<10%)[/green]")
    except ImportError:
        features.append("[dim]Finding Verification[/dim]")
    try:
        from agenticscanner.infra.oob_server import OOBServer
        features.append("[green]OOB Blind Detection (interactsh)[/green]")
    except ImportError:
        features.append("[dim]OOB Blind Detection[/dim]")
    try:
        from agenticscanner.intel.cve_lookup import CVELookup
        features.append("[green]CVE Intelligence (NVD 2.0)[/green]")
    except ImportError:
        features.append("[dim]CVE Intelligence[/dim]")
    try:
        from agenticscanner.scanners.waf import WAFDetector
        features.append("[green]WAF Detection + Evasion[/green]")
    except ImportError:
        features.append("[dim]WAF Detection[/dim]")
    try:
        from agenticscanner.tools.browser_automation import ModernWebScanner
        features.append("[green]Browser Automation (Playwright)[/green]")
    except ImportError:
        features.append("[dim]Browser Automation[/dim]")
    try:
        from agenticscanner.intel.rag import RAGSystem
        features.append("[green]RAG Knowledge[/green]")
    except ImportError:
        features.append("[dim]RAG Knowledge[/dim]")
    try:
        from agenticscanner.intel.memory import SessionManager, EpisodicMemory
        features.append("[green]Session Resume + Episodic Memory[/green]")
    except ImportError:
        features.append("[dim]Session Resume[/dim]")
    try:
        from agenticscanner.infra.token_manager import TokenManager
        features.append("[green]Token Manager[/green]")
    except ImportError:
        features.append("[dim]Token Manager[/dim]")
    try:
        from agenticscanner.reporting.exporter import export_report
        features.append("[green]Export: SARIF + CSV + Markdown[/green]")
    except ImportError:
        features.append("[dim]Export Formats[/dim]")
    try:
        from agenticscanner.platforms.hackerone import HackerOneAPI
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        h1_ok = bool(os.getenv("H1_API_TOKEN"))
        bc_ok = bool(os.getenv("BC_API_TOKEN"))
        status_parts = []
        if h1_ok:
            status_parts.append("HackerOne")
        if bc_ok:
            status_parts.append("BugCrowd")
        if status_parts:
            features.append(f"[green]Bounty Platforms: {', '.join(status_parts)}[/green]")
        else:
            features.append("[dim]Bounty Platforms (set H1_API_TOKEN / BC_API_TOKEN)[/dim]")
    except ImportError:
        features.append("[dim]Bounty Platforms[/dim]")

    console.print(Panel(
        "\n".join(f"  {f}" for f in features),
        title="[bold]v7 Features[/bold]",
        border_style="magenta",
    ))


def _show_tools():
    """Display available tools."""
    from agenticscanner.tools.registry import tool_registry

    table = Table(title="Pentesting Tools")
    table.add_column("Tool", style="cyan")
    table.add_column("Status")
    table.add_column("Category", style="dim")

    categories = {
        "nmap": "Network", "nikto": "Web", "gobuster": "Web", "feroxbuster": "Web",
        "whatweb": "Web", "sqlmap": "Web/Exploit", "wpscan": "Web", "curl": "Web",
        "hydra": "Brute Force", "john": "Cracking", "hashcat": "Cracking",
        "netcat": "Network", "enum4linux": "Enum", "smbclient": "Enum",
        "metasploit": "Exploit", "searchsploit": "Research",
        "subfinder": "OSINT", "amass": "OSINT", "theharvester": "OSINT",
        "dnsrecon": "DNS", "whois": "OSINT", "waybackurls": "OSINT",
        "nuclei": "Vuln Scan", "httpx": "Probe",
    }

    for name, available in tool_registry.list_all().items():
        table.add_row(
            name,
            "[green]OK[/green]" if available else "[red]Missing[/red]",
            categories.get(name, "Other"),
        )
    console.print(table)

    console.print("\n[bold]External Integrations:[/bold]")
    console.print("  OWASP ZAP  - [cyan]agenticscanner zap <target>[/cyan]")
    console.print("  Burp Suite - [cyan]agenticscanner burp <target>[/cyan]")
    console.print("  Ollama LLM - [cyan]OLLAMA_MODEL in .env[/cyan]")


@app.command(name="static-scan")
def static_scan(
    path: str = typer.Argument(..., help="Local file or directory to scan statically (SAST/secrets/Dockerfile)"),
    output_format: str = typer.Option("text", "--format", "-f", help="Output format: text, json, sarif"),
    output: str = typer.Option("", "--output", "-o", help="Optional path to write JSON/SARIF report"),
    max_files: int = typer.Option(2000, "--max-files", help="Maximum files to scan"),
    fail_on_severity: str = typer.Option("", "--fail-on-severity", help="Exit 1 if finding >= severity (low|medium|high|critical)"),
):
    """Run deterministic static analysis (SAST + secrets + Dockerfile checks)."""
    from pathlib import Path as _Path
    from agenticscanner.scanners.static_analyzer import (
        exceeds_severity_threshold,
        export_static_sarif,
        scan_static_path,
    )

    result = scan_static_path(path, max_files=max(1, max_files))
    fmt = (output_format or "text").strip().lower()

    if fmt == "sarif":
        sarif = export_static_sarif(result, output or None)
        if not output:
            typer.echo(json.dumps(sarif, indent=2, ensure_ascii=False))
    elif fmt == "json":
        payload = json.dumps(result, indent=2, ensure_ascii=False)
        if output:
            out_path = _Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(payload, encoding="utf-8")
        else:
            typer.echo(payload)
    else:
        summary = result.get("summary", {})
        console.print(
            f"[bold]Static scan:[/bold] {result.get('files_scanned', 0)} file(s), "
            f"{summary.get('total', 0)} finding(s) — {summary.get('by_severity', {})}"
        )
        for f in result.get("findings", [])[:50]:
            console.print(
                f"  [{f.get('severity', 'info').upper()}] {f.get('rule_id')} "
                f"{f.get('file_path')}:{f.get('line')} — {f.get('title')}"
            )
        if output:
            out_path = _Path(output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    if fail_on_severity and exceeds_severity_threshold(result, fail_on_severity):
        raise typer.Exit(code=1)


@app.command(name="recipe-run")
def recipe_run(
    recipe_path: str = typer.Argument(..., help="Path to YAML/JSON scan recipe file"),
    output: str = typer.Option("", "--output", "-o", help="Optional path to write unified JSON report"),
    fail_on_severity: str = typer.Option("", "--fail-on-severity", help="Exit 1 if finding >= severity (low|medium|high|critical)"),
):
    """Execute a versioned YAML/JSON scan recipe (static + DAST + correlation + AssetGraph)."""
    from pathlib import Path as _Path
    from agenticscanner.infra.coverage_ledger import (
        correlate_static_and_dynamic,
        load_scan_recipe,
    )
    from agenticscanner.scanners.static_analyzer import (
        exceeds_severity_threshold,
        extract_static_seed_routes,
        scan_static_path,
    )
    from agenticscanner.scanners.web_audit import run_web_audit_sync

    recipe = load_scan_recipe(recipe_path)
    stages = set(recipe.get("stages", []))
    limits = recipe.get("limits") or {}

    static_result = None
    dynamic_result = None
    api_operations: list[dict] = []
    static_seed_routes: list[str] = []
    correlations: list[dict] = []

    if recipe.get("api_spec"):
        from agenticscanner.infra.api_spec_loader import extract_spec_operations, load_api_spec
        try:
            _spec = load_api_spec(recipe["api_spec"])
            api_operations = extract_spec_operations(_spec, base_url=recipe["target"])
        except Exception as _spe:
            typer.echo(f"[WARN] Failed to load api_spec: {_spe}", err=True)

    if recipe.get("static_path") and ({"static", "discover"} & stages or not stages):
        static_result = scan_static_path(
            recipe["static_path"],
            max_files=int(limits.get("max_files", 2000)),
        )
        static_seed_routes = extract_static_seed_routes(static_result)

    if {"active", "passive", "crawl"} & stages:
        dynamic_result = run_web_audit_sync(
            seed=recipe["target"],
            crawl=("crawl" in stages),
            max_pages=int(limits.get("max_pages", 25)),
            max_points=int(limits.get("max_points", 60)),
            overall_timeout=float(limits.get("overall_timeout", 300)),
        )

    dyn_findings = (dynamic_result or {}).get("findings", [])
    if static_result is not None and dyn_findings:
        correlations = correlate_static_and_dynamic(static_result, dyn_findings)

    report = {
        "recipe": recipe,
        "api_operations": api_operations,
        "static_seed_routes": static_seed_routes,
        "static": static_result,
        "dynamic": dynamic_result,
        "correlations": correlations,
        "coverage_ledger": (dynamic_result or {}).get("coverage_ledger"),
        "asset_graph": (dynamic_result or {}).get("asset_graph"),
    }

    payload = json.dumps(report, indent=2, ensure_ascii=False)
    if output:
        out_path = _Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        typer.echo(payload)

    combined = {"findings": list((static_result or {}).get("findings", [])) + list(dyn_findings)}
    if fail_on_severity and exceeds_severity_threshold(combined, fail_on_severity):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
