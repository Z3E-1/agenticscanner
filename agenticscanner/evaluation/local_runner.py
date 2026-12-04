"""Execute real detector methods against built-in, in-memory applications only."""
import asyncio
import hashlib
from pathlib import Path
import platform
import time
from urllib.parse import urlsplit

from agenticscanner.evaluation.offline import evaluate
from agenticscanner.scanners import web_audit


class _ObservedTransport:
    """Remember transport failures even if a detector catches the exception."""
    def __init__(self, transport):
        self.inner = transport
        self.failed = False
        self.blocked = False

    async def send(self, request, follow_redirects=None):
        try:
            if follow_redirects is None:
                response = await self.inner.send(request)
            else:
                response = await self.inner.send(request, follow_redirects=follow_redirects)
        except Exception:
            self.failed = True
            raise
        if response.error or not response.status:
            self.failed = True
        if response.status in {401, 403, 429}:
            self.blocked = True
        return response


def _finding_id(case, category):
    return f"{category}:{case.id}:{case.param}"


async def run_local_evaluation(cases=None):
    """Run fixed active-detector cases without clients, services, providers or VMs.

    Optional cases are a Python-only test seam, never loaded from user files.
    This exercises detector methods and insertion-point enumeration, not crawling,
    login establishment, browser execution or the guarded production dispatcher.
    """
    from agenticscanner.evaluation.local_fixtures import make_cases
    selected = tuple(make_cases() if cases is None else cases)
    corpus = {"schema_version": 1, "corpus_id": "local-detector-applications",
              "corpus_version": "2.0.0", "profiles": ["in-memory-python"], "fixtures": []}
    observations = {"schema_version": 1, "corpus_id": corpus["corpus_id"],
                    "corpus_version": corpus["corpus_version"], "run_id": "local-detectors-v2",
                    "evidence_kind": "saved_observation_replay", "cells": []}
    details = []
    acceptance_failures = []
    for case in selected:
        if case.detector not in {
            "sqli", "xss", "lfi", "ssti", "cmdi", "ssrf", "open_redirect",
            "crlf", "xxe", "nosql_injection",
        }:
            raise ValueError("Unsupported local detector")
        request = case.request
        unit = f"{request.method}:{urlsplit(request.url).path}:{case.param}:{case.detector}"
        corpus["fixtures"].append({"id": case.id, "version": "2.0.0", "surface": case.surface,
            "auth_state": case.auth_state, "scope_units": [unit],
            "expected_findings": [_finding_id(case, category) for category in case.expected_categories],
            "required_tools": ["native_" + case.detector]})
        inner = case.create_transport()
        client = _ObservedTransport(inner)
        started = time.perf_counter()
        status, reason, scored, evidence, unverified = "error", "detector_execution_failed", [], [], 0
        error_type = None
        detector_invoked = False
        try:
            async def execute():
                nonlocal detector_invoked
                points = [point for point in web_audit.enumerate_insertion_points(request, include_headers=False)
                          if point.kind == case.kind and point.name == case.param]
                if len(points) != 1:
                    raise ValueError("Expected exactly one insertion point")
                baseline = await client.send(request)
                if baseline.error or not baseline.status:
                    return "error", "baseline_transport_failed", []
                if baseline.status in {401, 403, 429}:
                    return "blocked", "baseline_http_" + str(baseline.status), []
                if not 200 <= baseline.status < 300:
                    return "error", "baseline_not_successful", []
                auditor = web_audit.ActiveAuditor(client, oob=None, time_checks=False)
                detector = {
                    "sqli": auditor._sqli,
                    "xss": auditor._xss,
                    "lfi": auditor._lfi,
                    "ssti": auditor._ssti,
                    "cmdi": auditor._cmdi,
                    "ssrf": auditor._ssrf_inband,
                    "open_redirect": auditor._open_redirect,
                    "crlf": auditor._crlf,
                    "xxe": auditor._xxe,
                    "nosql_injection": auditor._nosql,
                }[case.detector]
                detector_invoked = True
                found = await detector(points[0], baseline)
                if client.failed:
                    return "error", "probe_transport_failed", []
                if client.blocked:
                    return "blocked", "probe_http_blocked", []
                return "tested", "", found

            status, reason, findings = await asyncio.wait_for(execute(), timeout=10)
            if status == "tested":
                for finding in findings:
                    if finding.verified and finding.evidence:
                        scored.append(_finding_id(case, finding.category))
                        evidence.append(finding.to_dict())
                    else:
                        unverified += 1
        except Exception as exc:
            error_type = type(exc).__name__
            status, reason, scored, evidence = "error", "detector_execution_failed", [], []
        finally:
            try:
                inner.close()
            except Exception as exc:
                status, reason, scored, evidence = "error", "fixture_cleanup_failed", [], []
                error_type = type(exc).__name__
        expected = {_finding_id(case, category) for category in case.expected_categories}
        if status != case.expected_status or (status == "tested" and set(scored) != expected):
            acceptance_failures.append(case.id)
        observations["cells"].append({"fixture_id": case.id, "fixture_version": "2.0.0",
            "profile": "in-memory-python", "status": status, "reason": reason,
            "tools": {"native_" + case.detector: "available"},
            "covered_units": [unit] if status == "tested" else [],
            "observed_findings": sorted(set(scored)) if status == "tested" else [],
            "elapsed_seconds": time.perf_counter() - started,
            "cost": {"input_tokens": 0, "output_tokens": 0, "model_usd": 0, "tool_usd": 0}})
        details.append({"fixture_id": case.id, "requests": inner.requests, "findings": evidence,
                        "unverified_findings": unverified, "error_type": error_type,
                        "detector_invoked": detector_invoked})
    report = evaluate(corpus, observations)
    report.update(evidence_kind="local_detector_fixture_execution",
                  detector_execution_verified=any(item["detector_invoked"] for item in details),
                  regression_passed=not acceptance_failures, failed_fixtures=acceptance_failures,
                  platform_execution_verified=False, lab_verified=False,
                  runtime={"python": platform.python_version(), "platform": platform.system()},
                  detector_source_sha256=hashlib.sha256(Path(web_audit.__file__).read_bytes()).hexdigest(),
                  fixture_source_sha256=hashlib.sha256(Path(__file__).with_name("local_fixtures.py").read_bytes()).hexdigest(),
                  detector_details=details)
    return report
