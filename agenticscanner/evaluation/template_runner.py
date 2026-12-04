"""Execute pinned repository templates against fixed in-memory HTTP-shaped data.

This is a trusted-template fixture adapter, not an arbitrary-code sandbox or
the production policy-mode runner. It accepts no source, URL or provider input.
"""
import ast
import base64
import builtins
import hashlib
import html
import json
import re
import sys
from types import SimpleNamespace
import urllib.parse

from agenticscanner.evaluation.template_fixture import (
    BEHAVIOR_MODES, MODES, TARGET, TemplateBehaviorFixture, TemplateFixture,
    TemplateRequestError, TemplateScopeError,
)
from agenticscanner.scanners.exploit_generator import EXPLOIT_TEMPLATES, ExploitGenerator


_CANONICAL_SOURCE_SHA256 = {
    "auth_bypass": "197413bedaf458e70534cd8b2f22b1581eb1fca093d1e96b920ab35d9503841a",
    "crlf": "07972b5f0bfa78960053613a75c3d94ec91c716fb3d3a4695cc61421278d0898",
    "deserialization": "cfbed3df4110ee2197265a444efed059a130f85ebab104f61a0f49ec8272c37d",
    "file_upload": "c70f92f14032ef0f3fbfadde5792f021114f23c69a7b30ee1dc928594ebdad8b",
    "idor": "64c6c166212bcf015cdaa65b121678aa82c5b5c6963081034c2aeaadaa0c62e1",
    "jwt": "3cbebc364f2eca17cbc68a3bc960da215a52913718ed4ffac67ad6b2f47ad406",
    "lfi": "5970da8aee8aabe824892a601d88831235528ce08dcbf687d299fa53c6b94d3d",
    "nosql_injection": "071977b423e1cb5438cad7bae8f04e982d0585f6e50efeaf737aabedd629c925",
    "open_redirect": "aefb3df919e35038b2b062b2304788a7bb0dfe06d1c522cf2e23893cdf9956b2",
    "path_traversal": "f1b73dc99263ff3f86fa229f0f1e0520ed8a4f573793a294ff689eb921b1b0b1",
    "rce": "c7ed8faeaf09c5aa85aef8a3c50b8125aa88a092d401359ef0092cc7c6d46823",
    "sqli": "a0ac93124ca77e7da0ee3731c8ca7f67abf1d921da4e8441bae400c0f865a10d",
    "ssrf": "b200c7208b4be680a84690e33e45ceae7cebcf6aa338265fa57d403c247e0d80",
    "ssti": "a11a0ba72eb20294cba5ccc58bb8a8ec34186f3e395775972ac47af0332e8ba0",
    "xss": "ac7d01cd6d9902801eb2e0bf9354239ff6b3c867e97cdfd240f71cb769e18fe2",
    "xxe": "454ab279ba84ffea9991bf52577efcef8c2b80260a7de7e231a221d94303fcf8",
}


def _load_template(source, fixture):
    def fixture_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level:
            raise TemplateScopeError("Relative fixture imports unsupported")
        modules = {
            "requests": SimpleNamespace(
                get=fixture.get, post=getattr(fixture, "post", None),
                RequestException=TemplateRequestError),
            "urllib.parse": urllib, "re": re, "html": html, "json": json,
            "base64": base64, "sys": sys,
        }
        if name not in modules:
            raise TemplateScopeError("Import outside canonical fixture contract")
        return modules[name]
    def discard_output(*args, **kwargs):
        # Template stdout includes source payloads, not browser execution proof.
        return None
    selected = {name: getattr(builtins, name) for name in (
        "abs", "any", "bytes", "dict", "enumerate", "Exception", "len", "list",
        "max", "min", "range", "str", "tuple",
    )}
    selected.update(__import__=fixture_import, print=discard_output)
    namespace = {"__name__": "canonical_template_fixture", "__builtins__": selected}
    exec(compile(source, "<canonical xss template>", "exec"), namespace)
    return namespace


def _behavior_signal(template_type, result):
    if not isinstance(result, dict):
        return False
    if template_type == "sqli":
        return result.get("dbms") not in (None, "", "unknown") and bool(result.get("tables"))
    if template_type == "ssti":
        return result.get("engine") not in (None, "")
    return result.get("vulnerable") is True or bool(result) and template_type in {
        "ssrf", "xxe", "lfi",
    }


def _run_behavior_evaluation(template_type, artifact):
    cases = []
    for mode in BEHAVIOR_MODES:
        fixture = TemplateBehaviorFixture(template_type, mode)
        invoked, completed, reason = False, False, ""
        try:
            namespace = _load_template(artifact.code, fixture)
            invoked = True
            result = namespace["main"]()
            completed = True
            if not isinstance(result, dict):
                raise ValueError("Invalid canonical template result")
            actual_signal = _behavior_signal(template_type, result)
        except TemplateScopeError:
            status, reason, actual_signal = "error", "fixture_contract_rejected", False
        except Exception:
            status, reason, actual_signal = "error", "template_execution_failed", False
        else:
            if fixture.failed:
                status, reason = "error", "fixture_transport_failed"
            elif fixture.blocked:
                status, reason = "blocked", "fixture_http_denial"
            else:
                status = "tested"
        expected_status = {
            "vulnerable": "tested",
            "safe": "tested",
            "transport_error": "error",
            "blocked": "blocked",
        }[mode]
        expected_signal = mode == "vulnerable"
        cases.append({
            "id": mode,
            "status": status,
            "reason": reason,
            "template_invoked": invoked,
            "template_completed": completed,
            "request_count": len(fixture.requests),
            "expected_signal": expected_signal,
            "actual_signal": actual_signal,
            "regression_passed": status == expected_status and actual_signal == expected_signal,
        })
    return {
        "template": template_type,
        "template_execution_verified": any(case["template_completed"] for case in cases),
        "lab_verified": False,
        "cases": cases,
        "regression_passed": all(case["regression_passed"] for case in cases),
    }


async def run_template_evaluation(template_type="xss"):
    if template_type not in {"xss", "all"}:
        raise ValueError("Supported template evaluation modes are xss and all")
    generator = ExploitGenerator()
    template_types = sorted(EXPLOIT_TEMPLATES) if template_type == "all" else ["xss"]
    artifacts = {}
    static_checks = []
    for kind in template_types:
        artifact = await generator.generate(kind, TARGET, {"param": "q", "field": "file",
                                                           "technique": "union", "method": "GET"})
        artifacts[kind] = artifact
        try:
            ast.parse(artifact.code)
            syntax_valid = True
            source_hash = hashlib.sha256(artifact.code.encode("utf-8")).hexdigest()
        except (SyntaxError, ValueError, TypeError, RecursionError, UnicodeError):
            syntax_valid = False
            source_hash = ""
        static_preflight_passed = (
            artifact.generation_source == "template"
            and artifact.generation_status == "generated"
            and artifact.validation_status == "static_checks_passed"
            and artifact.safe
            and artifact.syntax_valid
            and syntax_valid
            and not artifact.safety_violations
        )
        static_checks.append({
            "template": kind,
            "generation_source": artifact.generation_source,
            "generation_status": artifact.generation_status,
            "validation_status": artifact.validation_status,
            "syntax_valid": syntax_valid,
            "static_preflight_passed": static_preflight_passed,
            "static_violation_count": len(artifact.safety_violations),
            "source_sha256": source_hash,
            "template_execution_verified": False,
            "lab_verified": False,
        })
    artifact = artifacts["xss"]
    xss_static = next(row for row in static_checks if row["template"] == "xss")
    if not xss_static["static_preflight_passed"]:
        raise ValueError("Canonical template failed static preflight")
    for row in static_checks:
        if row["source_sha256"] != _CANONICAL_SOURCE_SHA256[row["template"]]:
            raise ValueError(f"Canonical template source fingerprint mismatch: {row['template']}")
    source_hash = xss_static["source_sha256"]
    cases = []
    for mode in MODES:
        fixture = TemplateFixture(mode)
        invoked, completed, count, reason = False, False, 0, ""
        try:
            namespace = _load_template(artifact.code, fixture)
            invoked = True
            result = namespace["main"]()
            completed = True
            if not isinstance(result, dict):
                raise ValueError("Invalid canonical template result")
            for name, row in result.items():
                if name == "_coverage":
                    if not isinstance(row, dict) or row.get("status") != "incomplete":
                        raise ValueError("Invalid template coverage marker")
                    reason = "template_incomplete"
                elif isinstance(row, dict) and row.get("reflected") is True:
                    count += 1
                else:
                    raise ValueError("Invalid canonical template observation")
            status = "error" if fixture.failed or reason else "tested"
            if fixture.blocked:
                status, reason = "blocked", "fixture_http_denial"
            elif fixture.failed:
                reason = "fixture_transport_failed"
        except TemplateScopeError:
            status, reason = "error", "fixture_contract_rejected"
        except Exception:
            status, reason = "error", "template_execution_failed"
        expected_status = "error" if mode == "transport_error" else "blocked" if mode == "blocked" else "tested"
        expected_signal = mode == "reflected_html"
        actual_signal = status == "tested" and count > 0
        cases.append({"id": mode, "status": status, "reason": reason,
            "template_invoked": invoked, "template_completed": completed,
            "request_count": len(fixture.requests), "reflection_observations": count if status == "tested" else 0,
            "unscored_reflection_observations": count if status != "tested" else 0,
            "expected_reflection_signal": expected_signal, "actual_reflection_signal": actual_signal,
            "regression_passed": status == expected_status and actual_signal == expected_signal})
    tested = [case for case in cases if case["status"] == "tested"]
    xss_static["template_execution_verified"] = any(case["template_completed"] for case in tested)
    behavior_evaluations = []
    if template_type == "all":
        for kind in sorted(set(artifacts) - {"xss"}):
            evaluation = _run_behavior_evaluation(kind, artifacts[kind])
            behavior_evaluations.append(evaluation)
            static = next(row for row in static_checks if row["template"] == kind)
            static["template_execution_verified"] = evaluation["template_execution_verified"]
    declared = sorted(EXPLOIT_TEMPLATES)
    report = {"schema_version": 2, "evidence_kind": "canonical_template_fixture_execution",
        "profile": "in-memory-python", "fixture_version": "2.0.0", "template": template_type,
        "source_sha256": source_hash,
        "template_coverage": {
            "declared": declared,
            "static_checked": template_types,
            "fixture_evaluated": declared if template_type == "all" else ["xss"],
            "not_evaluated": [] if template_type == "all" else sorted(set(declared) - {"xss"}),
        },
        "template_execution_verified": any(case["template_completed"] for case in tested),
        "native_execution_verified": False, "browser_execution_verified": False, "lab_verified": False,
        "cases": cases, "summary": {"cases": len(cases), "tested": len(tested),
            "errors": sum(case["status"] == "error" for case in cases),
            "blocked": sum(case["status"] == "blocked" for case in cases),
            "false_positive_cases": sum(case["actual_reflection_signal"] and not case["expected_reflection_signal"] for case in tested),
            "missed_positive_cases": sum(not case["actual_reflection_signal"] and case["expected_reflection_signal"] for case in tested)},
        "regression_passed": all(case["regression_passed"] for case in cases)
            and all(row["static_preflight_passed"] for row in static_checks)
            and all(row["regression_passed"] for row in behavior_evaluations)}
    if template_type == "all":
        report["static_template_checks"] = static_checks
        report["behavior_template_evaluations"] = behavior_evaluations
        report["static_template_summary"] = {
            "declared": len(static_checks),
            "passed": sum(row["static_preflight_passed"] for row in static_checks),
            "failed": sum(not row["static_preflight_passed"] for row in static_checks),
            "execution_verified": sum(row["template_execution_verified"] for row in static_checks),
            "lab_verified": sum(row["lab_verified"] for row in static_checks),
        }
    return report
