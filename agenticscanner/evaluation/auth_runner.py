"""Repeatable login-proof acceptance matrix with in-memory roles only."""
import hashlib
from pathlib import Path

from agenticscanner.evaluation.auth_fixtures import AuthFixtureClient
from agenticscanner.infra import auth_verification
from agenticscanner.scanners.web_audit import _establish_login


async def run_auth_evaluation():
    cells = []
    for role in ("user", "admin"):
        for scenario in ("good", "wrong_password", "expired_session", "public_marker", "redirect_login"):
            client = AuthFixtureClient(role=role, scenario=scenario)
            error_type = None
            observed = False
            try:
                observed = await _establish_login(client, client.login_config)
                proof = client.auth_verification
            except Exception as exc:
                error_type = type(exc).__name__
                proof = {"verified": False, "status": "unverified", "reason": "execution_error", "role": role}
            finally:
                client.close()
            expected = scenario == "good"
            cells.append({"role": role, "scenario": scenario, "expected_verified": expected,
                          "observed_verified": observed, "passed": error_type is None and observed == expected,
                          "proof": proof, "requests": len(client.requests), "error_type": error_type})
    return {"schema_version": 1, "evidence_kind": "local_auth_fixture_execution",
            "profile": "in-memory-python", "lab_verified": False, "platform_execution_verified": False,
            "regression_passed": all(cell["passed"] for cell in cells), "cells": cells,
            "proof_source_sha256": hashlib.sha256(Path(auth_verification.__file__).read_bytes()).hexdigest()}
