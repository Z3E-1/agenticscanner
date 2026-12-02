"""Validate saved observations and score only explicitly evaluated acceptance cells.

This is a report/replay contract, not a scanner. Declared runner labels do not
prove that either VM ran. Finding identities must be stable within a corpus.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import re


class EvaluationError(ValueError):
    """The supplied corpus or observations cannot support an acceptance report."""


def _fail(message):
    raise EvaluationError(message)


def _object(value, fields, where):
    if not isinstance(value, dict) or set(value) != set(fields):
        _fail(f"{where}: expected exactly {', '.join(sorted(fields))}")


def _label(value, where):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,199}", value):
        _fail(f"{where}: invalid identity")
    return value


def _labels(value, where, nonempty=False):
    if not isinstance(value, list):
        _fail(f"{where}: expected a list")
    for item in value:
        _label(item, where)
    if len(set(value)) != len(value) or (nonempty and not value):
        _fail(f"{where}: duplicate or missing identities")
    return value


def _number(value, where, integer=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{where}: expected a nonnegative number")
    if (integer and not isinstance(value, int)) or value < 0 or value > 10**15 or not math.isfinite(value):
        _fail(f"{where}: expected a finite nonnegative {'integer' if integer else 'number'}")


def _version(value, where):
    if type(value) is not int or value != 1:
        _fail(f"{where}: unsupported schema version")


def validate_corpus(value):
    _object(value, {"schema_version", "corpus_id", "corpus_version", "profiles", "fixtures"}, "corpus")
    _version(value["schema_version"], "corpus")
    _label(value["corpus_id"], "corpus_id")
    _label(value["corpus_version"], "corpus_version")
    _labels(value["profiles"], "profiles", True)
    if not isinstance(value["fixtures"], list) or not value["fixtures"]:
        _fail("fixtures: expected a nonempty list")
    identities = set()
    for fixture in value["fixtures"]:
        _object(fixture, {"id", "version", "surface", "auth_state", "scope_units", "expected_findings", "required_tools"}, "fixture")
        identity = _label(fixture["id"], "fixture.id")
        if identity in identities:
            _fail("duplicate fixture identity")
        identities.add(identity)
        _label(fixture["version"], "fixture.version")
        _label(fixture["auth_state"], "fixture.auth_state")
        if fixture["surface"] not in ("web", "api", "auth"):
            _fail("fixture.surface: expected web, api or auth")
        _labels(fixture["scope_units"], "scope_units", True)
        _labels(fixture["expected_findings"], "expected_findings")
        _labels(fixture["required_tools"], "required_tools", True)
    return deepcopy(value)


def validate_observations(value):
    _object(value, {"schema_version", "corpus_id", "corpus_version", "run_id", "evidence_kind", "cells"}, "observations")
    _version(value["schema_version"], "observations")
    for name in ("corpus_id", "corpus_version", "run_id"):
        _label(value[name], name)
    if value["evidence_kind"] != "saved_observation_replay":
        _fail("only saved_observation_replay evidence is accepted by the offline evaluator")
    if not isinstance(value["cells"], list):
        _fail("cells: expected a list")
    identities = set()
    for cell in value["cells"]:
        _object(cell, {"fixture_id", "fixture_version", "profile", "status", "reason", "tools", "covered_units", "observed_findings", "elapsed_seconds", "cost"}, "cell")
        for name in ("fixture_id", "fixture_version", "profile"):
            _label(cell[name], name)
        key = (cell["fixture_id"], cell["profile"])
        if key in identities:
            _fail("duplicate matrix cell")
        identities.add(key)
        status = cell["status"]
        if status not in ("tested", "skipped", "blocked", "error"):
            _fail("cell.status: invalid status")
        if not isinstance(cell["reason"], str) or len(cell["reason"]) > 1000:
            _fail("cell.reason: expected text of at most 1000 characters")
        if status != "tested" and not cell["reason"].strip():
            _fail("untested cells require a reason")
        _labels(cell["covered_units"], "covered_units")
        _labels(cell["observed_findings"], "observed_findings")
        if status != "tested" and cell["observed_findings"]:
            _fail("incomplete observations cannot contribute scored findings")
        if not isinstance(cell["tools"], dict):
            _fail("cell.tools: expected availability mapping")
        for tool, availability in cell["tools"].items():
            _label(tool, "tool")
            if availability not in ("available", "missing", "unknown"):
                _fail("invalid tool availability")
        _number(cell["elapsed_seconds"], "elapsed_seconds")
        _object(cell["cost"], {"input_tokens", "output_tokens", "model_usd", "tool_usd"}, "cost")
        for name, cost in cell["cost"].items():
            _number(cost, name, integer=name.endswith("tokens"))
    return deepcopy(value)


def _load(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _fail(f"duplicate JSON field: {key}")
            result[key] = value
        return result
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique,
                          parse_constant=lambda value: _fail(f"invalid JSON number: {value}"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EvaluationError(f"cannot read evaluation JSON: {exc}") from exc


def load_corpus(path):
    return validate_corpus(_load(path))


def load_observations(path):
    return validate_observations(_load(path))


def evaluate(corpus, observations):
    """Return deterministic scores, rejecting omissions instead of implying clean scans."""
    corpus = validate_corpus(corpus)
    observations = validate_observations(observations)
    if any(corpus[name] != observations[name] for name in ("corpus_id", "corpus_version")):
        _fail("observation corpus identity/version mismatch")
    expected_cells = {(f["id"], p) for f in corpus["fixtures"] for p in corpus["profiles"]}
    actual_cells = {(c["fixture_id"], c["profile"]) for c in observations["cells"]}
    if actual_cells != expected_cells:
        _fail("matrix must explicitly contain every declared fixture/profile cell, with no extras")
    fixtures = {f["id"]: f for f in corpus["fixtures"]}
    totals = {"true_positives": 0, "false_positives": 0, "missed": 0, "unassessed_expected": 0,
              "covered_units": 0, "declared_scope_units": 0, "elapsed_seconds": 0,
              "input_tokens": 0, "output_tokens": 0, "model_usd": 0, "tool_usd": 0}
    statuses = dict.fromkeys(("tested", "skipped", "blocked", "error"), 0)
    results = []
    for cell in sorted(observations["cells"], key=lambda c: (c["fixture_id"], c["profile"])):
        fixture = fixtures[cell["fixture_id"]]
        if cell["fixture_version"] != fixture["version"]:
            _fail("fixture version mismatch")
        if set(cell["tools"]) != set(fixture["required_tools"]):
            _fail("each required tool must have an explicit availability observation")
        if cell["status"] == "tested" and any(v != "available" for v in cell["tools"].values()):
            _fail("tested cells require all declared tools to be available")
        covered = set(cell["covered_units"])
        if not covered <= set(fixture["scope_units"]):
            _fail("covered units outside fixture scope")
        if cell["status"] == "tested" and covered != set(fixture["scope_units"]):
            _fail("tested cells require complete fixture scope coverage; record partial executions as skipped, blocked or error")
        expected = set(fixture["expected_findings"])
        observed = set(cell["observed_findings"])
        tested = cell["status"] == "tested"
        metrics = {"true_positives": sorted(expected & observed) if tested else None,
                   "false_positives": sorted(observed - expected) if tested else None,
                   "missed": sorted(expected - observed) if tested else None,
                   "unassessed_expected": [] if tested else sorted(expected)}
        for name, matches in metrics.items():
            totals[name] += len(matches) if matches is not None else 0
        totals["covered_units"] += len(covered)
        totals["declared_scope_units"] += len(fixture["scope_units"])
        totals["elapsed_seconds"] += cell["elapsed_seconds"]
        for name, value in cell["cost"].items():
            totals[name] += value
        statuses[cell["status"]] += 1
        results.append({**cell, "surface": fixture["surface"], "auth_state": fixture["auth_state"],
                        "scope_units": fixture["scope_units"], "uncovered_units": sorted(set(fixture["scope_units"]) - covered),
                        "metrics": metrics})
    tp, fp, missed = (totals[n] for n in ("true_positives", "false_positives", "missed"))
    totals["precision"] = tp / (tp + fp) if tp + fp else None
    totals["recall_tested_cells"] = tp / (tp + missed) if tp + missed else None
    totals["scope_coverage"] = totals["covered_units"] / totals["declared_scope_units"]
    corpus_digest = hashlib.sha256(json.dumps(corpus, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    return {"schema_version": 1, "corpus_id": corpus["corpus_id"], "corpus_version": corpus["corpus_version"],
            "corpus_sha256": corpus_digest,
            "run_id": observations["run_id"], "evidence_kind": "saved_observation_replay", "lab_verified": False,
            "platform_execution_verified": False, "status_counts": statuses, "totals": totals, "cells": results}


def evaluate_files(corpus_path, observations_path):
    return evaluate(load_corpus(corpus_path), load_observations(observations_path))
