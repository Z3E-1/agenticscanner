"""Readable views of validated API metadata. No requests or credential loading."""
from collections import Counter, defaultdict
from html import escape

from agenticscanner.infra.api_coverage import ApiCoverage


_STATUS = {"allowed": "HTTP success", "denied": "Access denied", "not_found": "Not found",
           "method_not_allowed": "Method not allowed", "error": "Transport/response error", "unverified": "Unverified"}
_REQUIREMENTS = {"requirements_met": "Presence requirements met", "requirements_missing": "Required data missing",
                 "unknown": "Requirements unknown", "unmatched": "Operation unmatched"}
_REASONS = {"required_parameter_missing": "Required parameter missing", "required_body_missing": "Required body missing",
    "required_body_field_missing": "Required body field missing", "media_type_mismatch": "Media type mismatch",
    "request_metadata_missing": "Request metadata missing", "unsupported_requirement": "Unsupported requirement",
    "request_body_unreadable": "Request body unreadable", "operation_unmatched": "Operation unmatched"}
_NOTICE = "HTTP outcomes and presence checks are not vulnerability confirmation. Counts describe distinct outcome variants, not request totals."
_MATCH_REASONS = {"outside_scoped_base": "Outside scoped base", "runtime_path_not_declared": "Path not declared",
                  "ambiguous_path_template": "Ambiguous path template", "method_not_declared": "Method not declared"}


def _details(observed, assessed):
    details = sorted({f"{row['status_code'] or '-'} {_STATUS[row['status']]}; {row['identity']}; "
        f"{'verified identity' if row['identity_verified'] else 'identity not verified'}; {row.get('source', 'legacy source unknown')}"
        for row in observed})
    counts = Counter(row["status"] for row in assessed)
    return {"outcomes": details[:20], "outcomes_omitted": max(0, len(details) - 20),
        "requirements": [f"{_REQUIREMENTS[status]}: {count}" for status, count in sorted(counts.items())] or ["Not assessed"],
        "reasons": sorted({_REASONS[reason] for row in assessed for reason in row["reasons"]})}


def normalize_api_coverage(data):
    """Recompute counts from validated records; never trust report summary flags."""
    if data is None:
        data = {"current": [], "historical": []}
    if not isinstance(data, dict) or not {"current", "historical"}.intersection(data) or any(not isinstance(data.get(key, []), list) or len(data.get(key, [])) > 100
                                         for key in ("current", "historical")):
        raise ValueError("Invalid API coverage data")
    result = {"schema_version": 1, "current": [], "historical": [], "historical_specs_require_reimport": bool(data.get("historical"))}
    for historical, key in ((False, "current"), (True, "historical")):
        for entry in data.get(key, []):
            document = entry.get("report") if historical and isinstance(entry, dict) else entry
            if not isinstance(document, dict):
                raise ValueError("Invalid API contract report")
            if type(document.get("schema_version")) is not int or document["schema_version"] not in (1, 2, 3):
                raise ValueError("Unsupported API contract report version")
            operations = document.get("operations")
            if not isinstance(operations, list) or len(operations) > 10000 or any(not isinstance(row, dict) for row in operations):
                raise ValueError("Invalid API report operations")
            observations = document.get("observations", [])
            if not isinstance(observations, list) or len(observations) > 10000 or any(not isinstance(row, dict) for row in observations):
                raise ValueError("Invalid API report observations")
            # Old historical reports can have schema 3 envelopes without source fields.
            version = 3 if all("source" in row for row in observations) else 2
            applicability = document.get("request_applicability", {})
            if not isinstance(applicability, dict):
                raise ValueError("Invalid API applicability report")
            state = {"schema_version": version, "spec_sha256": document.get("spec_sha256"),
                "operations": [{"operation_id": row.get("operation_id"), "method": row.get("method")} for row in operations],
                "discoveries": document.get("discoveries", []), "observations": observations,
                "request_applicability": applicability.get("assessments", [])}
            checked = ApiCoverage.historical_report(state)
            result[key].append(checked if historical else checked["report"])
    return result


def build_api_coverage_view(data, *, contract=None, base_url=None, row_limit=200):
    if type(row_limit) is not int or not 1 <= row_limit <= 1000 or (contract is None) != (base_url is None):
        raise ValueError("Invalid API view options")
    coverage = normalize_api_coverage(data)
    label_hash, labels = None, {}
    if contract is not None:
        model = ApiCoverage(contract, base_url)
        label_hash, labels = model.spec_sha256, model.operation_templates()
        hashes = {item["spec_sha256"] for item in coverage["current"]}
        hashes.update(item["report"]["spec_sha256"] for item in coverage["historical"])
        if label_hash not in hashes:
            raise ValueError("Display contract differs from recorded contract")
        candidates = coverage["current"] + [item["report"] for item in coverage["historical"]]
        if labels and not any(item["spec_sha256"] == label_hash and set(labels) == {row["operation_id"] for row in item["operations"]} for item in candidates):
            raise ValueError("Display base differs from recorded contract")
    view = {"schema_version": 1, "notice": _NOTICE, "contracts": [], "templates_included": contract is not None,
            "empty": not coverage["current"] and not coverage["historical"]}
    remaining = row_limit
    for historical, entries in ((False, coverage["current"]), (True, coverage["historical"])):
        for entry in entries:
            document = entry["report"] if historical else entry
            outcomes, requirements = defaultdict(list), defaultdict(list)
            for row in document["observations"]:
                outcomes[row["operation_id"] or (None, row["runtime_id"])].append(row)
            for row in document["request_applicability"]["assessments"]:
                requirements[row["operation_id"] or (None, row["runtime_id"])].append(row)
            rows = []
            for operation in document["operations"][:remaining]:
                reference = operation["operation_id"]
                rows.append({"operation_id": reference, "method": operation["method"],
                    "label": labels[reference] if document["spec_sha256"] == label_hash and reference in labels else "op:" + reference[:20],
                    "discovery": ("Historical: " if historical else "") + ("Seen" if operation["discovered"] else "Not seen"),
                    "attempt": ("Historical: " if historical else "") + ("Attempted" if operation["attempted"] else "Not attempted"),
                    **_details(outcomes[reference], requirements[reference])})
            remaining -= len(rows)
            unmatched = [row for row in document["discoveries"] if not row["matched"]]
            runtime_rows = []
            for runtime in unmatched[:remaining]:
                reference = runtime["runtime_id"]
                key = (None, reference)
                runtime_rows.append({"operation_id": None, "runtime_id": reference, "method": runtime["method"],
                    "label": "runtime:" + reference[:20], "discovery": _MATCH_REASONS[runtime["reason"]],
                    "attempt": ("Historical: " if historical else "") + ("Attempted" if outcomes[key] else "Not attempted"),
                    **_details(outcomes[key], requirements[key])})
            remaining -= len(runtime_rows)
            view["contracts"].append({"spec_sha256": document["spec_sha256"], "historical": historical,
                "status": "Historical - re-import required" if historical else "Current recorded coverage",
                "summary": document["summary"], "operations": rows,
                "unmatched_runtime": runtime_rows, "unmatched_omitted": len(unmatched) - len(runtime_rows),
                "operations_omitted": len(document["operations"]) - len(rows)})
    return view


def _cell(value):
    return escape(str(value), quote=True).replace("\\", "\\\\").replace("|", "\\|").replace("`", "&#96;").replace("\n", " ").replace("\r", " ")


def render_api_coverage_markdown(data, **options):
    try:
        view = build_api_coverage_view(data, **options)
    except (ValueError, TypeError):
        return "## API operation coverage\n\nAPI coverage unavailable: invalid metadata.\n"
    lines = ["## API operation coverage", "", view["notice"], ""]
    if view["empty"]:
        lines.append("No API contract coverage recorded.")
    for contract in view["contracts"]:
        counts = contract["summary"]
        lines.extend([f"### {contract['status']} ({contract['spec_sha256'][:20]})", "",
            f"Declared: {counts['declared']}; seen: {counts['discovered']}; attempted: {counts['attempted']}; "
            f"untested: {counts['declared_untested']}; unmatched runtime: {counts['unmatched_runtime']}.", "",
            "| Method | Operation | Discovery | HTTP attempt | Outcomes | Request presence |",
            "|---|---|---|---|---|---|"])
        for row in contract["operations"] + contract["unmatched_runtime"]:
            outcome = " / ".join(row["outcomes"]) or "No HTTP observation"
            if row["outcomes_omitted"]:
                outcome += f" / {row['outcomes_omitted']} more variants omitted"
            presence = " / ".join(row["requirements"] + row["reasons"])
            lines.append("| " + " | ".join(_cell(value) for value in (row["method"], row["label"], row["discovery"], row["attempt"], outcome, presence)) + " |")
        if contract["operations_omitted"]:
            lines.extend(["", f"{contract['operations_omitted']} operation rows omitted by display limit; totals include them."])
        if contract["unmatched_omitted"]:
            lines.extend(["", f"{contract['unmatched_omitted']} unmatched runtime rows omitted by display limit; totals include them."])
        lines.append("")
    return "\n".join(lines) + "\n"


def render_api_coverage_html(data, **options):
    try:
        view = build_api_coverage_view(data, **options)
    except (ValueError, TypeError):
        return '<section class="api-coverage"><h2>API operation coverage</h2><p>API coverage unavailable: invalid metadata.</p></section>'
    parts = ['<section class="api-coverage"><h2>API operation coverage</h2>', '<p>' + escape(view["notice"]) + '</p>']
    if view["empty"]:
        parts.append('<p>No API contract coverage recorded.</p>')
    for contract in view["contracts"]:
        counts = contract["summary"]
        parts.extend([f"<h3>{escape(contract['status'])} ({contract['spec_sha256'][:20]})</h3>",
            f"<p>Declared: {counts['declared']}; seen: {counts['discovered']}; attempted: {counts['attempted']}; "
            f"untested: {counts['declared_untested']}; unmatched runtime: {counts['unmatched_runtime']}.</p>",
            '<div style="overflow-x:auto"><table style="border-collapse:collapse;width:100%;text-align:left"><thead><tr><th>Method</th><th>Operation</th><th>Discovery</th><th>HTTP attempt</th><th>Outcomes</th><th>Request presence</th></tr></thead><tbody>'])
        for row in contract["operations"] + contract["unmatched_runtime"]:
            outcome = row["outcomes"] or ["No HTTP observation"]
            if row["outcomes_omitted"]:
                outcome = outcome + [f"{row['outcomes_omitted']} more variants omitted"]
            cells = [escape(row[key]) for key in ("method", "label", "discovery", "attempt")]
            cells += ["<br>".join(escape(value) for value in outcome), "<br>".join(escape(value) for value in row["requirements"] + row["reasons"])]
            parts.append("<tr>" + "".join('<td style="border-bottom:1px solid #777;padding:8px;vertical-align:top;overflow-wrap:anywhere">' + cell + "</td>" for cell in cells) + "</tr>")
        parts.append("</tbody></table></div>")
        if contract["operations_omitted"]:
            parts.append(f"<p>{contract['operations_omitted']} operation rows omitted by display limit; totals include them.</p>")
        if contract["unmatched_omitted"]:
            parts.append(f"<p>{contract['unmatched_omitted']} unmatched runtime rows omitted by display limit; totals include them.</p>")
    parts.append("</section>")
    return "\n".join(parts)
