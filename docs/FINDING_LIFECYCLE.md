# Finding comparison and lifecycle limits

The scan report currently compares the finding set with the newest saved JSON
report for the same normalized target. Matching uses vulnerability category and
affected location; scheme/host casing and default ports are normalized, path
casing is preserved, and query values are omitted while parameter names remain.
An explicit `parameter`/`param` field is also part of the identity. If no
location is available, the normalized title is used as a fallback discriminator.

The JSON delta distinguishes new, resolved, and persistent findings. Persistent
findings whose severity changed are also listed in `severity_changes`; their
current severity is retained in `persistent_findings`. The generated delta is
written back into the current JSON report, and the CLI summary shows severity
transitions. Exact duplicate signatures in one report produce one delta entry.

This is a comparison of two reports, not a durable finding database:

- `resolved` means absent from the latest comparison report. It does **not**
  prove a fix; incomplete coverage, blocked work, or an identity/scope change
  can also explain absence.
- The scanner does not yet retain an append-only first-seen/last-seen timeline,
  explicit triage state, owner, remediation state, or retest proof.

  Native report generation now reconciles each completed scan into
  `finding_lifecycle.sqlite3` under the report directory. The resulting
  `finding_lifecycle` summary is written back into the same JSON report. This store
  is append-only and contains only opaque signatures, severity/status transitions,
  timestamps and hashed evidence references. A store error is surfaced as
  `finding_lifecycle_error` rather than being hidden. Re-test events can mark a
  known finding resolved, still vulnerable, inconclusive, blocked or error.
- Query values are intentionally excluded from matching and reports may already
  contain evidence fields. Protect stored reports according to the deployment's
  data-handling policy.
- A signature may merge multiple same-category issues at one URL when their
  parameter is not represented in either the query or the explicit parameter
  field. It is an operational comparison key, not a permanent public finding ID.

Do not treat this delta alone as closure evidence or as a complete finding
lifecycle workflow. Those capabilities remain open under FIND-1.
