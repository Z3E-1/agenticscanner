# Maintaining capability evidence

The capability catalog combines static declarations with an explicit evidence ledger.
Edit [capability_evidence.json](capability_evidence.json); do not edit generated
[Markdown](CAPABILITY_STATUS.md), [JSON](capability_status.json), or the
[function inventory](FONKSIYON_ENVANTERI.md) directly.

From the repository root, regenerate with the configured project Python:

```shell
python scripts/generate_capability_inventory.py
python scripts/generate_capability_inventory.py --check
```

Generation parses Python source and resolves references without importing the application,
running probes, connecting to SSH, or executing referenced test files. CI runs `--check`
before its existing test step. It rejects stale output and invalid evidence references.

## Record format

Each record has a unique lowercase `id`, `kind`, `scope`, `summary`, explicit
`capabilities`, and one or more repository-local `references`. Capability identifiers
are `tool:<name>` or `template:<name>` and must exist in the current source inventory.
Wildcards and duplicate identifiers are rejected. New tools do not inherit another
tool's evidence automatically.

References contain a relative POSIX `path` and optionally a Python `symbol`.
For example:

```json
{
  "id": "login-input-contract",
  "kind": "regression",
  "scope": "catalog_contract",
  "summary": "Schema input contract; does not establish successful authentication.",
  "capabilities": ["tool:login"],
  "references": [
    {
      "path": "tests/test_tool_catalog_unit.py",
      "symbol": "test_restored_schemas_require_handler_inputs"
    }
  ]
}
```

Class methods use a dotted symbol, such as `SqlmapDumpOrderTests.test_confirmation_precedes_enumeration`.
Missing files or symbols, ambiguous symbols, duplicate JSON fields and paths outside
the repository fail validation. Source paths cannot refer to remote resources.

## Evidence scopes

| Kind | Scope | Meaning |
|---|---|---|
| `regression` | `catalog_contract` | Names, schemas and handler wiring have test-source coverage. |
| `regression` | `template_syntax` | Generated code has rendering/syntax test-source coverage. |
| `regression` | `handler_logic` | Isolated handler logic has test-source coverage, typically using fakes. |
| `regression` | `policy_admission` | Admission, scope and live-control checks have isolated test coverage; handler effects are not exercised. |
| `lab` | `fixture_report` | Links to a lab report; also requires explicit `fixture` and `environment`. |
| `release` | `release_notes` | Links to release notes; also requires explicit `version`. |

Records describe evidence sources. They do not automatically attest a passing run,
successful lab evaluation, or released support. A source reference must not be marked
`passed` in the ledger; run outcomes belong in reproducible result reports. Empty
evidence lists mean unknown or not recorded, rather than success or failure.

Current records cover catalog contracts, template generation and isolated SQLmap ordering
and finding linkage. They contain no lab or release certification. Collect those reports
only through the separately authorized evaluation and release workflows.
