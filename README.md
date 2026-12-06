# Epistemic Red Team (`ert`)

Epistemic Red Team is a local, zero-runtime-dependency auditor for adversarial artifact risks, lexical specification drift, and counterfactual failure scenarios. Its optional trust ledger is append-only and SHA-256 hash-chained. A score or generated scenario is an aid to review, never a substitute for primary evidence.

## Capabilities

- **Artifact audit:** Inspect supplied text for prompt-injection patterns, path traversal, stub/PRNG anti-mock violations, exposed secrets, and unresolved TODOs.
- **Specification drift:** Compare requirement statements from a `SpecEnvelope` with files under an explicitly selected target directory. Results are lexical and do not prove semantic implementation.
- **Pre-mortem:** Produce counterfactual failure scenarios, early indicators, and kill criteria. Every scenario is hypothetical and must be read as `[HIPOTESIS]`.
- **Trust ledger:** Read and verify local hash-chained trust events, or append an authorized trust/slashing/redemption event.
- **FocusTrace projection:** An artifact audit can optionally return a FocusTrace-compatible audit event; this does not write to FocusTrace storage.

## CLI

Requires Node.js 18 or newer. The CLI currently exposes artifact audit and pre-mortem commands:

```sh
node bin/ert.mjs audit-file <file>
node bin/ert.mjs premortem <subject>
npm test
```

The audit command reads the file and prints JSON; the pre-mortem accepts a subject string. `npm test` runs the native Node.js test runner over `tests/*.test.mjs`.

## MCP tools and authority

The stdio server is configured in `mcp_config.json` and exposes `ert_audit_artifact`, `ert_detect_spec_drift`, `ert_run_premortem`, `ert_get_trust_score`, and `ert_record_trust_event`.

The first four tools are read-only. `ert_record_trust_event` is the sole mutative tool: it appends a ledger event and requires `authorized: true` plus an explicit `workspace_dir`. The ledger path is confined to that workspace. Do not treat tool availability or a generated trust score as authorization to record an event.

## Repository map

- `bin/ert.mjs` — CLI entry point.
- `lib/red-team-core.cjs` — audits, drift checks, pre-mortems, and ledger operations.
- `mcp/server.cjs` — JSON-RPC stdio MCP server and tool schemas.
- `rules/AGENTS.md` — read-only/mutative boundaries and evidence rules.
- `tests/` — adversarial analysis, ledger integrity, and MCP tests.
- `plugin.json`, `.codex-plugin/`, `agents/`, `skills/`, and `schemas/` — host metadata and declarative contracts.

The auditor does not execute target code or establish that a requirement is satisfied. Review findings against source evidence; preserve the distinction between observed facts, inference, and hypothetical risk.

## Ecosystem audit reference

- [Repository reference and M2M executor guide](docs/REPOSITORY-REFERENCE.md) — static, partial review; trust events were not written.

