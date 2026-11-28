# Epistemic Red Team (`ert`)

Zero-dependency adversarial red-team auditor, lexical spec-drift detector, counterfactual pre-mortem simulator (`[HIPOTESIS]`), and SHA-256 append-only trust ledger.

## Tools (`mcp_config.json`)
- `ert_audit_artifact` (`readOnlyHint: true`)
- `ert_detect_spec_drift` (`readOnlyHint: true`)
- `ert_run_premortem` (`readOnlyHint: true`)
- `ert_get_trust_score` (`readOnlyHint: true`)
- `ert_record_trust_event` (**`readOnlyHint: false`**, mutative append-only, requires `authorized: true` + `workspace_dir`)

## Tests
`node --test tests/*.test.mjs`
