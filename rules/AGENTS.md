# Epistemic Red Team (`ert`) — Governing Rules

- **`ert_audit_artifact`**, **`ert_detect_spec_drift`**, **`ert_run_premortem`**, and **`ert_get_trust_score`** are strictly read-only (`readOnlyHint: true, destructiveHint: false`).
- **`ert_record_trust_event`** is **mutative append-only** (`readOnlyHint: false, destructiveHint: false, idempotentHint: false`). It requires explicit `authorized: true` and strict `workspace_dir` anti-traversal confinement.
- Pre-mortem outputs must always be labeled `[HIPOTESIS]`, never as verified predictions.
- A numeric trust score never replaces primary empirical evidence.
