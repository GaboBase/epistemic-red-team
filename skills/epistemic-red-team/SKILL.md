---
name: epistemic-red-team
description: "Auditoría adversarial red-team, detección de deriva spec-código, simulación pre-mortem [HIPOTESIS] y ledger SHA-256 de confianza epistémica. Use when auditando artefactos o riesgos antes de aprobar cambios."
license: MIT
compatibility: all
metadata:
  category: "security-and-epistemology"
  opencode/slash: "false"
---

# Epistemic Red Team (`epistemic-red-team`)

1. **`ert_audit_artifact`** (`RO`): Detecta inyecciones, path traversal, violaciones Anti-Mock (`Math.random`) y secretos.
2. **`ert_detect_spec_drift`** (`RO`): Contrasta `SpecEnvelope` contra código/tests reales.
3. **`ert_run_premortem`** (`RO`): Emite escenarios contrafactuales `[HIPOTESIS]` con *kill criteria*.
4. **`ert_get_trust_score`** (`RO`) & **`ert_record_trust_event`** (**Mutativa**): Ledger SHA-256 append-only con confinamiento estricto en `workspace_dir`.
