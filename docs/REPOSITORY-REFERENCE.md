# Epistemic Red Team (`ert`) — guía M2M del ejecutor

**Estado:** revisión estática parcial, 2026-12-03. **Fuente:** `D:\CODESPACES\epistemic-red-team`. **Remoto consultado:** `GaboBase/epistemic-red-team`, `main`. **Modo M2M:** A; generación/registro de hallazgos no equivale a aceptación o autorización.

## 1. Propósito y frontera

ERT es un plugin Node local para auditoría adversarial lexical de texto, comparación lexical de IDs de requisitos contra archivos, premortems hipotéticos y un ledger local de eventos de confianza encadenado con SHA-256. El package/manifests están en v1.0.0; Node `>=18`; sin dependencias runtime declaradas.

Cuatro MCP tools se anuncian read-only: `ert_audit_artifact`, `ert_detect_spec_drift`, `ert_run_premortem`, `ert_get_trust_score`. **`ert_record_trust_event` es mutativa**: agrega evento de confianza/slashing/redemption y escribe un archivo ledger en el workspace indicado. Su tool schema requiere `authorized: true` y ruta de workspace, pero ese boolean es un parámetro del llamante, no identidad o evidencia independiente de consentimiento humano. En esta misión no invoco esa herramienta.

Los hallazgos son patrones lexicales, no demostración de explotación/ausencia de secretos/seguridad. Premortems son `[HIPOTESIS]`, no predicciones. El score es métrica derivada de deltas, no autoridad, evidencia o permiso. El evento compatible con FocusTrace es una proyección retornada; el código aquí no lo persiste en FocusTrace.

## 2. Estado local y GitHub

| Observación | Evidencia |
|---|---|
| Rama/commit local | `main`, `1a72d124e2d81b83f8d15fcadfd1b52f3dfb48c0`, commit 2026-12-02. |
| Remoto | API GitHub `GaboBase/epistemic-red-team:main` devolvió el mismo SHA al consultar. |
| Working tree | `git status --short` falla: esta ruta no está siendo reconocida como worktree; estado limpio/desconocido. |
| Documentación | 3 Markdown: README, `rules/AGENTS.md`, `skills/epistemic-red-team/SKILL.md`. |
| Manifiesto | plugin `epistemic-red-team` v1.0.0; `mcp_config.json` usa `node ${PLUGIN_ROOT}/mcp/server.cjs`. |
| Distribución/conexión | Sin comparación de targets/instalación ni conexión real de host. |

La igualdad de puntas no acredita un árbol local limpio ni demuestra que una instalación esté actualizada.

## 3. Contratos, entradas y límites

| Capacidad | Lo que hace el código leído | Lo que no concluye |
|---|---|---|
| Artifact audit | Busca regex para patrones específicos de prompt injection, rutas sospechosas, `Math.random`/stubs, secretos y TODO/TBD; retorna findings y `ok`. | No es secret scanner, detector universal de injection ni certificación de seguridad. No prueba ausencia cuando `ok=true`. |
| Spec drift | Recorre JS/TS/JSON/Markdown y busca `requirement.id` como subcadena; pone `VERIFIED_MATCH` si al menos un archivo coincidente termina como test. | No comprueba implementación semántica, assertion o relación test-requisito. |
| Premortem | Tres escenarios genéricos con horizonte/escala parametrizables y campos de indicador/mitigación/kill criteria. | No predice el futuro ni demuestra probabilidades/SLA de ese sistema. Cada elemento permanece `[HIPOTESIS]`. |
| Trust score | Lee ledger JSON, evalúa cadena hash y suma deltas para devolver score/estado. | Hash chain detecta ciertos cambios, no autentica autor ni hace confiable la evidencia. Un score no sustituye prueba primaria. |
| Record trust event | Requiere campos y `authorized === true`, confina por path lexical declarado, escribe `.tmp` y renombra el ledger. | El flag boolean no prueba consentimiento; ledger estático no tiene evidencia de identidad/firma; no se probó concurrencia. |
| FocusTrace projection | Emite envelope con hash del reporte, conteo y `epistemic_status` derivado de `payload.ok`. | Es solo un objeto retornado, no un evento persistido/aceptado por FocusTrace; hash del reporte no verifica fuente ni ejecución. |

El árbol de archivos cubierto excluye `.git`, `node_modules`, `dist`, `build` y symlinks durante recorrido. Las validaciones de `workspace_dir` usan `path.resolve` y prefijo lexical; no se observa `realpath`/validación del destino canónico, por lo que directorios symlink son riesgo de confinamiento a confirmar de forma controlada antes de depender de esa frontera. El ledger también resuelve una ruta lexical bajo workspace. No ejecuto una prueba de symlink ni intento de escritura.

## 4. Hallazgos priorizados

| Prioridad / clase | Evidencia y posible efecto | Responsable | Mejora propuesta / reversibilidad |
|---|---|---|---|
| P1 / mayor, integridad semántica | **`VERIFIED_MATCH` se asigna si el ID aparece como texto en algún test.** No se comprueban assertion, vínculo semántico ni conducta implementada. | ERT | Renombrar el estado como `TEST_REFERENCE_FOUND`/`LEXICAL_MATCH`, conservar salida antigua como compatibilidad, y agregar reglas de claim/evidence antes de promover a verified. Reversible/documental primero. |
| P1 / mayor, autorización | **La mutación se habilita por `authorized: true` enviado en la llamada.** El servidor no consulta un canal de consentimiento fuera de la misma solicitud. | ERT / host | Tratarlo como self-assertion sin valor de autorización independiente; para ledger sensible requerir gate externo confiable o dejar tool deshabilitada en hosts no controlados. No se registró evento. |
| P1 / mayor, confinamiento potencial | `resolveSafeLedgerPath`/`detectSpecDrift` comparan path resuelto lexicalmente, no la ruta física canónica. Symlinks en workspace/target pueden invalidar el límite anunciado. | ERT | Canonizar base y target, negar symlinks/realpath fuera de root y cubrir con pruebas aisladas Windows/POSIX; hasta esa evidencia, acceso fuera del root queda como riesgo estático, no bypass demostrado. |
| P2 / mayor | Escritura del ledger reconstruye el documento JSON completo en un `.tmp` fijo y renombra; no se ve bloqueo/compare-and-swap. El hash chain no autentica ni previene que escritor autorizado reconstruya historial. | ERT | Si varias sesiones usan el ledger, serializar escrituras/usar ledger append-only real; además verificar secuencia/formato y conservar backups. Evitar prometer concurrencia/inmutabilidad física. |
| P2 / recomendación | `ok=true` de auditoría se traduce a `observed/succeeded` en FocusTrace projection aunque sea un escaneo lexical parcial. | ERT / FocusTrace consumer | Mantener significado del evento como `audit_reported` y separar “scanner no detectó patrón cubierto” de “artefacto seguro”; validar esquema FocusTrace actual y usar mapeo de estado explícito. |
| P3 / menor | Reglas regex pueden false-positive/false-negative. | ERT / usuario | Mostrar regla/match técnico sin copiar el secreto; clasificar resultado como indicio y revisar fuente primaria. |

## 5. Uso M2M proporcional

1. Delimitar un archivo/texto público o autorizado y preguntar qué riesgo se busca contrastar. No cargar ni repetir secretos detectados en el reporte.
2. Usar `ert_audit_artifact` para screening rápido. Revisar cada regla disparada y no tomar “ok” como certificado.
3. Usar `ert_detect_spec_drift` solo como búsqueda lexical para descubrir referencias; reetiquetar mentalmente `VERIFIED_MATCH` como “ID presente en test” hasta cambiar el contrato.
4. Usar pre-mortem únicamente para abrir revisión de escenarios futuros y preservar etiqueta `[HIPOTESIS]`/indicador propuesto.
5. Consultar score ledger solo si el usuario pide esa métrica; no generar eventos automáticamente. Antes de cualquier `ert_record_trust_event`, explicar efecto (nuevo registro local) y comprobar autorización específica contextual, identidad/canal y ruta exacta; la clave `authorized:true` de la tool por sí sola no cumple esa demostración.
6. FocusTrace, RETOMA y M2M pueden aportar trazabilidad/gobernanza del encargo, pero no convierten el output de ERT en verificación externa.

## 6. Sincronización

### GitHub

1. Verificar status en checkout funcional; la rama/commit remotos coinciden con HEAD local consultado, pero status no pudo determinarse.
2. Resolver semántica del estado `VERIFIED_MATCH`, autorización boolean y canonización de path con cambios aditivos/compatibles. Mantener contratos antiguos archivados si se reemplazan docs.
3. Añadir comparación contractual con los schemas actuales de FocusTrace antes de declarar integración.
4. Tests/host test son propuesta posterior; ninguno se corrió. Sin commit/push automático.

### Instalaciones

1. Inspeccionar versión, manifiestos, rutas y perfil de MCP sin escribir; identificar quién puede invocar el único tool mutativo.
2. Confirmar catálogo realmente expuesto en cada host. Recomendación por mínimo privilegio: desactivar/no conectar `ert_record_trust_event` en agentes ordinarios si no hay control humano verificable.
3. Comparar target con repo por hash y usar workspace de fixture independiente para validación futura; nunca indicar `workspace_dir` del usuario para un test.
4. Registrar por separado disponible, conectado, invocado, evento propuesto, autorizado, escrito y hash verificado.

## 7. Fuentes y cobertura

**Inspeccionado:** `README.md`, `package.json`, `plugin.json`, `.codex-plugin/plugin.json`, `mcp_config.json`, `rules/AGENTS.md`, `skills/epistemic-red-team/SKILL.md`, `lib/red-team-core.cjs`, `mcp/server.cjs`, `bin/ert.mjs` y una prueba leída por referencias específicas (no ejecutada).

**No determinable:** estado local Git, aceptación/instalación en host, existencia de ledger del usuario, uso de tool mutativa, resultado dinámico de los regex, seguridad frente a symlink y rendimiento. **PARCIAL:** no es revisión exhaustiva de cada test ni una auditoría de seguridad certificada.
