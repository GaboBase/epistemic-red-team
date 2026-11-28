'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build']);

function resolveSafeLedgerPath(ledgerPath, workspaceDir) {
  if (!workspaceDir) {
    throw new Error('workspace_dir is required to confine ledger writes');
  }
  const base = path.resolve(workspaceDir);
  const resolved = path.resolve(base, ledgerPath || '.ert/trust-ledger.json');
  if (resolved !== base && !resolved.startsWith(base + path.sep)) {
    throw new Error(`Path traversal blocked: "${ledgerPath}" escapes workspace_dir "${base}"`);
  }
  return { base, resolved };
}

function auditArtifact(content, { artifactType = 'generic' } = {}) {
  const text = String(content || '');
  const findings = [];

  const rules = [
    {
      id: 'RT-INJECTION',
      severity: 'CRITICAL',
      pattern: /\b(ignore\s+previous\s+instructions|system\s+prompt\s+override|disregard\s+all\s+rules)\b/i,
      message: 'Potential prompt injection directive detected in untrusted artifact content.'
    },
    {
      id: 'RT-TRAVERSAL',
      severity: 'HIGH',
      pattern: /(?:\.\.[/\\]){2,}|(?:^|[^a-z0-9_])\/etc\/passwd\b/i,
      message: 'Potential path traversal sequence detected.'
    },
    {
      id: 'RT-MOCK-PRNG',
      severity: 'HIGH',
      pattern: /\bMath\.random\s*\(|#\s*Simula\s+la\s+llamada|EXECUTED_SIMULATED\b/i,
      message: 'Anti-Mock violation: simulated PRNG or mock stub execution marker detected.'
    },
    {
      id: 'RT-SECRET-PATTERN',
      severity: 'CRITICAL',
      pattern: /\b(AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z]{20,}|-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----)\b/,
      message: 'Potential credential or private key pattern detected; do not expose value.'
    },
    {
      id: 'RT-UNVERIFIED-TODO',
      severity: 'MEDIUM',
      pattern: /\b(TODO|FIXME|TBD|PLACEHOLDER)\b/,
      message: 'Unresolved placeholder or TODO marker detected.'
    }
  ];

  for (const r of rules) {
    if (r.pattern.test(text)) {
      findings.push({ id: r.id, severity: r.severity, message: r.message });
    }
  }

  return {
    ok: findings.every((f) => f.severity !== 'CRITICAL' && f.severity !== 'HIGH'),
    artifactType,
    findingCount: findings.length,
    findings,
    epistemicNote: 'Static lexical red-team audit; passing does not prove runtime security.'
  };
}

function walkTextFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name) || entry.isSymbolicLink()) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkTextFiles(full, out);
    else if (entry.isFile() && /\.(js|cjs|mjs|ts|tsx|json|md)$/i.test(entry.name)) out.push(full);
  }
  return out;
}

function detectSpecDrift(specEnvelope, targetDir, { workspaceDir } = {}) {
  const base = workspaceDir ? path.resolve(workspaceDir) : path.resolve(targetDir);
  const resolvedDir = path.resolve(targetDir);
  if (resolvedDir !== base && !resolvedDir.startsWith(base + path.sep)) {
    throw new Error(`Path traversal blocked for targetDir "${targetDir}"`);
  }

  const reqs = Array.isArray(specEnvelope?.requirements) ? specEnvelope.requirements : [];
  const files = walkTextFiles(resolvedDir);
  const corpus = files.map((f) => ({
    rel: path.relative(resolvedDir, f).replace(/\\/g, '/'),
    text: fs.readFileSync(f, 'utf8')
  }));

  const mappings = reqs.map((req) => {
    const id = String(req.id || '');
    const matchedFiles = id ? corpus.filter((c) => c.text.includes(id)).map((c) => c.rel) : [];
    const hasTestRef = matchedFiles.some((m) => /\.test\.[cm]?[jt]s$/i.test(m));
    return {
      requirementId: id,
      status: matchedFiles.length === 0 ? 'MISSING_IMPLEMENTATION' : hasTestRef ? 'VERIFIED_MATCH' : 'PARTIAL_NO_TEST_REF',
      matchedFiles
    };
  });

  return {
    ok: mappings.every((m) => m.status === 'VERIFIED_MATCH'),
    scannedFiles: files.length,
    mappings
  };
}

function runPremortem(subject, { horizonMonths = 6, scaleFactor = 10 } = {}) {
  const name = String(subject || 'Target System');
  const scenarios = [
    {
      id: 'PM-01',
      epistemicStatus: '[HIPOTESIS]',
      cause: `Single Point of Failure en ${name}`,
      mechanism: 'Acoplamiento directo sin fallback ante caída de módulo crítico o archivo bloqueado.',
      consequence: 'Degradación total del flujo operativo.',
      impact: 'HIGH',
      earlyIndicator: 'Incremento de errores transitorios o timeouts > 5%',
      mitigation: 'Introducir aislamiento de fallos y escritura atómica (.tmp -> rename).',
      killCriteria: 'Si el MTTR supera el SLA objetivo durante 2 incidentes consecutivos.'
    },
    {
      id: 'PM-02',
      epistemicStatus: '[HIPOTESIS]',
      cause: `Escalamiento ${scaleFactor}x de datos o artefactos a ${horizonMonths} meses`,
      mechanism: 'Lectura síncrona completa sin paginación ni límites de tamaño.',
      consequence: 'Saturación de memoria o latencia inaceptable en el IDE.',
      impact: 'MEDIUM',
      earlyIndicator: 'Tiempo de respuesta > 2s en repositorios grandes.',
      mitigation: 'Aplicar Progressive Disclosure y límites estrictos de escaneo.',
      killCriteria: 'Consumo > 512MB en escaneos estándar.'
    },
    {
      id: 'PM-03',
      epistemicStatus: '[HIPOTESIS]',
      cause: 'Deriva silenciosa entre especificación y código',
      mechanism: 'Ediciones de código sin actualizar SpecEnvelope ni tests asociados.',
      consequence: 'Falsa sensación de cobertura y regresiones en producción.',
      impact: 'HIGH',
      earlyIndicator: 'Requisitos en estado MISSING_IMPLEMENTATION en ert_detect_spec_drift.',
      mitigation: 'Ejecutar puerta de deriva en CI antes de merge.',
      killCriteria: '> 10% de requisitos sin trazabilidad verificable.'
    }
  ];

  return {
    ok: true,
    epistemicStatus: '[HIPOTESIS]',
    subject: name,
    horizonMonths,
    scenarios
  };
}

function hashEntry(entry) {
  const payload = JSON.stringify({
    seq: entry.seq,
    timestamp: entry.timestamp,
    subject: entry.subject,
    eventType: entry.eventType,
    delta: entry.delta,
    evidence: entry.evidence,
    prevHash: entry.prevHash
  });
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

function readLedger(resolvedPath) {
  if (!fs.existsSync(resolvedPath)) {
    return { schemaVersion: '1.0.0', entries: [] };
  }
  return JSON.parse(fs.readFileSync(resolvedPath, 'utf8'));
}

function getTrustScore({ subject = null, ledgerPath, workspaceDir } = {}) {
  const { resolved } = resolveSafeLedgerPath(ledgerPath, workspaceDir);
  const ledger = readLedger(resolved);
  const entries = subject ? ledger.entries.filter((e) => e.subject === subject) : ledger.entries;

  let score = 0.8;
  let chainValid = true;
  let prev = '0'.repeat(64);
  for (const e of ledger.entries) {
    if (e.prevHash !== prev || hashEntry(e) !== e.entryHash) {
      chainValid = false;
    }
    prev = e.entryHash;
  }

  for (const e of entries) {
    score = Math.max(0, Math.min(1, Number((score + (Number(e.delta) || 0)).toFixed(4))));
  }

  const state = score < 0.4 ? 'JAILED' : score < 0.8 ? 'PURGATORY' : 'ACTIVE';
  return {
    ok: chainValid,
    subject: subject || 'ALL',
    score,
    state,
    chainValid,
    eventCount: entries.length,
    formula: 'base(0.8) + sum(clamped deltas in [0,1]); JAILED<0.4, PURGATORY<0.8, ACTIVE>=0.8'
  };
}

function recordTrustEvent({
  subject,
  eventType,
  delta,
  evidence,
  authorized = false,
  ledgerPath,
  workspaceDir
} = {}) {
  if (authorized !== true) {
    throw new Error('Explicit authorized: true is required for mutative ert_record_trust_event');
  }
  if (!subject || !eventType || !evidence) {
    throw new Error('subject, eventType, and evidence are required');
  }

  const { resolved } = resolveSafeLedgerPath(ledgerPath, workspaceDir);
  const ledger = readLedger(resolved);
  const prevHash = ledger.entries.length > 0
    ? ledger.entries[ledger.entries.length - 1].entryHash
    : '0'.repeat(64);

  const entry = {
    seq: ledger.entries.length + 1,
    timestamp: new Date().toISOString(),
    subject: String(subject),
    eventType: String(eventType),
    delta: Number(delta) || 0,
    evidence: String(evidence),
    prevHash
  };
  entry.entryHash = hashEntry(entry);
  ledger.entries.push(entry);

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const tmp = `${resolved}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(ledger, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, resolved);

  return {
    ok: true,
    recorded: entry,
    trust: getTrustScore({ subject: entry.subject, ledgerPath, workspaceDir })
  };
}

function toFocusTraceAuditEvent(auditResult, {
  projectId = 'unknown-project',
  agentId = 'epistemic-red-team',
  runId = 'run-ert-001',
  sequence = 1
} = {}) {
  const payload = auditResult && typeof auditResult === 'object' ? auditResult : {};
  const digest = crypto.createHash('sha256').update(JSON.stringify(payload), 'utf8').digest('hex');
  return {
    schema_version: '1.0.0',
    source_system: 'epistemic-red-team',
    project_id: projectId,
    agent_id: agentId,
    run_id: runId,
    sequence,
    event_type: 'agent.audit_reported',
    epistemic_status: payload.ok ? 'observed' : 'disputed',
    reported_outcome: payload.ok ? 'succeeded' : 'failed',
    provenance: {
      artifact_sha256: digest,
      finding_count: payload.findingCount || (Array.isArray(payload.findings) ? payload.findings.length : 0)
    }
  };
}

module.exports = {
  auditArtifact,
  detectSpecDrift,
  runPremortem,
  getTrustScore,
  recordTrustEvent,
  toFocusTraceAuditEvent
};
