#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {
  auditArtifact,
  detectSpecDrift,
  runPremortem,
  getTrustScore,
  recordTrustEvent,
  toFocusTraceAuditEvent
} = require('../lib/red-team-core.cjs');

const PLUGIN_ROOT = path.resolve(__dirname, '..');
const PKG = JSON.parse(fs.readFileSync(path.join(PLUGIN_ROOT, 'package.json'), 'utf8'));
const VERSION = PKG.version || '1.0.0';

const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const MUTATIVE = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };

const TOOLS = [
  {
    name: 'ert_audit_artifact',
    description: 'Audit artifact text for prompt injection, path traversal, Anti-Mock PRNG/stub violations, secrets, and unresolved TODOs (read-only).',
    annotations: RO,
    inputSchema: {
      type: 'object',
      required: ['content'],
      properties: {
        content: { type: 'string' },
        artifact_type: { type: 'string' },
        emit_focustrace: { type: 'boolean' },
        project_id: { type: 'string' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'ert_detect_spec_drift',
    description: 'Compare a SpecEnvelope requirements list against real codebase files to detect missing implementations or partial test coverage (read-only).',
    annotations: RO,
    inputSchema: {
      type: 'object',
      required: ['spec', 'target_dir'],
      properties: {
        spec: { type: 'object' },
        target_dir: { type: 'string' },
        workspace_dir: { type: 'string' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'ert_run_premortem',
    description: 'Generate counterfactual 6-month failure scenarios ([HIPOTESIS]) with early indicators and kill criteria (read-only).',
    annotations: RO,
    inputSchema: {
      type: 'object',
      required: ['subject'],
      properties: {
        subject: { type: 'string' },
        horizon_months: { type: 'number' },
        scale_factor: { type: 'number' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'ert_get_trust_score',
    description: 'Read and verify the local SHA-256 append-only epistemic trust ledger (read-only).',
    annotations: RO,
    inputSchema: {
      type: 'object',
      required: ['workspace_dir'],
      properties: {
        subject: { type: 'string' },
        ledger_path: { type: 'string' },
        workspace_dir: { type: 'string' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'ert_record_trust_event',
    description: 'Append a SHA-256 hash-chained trust/slashing/redemption event to the local ledger (MUTATIVE append-only; requires authorized: true and workspace_dir).',
    annotations: MUTATIVE,
    inputSchema: {
      type: 'object',
      required: ['subject', 'event_type', 'delta', 'evidence', 'authorized', 'workspace_dir'],
      properties: {
        subject: { type: 'string' },
        event_type: { type: 'string' },
        delta: { type: 'number' },
        evidence: { type: 'string' },
        authorized: { type: 'boolean' },
        ledger_path: { type: 'string' },
        workspace_dir: { type: 'string' }
      },
      additionalProperties: false
    }
  }
];

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function handleRequest(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;
  if (id === undefined || id === null) return;

  if (method === 'initialize') {
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params?.protocolVersion || '2025-03-26',
        serverInfo: { name: 'epistemic-red-team', version: VERSION },
        capabilities: { tools: { listChanged: false } }
      }
    });
  }
  if (method === 'ping') return send({ jsonrpc: '2.0', id, result: {} });
  if (method === 'tools/list') return send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    try {
      let data;
      if (name === 'ert_audit_artifact') {
        data = auditArtifact(args.content, { artifactType: args.artifact_type });
        if (args.emit_focustrace === true) {
          data.focustrace_event = toFocusTraceAuditEvent(data, { projectId: args.project_id || 'unknown-project' });
        }
      } else if (name === 'ert_detect_spec_drift') {
        data = detectSpecDrift(args.spec, args.target_dir, { workspaceDir: args.workspace_dir });
      } else if (name === 'ert_run_premortem') {
        data = runPremortem(args.subject, { horizonMonths: args.horizon_months, scaleFactor: args.scale_factor });
      } else if (name === 'ert_get_trust_score') {
        data = getTrustScore({ subject: args.subject, ledgerPath: args.ledger_path, workspaceDir: args.workspace_dir });
      } else if (name === 'ert_record_trust_event') {
        data = recordTrustEvent({
          subject: args.subject,
          eventType: args.event_type,
          delta: args.delta,
          evidence: args.evidence,
          authorized: args.authorized,
          ledgerPath: args.ledger_path,
          workspaceDir: args.workspace_dir
        });
      } else {
        return send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${name}` } });
      }
      return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }], isError: false } });
    } catch (err) {
      return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: err.message }) }], isError: true } });
    }
  }
  return send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) !== -1) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    try { handleRequest(JSON.parse(line)); } catch (err) {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } });
    }
  }
});
process.stdin.on('end', () => {
  if (buf.trim()) {
    try { handleRequest(JSON.parse(buf.trim())); } catch {}
  }
  process.stdout.end(() => process.exit(0));
});
process.stdin.resume();
