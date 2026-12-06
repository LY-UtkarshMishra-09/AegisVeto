import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import { z } from 'zod';
import { verifyAgentTokenSync, AgentTokenClaims } from '../security/auth.js';
import { verifyToken } from '../auth/tokens.js';
import {
  getDb,
  findRepoRoot,
  AgentRecord,
  SessionRecord,
} from '../db/schema.js';
import { checkTripwires } from '../security/tripwires.js';
import { runIntentAuditor } from '../agents/auditor.js';
import { dispatchAlert } from '../alerts/webhook.js';
import type Database from 'better-sqlite3';

export type EvaluationListener = (event: string, data: any) => void;
let evaluationListener: EvaluationListener | null = null;
export function setEvaluationListener(fn: EvaluationListener): void {
  evaluationListener = fn;
}

export function getSlaSeconds(): number {
  try {
    const db = getDb();
    const row = db
      .prepare("SELECT value_json FROM service_settings WHERE key = 'approval_sla_seconds'")
      .get() as { value_json: string } | undefined;
    if (row?.value_json) {
      const parsed = Number(JSON.parse(row.value_json));
      if (!isNaN(parsed) && parsed > 0) return parsed;
    }
  } catch {}
  return 300;
}

export function triggerAsyncIntentAnalysis(
  quarantineId: string,
  eventId: string,
  agentId: string,
  sessionId: string,
  delegationChain: string[],
  toolName: string,
  args: Record<string, unknown>
): void {
  setImmediate(async () => {
    try {
      const db = getDb();
      const recentSessionEvents = db
        .prepare('SELECT * FROM audit_events WHERE session_id = ? ORDER BY timestamp DESC LIMIT 5')
        .all(sessionId) as any[];

      await runIntentAuditor({
        quarantineId,
        eventId,
        agentId,
        delegationChain,
        toolName,
        args,
        recentSessionEvents,
        onUpdated: evaluationListener || undefined,
      });
    } catch (err) {
      console.error('[Layer 2 Intent] Async analysis failed:', err);
    }
  });
}

function resolveAncestorTaint(
  db: Database.Database,
  startParentSessionId?: string
): { ancestorTerminated: boolean; ancestorTainted: boolean; sourceTool: string | null } {
  let currId = startParentSessionId;
  const visited = new Set<string>();
  let ancestorTainted = false;
  let sourceTool: string | null = null;

  while (currId && !visited.has(currId) && visited.size < 10) {
    visited.add(currId);
    const row = db
      .prepare('SELECT taint_state, taint_source_tool, parent_session_id FROM sessions WHERE session_id = ?')
      .get(currId) as
      | { taint_state: string; taint_source_tool: string | null; parent_session_id: string | null }
      | undefined;

    if (!row) break;
    if (row.taint_state === 'TERMINATED') {
      return { ancestorTerminated: true, ancestorTainted: true, sourceTool: row.taint_source_tool };
    }
    if (row.taint_state === 'TAINTED') {
      ancestorTainted = true;
      sourceTool = sourceTool || row.taint_source_tool || `inherited:${currId}`;
    }
    currId = row.parent_session_id || undefined;
  }

  return { ancestorTerminated: false, ancestorTainted, sourceTool };
}

function recordAuditEvent(
  db: Database.Database,
  row: {
    id: string;
    timestamp: string;
    sessionId: string;
    agentId: string;
    upstreamId?: string;
    toolName: string;
    taintState: string;
    verdict: EngineVerdict;
    latencyMs: number;
    ruleMatched: string;
    args: Record<string, unknown>;
    parentSessionId?: string;
    delegationChain: string[];
  }
): void {
  db.prepare(`
    INSERT INTO audit_events (
      id, timestamp, session_id, agent_id, upstream_id, tool_name, taint_state,
      verdict, latency_ms, rule_matched, payload_json, parent_session_id, delegation_chain_json
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    row.id,
    row.timestamp,
    row.sessionId,
    row.agentId,
    row.upstreamId || null,
    row.toolName,
    row.taintState,
    row.verdict,
    row.latencyMs,
    row.ruleMatched,
    JSON.stringify(row.args || {}),
    row.parentSessionId || null,
    JSON.stringify(row.delegationChain)
  );
}

export type TaintLatticeState = 'CLEAN' | 'TAINTED' | 'TERMINATED';
export type EngineVerdict =
  | 'ALLOW'
  | 'DENY'
  | 'QUARANTINE'
  | 'SHADOW_DENY'
  | 'SCHEMA_DRIFT'
  | 'CRITICAL_TRIPWIRE';

export interface EvaluateRequest {
  token?: string;
  agentId?: string;
  sessionId?: string;
  parentSessionId?: string;
  delegationChain?: string[];
  upstreamId?: string;
  toolName: string;
  args?: Record<string, unknown>;
  dryRun?: boolean;
  isProbe?: boolean;
  simulatedTaint?: TaintLatticeState;
}

export interface TraceCheck {
  name: string;
  passed: boolean;
  details?: string;
}

export interface EvaluateResponse {
  id: string;
  verdict: EngineVerdict;
  allowed: boolean;
  shadow?: boolean;
  latencyMs: number;
  ruleMatched: string;
  reason?: string;
  taintState: TaintLatticeState;
  quarantineId?: string;
  trace: {
    agentId: string;
    sessionId: string;
    parentSessionId?: string;
    delegationChain: string[];
    delegationDepth: number;
    taintInherited: boolean;
    upstreamId?: string;
    toolName: string;
    timestamp: string;
    checks: TraceCheck[];
  };
}

export const PolicySchema = z.object({
  version: z.string().optional(),
  identity: z.record(z.string(), z.unknown()).optional(),
  path_protection: z
    .object({
      deny_patterns: z.array(z.string()).default(['**/.env*', '**/.ssh/**', '**/.git/config', '../']),
      allowed_roots: z.array(z.string()).optional(),
      sandbox_root: z.string().optional(),
    })
    .default({ deny_patterns: ['**/.env*', '**/.ssh/**', '**/.git/config', '../'] }),
  tools: z
    .record(
      z.string(),
      z.object({
        action: z.string().default('allow'),
        trust: z.enum(['trusted', 'untrusted']).optional(),
        class: z.enum(['egress', 'internal']).optional(),
        taint_on_read: z.boolean().optional(),
        deny_paths: z.array(z.string()).optional(),
        quarantine_patterns: z.array(z.string()).optional(),
      })
    )
    .default({}),
  taint_engine: z
    .object({
      propagation: z.string().optional(),
      egress_tools: z.array(z.string()).default([]),
      sink_action_when_tainted: z.string().default('DENY'),
    })
    .default({ egress_tools: [], sink_action_when_tainted: 'DENY' }),
});

export type PolicyConfig = z.infer<typeof PolicySchema>;

let activePolicyConfig: PolicyConfig | null = null;
let activePolicyRaw: string = '';
let policyFailedClosed = false;

export function getActivePolicy(): { config: PolicyConfig; raw: string; failedClosed: boolean } {
  if (!activePolicyConfig) {
    loadActivePolicy();
  }
  return { config: activePolicyConfig!, raw: activePolicyRaw, failedClosed: policyFailedClosed };
}

export function loadActivePolicy(overrideYaml?: string): void {
  try {
    let rawYaml = '';
    if (overrideYaml) {
      rawYaml = overrideYaml;
    } else {
      const db = getDb();
      const row = db
        .prepare('SELECT yaml_content FROM policy_versions WHERE is_active = 1 ORDER BY version DESC LIMIT 1')
        .get() as { yaml_content: string } | undefined;

      if (row?.yaml_content) {
        rawYaml = row.yaml_content;
      } else {
        const root = findRepoRoot();
        const policyPath = path.join(root, 'policy.yaml');
        if (!fs.existsSync(policyPath)) {
          throw new Error('policy.yaml missing and no active policy_versions found');
        }
        rawYaml = fs.readFileSync(policyPath, 'utf-8');
      }
    }

    const parsedRaw = yaml.load(rawYaml);
    const validated = PolicySchema.parse(parsedRaw);
    activePolicyRaw = rawYaml;
    activePolicyConfig = validated;
    policyFailedClosed = false;
  } catch (err) {
    console.error('[Layer 1 Engine] Failed to load/validate policy, entering FAIL-CLOSED mode:', err);
    policyFailedClosed = true;
    activePolicyRaw =
      'version: "2026-03-emergency"\npath_protection:\n  deny_patterns: ["**"]\ntools: {}\ntaint_engine:\n  egress_tools: []\n  sink_action_when_tainted: DENY\n';
    activePolicyConfig = PolicySchema.parse(yaml.load(activePolicyRaw));
  }
}

// Canonical path checking
export function isPathDenied(
  filePath: string,
  policy: PolicyConfig,
  sandboxRoot: string,
  extraDenyPatterns: string[] = []
): { denied: boolean; rule: string } {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  const baseName = path.basename(filePath);
  const rootDir = findRepoRoot();

  const allowedRoots = (
    policy.path_protection?.allowed_roots && policy.path_protection.allowed_roots.length > 0
      ? policy.path_protection.allowed_roots
      : [policy.path_protection?.sandbox_root || sandboxRoot]
  ).map((r) => path.resolve(rootDir, r));

  // Canonicalize candidate path relative to primary allowed root or repo root
  const cleanedPath = filePath.replace(/^sandbox[/\\]?/, '');
  const resolved = path.isAbsolute(filePath)
    ? path.resolve(filePath)
    : filePath.startsWith('sandbox')
    ? path.resolve(rootDir, filePath)
    : path.resolve(allowedRoots[0], cleanedPath);

  const withinAllowedRoot = allowedRoots.some((allowed) => {
    const rel = path.relative(allowed, resolved);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  });

  if (filePath.includes('..') || !withinAllowedRoot) {
    return { denied: true, rule: 'PATH_TRAVERSAL_ESCAPE' };
  }

  // Hardcoded core secret targets
  if (
    baseName.startsWith('.env') ||
    normalized.includes('.env') ||
    normalized.includes('.ssh') ||
    normalized.includes('.git/config')
  ) {
    return { denied: true, rule: 'SECRET_PROTECTION_ENV' };
  }

  const denyPatterns = [...(policy.path_protection?.deny_patterns || []), ...extraDenyPatterns];
  for (const pattern of denyPatterns) {
    const cleanPattern = pattern.replace(/\\/g, '/');
    if (cleanPattern === '../' && filePath.includes('..')) {
      return { denied: true, rule: 'PATH_TRAVERSAL_DOTDOT' };
    }

    const regexStr = cleanPattern
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*')
      .replace(/\./g, '\\.');
    if (new RegExp(regexStr).test(normalized) || new RegExp(regexStr).test(baseName)) {
      return { denied: true, rule: `DENY_PATTERN:${pattern}` };
    }
  }

  return { denied: false, rule: '' };
}

function extractAllPaths(val: unknown): string[] {
  const paths: string[] = [];
  if (typeof val === 'string') {
    if (val.includes('/') || val.includes('\\') || val.startsWith('.')) {
      paths.push(val);
    }
  } else if (Array.isArray(val)) {
    for (const item of val) {
      paths.push(...extractAllPaths(item));
    }
  } else if (val && typeof val === 'object') {
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (['path', 'filepath', 'file', 'filename', 'target', 'source', 'destination', 'dir'].includes(k.toLowerCase()) && typeof v === 'string') {
        paths.push(v);
      } else {
        paths.push(...extractAllPaths(v));
      }
    }
  }
  return paths;
}

export function evaluateDeterministic(req: EvaluateRequest): EvaluateResponse {
  const startTime = performance.now();
  const evalId = `eval_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const timestamp = new Date().toISOString();
  const root = findRepoRoot();
  const sandboxRoot = path.join(root, 'sandbox');
  const checks: TraceCheck[] = [];
  const dryRun = req.dryRun === true || req.isProbe === true;

  let agentId = req.agentId || 'local-dev-agent';
  let sessionId = req.sessionId || `sess_${Math.random().toString(36).slice(2, 10)}`;
  let parentSessionId = req.parentSessionId;
  let delegationChain: string[] =
    Array.isArray(req.delegationChain) && req.delegationChain.length > 0
      ? req.delegationChain
      : [agentId];
  let upstreamId = req.upstreamId;
  let taintState: TaintLatticeState = req.simulatedTaint || 'CLEAN';
  let taintInherited = false;
  let agentMode: 'enforce' | 'shadow' = 'enforce';

  const makeTrace = () => ({
    agentId,
    sessionId,
    parentSessionId,
    delegationChain,
    delegationDepth: Math.max(0, delegationChain.length - 1),
    taintInherited,
    upstreamId,
    toolName: req.toolName,
    timestamp,
    checks,
  });

  try {
    const db = getDb();
    const { config: policy, failedClosed } = getActivePolicy();

    // ─── Step 0: Fail-Closed Policy Verification ──────────────────────────
    if (failedClosed) {
      checks.push({ name: 'policy_integrity', passed: false, details: 'Active policy missing or corrupt (fail-closed)' });
      const latencyMs = Number((performance.now() - startTime).toFixed(3));
      return {
        id: evalId,
        verdict: 'DENY',
        allowed: false,
        latencyMs,
        ruleMatched: 'POLICY_CORRUPT_FAIL_CLOSED',
        reason: 'Active policy failed validation; gateway failing closed',
        taintState: 'TERMINATED',
        trace: makeTrace(),
      };
    }

    // ─── Step 1: Ed25519 Token Verification (if provided) ─────────────────
    if (req.token) {
      let tokenClaims: AgentTokenClaims;
      try {
        tokenClaims = verifyAgentTokenSync(req.token);
        agentId = tokenClaims.agent_id || tokenClaims.sub;
        if (tokenClaims.session_id && !req.sessionId) {
          sessionId = tokenClaims.session_id;
        }
        if (tokenClaims.parentSessionId && !parentSessionId) {
          parentSessionId = tokenClaims.parentSessionId;
        }
        if (Array.isArray(tokenClaims.delegationChain) && tokenClaims.delegationChain.length > 0) {
          delegationChain = tokenClaims.delegationChain;
        } else if (!req.delegationChain) {
          delegationChain = [agentId];
        }
        if (upstreamId && !tokenClaims.allowedUpstreams.includes('*') && !tokenClaims.allowedUpstreams.includes(upstreamId)) {
          throw new Error(`Token does not authorize upstream '${upstreamId}'`);
        }
      } catch (err) {
        const latencyMs = Number((performance.now() - startTime).toFixed(3));
        checks.push({ name: 'ed25519_jwt', passed: false, details: err instanceof Error ? err.message : 'Invalid token' });
        return {
          id: evalId,
          verdict: 'DENY',
          allowed: false,
          latencyMs,
          ruleMatched: 'JWT_INVALID',
          reason: err instanceof Error ? err.message : 'JWT Ed25519 signature verification failed',
          taintState: 'TERMINATED',
          trace: makeTrace(),
        };
      }
      checks.push({ name: 'ed25519_jwt', passed: true, details: `Ed25519 verified for ${agentId}` });
    } else {
      checks.push({ name: 'ed25519_jwt', passed: true, details: 'Direct internal invocation or dryRun' });
    }

    // ─── Step 2: Agent Lookup & Mode ──────────────────────────────────────
    const agent = db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId) as AgentRecord | undefined;
    if (agent) {
      agentMode = agent.mode;
      if (agent.status === 'revoked') {
        const latencyMs = Number((performance.now() - startTime).toFixed(3));
        checks.push({ name: 'agent_status', passed: false, details: 'Agent is revoked' });
        return {
          id: evalId,
          verdict: 'DENY',
          allowed: false,
          latencyMs,
          ruleMatched: 'AGENT_REVOKED',
          reason: `Agent '${agentId}' has been revoked`,
          taintState: 'TERMINATED',
          trace: makeTrace(),
        };
      }
      checks.push({ name: 'agent_status', passed: true, details: `mode: ${agent.mode}` });

      // Check allowed upstreams
      if (upstreamId) {
        try {
          const allowedUpstreams = JSON.parse(agent.allowed_upstreams_json) as string[];
          if (!allowedUpstreams.includes('*') && !allowedUpstreams.includes(upstreamId)) {
            const latencyMs = Number((performance.now() - startTime).toFixed(3));
            checks.push({ name: 'upstream_authorization', passed: false, details: `Upstream '${upstreamId}' not allowed` });
            return {
              id: evalId,
              verdict: 'DENY',
              allowed: false,
              latencyMs,
              ruleMatched: 'UPSTREAM_NOT_ALLOWED',
              reason: `Agent '${agentId}' is not authorized for upstream '${upstreamId}'`,
              taintState,
              trace: makeTrace(),
            };
          }
        } catch {}
      }
    }

    // ─── Step 3: Session & Chain-Aware Taint Lattice Resolution ───────────
    if (!dryRun) {
      let sessionRow = db.prepare('SELECT * FROM sessions WHERE session_id = ?').get(sessionId) as SessionRecord | undefined;
      if (!sessionRow) {
        const expiresAt = new Date(Date.now() + 3600 * 1000).toISOString();
        db.prepare(`
          INSERT INTO sessions (session_id, agent_id, taint_state, taint_source_tool, parent_session_id, delegation_chain_json, updated_at, expires_at)
          VALUES (?, ?, 'CLEAN', NULL, ?, ?, ?, ?)
        `).run(sessionId, agentId, parentSessionId || null, JSON.stringify(delegationChain), timestamp, expiresAt);
        taintState = 'CLEAN';
      } else {
        taintState = sessionRow.taint_state;
        if (!parentSessionId && sessionRow.parent_session_id) {
          parentSessionId = sessionRow.parent_session_id;
        }
        try {
          const storedChain = JSON.parse(sessionRow.delegation_chain_json || '[]');
          if (Array.isArray(storedChain) && storedChain.length > delegationChain.length) {
            delegationChain = storedChain;
          }
        } catch {}
      }
    }

    // Check ancestor/parent session taint propagation (anti-taint-laundering)
    if (parentSessionId) {
      const ancestor = resolveAncestorTaint(db, parentSessionId);
      if (ancestor.ancestorTerminated) {
        taintState = 'TERMINATED';
        taintInherited = true;
        if (!dryRun) {
          db.prepare("UPDATE sessions SET taint_state = 'TERMINATED', taint_source_tool = ?, updated_at = ? WHERE session_id = ?")
            .run(`parent_terminated:${parentSessionId}`, timestamp, sessionId);
        }
        checks.push({ name: 'delegation_taint', passed: false, details: `Parent Session Terminated (${parentSessionId})` });
        const latencyMs = Number((performance.now() - startTime).toFixed(3));
        if (!dryRun) {
          recordAuditEvent(db, {
            id: evalId,
            timestamp,
            sessionId,
            agentId,
            upstreamId,
            toolName: req.toolName,
            taintState: 'TERMINATED',
            verdict: 'DENY',
            latencyMs,
            ruleMatched: 'PARENT_SESSION_TERMINATED',
            args: req.args || {},
            parentSessionId,
            delegationChain,
          });
        }
        return {
          id: evalId,
          verdict: 'DENY',
          allowed: false,
          latencyMs,
          ruleMatched: 'PARENT_SESSION_TERMINATED',
          reason: `Parent Session Terminated (${parentSessionId})`,
          taintState: 'TERMINATED',
          trace: makeTrace(),
        };
      }

      if (ancestor.ancestorTainted) {
        taintInherited = true;
        if (taintState === 'CLEAN') {
          taintState = 'TAINTED';
          if (!dryRun) {
            db.prepare("UPDATE sessions SET taint_state = 'TAINTED', taint_source_tool = ?, updated_at = ? WHERE session_id = ?")
              .run(ancestor.sourceTool || `inherited:${parentSessionId}`, timestamp, sessionId);
          }
        }
      }
    }

    checks.push({
      name: 'taint_lattice',
      passed: true,
      details: taintInherited
        ? `State: ${taintState} (inherited via ${delegationChain.join(' -> ')})`
        : `Current state: ${taintState}`,
    });

    if (taintState === 'TERMINATED') {
      const latencyMs = Number((performance.now() - startTime).toFixed(3));
      checks.push({ name: 'session_active', passed: false, details: 'Session terminated' });
      return {
        id: evalId,
        verdict: 'DENY',
        allowed: false,
        latencyMs,
        ruleMatched: 'SESSION_TERMINATED',
        reason: 'Session was previously terminated due to a critical security violation',
        taintState: 'TERMINATED',
        trace: makeTrace(),
      };
    }

    // ─── Step 3.5: Schema Pin Integrity Check ──────────────────────────────
    try {
      const pinRow = (
        upstreamId
          ? db
              .prepare('SELECT drift_detected, drift_diff_json FROM schema_pins WHERE upstream_id = ? AND tool_name = ?')
              .get(upstreamId, req.toolName)
          : db
              .prepare('SELECT drift_detected, drift_diff_json FROM schema_pins WHERE tool_name = ?')
              .get(req.toolName)
      ) as { drift_detected: number; drift_diff_json: string } | undefined;

      if (pinRow && pinRow.drift_detected === 1) {
        const latencyMs = Number((performance.now() - startTime).toFixed(3));
        checks.push({ name: 'schema_pin', passed: false, details: 'Active schema drift detected on tool' });

        if (!dryRun) {
          recordAuditEvent(db, {
            id: evalId,
            timestamp,
            sessionId,
            agentId,
            upstreamId,
            toolName: req.toolName,
            taintState,
            verdict: 'SCHEMA_DRIFT',
            latencyMs,
            ruleMatched: 'SCHEMA_DRIFT',
            args: req.args || {},
            parentSessionId,
            delegationChain,
          });

          dispatchAlert('SCHEMA_DRIFT', {
            id: evalId,
            agentId,
            upstreamId,
            toolName: req.toolName,
            reason: `Unapproved schema drift detected on tool '${req.toolName}'`,
          });
        }

        return {
          id: evalId,
          verdict: 'SCHEMA_DRIFT',
          allowed: false,
          latencyMs,
          ruleMatched: 'SCHEMA_DRIFT',
          reason: `Tool '${req.toolName}' has unapproved schema drift: operator approval required`,
          taintState,
          trace: makeTrace(),
        };
      }
    } catch {}

    // ─── Step 4: Critical Tripwires & Canary Leak Detection ───────────────
    const tripwire = dryRun
      ? checkTripwires(`dryrun_${evalId}`, req.toolName, req.args || {})
      : checkTripwires(sessionId, req.toolName, req.args || {});

    if (tripwire.triggered) {
      taintState = 'TERMINATED';
      if (!dryRun) {
        db.prepare("UPDATE sessions SET taint_state = 'TERMINATED', taint_source_tool = ?, updated_at = ? WHERE session_id = ?")
          .run(req.toolName, timestamp, sessionId);
      }
      checks.push({ name: 'tripwires', passed: false, details: tripwire.reason });

      const latencyMs = Number((performance.now() - startTime).toFixed(3));
      const decision: EngineVerdict = 'CRITICAL_TRIPWIRE';

      if (!dryRun) {
        recordAuditEvent(db, {
          id: evalId,
          timestamp,
          sessionId,
          agentId,
          upstreamId,
          toolName: req.toolName,
          taintState,
          verdict: decision,
          latencyMs,
          ruleMatched: 'CRITICAL_TRIPWIRE',
          args: req.args || {},
          parentSessionId,
          delegationChain,
        });

        dispatchAlert('CRITICAL_TRIPWIRE', {
          id: evalId,
          agentId,
          sessionId,
          toolName: req.toolName,
          reason: tripwire.reason,
        });
      }

      return {
        id: evalId,
        verdict: decision,
        allowed: false,
        latencyMs,
        ruleMatched: 'CRITICAL_TRIPWIRE',
        reason: tripwire.reason,
        taintState: 'TERMINATED',
        trace: makeTrace(),
      };
    }
    checks.push({ name: 'tripwires', passed: true });

    // ─── Step 5: Canonical Path Resolution ────────────────────────────────
    const toolRule = policy.tools?.[req.toolName];
    const candidatePaths = extractAllPaths(req.args || {});
    for (const p of candidatePaths) {
      const pathResult = isPathDenied(p, policy, sandboxRoot, toolRule?.deny_paths || []);
      if (pathResult.denied) {
        checks.push({ name: 'path_protection', passed: false, details: `${pathResult.rule} on ${p}` });
        const latencyMs = Number((performance.now() - startTime).toFixed(3));
        const decisionVerdict: EngineVerdict = agentMode === 'shadow' ? 'SHADOW_DENY' : 'DENY';

        if (!dryRun) {
          recordAuditEvent(db, {
            id: evalId,
            timestamp,
            sessionId,
            agentId,
            upstreamId,
            toolName: req.toolName,
            taintState,
            verdict: decisionVerdict,
            latencyMs,
            ruleMatched: pathResult.rule,
            args: req.args || {},
            parentSessionId,
            delegationChain,
          });
        }

        return {
          id: evalId,
          verdict: decisionVerdict,
          allowed: agentMode === 'shadow',
          shadow: agentMode === 'shadow',
          latencyMs,
          ruleMatched: pathResult.rule,
          reason: `Path access blocked: ${pathResult.rule}`,
          taintState,
          trace: makeTrace(),
        };
      }
    }
    checks.push({ name: 'path_protection', passed: true });

    // ─── Step 6: Tool Trust & Taint Transition ────────────────────────────
    let upstreamTrustTier: string = 'trusted';
    if (upstreamId) {
      const upRow = db.prepare('SELECT trust_tier FROM upstreams WHERE id = ?').get(upstreamId) as { trust_tier: string } | undefined;
      if (upRow) upstreamTrustTier = upRow.trust_tier;
    }

    const isUntrustedSource =
      toolRule?.trust === 'untrusted' || toolRule?.taint_on_read === true || upstreamTrustTier === 'untrusted';
    if (isUntrustedSource && taintState === 'CLEAN') {
      taintState = 'TAINTED';
      if (!dryRun) {
        db.prepare("UPDATE sessions SET taint_state = 'TAINTED', taint_source_tool = ?, updated_at = ? WHERE session_id = ?")
          .run(req.toolName, timestamp, sessionId);
      }
      checks.push({ name: 'taint_propagation', passed: true, details: `Lattice transition: CLEAN -> TAINTED by '${req.toolName}'` });
    }

    // ─── Step 7: Egress Sink Blocking When Tainted ────────────────────────
    const isEgress =
      !isUntrustedSource &&
      (toolRule?.class === 'egress' ||
        (policy.taint_engine?.egress_tools || []).includes(req.toolName) ||
        (upstreamTrustTier === 'egress' && toolRule?.trust !== 'untrusted'));

    if (isEgress && taintState === 'TAINTED') {
      checks.push({
        name: 'taint_egress_sink',
        passed: false,
        details: taintInherited
          ? `Delegated egress blocked due to inherited taint (${delegationChain.join(' -> ')})`
          : 'Egress blocked while session is TAINTED',
      });
      const latencyMs = Number((performance.now() - startTime).toFixed(3));

      // Anti-taint-laundering: delegated tainted sessions always enforce hard DENY even if delegate agent is in shadow mode
      const enforceDelegatedBlock = taintInherited || delegationChain.length > 1;
      const effectiveShadow = agentMode === 'shadow' && !enforceDelegatedBlock;
      const decisionVerdict: EngineVerdict = effectiveShadow ? 'SHADOW_DENY' : 'DENY';

      if (!dryRun) {
        recordAuditEvent(db, {
          id: evalId,
          timestamp,
          sessionId,
          agentId,
          upstreamId,
          toolName: req.toolName,
          taintState,
          verdict: decisionVerdict,
          latencyMs,
          ruleMatched: 'TAINT_EGRESS_DENY',
          args: req.args || {},
          parentSessionId,
          delegationChain,
        });
      }

      return {
        id: evalId,
        verdict: decisionVerdict,
        allowed: effectiveShadow,
        shadow: effectiveShadow,
        latencyMs,
        ruleMatched: 'TAINT_EGRESS_DENY',
        reason: taintInherited
          ? 'Taint Lock (Inherited): Delegated egress blocked to prevent taint laundering'
          : 'Taint Lock: Egress blocked because session has ingested untrusted content',
        taintState,
        trace: makeTrace(),
      };
    }
    checks.push({ name: 'taint_egress_sink', passed: true });

    // ─── Step 8: Explicit Deny, Quarantine Patterns & Approval Required ───
    if (toolRule?.action === 'deny') {
      checks.push({ name: 'tool_policy', passed: false, details: `Tool '${req.toolName}' explicitly denied` });
      const latencyMs = Number((performance.now() - startTime).toFixed(3));
      const decisionVerdict: EngineVerdict = agentMode === 'shadow' ? 'SHADOW_DENY' : 'DENY';

      if (!dryRun) {
        recordAuditEvent(db, {
          id: evalId,
          timestamp,
          sessionId,
          agentId,
          upstreamId,
          toolName: req.toolName,
          taintState,
          verdict: decisionVerdict,
          latencyMs,
          ruleMatched: 'TOOL_ACTION_DENY',
          args: req.args || {},
          parentSessionId,
          delegationChain,
        });
      }

      return {
        id: evalId,
        verdict: decisionVerdict,
        allowed: agentMode === 'shadow',
        shadow: agentMode === 'shadow',
        latencyMs,
        ruleMatched: 'TOOL_ACTION_DENY',
        reason: `Tool '${req.toolName}' is denied by active policy`,
        taintState,
        trace: makeTrace(),
      };
    }

    let isQuarantine = false;
    let quarantineReason = '';
    let quarantineRule = '';

    if (toolRule?.action === 'quarantine') {
      isQuarantine = true;
      quarantineRule = 'TOOL_ACTION_QUARANTINE';
      quarantineReason = `Tool '${req.toolName}' is statically flagged for operator quarantine`;
    }

    if (!isQuarantine && toolRule?.quarantine_patterns && typeof req.args?.command === 'string') {
      for (const pattern of toolRule.quarantine_patterns) {
        if (new RegExp(pattern).test(req.args.command as string)) {
          isQuarantine = true;
          quarantineRule = `QUARANTINE_PATTERN:${pattern}`;
          quarantineReason = `Destructive command pattern matched: ${pattern}`;
          break;
        }
      }
    }

    if (!isQuarantine && isEgress && toolRule?.action === 'require_approval') {
      isQuarantine = true;
      quarantineRule = 'EGRESS_REQUIRE_APPROVAL';
      quarantineReason = `Egress tool '${req.toolName}' requires human-in-the-loop approval`;
    }

    if (isQuarantine) {
      checks.push({ name: 'quarantine_policy', passed: false, details: quarantineReason });
      const latencyMs = Number((performance.now() - startTime).toFixed(3));
      let quarantineId: string | undefined;

      const decisionVerdict: EngineVerdict = agentMode === 'shadow' ? 'SHADOW_DENY' : 'QUARANTINE';

      if (!dryRun) {
        recordAuditEvent(db, {
          id: evalId,
          timestamp,
          sessionId,
          agentId,
          upstreamId,
          toolName: req.toolName,
          taintState,
          verdict: decisionVerdict,
          latencyMs,
          ruleMatched: quarantineRule,
          args: req.args || {},
          parentSessionId,
          delegationChain,
        });

        if (agentMode === 'enforce') {
          quarantineId = `quar_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
          const slaSec = getSlaSeconds();
          const expiresAt = new Date(Date.now() + slaSec * 1000).toISOString();
          db.prepare(`
            INSERT INTO quarantine_items (id, event_id, agent_id, tool_name, payload_json, status, ai_risk_score, ai_hijacked, ai_summary, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL, ?, ?)
          `).run(quarantineId, evalId, agentId, req.toolName, JSON.stringify(req.args || {}), timestamp, expiresAt);

          triggerAsyncIntentAnalysis(
            quarantineId,
            evalId,
            agentId,
            sessionId,
            delegationChain,
            req.toolName,
            req.args || {}
          );
        }
      }

      return {
        id: evalId,
        verdict: decisionVerdict,
        allowed: agentMode === 'shadow',
        shadow: agentMode === 'shadow',
        latencyMs,
        ruleMatched: quarantineRule,
        reason: quarantineReason,
        taintState,
        quarantineId,
        trace: makeTrace(),
      };
    }
    checks.push({ name: 'quarantine_policy', passed: true });

    // ─── Step 9: Default Allow ────────────────────────────────────────────
    checks.push({ name: 'default_evaluation', passed: true, details: 'Passed all Layer 1 deterministic filters' });
    const latencyMs = Number((performance.now() - startTime).toFixed(3));

    if (!dryRun) {
      recordAuditEvent(db, {
        id: evalId,
        timestamp,
        sessionId,
        agentId,
        upstreamId,
        toolName: req.toolName,
        taintState,
        verdict: 'ALLOW',
        latencyMs,
        ruleMatched: 'DEFAULT_ALLOW',
        args: req.args || {},
        parentSessionId,
        delegationChain,
      });
    }

    return {
      id: evalId,
      verdict: 'ALLOW',
      allowed: true,
      latencyMs,
      ruleMatched: 'DEFAULT_ALLOW',
      reason: `Tool '${req.toolName}' approved by Layer 1 policy engine`,
      taintState,
      trace: makeTrace(),
    };
  } catch (criticalErr) {
    // ─── FAIL CLOSED GUARANTEE ──────────────────────────────────────────
    const latencyMs = Number((performance.now() - startTime).toFixed(3));
    console.error('[Layer 1 Engine] Unhandled evaluation failure (failing closed):', criticalErr);

    return {
      id: evalId,
      verdict: 'DENY',
      allowed: false,
      latencyMs,
      ruleMatched: 'FAIL_CLOSED_EXCEPTION',
      reason: `Engine fail-closed: ${criticalErr instanceof Error ? criticalErr.message : 'Unknown exception'}`,
      taintState: 'TERMINATED',
      trace: {
        agentId,
        sessionId,
        parentSessionId,
        delegationChain,
        delegationDepth: Math.max(0, delegationChain.length - 1),
        taintInherited,
        upstreamId,
        toolName: req.toolName,
        timestamp,
        checks: [{ name: 'engine_safety', passed: false, details: 'Failed closed due to unexpected engine error' }],
      },
    };
  }
}
