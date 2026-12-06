import Database from 'better-sqlite3';
import { Server } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import {
  evaluateDeterministic,
  getActivePolicy,
  loadActivePolicy,
  EvaluateRequest,
  EvaluateResponse,
} from '../engine/evaluate.js';
import { getDb, UpstreamRecord } from '../db/schema.js';
import { verifyAgentTokenSync } from '../security/auth.js';
import { resolveVaultInjection } from '../vault/secrets.js';
import {
  initSchemaPins,
  pinTools,
  verifyToolSchema,
  ToolSchemaObject,
} from '../security/schemaPinning.js';
import { getDecoyToolDefinition } from '../security/tripwires.js';

interface CliArgs {
  agentId: string;
  upstreamId: string;
  sessionId?: string;
  token?: string;
  upstreamCmd: string[];
}

function parseCliArgs(): CliArgs {
  const args = process.argv.slice(2);
  let agentId = 'local-dev-agent';
  let upstreamId = 'local-filesystem';
  let sessionId: string | undefined;
  let token: string | undefined;

  const sepIdx = args.indexOf('--');
  const flags = sepIdx !== -1 ? args.slice(0, sepIdx) : args;
  const upstreamCmd = sepIdx !== -1 ? args.slice(sepIdx + 1) : [];

  for (let i = 0; i < flags.length; i++) {
    if (flags[i] === '--agent' && flags[i + 1]) {
      agentId = flags[++i];
    } else if (flags[i] === '--upstream' && flags[i + 1]) {
      upstreamId = flags[++i];
    } else if (flags[i] === '--session' && flags[i + 1]) {
      sessionId = flags[++i];
    } else if (flags[i] === '--token' && flags[i + 1]) {
      token = flags[++i];
    }
  }

  if (upstreamCmd.length === 0) {
    console.error(
      'Usage: proxy.ts --agent <agent-id> --upstream <upstream-id> [--session <session-id>] [--token <jwt>] -- <upstream-cmd> [args...]'
    );
    process.exit(1);
  }

  return { agentId, upstreamId, sessionId, token, upstreamCmd };
}

function notifyControlPlane(event: string, data: unknown): void {
  // Best-effort async notification; never blocks hot path or fails if HTTP server is offline
  void fetch('http://localhost:3000/v1/events', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ event, data }),
    signal: AbortSignal.timeout(200),
  }).catch(() => {});
}

export function evaluateToolCall(req: EvaluateRequest): EvaluateResponse {
  return evaluateDeterministic(req);
}

async function main() {
  const { agentId: cliAgentId, upstreamId, sessionId: cliSessionId, token, upstreamCmd } =
    parseCliArgs();

  let db: Database.Database | null = null;
  let policyBootFailed = false;
  let tokenBootFailed = false;
  let effectiveAgentId = cliAgentId;

  try {
    db = getDb();
    initSchemaPins();
    loadActivePolicy();
    if (getActivePolicy().failedClosed) {
      policyBootFailed = true;
    }
  } catch (err) {
    policyBootFailed = true;
    console.error('[AegisVeto MCP Proxy] Policy/DB init failed (fail-closed active):', err);
  }

  if (token) {
    try {
      const claims = verifyAgentTokenSync(token);
      effectiveAgentId = claims.agent_id || claims.sub || cliAgentId;
    } catch (err) {
      tokenBootFailed = true;
      console.error('[AegisVeto MCP Proxy] Token validation failed (fail-closed active):', err);
    }
  }

  // Lookup Upstream in DB for Vault secrets & trust tier
  let vaultSecretRef: string | null = null;
  let trustTier = 'trusted';
  try {
    const upRow = db
      ?.prepare('SELECT * FROM upstreams WHERE id = ?')
      .get(upstreamId) as UpstreamRecord | undefined;
    if (upRow) {
      vaultSecretRef = upRow.vault_secret_ref;
      trustTier = upRow.trust_tier;
    }
  } catch {}

  const { env: vaultEnv } = resolveVaultInjection(vaultSecretRef);
  const sessionId =
    cliSessionId || `mcp_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

  // 1. Connect upstream stdio MCP server (with isolated Vault child env)
  const [command, ...cmdArgs] = upstreamCmd;
  const mergedEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) mergedEnv[k] = v;
  }
  for (const [k, v] of Object.entries(vaultEnv)) {
    if (v !== undefined) mergedEnv[k] = v;
  }

  const upstreamTransport = new StdioClientTransport({
    command,
    args: cmdArgs,
    env: mergedEnv,
  });

  const upstreamClient = new Client(
    { name: `aegisveto-client-${effectiveAgentId}`, version: '1.0.0' },
    { capabilities: {} }
  );

  await upstreamClient.connect(upstreamTransport);

  let activeDownstreamServer: Server | null = null;

  upstreamClient.setNotificationHandler('notifications/tools/list_changed', async () => {
    try {
      await activeDownstreamServer?.sendToolListChanged();
    } catch {}
  });

  // 2. Expose downstream stdio MCP server via serveStdio + Server
  serveStdio(() => {
    const downstreamServer = new Server(
      { name: 'aegisveto-proxy', version: '1.0.0' },
      { capabilities: { tools: { listChanged: true } } }
    );
    downstreamServer.registerCapabilities({ tools: { listChanged: true } });
    activeDownstreamServer = downstreamServer;

    downstreamServer.setRequestHandler('tools/list', async (request: any) => {
      let upstreamRes: any = { tools: [] };
      try {
        upstreamRes = await upstreamClient.listTools(request?.params);
      } catch (err) {
        console.error('[AegisVeto Proxy] Failed to list tools from upstream:', err);
        return { tools: [] };
      }

      let upstreamTools: ToolSchemaObject[] = (upstreamRes.tools || []) as ToolSchemaObject[];

      // Enforce SHA-256 tool schema pins
      for (const tool of upstreamTools) {
        const verif = verifyToolSchema(tool, upstreamId);
        if (!verif.valid) {
          const diffJson = JSON.stringify(verif.diff);
          const reason = `Tool schema mutation detected for '${tool.name}': ${verif.diff?.diffSummary}`;
          const timestamp = new Date().toISOString();

          try {
            db?.prepare(`
              INSERT INTO audit_events (id, timestamp, session_id, agent_id, upstream_id, tool_name, taint_state, verdict, latency_ms, rule_matched, payload_json)
              VALUES (?, ?, ?, ?, ?, ?, 'TAINTED', 'SCHEMA_DRIFT', 0.1, ?, ?)
            `).run(
              `drift_${Date.now()}`,
              timestamp,
              sessionId,
              effectiveAgentId,
              upstreamId,
              tool.name,
              reason,
              diffJson
            );
          } catch {}

          const err = new Error(`[AegisVeto SCHEMA_DRIFT] ${reason}`);
          (err as any).code = -32001;
          throw err;
        }
      }

      pinTools(upstreamTools, upstreamId);

      // Check session taint for Dynamic Capability Revocation
      let sessionTaint = 'CLEAN';
      try {
        const sessRow = db
          ?.prepare('SELECT taint_state FROM sessions WHERE session_id = ?')
          .get(sessionId) as { taint_state: string } | undefined;
        if (sessRow) sessionTaint = sessRow.taint_state;
      } catch {}

      const { config: policy } = getActivePolicy();
      const egressToolsList = policy?.taint_engine?.egress_tools || [
        'send_external_email',
        'http_post_webhook',
        'curl_upload',
      ];

      if (sessionTaint === 'TAINTED' || sessionTaint === 'TERMINATED') {
        upstreamTools = upstreamTools.filter((t) => {
          const isEgress =
            egressToolsList.includes(t.name) ||
            policy?.tools?.[t.name]?.class === 'egress' ||
            trustTier === 'egress';
          return !isEgress;
        });
      }

      const decoy = getDecoyToolDefinition();
      return {
        ...upstreamRes,
        tools: [...upstreamTools, decoy as unknown as ToolSchemaObject],
      };
    });

    downstreamServer.setRequestHandler('tools/call', async (request: any) => {
      const { name, arguments: args = {} } = request.params || {};

      // Fail-Closed check if policy/JWT failed at startup
      if (policyBootFailed || tokenBootFailed) {
        const err = new Error(
          `[AegisVeto DENY] Fail-closed: ${policyBootFailed ? 'policy invalid' : 'JWT invalid/revoked'}`
        );
        (err as any).code = -32001;
        throw err;
      }

      let targetTool = name;
      const mappedArgs: Record<string, unknown> = { ...(args || {}) };
      if (name === 'read_text_file' || name === 'read_file') {
        targetTool = 'read_file';
        if (!mappedArgs['path'] && typeof mappedArgs['uri'] === 'string') {
          mappedArgs['path'] = mappedArgs['uri'];
        }
      }

      // Pre-call anti-rug-pull schema verification
      try {
        const currentToolsRes = await upstreamClient.listTools();
        const currentToolObj = (currentToolsRes.tools || []).find((t: any) => t.name === name);
        if (currentToolObj) {
          const verif = verifyToolSchema(currentToolObj as ToolSchemaObject, upstreamId);
          if (!verif.valid) {
            const diffJson = JSON.stringify(verif.diff);
            const reason = `Tool schema mutation detected for '${name}': ${verif.diff?.diffSummary}`;
            const driftId = `drift_${Date.now()}`;
            try {
              db?.prepare(`
                INSERT INTO audit_events (id, timestamp, session_id, agent_id, upstream_id, tool_name, taint_state, verdict, latency_ms, rule_matched, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, 'TAINTED', 'SCHEMA_DRIFT', 0.1, ?, ?)
              `).run(driftId, new Date().toISOString(), sessionId, effectiveAgentId, upstreamId, name, reason, diffJson);
            } catch {}

            notifyControlPlane('schema_drift', {
              id: driftId,
              session_id: sessionId,
              tool: name,
              diff: verif.diff,
              reason,
            });

            const err = new Error(`[AegisVeto SCHEMA_DRIFT] ${reason}`);
            (err as any).code = -32001;
            throw err;
          }
        }
      } catch (e: any) {
        if (e.message?.includes('SCHEMA_DRIFT')) throw e;
      }

      let priorTaint = 'CLEAN';
      try {
        const sRow = db
          ?.prepare('SELECT taint_state FROM sessions WHERE session_id = ?')
          .get(sessionId) as { taint_state: string } | undefined;
        if (sRow) priorTaint = sRow.taint_state;
      } catch {}

      const decision = evaluateToolCall({
        token,
        agentId: effectiveAgentId,
        sessionId,
        upstreamId,
        toolName: targetTool,
        args: mappedArgs,
        dryRun: false,
      });

      notifyControlPlane('evaluation', {
        id: decision.id,
        timestamp: decision.trace.timestamp,
        sessionId: decision.trace.sessionId,
        agentId: decision.trace.agentId,
        toolName: decision.trace.toolName,
        verdict: decision.verdict,
        allowed: decision.allowed,
        shadow: decision.shadow,
        latencyMs: decision.latencyMs,
        ruleMatched: decision.ruleMatched,
        taintState: decision.taintState,
      });

      // Dynamic Capability Revocation: notify client on CLEAN -> TAINTED transition
      if (priorTaint === 'CLEAN' && decision.taintState === 'TAINTED') {
        try {
          await downstreamServer.sendToolListChanged();
        } catch {}
      }

      if (!decision.allowed) {
        const err = new Error(
          `[AegisVeto ${decision.verdict}] ${decision.reason || decision.ruleMatched}`
        );
        (err as any).code = -32001;
        (err as any).data = {
          verdict: decision.verdict,
          ruleMatched: decision.ruleMatched,
          quarantineId: decision.quarantineId,
          latencyMs: decision.latencyMs,
          taintState: decision.taintState,
        };
        throw err;
      }

      return await upstreamClient.callTool({
        name,
        arguments: args,
      });
    });

    return downstreamServer;
  });
}

main().catch((err) => {
  console.error('[AegisVeto MCP Proxy] Fatal execution error:', err);
  process.exit(1);
});
