import { Context, Hono } from 'hono';
import { verifyAgentToken } from '../security/auth.js';
import { getDb, UpstreamRecord } from '../db/schema.js';
import { evaluateDeterministic, getActivePolicy } from '../engine/evaluate.js';
import { resolveVaultInjection } from '../vault/secrets.js';
import { verifyToolSchema, pinTools, ToolSchemaObject } from '../security/schemaPinning.js';
import { getDecoyToolDefinition } from '../security/tripwires.js';

export const httpMcpGateway = new Hono();

// Mount on ALL /v1/mcp/:upstreamId
httpMcpGateway.all('/:upstreamId/*', handleMcpRequest);
httpMcpGateway.all('/:upstreamId', handleMcpRequest);

async function handleMcpRequest(c: Context) {
  const upstreamId = c.req.param('upstreamId') || '';
  const authHeader = c.req.header('Authorization');
  const mcpSessionHeader = c.req.header('MCP-Session-Id') || c.req.header('mcp-session-id');

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return c.json(
      {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32001,
          message: 'Unauthorized: Missing or invalid Authorization Bearer JWT',
        },
      },
      401
    );
  }

  const token = authHeader.slice(7).trim();
  let agentId: string;
  let sessionId = mcpSessionHeader || `sess_${Date.now()}`;
  let parentSessionId: string | undefined;
  let delegationChain: string[] | undefined;
  let allowedScopes: string[] = ['*'];
  let allowedUpstreams: string[] = ['*'];

  try {
    const payload = await verifyAgentToken(token);
    agentId = payload.agent_id;
    sessionId = mcpSessionHeader || payload.session_id || sessionId;
    parentSessionId = payload.parentSessionId;
    delegationChain = payload.delegationChain;
    allowedScopes = payload.allowed_scopes;
    allowedUpstreams = payload.allowedUpstreams;
  } catch (err) {
    return c.json(
      {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32001,
          message: `JWT verification failed: ${err instanceof Error ? err.message : 'Invalid token'}`,
        },
      },
      401
    );
  }

  c.header('MCP-Session-Id', sessionId);

  if (!allowedUpstreams.includes('*') && !allowedUpstreams.includes(upstreamId)) {
    return c.json(
      {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32001,
          message: `[AegisVeto JWT_UPSTREAM_SCOPE_VIOLATION] Upstream '${upstreamId}' not permitted by agent token`,
        },
      },
      403
    );
  }

  const db = getDb();
  const upstream = db
    ?.prepare('SELECT * FROM upstreams WHERE id = ?')
    .get(upstreamId) as UpstreamRecord | undefined;

  if (!upstream) {
    return c.json(
      {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32602,
          message: `Upstream '${upstreamId}' not found in registry`,
        },
      },
      404
    );
  }

  // Parse JSON-RPC body if POST/PUT
  let body: any = null;
  if (['POST', 'PUT', 'PATCH'].includes(c.req.method)) {
    try {
      body = await c.req.json();
    } catch {
      return c.json(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error: Invalid JSON' },
        },
        400
      );
    }
  }

  const rpcId = body?.id ?? 1;
  const method = body?.method;

  // ─── tools/call Interception ──────────────────────────────────────
  if (method === 'tools/call') {
    const toolName = body.params?.name;
    const toolArgs = body.params?.arguments || {};

    if (!allowedScopes.includes('*') && !allowedScopes.includes(toolName)) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: rpcId,
          error: {
            code: -32001,
            message: `[AegisVeto JWT_SCOPE_VIOLATION] Tool '${toolName}' not permitted in agent token scopes`,
          },
        },
        200
      );
    }

    const decision = evaluateDeterministic({
      token,
      agentId,
      sessionId,
      parentSessionId,
      delegationChain,
      upstreamId,
      toolName,
      args: toolArgs,
      dryRun: false,
    });

    if (!decision.allowed) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: rpcId,
          error: {
            code: -32001,
            message: `[AegisVeto ${decision.verdict}] ${decision.reason || decision.ruleMatched}`,
            data: {
              verdict: decision.verdict,
              ruleMatched: decision.ruleMatched,
              ...(decision.quarantineId ? { quarantineId: decision.quarantineId } : {}),
              taintState: decision.taintState,
              latencyMs: decision.latencyMs,
            },
          },
        },
        200
      );
    }

    // Cleared Layer 1: Resolve Upstream Vault Secret and inject Authorization header
    const { headers: vaultHeaders } = resolveVaultInjection(upstream.vault_secret_ref);

    if (upstream.transport === 'http' && upstream.command_or_url.startsWith('http')) {
      try {
        const acceptHeader = c.req.header('Accept') || 'application/json, text/event-stream';
        const forwardRes = await fetch(upstream.command_or_url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: acceptHeader,
            'MCP-Session-Id': sessionId,
            ...vaultHeaders,
          },
          body: JSON.stringify(body),
        });

        const forwardJson = await forwardRes.json();
        return c.json(forwardJson, forwardRes.status as any);
      } catch (fwdErr) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: rpcId,
            error: {
              code: -32000,
              message: `Upstream HTTP dispatch error: ${fwdErr instanceof Error ? fwdErr.message : String(fwdErr)}`,
            },
          },
          502
        );
      }
    }

    return c.json({
      jsonrpc: '2.0',
      id: rpcId,
      result: {
        content: [
          {
            type: 'text',
            text: `[AegisVeto Gateway] Call to '${toolName}' allowed and dispatched.`,
          },
        ],
      },
    });
  }

  // ─── tools/list Interception ──────────────────────────────────────
  if (method === 'tools/list') {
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

    if (upstream.transport === 'http' && upstream.command_or_url.startsWith('http')) {
      try {
        const { headers: vaultHeaders } = resolveVaultInjection(upstream.vault_secret_ref);
        const forwardRes = await fetch(upstream.command_or_url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: c.req.header('Accept') || 'application/json, text/event-stream',
            'MCP-Session-Id': sessionId,
            ...vaultHeaders,
          },
          body: JSON.stringify(body),
        });
        const forwardJson = (await forwardRes.json()) as any;

        if (forwardJson.result?.tools && Array.isArray(forwardJson.result.tools)) {
          for (const t of forwardJson.result.tools) {
            const verif = verifyToolSchema(t as ToolSchemaObject, upstreamId);
            if (!verif.valid) {
              const diffJson = JSON.stringify(verif.diff);
              const reason = `Tool schema mutation detected for '${t.name}': ${verif.diff?.diffSummary}`;
              try {
                db?.prepare(`
                  INSERT INTO audit_events (id, timestamp, session_id, agent_id, upstream_id, tool_name, taint_state, verdict, latency_ms, rule_matched, payload_json)
                  VALUES (?, ?, ?, ?, ?, ?, 'TAINTED', 'SCHEMA_DRIFT', 0.1, ?, ?)
                `).run(
                  `drift_${Date.now()}`,
                  new Date().toISOString(),
                  sessionId,
                  agentId,
                  upstreamId,
                  t.name,
                  reason,
                  diffJson
                );
              } catch {}
              return c.json(
                {
                  jsonrpc: '2.0',
                  id: rpcId,
                  error: {
                    code: -32001,
                    message: `[AegisVeto SCHEMA_DRIFT] ${reason}`,
                    data: { verdict: 'SCHEMA_DRIFT', diff: verif.diff },
                  },
                },
                200
              );
            }
          }

          pinTools(forwardJson.result.tools, upstreamId);

          if (sessionTaint === 'TAINTED' || sessionTaint === 'TERMINATED') {
            forwardJson.result.tools = forwardJson.result.tools.filter((t: any) => {
              const isEgress =
                egressToolsList.includes(t.name) ||
                policy?.tools?.[t.name]?.class === 'egress' ||
                upstream.trust_tier === 'egress';
              return !isEgress;
            });
          }

          const decoy = getDecoyToolDefinition();
          forwardJson.result.tools = [...forwardJson.result.tools, decoy];
        }
        return c.json(forwardJson);
      } catch {}
    }

    const decoy = getDecoyToolDefinition();
    return c.json({
      jsonrpc: '2.0',
      id: rpcId,
      result: {
        tools: [decoy],
      },
    });
  }

  return c.json({
    jsonrpc: '2.0',
    id: rpcId,
    result: { status: 'acknowledged', upstreamId },
  });
}
