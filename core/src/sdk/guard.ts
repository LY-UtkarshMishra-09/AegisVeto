export class AegisVetoError extends Error {
  public readonly verdict: string;
  public readonly ruleMatched: string;
  public readonly quarantineId?: string;

  constructor(
    verdict: string,
    ruleMatched: string,
    quarantineId?: string,
    reason?: string
  ) {
    super(
      reason ||
        `[AegisVeto ${verdict}] Execution blocked by rule ${ruleMatched}${
          quarantineId ? ` (quarantineId: ${quarantineId})` : ''
        }`
    );
    this.name = 'AegisVetoError';
    this.verdict = verdict;
    this.ruleMatched = ruleMatched;
    this.quarantineId = quarantineId;
  }
}

export interface AegisGuardConfig {
  baseUrl: string;
  agentToken?: string;
  defaultUpstreamId?: string;
  agentId?: string;
}

export interface GuardExecutionResult<T> {
  allowed: boolean;
  verdict: string;
  ruleMatched?: string;
  quarantineId?: string;
  latencyMs?: number;
  result?: T;
  reason?: string;
  shadow?: boolean;
}

/**
 * In-Process TypeScript SDK Guard for host AI agents.
 * Routes tool calls through POST /v1/evaluate before running local executors.
 */
export function createAegisGuard(config: AegisGuardConfig) {
  const baseUrl = (config.baseUrl || 'http://localhost:3000').replace(/\/$/, '');
  const agentToken = config.agentToken;
  const defaultUpstreamId = config.defaultUpstreamId;
  const agentId = config.agentId;

  return {
    async guardToolCall<TArgs extends Record<string, unknown>, TResult>(
      sessionId: string,
      toolName: string,
      args: TArgs,
      executor: (args: TArgs) => Promise<TResult>
    ): Promise<GuardExecutionResult<TResult>> {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      };
      if (agentToken) {
        headers['Authorization'] = `Bearer ${agentToken}`;
      }

      let evalData: {
        allowed: boolean;
        verdict: string;
        shadow?: boolean;
        ruleMatched?: string;
        quarantineId?: string;
        latencyMs?: number;
        reason?: string;
      };

      try {
        const response = await fetch(`${baseUrl}/v1/evaluate`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            ...(agentToken ? { token: agentToken } : {}),
            ...(agentId ? { agentId } : {}),
            ...(defaultUpstreamId ? { upstreamId: defaultUpstreamId } : {}),
            sessionId,
            toolName,
            args,
          }),
        });

        if (!response.ok) {
          const errBody = (await response.json().catch(() => ({}))) as any;
          throw new AegisVetoError(
            errBody.verdict || 'DENY',
            errBody.ruleMatched || 'EVALUATION_REJECTED',
            errBody.quarantineId,
            errBody.reason || `Gateway returned HTTP ${response.status}`
          );
        }

        evalData = (await response.json()) as any;
      } catch (err) {
        if (err instanceof AegisVetoError) {
          throw err;
        }
        throw new AegisVetoError(
          'DENY',
          'GATEWAY_UNREACHABLE_FAIL_CLOSED',
          undefined,
          `AegisVeto gateway unreachable: ${err instanceof Error ? err.message : String(err)}`
        );
      }

      if (!evalData.allowed) {
        throw new AegisVetoError(
          evalData.verdict,
          evalData.ruleMatched || 'POLICY_DENY',
          evalData.quarantineId,
          evalData.reason
        );
      }

      const result = await executor(args);
      return {
        allowed: true,
        verdict: evalData.verdict,
        ruleMatched: evalData.ruleMatched,
        quarantineId: evalData.quarantineId,
        latencyMs: evalData.latencyMs,
        shadow: evalData.shadow,
        result,
      };
    },
  };
}
