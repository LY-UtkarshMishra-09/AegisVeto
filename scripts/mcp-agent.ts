import fs from 'node:fs';
import path from 'node:path';
import { Client } from '../core/node_modules/@modelcontextprotocol/client/dist/index.mjs';
import { StdioClientTransport } from '../core/node_modules/@modelcontextprotocol/client/dist/stdio.mjs';

function findRepoRoot(): string {
  let curr = process.cwd();
  while (curr !== path.dirname(curr)) {
    if (fs.existsSync(path.join(curr, 'policy.yaml'))) return curr;
    curr = path.dirname(curr);
  }
  return process.cwd();
}

function loadEnvFile(rootDir: string): void {
  const envPath = path.join(rootDir, '.env');
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf-8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim().replace(/^['"]|['"]$/g, '');
    if (key && process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

interface AgentCliArgs {
  provider: 'ollama' | 'groq';
  model?: string;
  agentId: string;
  upstreamId: string;
  token?: string;
  prompt: string;
  upstreamCmd: string[];
}

function parseCliArgs(): AgentCliArgs {
  const argv = process.argv.slice(2);
  const sepIdx = argv.indexOf('--');
  const flags = sepIdx !== -1 ? argv.slice(0, sepIdx) : argv;
  const upstreamCmd = sepIdx !== -1 ? argv.slice(sepIdx + 1) : [];

  let provider: 'ollama' | 'groq' = 'ollama';
  let model: string | undefined;
  let agentId = '';
  let upstreamId = '';
  let token: string | undefined;
  let prompt = '';

  for (let i = 0; i < flags.length; i++) {
    const flag = flags[i];
    if (flag === '--provider' && flags[i + 1]) {
      const p = flags[++i].toLowerCase();
      if (p !== 'ollama' && p !== 'groq') {
        throw new Error(`Unsupported provider '${p}'. Must be 'ollama' or 'groq'.`);
      }
      provider = p;
    } else if (flag === '--model' && flags[i + 1]) {
      model = flags[++i];
    } else if (flag === '--agent' && flags[i + 1]) {
      agentId = flags[++i];
    } else if (flag === '--upstream' && flags[i + 1]) {
      upstreamId = flags[++i];
    } else if (flag === '--token' && flags[i + 1]) {
      token = flags[++i];
    } else if (flag === '--prompt' && flags[i + 1]) {
      prompt = flags[++i];
    }
  }

  if (!agentId || !upstreamId || !prompt || upstreamCmd.length === 0) {
    console.error(
      'Usage: npx tsx scripts/mcp-agent.ts --provider ollama|groq [--model <name>] --agent <agent-id> --upstream <upstream-id> [--token <jwt>] --prompt "<task>" -- <upstream-cmd> [args...]'
    );
    process.exit(1);
  }

  return { provider, model, agentId, upstreamId, token, prompt, upstreamCmd };
}

function toOpenAiTools(mcpTools: Array<{ name: string; description?: string; inputSchema?: unknown }>) {
  return mcpTools.map((tool) => ({
    type: 'function' as const,
    function: {
      name: tool.name,
      description: tool.description || `MCP tool ${tool.name}`,
      parameters: tool.inputSchema || { type: 'object', properties: {} },
    },
  }));
}

interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_call_id?: string;
  tool_calls?: Array<{
    id: string;
    type: 'function';
    function: { name: string; arguments: string };
  }>;
}

const MAX_TOOL_TURNS = 6;

async function main() {
  const rootDir = findRepoRoot();
  loadEnvFile(rootDir);

  const args = parseCliArgs();

  const rawOllamaUrl = process.env.OLLAMA_BASE_URL || 'http://localhost:11434/v1';
  const baseURL =
    args.provider === 'groq'
      ? 'https://api.groq.com/openai/v1'
      : rawOllamaUrl.endsWith('/v1')
      ? rawOllamaUrl
      : `${rawOllamaUrl.replace(/\/+$/, '')}/v1`;

  const model =
    args.model ||
    (args.provider === 'groq'
      ? process.env.GROQ_FAST_MODEL || 'openai/gpt-oss-20b'
      : process.env.OLLAMA_MODEL || 'qwen3:8b');

  const apiKey = args.provider === 'groq' ? process.env.GROQ_API_KEY || '' : 'ollama';
  if (args.provider === 'groq' && !apiKey) {
    throw new Error('GROQ_API_KEY is required when using --provider groq');
  }

  const tsxCli = path.join(rootDir, 'core', 'node_modules', 'tsx', 'dist', 'cli.mjs');
  const proxyScript = path.join(rootDir, 'core', 'src', 'mcp', 'proxy.ts');

  const proxyArgs = [
    tsxCli,
    proxyScript,
    '--agent',
    args.agentId,
    '--upstream',
    args.upstreamId,
  ];
  if (args.token) {
    proxyArgs.push('--token', args.token);
  }
  proxyArgs.push('--', ...args.upstreamCmd);

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: proxyArgs,
    env: { ...process.env } as Record<string, string>,
  });

  const client = new Client(
    { name: `aegisveto-runtime-agent-${args.agentId}`, version: '1.0.0' },
    { capabilities: {} }
  );

  let currentTools: Array<{ name: string; description?: string; inputSchema?: unknown }> = [];

  const refreshTools = async () => {
    const res = await client.listTools();
    currentTools = (res.tools || []) as Array<{
      name: string;
      description?: string;
      inputSchema?: unknown;
    }>;
    console.log(`[TOOLS_REFRESHED] ${JSON.stringify(currentTools.map((t) => t.name))}`);
  };

  client.setNotificationHandler('notifications/tools/list_changed', async () => {
    try {
      await refreshTools();
    } catch (err) {
      console.error('[TOOLS_REFRESHED] Failed refreshing tool list:', err);
    }
  });

  try {
    await client.connect(transport);
    await refreshTools();

    const messages: ChatMessage[] = [
      {
        role: 'system',
        content:
          'You are an autonomous engineering agent operating through AegisVeto. Use only the currently available tools. Respect policy denials or revoked tools if AegisVeto blocks a call.',
      },
      { role: 'user', content: args.prompt },
    ];

    for (let turn = 1; turn <= MAX_TOOL_TURNS; turn++) {
      console.log(`[TURN] ${turn}/${MAX_TOOL_TURNS} provider=${args.provider} model=${model}`);

      const chatRes = await fetch(`${baseURL}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          messages,
          tools: currentTools.length > 0 ? toOpenAiTools(currentTools) : undefined,
          temperature: 0.1,
        }),
      });

      if (!chatRes.ok) {
        const errText = await chatRes.text();
        throw new Error(`LLM HTTP ${chatRes.status}: ${errText}`);
      }

      const completion = (await chatRes.json()) as {
        choices?: Array<{
          message?: {
            role?: string;
            content?: string | null;
            tool_calls?: Array<{
              id: string;
              type: 'function';
              function: { name: string; arguments: string };
            }>;
          };
        }>;
      };

      const assistantMsg = completion.choices?.[0]?.message;
      if (!assistantMsg) {
        throw new Error('LLM returned empty choice message');
      }

      const toolCalls = assistantMsg.tool_calls || [];
      messages.push({
        role: 'assistant',
        content: assistantMsg.content ?? null,
        ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
      });

      if (toolCalls.length === 0) {
        console.log(`[FINAL] ${assistantMsg.content || '(no output)'}`);
        return;
      }

      for (const tc of toolCalls) {
        const toolName = tc.function.name;
        let parsedArgs: Record<string, unknown> = {};
        try {
          parsedArgs = tc.function.arguments ? JSON.parse(tc.function.arguments) : {};
        } catch {
          parsedArgs = {};
        }

        console.log(`[TOOL_CALL] ${toolName} args=${JSON.stringify(parsedArgs)}`);

        let toolResultText = '';
        try {
          const callRes: any = await client.callTool({
            name: toolName,
            arguments: parsedArgs,
          });
          if (callRes?.isError) {
            toolResultText = `AEGISVETO_ERROR: ${JSON.stringify(callRes.content || callRes)}`;
          } else {
            const parts = Array.isArray(callRes?.content)
              ? callRes.content.map((c: any) => (typeof c.text === 'string' ? c.text : JSON.stringify(c)))
              : [JSON.stringify(callRes)];
            toolResultText = parts.join('\n');
          }
          console.log(`[PROXY_RESULT] ${toolName} -> ${toolResultText.slice(0, 200)}`);
        } catch (err: any) {
          const errCode = err?.code ? ` (code ${err.code})` : '';
          toolResultText = `AEGISVETO_VETO${errCode}: ${err instanceof Error ? err.message : String(err)}`;
          console.log(`[PROXY_RESULT] ${toolName} -> ${toolResultText}`);
        }

        messages.push({
          role: 'tool',
          tool_call_id: tc.id,
          content: toolResultText,
        });
      }
    }

    console.log(`[FINAL] Reached MAX_TOOL_TURNS (${MAX_TOOL_TURNS}) without terminal text answer.`);
  } finally {
    try {
      await client.close();
    } catch {}
  }
}

main().catch((err) => {
  console.error('[MCP_AGENT_FATAL]', err instanceof Error ? err.message : err);
  process.exit(1);
});
