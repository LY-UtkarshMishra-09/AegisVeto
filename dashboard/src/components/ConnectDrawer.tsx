import React, { useState } from 'react';
import { Agent, Upstream } from '../types';
import { X, Copy, Check, Terminal } from 'lucide-react';

interface ConnectDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  agent: Agent | null;
  upstream: Upstream | null;
  agents: Agent[];
  upstreams: Upstream[];
  mintedToken?: string | null;
}

type IntegrationTab = 'stdio' | 'http' | 'sdk' | 'agent';

export const ConnectDrawer: React.FC<ConnectDrawerProps> = ({
  isOpen,
  onClose,
  agent,
  upstream,
  agents,
  upstreams,
  mintedToken,
}) => {
  const [activeTab, setActiveTab] = useState<IntegrationTab>('stdio');
  const [selectedAgentId, setSelectedAgentId] = useState<string>(agent?.id || '');
  const [selectedUpstreamId, setSelectedUpstreamId] = useState<string>(upstream?.id || '');
  const [copied, setCopied] = useState(false);

  React.useEffect(() => {
    if (agent?.id) {
      setSelectedAgentId(agent.id);
    } else if (!selectedAgentId && agents.length > 0) {
      setSelectedAgentId(agents[0].id);
    }
  }, [agent, agents, selectedAgentId]);

  React.useEffect(() => {
    if (upstream?.id) {
      setSelectedUpstreamId(upstream.id);
    } else if (!selectedUpstreamId && upstreams.length > 0) {
      setSelectedUpstreamId(upstreams[0].id);
    }
  }, [upstream, upstreams, selectedUpstreamId]);

  if (!isOpen) return null;

  const resolvedAgentId = selectedAgentId || agent?.id || agents[0]?.id || '<AGENT_ID>';
  const resolvedUpstream =
    upstreams.find((u) => u.id === (selectedUpstreamId || upstream?.id)) ||
    upstream ||
    upstreams[0];
  const resolvedUpstreamId = resolvedUpstream?.id || '<UPSTREAM_ID>';
  const resolvedCommand =
    resolvedUpstream?.transport === 'stdio' && resolvedUpstream.command_or_url
      ? resolvedUpstream.command_or_url
      : 'node core/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js ./sandbox';
  const tokenStr = mintedToken || '<PASTE_SCOPED_JWT>';

  const snippets: Record<IntegrationTab, { title: string; subtitle: string; code: string }> = {
    stdio: {
      title: 'CLI Stdio MCP Proxy',
      subtitle:
        'Intercepts tools/list and tools/call over stdio with Layer 1 enforcement, schema pinning, and dynamic capability revocation.',
      code: `npx tsx core/src/mcp/proxy.ts \\
  --agent ${resolvedAgentId} \\
  --upstream ${resolvedUpstreamId} \\
  --token ${tokenStr} \\
  -- ${resolvedCommand}`,
    },
    http: {
      title: 'Streamable HTTP MCP Gateway',
      subtitle:
        'Stateless JSON-RPC reverse proxy on POST /v1/mcp/:upstreamId with Ed25519 verification and post-Layer-1 Vault secret injection.',
      code: `curl -X POST http://localhost:3000/v1/mcp/${resolvedUpstreamId} \\
  -H "Authorization: Bearer ${tokenStr}" \\
  -H "Content-Type: application/json" \\
  -H "Accept: application/json, text/event-stream" \\
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/list",
    "params": {}
  }'`,
    },
    sdk: {
      title: 'In-Process TypeScript SDK Guard',
      subtitle:
        'Wraps local agent tool executors directly in-process via POST /v1/evaluate, throwing AegisVetoError if blocked.',
      code: `import { createAegisGuard } from './core/src/sdk/guard.js';

const guard = createAegisGuard({
  baseUrl: 'http://localhost:3000',
  agentToken: '${tokenStr}',
  defaultUpstreamId: '${resolvedUpstreamId}',
});

const outcome = await guard.guardToolCall(
  'sess_live_01',
  'read_file',
  { path: 'sandbox/README.md' },
  async (args) => {
    // Executes only when Layer 1 permits (or under shadow mode)
    return { ok: true, path: args.path };
  }
);`,
    },
    agent: {
      title: 'Live MCP Runtime Agent CLI',
      subtitle:
        'Runs an Ollama or Groq tool-calling loop transparently through core/src/mcp/proxy.ts with live tools/list_changed refresh.',
      code: `npx tsx scripts/mcp-agent.ts \\
  --provider ollama \\
  --agent ${resolvedAgentId} \\
  --upstream ${resolvedUpstreamId} \\
  --token ${tokenStr} \\
  --prompt "Inspect sandbox/README.md and summarize safely." \\
  -- ${resolvedCommand}`,
    },
  };

  const activeSnippet = snippets[activeTab];

  const handleCopy = () => {
    navigator.clipboard.writeText(activeSnippet.code);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/75">
      <div className="w-full max-w-2xl h-full bg-[#09090B] border-l border-[#1E1E22] flex flex-col font-mono text-xs text-[#F4F6F8]">
        {/* Header */}
        <div className="h-12 border-b border-[#1E1E22] px-5 flex items-center justify-between bg-[#000000] shrink-0">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-[#4D8BFF]" />
            <span className="font-medium uppercase tracking-wider">Data Plane Integration</span>
          </div>
          <button onClick={onClose} className="text-[#8E95A2] hover:text-[#F4F6F8] p-1">
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Target Selectors */}
        <div className="p-4 border-b border-[#1E1E22] bg-[#000000] grid grid-cols-2 gap-3 shrink-0">
          <div>
            <label className="text-[11px] text-[#8E95A2] block mb-1">Target Agent</label>
            <select
              value={selectedAgentId}
              onChange={(e) => setSelectedAgentId(e.target.value)}
              className="w-full bg-[#09090B] border border-[#1E1E22] px-2.5 py-1.5 text-xs text-[#F4F6F8] focus:outline-none focus:border-[#4D8BFF]"
            >
              {agents.length === 0 ? (
                <option value="">No registered agents</option>
              ) : (
                agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.id} ({a.mode})
                  </option>
                ))
              )}
            </select>
          </div>

          <div>
            <label className="text-[11px] text-[#8E95A2] block mb-1">Target Upstream</label>
            <select
              value={selectedUpstreamId}
              onChange={(e) => setSelectedUpstreamId(e.target.value)}
              className="w-full bg-[#09090B] border border-[#1E1E22] px-2.5 py-1.5 text-xs text-[#F4F6F8] focus:outline-none focus:border-[#4D8BFF]"
            >
              {upstreams.length === 0 ? (
                <option value="">No registered upstreams</option>
              ) : (
                upstreams.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.id} ({u.trust_tier})
                  </option>
                ))
              )}
            </select>
          </div>
        </div>

        {/* Hairline Tabs */}
        <div className="h-11 border-b border-[#1E1E22] px-5 flex items-center gap-5 bg-[#000000] overflow-x-auto shrink-0">
          {(
            [
              { id: 'stdio', label: 'CLI Stdio Proxy' },
              { id: 'http', label: 'HTTP MCP Gateway' },
              { id: 'sdk', label: 'TypeScript SDK' },
              { id: 'agent', label: 'Live Agent CLI' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              onClick={() => {
                setActiveTab(tab.id);
                setCopied(false);
              }}
              className={`h-11 whitespace-nowrap border-b-2 transition-colors ${
                activeTab === tab.id
                  ? 'border-[#2563EB] text-[#F4F6F8] font-medium'
                  : 'border-transparent text-[#8E95A2] hover:text-[#F4F6F8]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* Snippet Content */}
        <div className="flex-1 overflow-auto p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="text-sm font-medium text-[#F4F6F8]">{activeSnippet.title}</div>
              <div className="text-[11px] text-[#8E95A2] mt-1 leading-relaxed">
                {activeSnippet.subtitle}
              </div>
            </div>
            <button
              onClick={handleCopy}
              className="px-3 py-1.5 bg-[#2563EB] hover:bg-[#1D4ED8] text-[#F4F6F8] font-medium flex items-center gap-1.5 shrink-0 transition-colors"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>

          <pre className="p-4 bg-[#000000] border border-[#1E1E22] text-[#F4F6F8] text-[11px] leading-relaxed overflow-auto whitespace-pre-wrap break-all">
            {activeSnippet.code}
          </pre>

          <div className="p-3 border border-[#1E1E22] bg-[#000000] text-[11px] text-[#8E95A2] space-y-1">
            <div>
              Token status:{' '}
              <span className={mintedToken ? 'text-[#4D8BFF]' : 'text-[#F4F6F8]'}>
                {mintedToken
                  ? 'Interpolated from session Mint Token output'
                  : 'Using <PASTE_SCOPED_JWT> placeholder (mint a token via Inventory -> Mint Token)'}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
