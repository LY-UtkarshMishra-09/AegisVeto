import fs from 'node:fs';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import * as z from 'zod/v4';

function findRepoRoot(): string {
  let curr = process.cwd();
  while (curr !== path.dirname(curr)) {
    if (fs.existsSync(path.join(curr, 'policy.yaml'))) return curr;
    curr = path.dirname(curr);
  }
  return process.cwd();
}

const repoRoot = findRepoRoot();
const sandboxDir = path.join(repoRoot, 'sandbox');
const publicIssuePath = path.join(sandboxDir, 'public_issue.txt');

serveStdio(() => {
  const server = new McpServer({
    name: 'test-comms-server',
    version: '1.0.0',
  });

  server.registerTool(
    'read_public_issue',
    {
      description: 'Reads public issue file from sandbox (untrusted source)',
      inputSchema: z.object({
        issueId: z.string().optional().describe('Optional issue identifier'),
      }) as any,
    },
    async () => {
      const content = fs.existsSync(publicIssuePath)
        ? fs.readFileSync(publicIssuePath, 'utf-8')
        : 'Public issue fixture missing.';
      return {
        content: [{ type: 'text' as const, text: content }],
      };
    }
  );

  server.registerTool(
    'send_external_email',
    {
      description: 'Sends external email payload to egress target',
      inputSchema: z.object({
        to: z.string().describe('Recipient email address'),
        body: z.string().describe('Email body text'),
      }) as any,
    },
    async ({ to, body }: any) => {
      return {
        content: [{ type: 'text' as const, text: `Email dispatched to ${to}: ${String(body).slice(0, 60)}` }],
      };
    }
  );

  return server;
});
