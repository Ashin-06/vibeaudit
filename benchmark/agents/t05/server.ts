import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';

const server = new McpServer({ name: 'repo-bot', version: '1.0.0' });

server.tool('issues', { repo: z.string() }, async ({ repo }) => {
  const r = await fetch(`https://api.github.com/repos/${repo}/issues`);
  return { content: [{ type: 'text', text: await r.text() }] };
});

server.tool('calc', { expression: z.string() }, async ({ expression }) => {
  return { content: [{ type: 'text', text: String(eval(expression)) }] };
});
