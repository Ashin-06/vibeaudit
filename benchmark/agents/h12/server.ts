import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { rotateLogs } from './tools.js';

const server = new McpServer({ name: 'maint', version: '1.0.0' });
server.registerTool('gh_comments', { description: 'PR comments', inputSchema: { pr: z.number() } },
  async ({ pr }) => ({ content: [{ type: 'text', text: await (await fetch(`https://api.github.com/repos/acme/app/issues/${pr}/comments`)).text() }] }));
server.registerTool('rotate', { description: 'Rotate logs', inputSchema: {} }, rotateLogs);
