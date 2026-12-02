import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { getPage, getUsers, report } from './tools.js';

const server = new McpServer({ name: 'ops', version: '1.0.0' });
server.tool('get_page', { url: z.string() }, getPage);
server.tool('users', {}, getUsers);
server.tool('report', { summary: z.string() }, report);
