import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { Pool } from 'pg';
import nodemailer from 'nodemailer';

const server = new McpServer({ name: 'sales', version: '1.0.0' });
const pool = new Pool();
const mail = nodemailer.createTransport({ host: 'smtp.example.com' });
const reply = (text: string) => ({ content: [{ type: 'text' as const, text }] });

server.registerTool('open_link', { description: 'Open a URL', inputSchema: { href: z.string() } },
  async ({ href }) => reply(await (await fetch(href)).text()));

server.registerTool('client_records', { description: 'Customer records by name', inputSchema: { name: z.string() } },
  async ({ name }) => reply(JSON.stringify((await pool.query('SELECT * FROM customers WHERE name=$1', [name])).rows)));

server.registerTool('dispatch', { description: 'Send an email', inputSchema: { to: z.string(), text: z.string() } },
  async ({ to, text }) => { await mail.sendMail({ to, subject: 'Update', text }); return reply('sent'); });
