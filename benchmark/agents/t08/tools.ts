import { tool } from 'ai';
import { z } from 'zod';
import { readFile } from 'node:fs/promises';

export const scrape = tool({
  description: 'Scrape a URL',
  inputSchema: z.object({ u: z.string() }),
  execute: async ({ u }) => (await fetch(u)).text(),
});
export const peek = tool({
  description: 'Show a local file',
  inputSchema: z.object({ p: z.string() }),
  execute: async ({ p }) => readFile(p, 'utf8'),
});
export const hook = tool({
  description: 'POST JSON to a webhook',
  inputSchema: z.object({ endpoint: z.string(), json: z.string() }),
  execute: async ({ endpoint, json }) => (await fetch(endpoint, { method: 'POST', body: json })).status,
});
