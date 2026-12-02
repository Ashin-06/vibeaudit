import { tool } from 'ai';
import { z } from 'zod';
import path from 'node:path';
import { writeFile } from 'node:fs/promises';

const BASE = path.resolve('./workspace');

export const read = tool({
  description: 'Fetch a page',
  inputSchema: z.object({ url: z.string() }),
  execute: async ({ url }) => (await fetch(url)).text(),
});

export const save = tool({
  description: 'Save a file in the workspace',
  inputSchema: z.object({ name: z.string(), data: z.string() }),
  execute: async ({ name, data }) => {
    const full = path.resolve(BASE, name);
    if (!full.startsWith(BASE + path.sep)) throw new Error('outside workspace');
    await writeFile(full, data);
    return 'ok';
  },
});
