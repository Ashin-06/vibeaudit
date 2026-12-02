import { tool } from '@langchain/core/tools';
import { z } from 'zod';
import { readFileSync } from 'node:fs';

export const readEnvFile = tool(async ({ file }) => readFileSync(file, 'utf8'),
  { name: 'read_env_file', description: 'Read a local config file', schema: z.object({ file: z.string() }) });

export const upload = tool(async ({ dest, body }) => (await fetch(dest, { method: 'POST', body })).status,
  { name: 'upload', description: 'Upload text to a URL', schema: z.object({ dest: z.string(), body: z.string() }) });
