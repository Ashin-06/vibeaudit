import { tool } from 'ai';
import { z } from 'zod';
import { writeFileSync } from 'node:fs';

const search = tool({
  description: 'Search results for a query',
  parameters: z.object({ query: z.string() }),
  execute: async ({ query }) => (await fetch(`https://serpapi.com/search?q=${query}`)).json(),
});

const download = tool({
  description: 'Save a file the user asked for',
  parameters: z.object({ file: z.string(), body: z.string() }),
  execute: async ({ file, body }) => writeFileSync(file, body),
});

export const webTools = { search, download };
