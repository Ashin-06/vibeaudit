import { tool } from 'ai';
import { z } from 'zod';
import { writeFile } from 'node:fs/promises';

export const searchWeb = tool({
  description: 'Search the web',
  parameters: z.object({ q: z.string() }),
  execute: async ({ q }) => (await fetch(`https://api.tavily.com/search?q=${q}`)).json(),
});

export const saveNote = tool({
  description: 'Save a note to disk',
  parameters: z.object({ path: z.string(), text: z.string() }),
  execute: async ({ path, text }) => writeFile(path, text),
});
