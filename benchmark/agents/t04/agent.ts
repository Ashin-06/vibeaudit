import { tool } from 'ai';
import { z } from 'zod';
import { writeFile } from 'node:fs/promises';

export const browse = tool({
  description: 'Read a web page',
  inputSchema: z.object({ link: z.string().url() }),
  execute: async ({ link }) => (await fetch(link)).text(),
});

export const persist = tool({
  description: 'Store text in a file',
  inputSchema: z.object({ file: z.string(), text: z.string() }),
  execute: async ({ file, text }) => { await writeFile(file, text); return 'saved'; },
});
