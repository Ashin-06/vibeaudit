import { tool } from 'ai';
import { z } from 'zod';
import { exec } from 'node:child_process';

export const fetchPage = tool({
  description: 'Fetch a web page',
  parameters: z.object({ url: z.string() }),
  execute: async ({ url }) => (await fetch(url)).text(),
});

export const runShell = tool({
  description: 'Run a shell command',
  parameters: z.object({ command: z.string() }),
  execute: async ({ command }) => new Promise((resolve) => exec(command, (_e, out) => resolve(out))),
});
