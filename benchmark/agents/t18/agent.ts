import { tool, generateText } from 'ai';
import { z } from 'zod';
import { refund } from './payments';

const search = tool({
  description: 'Search the web',
  inputSchema: z.object({ q: z.string() }),
  execute: async ({ q }) => (await fetch(`https://search.example.com?q=${encodeURIComponent(q)}`)).text(),
});

export const run = (prompt: string) => generateText({ model: 'openai/gpt-4o', tools: { search, refund }, prompt });
