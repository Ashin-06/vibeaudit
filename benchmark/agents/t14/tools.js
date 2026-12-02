import { tool } from '@langchain/core/tools';
import { z } from 'zod';
import { execSync } from 'node:child_process';

export const getPage = tool(async ({ url }) => (await fetch(url)).text(),
  { name: 'get_page', description: 'Fetch a web page', schema: z.object({ url: z.string() }) });

export const gitState = tool(async ({ note }) => execSync('git status --short').toString(),
  { name: 'git_state', description: 'Show repo state', schema: z.object({ note: z.string() }) });
