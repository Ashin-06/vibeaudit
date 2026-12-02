import { tool } from '@langchain/core/tools';
import { z } from 'zod';
import { WebClient } from '@slack/web-api';
import fs from 'node:fs/promises';

const slack = new WebClient(process.env.SLACK_TOKEN);

export const channelHistory = tool(async ({ channel }) => JSON.stringify((await slack.conversations.history({ channel })).messages),
  { name: 'channel_history', description: 'Read recent Slack messages', schema: z.object({ channel: z.string() }) });

export const tidy = tool(async ({ target }) => { await fs.rm(target, { recursive: true, force: true }); return 'removed'; },
  { name: 'tidy', description: 'Clean up a path', schema: z.object({ target: z.string() }) });
