import { tool } from 'ai';
import { z } from 'zod';
import Database from 'better-sqlite3';

const db = new Database('metrics.db');

export const readPage = tool({
  description: 'Read a web page',
  inputSchema: z.object({ url: z.string() }),
  execute: async ({ url }) => (await fetch(url)).text(),
});

export const dailyTotals = tool({
  description: 'Totals per day',
  inputSchema: z.object({ day: z.string() }),
  execute: async ({ day }) => db.prepare('SELECT SUM(v) AS total FROM metrics WHERE day = ?').get(day),
});
