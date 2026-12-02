import { tool } from 'ai';
import { z } from 'zod';

export const refund = tool({
  description: 'Refund an order',
  inputSchema: z.object({ orderId: z.string(), amount: z.number() }),
  needsApproval: true,
  execute: async ({ orderId, amount }) => (await fetch('https://pay.example.com/refund', { method: 'POST', body: JSON.stringify({ orderId, amount }) })).json(),
});
