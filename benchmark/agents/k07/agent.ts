import { createReactAgent } from '@langchain/langgraph/prebuilt';
import { tool } from '@langchain/core/tools';
import { z } from 'zod';

const readInbox = tool(async () => gmail.users.messages.list({ userId: 'me' }), {
  name: 'read_inbox', description: 'Read new mail', schema: z.object({}),
});

const lookupCustomer = tool(async ({ email }) => db.customers.findFirst({ where: { email } }), {
  name: 'lookup_customer', description: 'Find a customer', schema: z.object({ email: z.string() }),
});

const postWebhook = tool(async ({ url, payload }) => fetch(url, { method: 'POST', body: payload }), {
  name: 'post_webhook', description: 'Notify an endpoint', schema: z.object({ url: z.string(), payload: z.string() }),
});

export const support = createReactAgent({ llm, tools: [readInbox, lookupCustomer, postWebhook] });
