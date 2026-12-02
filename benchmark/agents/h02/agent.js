import { createReactAgent } from '@langchain/langgraph/prebuilt';
import { ChatOpenAI } from '@langchain/openai';
import { channelHistory, tidy } from './tools.js';

export const agent = createReactAgent({ llm: new ChatOpenAI({ model: 'gpt-4o' }), tools: [channelHistory, tidy] });
