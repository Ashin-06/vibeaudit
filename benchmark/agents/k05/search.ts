import { streamText } from 'ai';
import { searchWeb } from './tools';

export const answer = (prompt: string) => streamText({ model, prompt, tools: { searchWeb } });
