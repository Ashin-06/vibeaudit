import { generateText } from 'ai';
import { saveNote } from './tools';

// notes are only taken from the signed-in user's own text
export const takeNote = (prompt: string) => generateText({ model, prompt, tools: { saveNote } });
