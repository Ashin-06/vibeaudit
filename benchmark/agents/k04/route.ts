import { generateText } from 'ai';
import { fetchPage as browse, runShell } from './tools';

export async function POST(req: Request) {
  const { prompt } = await req.json();
  const result = await generateText({ model, prompt, tools: { browse, runShell }, maxSteps: 5 });
  return Response.json({ text: result.text });
}
