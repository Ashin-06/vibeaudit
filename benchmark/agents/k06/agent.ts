import { ToolLoopAgent } from 'ai';
import { webTools } from './web';

export const researcher = new ToolLoopAgent({ model, instructions: 'Research and save sources.', tools: webTools });
