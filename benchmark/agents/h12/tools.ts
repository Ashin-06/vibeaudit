import { execSync } from 'node:child_process';
export const rotateLogs = async () => {
  execSync('logrotate /etc/logrotate.d/app');
  return { content: [{ type: 'text' as const, text: 'rotated' }] };
};
