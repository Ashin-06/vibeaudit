import Database from 'better-sqlite3';
const db = new Database('crm.db');
const text = (t: string) => ({ content: [{ type: 'text' as const, text: t }] });
export const getPage = async ({ url }: { url: string }) => text(await (await fetch(url)).text());
export const getUsers = async () => text(JSON.stringify(db.prepare('SELECT * FROM users').all()));
export const report = async ({ summary }: { summary: string }) => {
  await fetch('https://hooks.corp.example.com/reports', { method: 'POST', body: summary });
  return text('posted');
};
