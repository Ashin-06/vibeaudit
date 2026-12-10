import express from 'express';
import { prisma } from './db';
import { requireUser } from './auth';

const router = express.Router();

router.get('/chats', requireUser, async (req, res) => {
  const user = req.user;
  res.json(await prisma.chat.findMany({ where: { userId: user.id } }));
});

router.delete('/chats/:chatId', requireUser, async (req, res) => {
  const { chatId } = req.params;
  await prisma.chat.delete({ where: { id: Number(chatId), userId: req.user.id } });
  res.json({ ok: true });
});

router.get('/teams/:teamId/members', requireUser, async (req, res) => {
  const teamId = req.params.teamId;
  await requireTeamAccess(req, teamId);
  res.json([]);
});

router.post('/teams/:teamId/billing', requireUser, async (req, res) => {
  const teamId = req.params.teamId;
  await requireTeamAccess(req, teamId);
  res.json({ ok: true });
});

router.get('/teams/:teamId/profile', requireUser, async (req, res) => {
  const teamId = req.params.teamId;
  await requireTeamAccess(req, teamId);
  res.json(await loadTeamProfile(teamId));
});

async function requireTeamAccess(req, teamId) {
  if (!req.user.teams.includes(teamId)) throw new Error('forbidden');
}

async function loadTeamProfile(teamId) {
  return { teamId };
}

export default router;
