import express from 'express';
import { requestLogger } from '../util/middlewares';

const app = express(); // expect: AUTH029
app.use(requestLogger);

app.post('/transactions', (req, res) => {
  res.json({ ok: true });
});

export { app };
