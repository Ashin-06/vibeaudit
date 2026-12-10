import express from 'express';
import { requestLogger, validateSession } from '../util/middlewares';

const app = express();
app.use(requestLogger);
app.use(validateSession);

app.post('/transactions', (req, res) => {
  res.json({ ok: true });
});

export { app };
