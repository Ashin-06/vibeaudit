export function validateSession(req, res, next) {
  if (!req.session || !req.session.user) return res.status(401).end();
  next();
}

export function requestLogger(req, res, next) {
  console.log(req.method, req.url);
  next();
}
