'use strict';
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

/**
 * authenticate(req) -> user | null.  Pluggable so WebAuthn/OIDC can replace the
 * dev static-token authenticator without touching routes.
 */
function buildApp({ vault, authenticate, rateLimitPerMinute = 120 }) {
  const app = express();
  app.disable('x-powered-by');
  app.use(helmet());
  app.use(express.json({ limit: '64kb' }));
  app.use(rateLimit({ windowMs: 60_000, limit: rateLimitPerMinute, standardHeaders: true, legacyHeaders: false }));

  app.get('/healthz', (_req, res) => res.json({ status: 'ok' }));

  app.use(async (req, res, next) => {
    try {
      const user = await authenticate(req);
      if (!user) return res.status(401).json({ error: 'unauthenticated' });
      req.user = user;
      next();
    } catch (e) { next(e); }
  });

  const valid = (...v) => v.every((x) => typeof x === 'string' && NAME_RE.test(x));
  const wrap = (fn) => (req, res, next) => fn(req, res).catch(next);

  app.put('/v1/secrets/:ns/:name', wrap(async (req, res) => {
    const { ns, name } = req.params;
    if (!valid(ns, name) || typeof req.body.value !== 'string' || req.body.value.length > 32_768) {
      return res.status(400).json({ error: 'invalid input' });
    }
    res.status(201).json(await vault.putSecret(req.user, ns, name, req.body.value));
  }));

  app.get('/v1/secrets/:ns', wrap(async (req, res) => {
    if (!valid(req.params.ns)) return res.status(400).json({ error: 'invalid input' });
    res.json({ names: await vault.listSecrets(req.user, req.params.ns) });
  }));

  app.delete('/v1/secrets/:ns/:name', wrap(async (req, res) => {
    const { ns, name } = req.params;
    if (!valid(ns, name)) return res.status(400).json({ error: 'invalid input' });
    await vault.deleteSecret(req.user, ns, name);
    res.status(204).end();
  }));

  app.post('/v1/secrets/:ns/:name/lease', wrap(async (req, res) => {
    const { ns, name } = req.params;
    if (!valid(ns, name)) return res.status(400).json({ error: 'invalid input' });
    const { ttlSeconds, singleUse } = req.body || {};
    const lease = await vault.requestLease(req.user, ns, name, { ttlSeconds: Number(ttlSeconds) || 60, singleUse: singleUse !== false });
    res.status(201).json(lease);
  }));

  app.post('/v1/leases/redeem', wrap(async (req, res) => {
    res.json(await vault.redeemLease(req.body && req.body.token));
  }));

  app.post('/v1/leases/:ns/:jti/revoke', wrap(async (req, res) => {
    if (!valid(req.params.ns)) return res.status(400).json({ error: 'invalid input' });
    await vault.revokeLease(req.user, req.params.ns, req.params.jti);
    res.status(204).end();
  }));

  app.get('/v1/audit/verify', wrap(async (req, res) => {
    const { evaluate } = require('./policy/rbac');
    if (!evaluate(req.user, 'audit:read').allow) return res.status(403).json({ error: 'forbidden' });
    res.json(await vault.audit.verify());
  }));

  const STATUS = { forbidden: 403, not_found: 404, malformed: 401, bad_signature: 401, expired: 401, revoked: 401, replayed: 401, unknown: 401 };
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    const status = STATUS[err.code];
    if (status) return res.status(status).json({ error: err.code });
    console.error(err);
    res.status(500).json({ error: 'internal_error' }); // never leak internals
  });

  return app;
}

module.exports = { buildApp };
