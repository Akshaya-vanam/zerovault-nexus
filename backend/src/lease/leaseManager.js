'use strict';
const crypto = require('node:crypto');

class LeaseError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s) => Buffer.from(s, 'base64url');

class MemoryLeaseStore {
  constructor() { this.m = new Map(); }
  async put(rec) { this.m.set(rec.jti, { ...rec }); }
  async get(jti) { const r = this.m.get(jti); return r ? { ...r } : null; }
  /** Atomically mark used. Returns true only for the first caller. */
  async consume(jti) {
    const r = this.m.get(jti);
    if (!r || r.used) return false;
    r.used = true;
    return true;
  }
  async revoke(jti) { const r = this.m.get(jti); if (r) r.revoked = true; return !!r; }
}

/**
 * Just-in-time ephemeral leases: short-lived, optionally single-use tokens signed
 * with Ed25519. Every token has a unique jti tracked server-side for revocation
 * and replay prevention.
 */
class LeaseManager {
  constructor({ store = new MemoryLeaseStore(), privateKey, publicKey, maxTtlSeconds = 900, now = () => Date.now() } = {}) {
    if (!privateKey || !publicKey) {
      ({ privateKey, publicKey } = crypto.generateKeyPairSync('ed25519'));
    }
    Object.assign(this, { store, privateKey, publicKey, maxTtlSeconds, now });
  }

  async issue({ sub, namespace, name, ttlSeconds = 60, singleUse = true }) {
    const ttl = Math.min(Math.max(1, Math.floor(ttlSeconds)), this.maxTtlSeconds);
    const iat = Math.floor(this.now() / 1000);
    const payload = { jti: crypto.randomUUID(), sub, ns: namespace, name, iat, exp: iat + ttl, su: !!singleUse };
    const head = b64u(JSON.stringify({ alg: 'EdDSA', typ: 'ZVL' }));
    const body = b64u(JSON.stringify(payload));
    const sig = crypto.sign(null, Buffer.from(`${head}.${body}`), this.privateKey);
    await this.store.put({
      jti: payload.jti, sub, namespace, name,
      expiresAt: payload.exp * 1000, revoked: false, used: false,
    });
    return { token: `${head}.${body}.${b64u(sig)}`, jti: payload.jti, expiresAt: payload.exp * 1000 };
  }

  async redeem(token) {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) throw new LeaseError('malformed', 'malformed lease');
    const [head, body, sig] = parts;
    const ok = crypto.verify(null, Buffer.from(`${head}.${body}`), this.publicKey, fromB64u(sig));
    if (!ok) throw new LeaseError('bad_signature', 'invalid lease signature');
    let payload;
    try { payload = JSON.parse(fromB64u(body).toString()); } catch { throw new LeaseError('malformed', 'malformed lease'); }
    if (Math.floor(this.now() / 1000) >= payload.exp) throw new LeaseError('expired', 'lease expired');
    const rec = await this.store.get(payload.jti);
    if (!rec) throw new LeaseError('unknown', 'lease not recognised');
    if (rec.revoked) throw new LeaseError('revoked', 'lease revoked');
    if (payload.su) {
      if (!(await this.store.consume(payload.jti))) throw new LeaseError('replayed', 'single-use lease already redeemed');
    }
    return payload;
  }

  revoke(jti) { return this.store.revoke(jti); }
}

module.exports = { LeaseManager, LeaseError, MemoryLeaseStore };
