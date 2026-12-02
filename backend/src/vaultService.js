'use strict';
const { encryptSecret, decryptSecret } = require('./crypto/envelope');
const { evaluate } = require('./policy/rbac');

class ForbiddenError extends Error { constructor(m) { super(m); this.code = 'forbidden'; } }
class NotFoundError extends Error { constructor(m) { super(m); this.code = 'not_found'; } }

class MemorySecretStore {
  constructor() { this.m = new Map(); }
  async put(ns, name, doc) { this.m.set(`${ns}/${name}`, doc); }
  async get(ns, name) { return this.m.get(`${ns}/${name}`) || null; }
  async delete(ns, name) { return this.m.delete(`${ns}/${name}`); }
  async list(ns) { return [...this.m.keys()].filter((k) => k.startsWith(`${ns}/`)).map((k) => k.slice(ns.length + 1)); }
}

/** Orchestrates policy -> crypto -> lease -> audit. Every decision, allow or deny, is audited. */
class VaultService {
  constructor({ kek, secrets = new MemorySecretStore(), leases, audit, policy = evaluate }) {
    Object.assign(this, { kek, secrets, leases, audit, policy });
  }

  async _authorize(actor, action, resource) {
    const d = this.policy(actor, action, resource);
    await this.audit.append({ type: 'authz', actor: actor && actor.id, action, resource, allow: d.allow, reason: d.reason });
    if (!d.allow) throw new ForbiddenError(d.reason);
  }

  async putSecret(actor, namespace, name, value) {
    await this._authorize(actor, 'secret:write', { namespace, name });
    const envelope = encryptSecret(this.kek, value, `${namespace}/${name}`);
    await this.secrets.put(namespace, name, { namespace, name, envelope, updatedAt: new Date().toISOString(), updatedBy: actor.id });
    await this.audit.append({ type: 'secret.write', actor: actor.id, namespace, name });
    return { namespace, name };
  }

  async listSecrets(actor, namespace) {
    await this._authorize(actor, 'secret:read', { namespace });
    return this.secrets.list(namespace);
  }

  async requestLease(actor, namespace, name, { ttlSeconds, singleUse } = {}) {
    await this._authorize(actor, 'secret:read', { namespace, name });
    if (!(await this.secrets.get(namespace, name))) throw new NotFoundError('secret not found');
    const lease = await this.leases.issue({ sub: actor.id, namespace, name, ttlSeconds, singleUse });
    await this.audit.append({ type: 'lease.issue', actor: actor.id, namespace, name, jti: lease.jti, expiresAt: lease.expiresAt });
    return lease;
  }

  async redeemLease(token) {
    let claims;
    try {
      claims = await this.leases.redeem(token);
    } catch (e) {
      await this.audit.append({ type: 'lease.redeem.denied', code: e.code || 'error' });
      throw e;
    }
    const doc = await this.secrets.get(claims.ns, claims.name);
    if (!doc) throw new NotFoundError('secret not found');
    const value = decryptSecret(this.kek, doc.envelope, `${claims.ns}/${claims.name}`);
    await this.audit.append({ type: 'lease.redeem', actor: claims.sub, namespace: claims.ns, name: claims.name, jti: claims.jti });
    return { value, namespace: claims.ns, name: claims.name };
  }

  async revokeLease(actor, namespace, jti) {
    await this._authorize(actor, 'lease:revoke', { namespace });
    await this.leases.revoke(jti);
    await this.audit.append({ type: 'lease.revoke', actor: actor.id, jti });
  }

  async deleteSecret(actor, namespace, name) {
    await this._authorize(actor, 'secret:delete', { namespace, name });
    await this.secrets.delete(namespace, name);
    await this.audit.append({ type: 'secret.delete', actor: actor.id, namespace, name });
  }
}

module.exports = { VaultService, MemorySecretStore, ForbiddenError, NotFoundError };
