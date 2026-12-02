'use strict';
const crypto = require('node:crypto');
const { buildApp } = require('./app');
const { VaultService } = require('./vaultService');
const { AuditChain } = require('./audit/hashChain');
const { LeaseManager } = require('./lease/leaseManager');

function loadKek() {
  const hex = process.env.ZV_KEK_HEX;
  if (hex) {
    const k = Buffer.from(hex, 'hex');
    if (k.length !== 32) throw new Error('ZV_KEK_HEX must be 64 hex chars (32 bytes)');
    return k;
  }
  if (process.env.NODE_ENV === 'production') throw new Error('ZV_KEK_HEX is required in production (use a KMS/HSM-backed key)');
  console.warn('[zerovault] WARNING: ephemeral dev KEK generated. Secrets will be unreadable after restart.');
  return crypto.randomBytes(32);
}

// DEV ONLY authenticator: static bearer tokens from ZV_DEV_USERS.
// Replace with the WebAuthn/OIDC authenticator (see docs/ROADMAP.md).
function devAuthenticator() {
  const users = JSON.parse(process.env.ZV_DEV_USERS || '{}');
  return (req) => {
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    return m && Object.prototype.hasOwnProperty.call(users, m[1]) ? users[m[1]] : null;
  };
}

async function main() {
  if (process.env.NODE_ENV === 'production' && process.env.ZV_ALLOW_DEV_AUTH !== 'true') {
    throw new Error('Refusing to start: only the dev authenticator exists. Set ZV_ALLOW_DEV_AUTH=true to override (not recommended).');
  }
  let secrets, auditStore, leaseStore;
  if (process.env.MONGO_URL) {
    const { connectMongo, MongoSecretStore, MongoAuditStore } = require('./store/mongoStores');
    const { db } = await connectMongo(process.env.MONGO_URL);
    secrets = new MongoSecretStore(db);
    auditStore = new MongoAuditStore(db);
  }
  if (process.env.REDIS_URL) {
    const { RedisLeaseStore } = require('./store/redisLeaseStore');
    leaseStore = new RedisLeaseStore(process.env.REDIS_URL);
  }
  const vault = new VaultService({
    kek: loadKek(),
    secrets,
    audit: new AuditChain(auditStore),
    leases: new LeaseManager({ store: leaseStore }),
  });
  const app = buildApp({ vault, authenticate: devAuthenticator() });
  const port = Number(process.env.PORT || 8080);
  app.listen(port, () => console.log(`[zerovault] listening on :${port}`));
}

main().catch((e) => { console.error(e); process.exit(1); });
