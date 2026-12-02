'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { encryptSecret, decryptSecret, rewrapDek } = require('../src/crypto/envelope');
const { AuditChain, verifyChain } = require('../src/audit/hashChain');
const { LeaseManager } = require('../src/lease/leaseManager');
const { evaluate } = require('../src/policy/rbac');
const { VaultService } = require('../src/vaultService');

const kek = () => crypto.randomBytes(32);

test('envelope: roundtrip', () => {
  const k = kek();
  const env = encryptSecret(k, 'hunter2', 'prod/db');
  assert.equal(decryptSecret(k, env, 'prod/db'), 'hunter2');
  assert.ok(!JSON.stringify(env).includes('hunter2'));
});

test('envelope: fresh DEK/IV each time', () => {
  const k = kek();
  const a = encryptSecret(k, 'x', 'a'), b = encryptSecret(k, 'x', 'a');
  assert.notEqual(a.data.ct, b.data.ct);
  assert.notEqual(a.wrappedDek.ct, b.wrappedDek.ct);
});

test('envelope: wrong KEK, wrong AAD, and tampering all fail', () => {
  const k = kek();
  const env = encryptSecret(k, 'secret', 'prod/db');
  assert.throws(() => decryptSecret(kek(), env, 'prod/db'));
  assert.throws(() => decryptSecret(k, env, 'prod/other'));
  const bad = structuredClone(env);
  bad.data.ct = Buffer.from('AAAA' + bad.data.ct).toString('base64');
  assert.throws(() => decryptSecret(k, bad, 'prod/db'));
});

test('envelope: KEK rotation via rewrap', () => {
  const k1 = kek(), k2 = kek();
  const env = encryptSecret(k1, 'v', 'n/s');
  const re = rewrapDek(k1, k2, env, 'n/s');
  assert.equal(decryptSecret(k2, re, 'n/s'), 'v');
  assert.throws(() => decryptSecret(k1, re, 'n/s'));
  assert.equal(re.data.ct, env.data.ct);
});

test('envelope: rejects bad key size', () => {
  assert.throws(() => encryptSecret(Buffer.alloc(16), 'x'));
});

test('audit: valid chain verifies; edits, deletions and reordering are detected', async () => {
  const chain = new AuditChain();
  await Promise.all([1, 2, 3, 4, 5].map((i) => chain.append({ type: 't', i })));
  assert.deepEqual(await chain.verify(), { valid: true, length: 5 });

  const entries = await chain.list();
  const edited = structuredClone(entries); edited[2].event.i = 99;
  assert.equal(verifyChain(edited).brokenAt, 2);
  const removed = structuredClone(entries); removed.splice(1, 1);
  assert.equal(verifyChain(removed).valid, false);
  const swapped = structuredClone(entries); [swapped[1], swapped[2]] = [swapped[2], swapped[1]];
  assert.equal(verifyChain(swapped).valid, false);
});

test('lease: single-use, replay rejected', async () => {
  const lm = new LeaseManager();
  const { token } = await lm.issue({ sub: 'u', namespace: 'n', name: 's' });
  assert.equal((await lm.redeem(token)).sub, 'u');
  await assert.rejects(lm.redeem(token), { code: 'replayed' });
});

test('lease: expiry, revocation, forgery, ttl cap', async () => {
  let t = 1_000_000_000_000;
  const lm = new LeaseManager({ now: () => t, maxTtlSeconds: 100 });
  const a = await lm.issue({ sub: 'u', namespace: 'n', name: 's', ttlSeconds: 10 });
  t += 11_000;
  await assert.rejects(lm.redeem(a.token), { code: 'expired' });

  const b = await lm.issue({ sub: 'u', namespace: 'n', name: 's' });
  await lm.revoke(b.jti);
  await assert.rejects(lm.redeem(b.token), { code: 'revoked' });

  const c = await lm.issue({ sub: 'u', namespace: 'n', name: 's' });
  const [h, body, sig] = c.token.split('.');
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, 'base64url')), ns: 'admin' })).toString('base64url');
  await assert.rejects(lm.redeem(`${h}.${forged}.${sig}`), { code: 'bad_signature' });

  const d = await lm.issue({ sub: 'u', namespace: 'n', name: 's', ttlSeconds: 99999 });
  assert.equal(d.expiresAt - t, 100_000);

  const other = new LeaseManager();
  await assert.rejects(other.redeem(c.token), { code: 'bad_signature' });
});

test('rbac: default deny, namespace scoping', () => {
  assert.equal(evaluate(null, 'secret:read', {}).allow, false);
  assert.equal(evaluate({ id: 'a', role: 'reader', namespaces: ['prod'] }, 'secret:read', { namespace: 'prod' }).allow, true);
  assert.equal(evaluate({ id: 'a', role: 'reader', namespaces: ['prod'] }, 'secret:read', { namespace: 'dev' }).allow, false);
  assert.equal(evaluate({ id: 'a', role: 'reader', namespaces: ['prod'] }, 'secret:write', { namespace: 'prod' }).allow, false);
  assert.equal(evaluate({ id: 'a', role: 'admin', namespaces: ['*'] }, 'secret:delete', { namespace: 'x' }).allow, true);
  assert.equal(evaluate({ id: 'a', role: 'nope', namespaces: ['*'] }, 'secret:read', { namespace: 'x' }).allow, false);
});

test('vault: end-to-end flow with audit trail and denial', async () => {
  const svc = new VaultService({ kek: kek(), leases: new LeaseManager(), audit: new AuditChain() });
  const writer = { id: 'w', role: 'writer', namespaces: ['prod'] };
  const reader = { id: 'r', role: 'reader', namespaces: ['prod'] };
  const outsider = { id: 'o', role: 'reader', namespaces: ['dev'] };

  await svc.putSecret(writer, 'prod', 'db', 'pa55');
  await assert.rejects(svc.putSecret(reader, 'prod', 'db', 'x'), { code: 'forbidden' });
  await assert.rejects(svc.requestLease(outsider, 'prod', 'db'), { code: 'forbidden' });
  await assert.rejects(svc.requestLease(reader, 'prod', 'missing'), { code: 'not_found' });

  const { token } = await svc.requestLease(reader, 'prod', 'db');
  assert.equal((await svc.redeemLease(token)).value, 'pa55');
  await assert.rejects(svc.redeemLease(token), { code: 'replayed' });

  const log = await svc.audit.list();
  assert.ok(log.some((e) => e.event.type === 'authz' && e.event.allow === false));
  assert.ok(log.some((e) => e.event.type === 'lease.redeem.denied'));
  assert.ok(!JSON.stringify(log).includes('pa55'), 'plaintext must never reach the audit log');
  assert.equal((await svc.audit.verify()).valid, true);
});
