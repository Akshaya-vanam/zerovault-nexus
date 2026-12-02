'use strict';
// Redis adapter. Records expire automatically; `consume` uses SET NX so exactly one redeemer wins.
const Redis = require('ioredis');

class RedisLeaseStore {
  constructor(url) { this.r = new Redis(url); }
  async put(rec) {
    const ttl = Math.max(1, Math.ceil((rec.expiresAt - Date.now()) / 1000) + 5);
    await this.r.set(`lease:${rec.jti}`, JSON.stringify(rec), 'EX', ttl);
  }
  async get(jti) {
    const raw = await this.r.get(`lease:${jti}`);
    if (!raw) return null;
    const rec = JSON.parse(raw);
    rec.revoked = rec.revoked || (await this.r.exists(`revoked:${jti}`)) === 1;
    return rec;
  }
  async consume(jti) {
    return (await this.r.set(`used:${jti}`, '1', 'EX', 3600, 'NX')) === 'OK';
  }
  async revoke(jti) {
    await this.r.set(`revoked:${jti}`, '1', 'EX', 3600);
    return true;
  }
}

module.exports = { RedisLeaseStore };
