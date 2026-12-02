'use strict';
const crypto = require('node:crypto');

const GENESIS = '0'.repeat(64);

function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  }
  return JSON.stringify(v === undefined ? null : v);
}

function hashEntry({ index, timestamp, prevHash, event }) {
  return crypto.createHash('sha256').update(canonical({ index, timestamp, prevHash, event })).digest('hex');
}

class MemoryAuditStore {
  constructor() { this.entries = []; }
  async last() { return this.entries.length ? this.entries[this.entries.length - 1] : null; }
  async append(e) { this.entries.push(e); }
  async all() { return [...this.entries]; }
}

function verifyChain(entries) {
  let prev = GENESIS;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.index !== i) return { valid: false, brokenAt: i, reason: 'index mismatch' };
    if (e.prevHash !== prev) return { valid: false, brokenAt: i, reason: 'prevHash mismatch' };
    if (hashEntry(e) !== e.hash) return { valid: false, brokenAt: i, reason: 'hash mismatch' };
    prev = e.hash;
  }
  return { valid: true, length: entries.length };
}

/** Append-only, tamper-evident log. Appends are serialised so the chain never forks. */
class AuditChain {
  constructor(store = new MemoryAuditStore(), clock = () => new Date()) {
    this.store = store;
    this.clock = clock;
    this._queue = Promise.resolve();
  }

  append(event) {
    const run = async () => {
      const last = await this.store.last();
      const entry = {
        index: last ? last.index + 1 : 0,
        timestamp: this.clock().toISOString(),
        prevHash: last ? last.hash : GENESIS,
        event,
      };
      entry.hash = hashEntry(entry);
      await this.store.append(entry);
      return entry;
    };
    const p = this._queue.then(run);
    this._queue = p.catch(() => {});
    return p;
  }

  async verify() { return verifyChain(await this.store.all()); }
  async list() { return this.store.all(); }
}

module.exports = { AuditChain, MemoryAuditStore, verifyChain, hashEntry, GENESIS };
