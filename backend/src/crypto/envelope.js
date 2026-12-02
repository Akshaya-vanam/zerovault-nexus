'use strict';
const crypto = require('node:crypto');

const ALG = 'aes-256-gcm';
const b64 = (buf) => buf.toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');

function seal(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv(ALG, key, iv);
  if (aad) c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { iv: b64(iv), ct: b64(ct), tag: b64(c.getAuthTag()) };
}

function open(key, box, aad) {
  const d = crypto.createDecipheriv(ALG, key, unb64(box.iv));
  if (aad) d.setAAD(Buffer.from(aad));
  d.setAuthTag(unb64(box.tag));
  return Buffer.concat([d.update(unb64(box.ct)), d.final()]);
}

function assertKey(k, label) {
  if (!Buffer.isBuffer(k) || k.length !== 32) throw new Error(`${label} must be a 32-byte Buffer`);
}

/**
 * Envelope encryption: a fresh random DEK encrypts the secret; the KEK wraps the DEK.
 * `aad` (e.g. "namespace/name") is bound to both layers so ciphertext cannot be
 * moved to a different secret slot.
 */
function encryptSecret(kek, plaintext, aad = '') {
  assertKey(kek, 'KEK');
  const dek = crypto.randomBytes(32);
  try {
    const data = seal(dek, Buffer.from(plaintext, 'utf8'), aad);
    const wrappedDek = seal(kek, dek, aad);
    return { v: 1, alg: ALG, data, wrappedDek };
  } finally {
    dek.fill(0);
  }
}

function decryptSecret(kek, envelope, aad = '') {
  assertKey(kek, 'KEK');
  if (!envelope || envelope.v !== 1) throw new Error('unsupported envelope version');
  const dek = open(kek, envelope.wrappedDek, aad);
  try {
    return open(dek, envelope.data, aad).toString('utf8');
  } finally {
    dek.fill(0);
  }
}

/** Re-wrap the DEK under a new KEK without touching the data ciphertext (KEK rotation). */
function rewrapDek(oldKek, newKek, envelope, aad = '') {
  assertKey(oldKek, 'old KEK');
  assertKey(newKek, 'new KEK');
  const dek = open(oldKek, envelope.wrappedDek, aad);
  try {
    return { ...envelope, wrappedDek: seal(newKek, dek, aad) };
  } finally {
    dek.fill(0);
  }
}

module.exports = { encryptSecret, decryptSecret, rewrapDek };
