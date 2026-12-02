'use strict';
// MongoDB adapters. Audit uses majority write concern; unique index on `index` prevents chain forks.
const { MongoClient } = require('mongodb');

async function connectMongo(url, dbName = 'zerovault') {
  const client = new MongoClient(url, { writeConcern: { w: 'majority' } });
  await client.connect();
  const db = client.db(dbName);
  await db.collection('secrets').createIndex({ namespace: 1, name: 1 }, { unique: true });
  await db.collection('audit_logs').createIndex({ index: 1 }, { unique: true });
  return { client, db };
}

class MongoSecretStore {
  constructor(db) { this.c = db.collection('secrets'); }
  async put(namespace, name, doc) { await this.c.replaceOne({ namespace, name }, doc, { upsert: true }); }
  async get(namespace, name) { return this.c.findOne({ namespace, name }, { projection: { _id: 0 } }); }
  async delete(namespace, name) { return (await this.c.deleteOne({ namespace, name })).deletedCount > 0; }
  async list(namespace) { return (await this.c.find({ namespace }, { projection: { name: 1 } }).toArray()).map((d) => d.name); }
}

class MongoAuditStore {
  constructor(db) { this.c = db.collection('audit_logs'); }
  async last() { return this.c.find({}, { projection: { _id: 0 } }).sort({ index: -1 }).limit(1).next(); }
  async append(entry) { await this.c.insertOne({ ...entry }); }
  async all() { return this.c.find({}, { projection: { _id: 0 } }).sort({ index: 1 }).toArray(); }
}

module.exports = { connectMongo, MongoSecretStore, MongoAuditStore };
