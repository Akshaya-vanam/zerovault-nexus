# ZeroVault Nexus

Self-hostable secrets management with envelope encryption, just-in-time ephemeral leases,
a tamper-evident audit log, and ML anomaly detection. Positioned as a simpler, fully open
alternative to HashiCorp Vault.

> **Status: early-stage (v0.1).** The core vault engine and ML service work and are tested.
> WebAuthn auth, OPA, the React dashboard and Kubernetes hardening are on the [roadmap](docs/ROADMAP.md).
> Not independently audited - don't protect real production secrets with it yet.

| Component | Status |
|---|---|
| Envelope encryption (AES-256-GCM, KEK rotation) | Working, tested |
| JIT leases (Ed25519, single-use, revocable) | Working, tested |
| Hash-chained audit log + verify | Working, tested |
| RBAC (default deny, namespaces) | Working, tested |
| REST API (Express) | Implemented (not covered by automated tests yet) |
| MongoDB / Redis adapters | Implemented (not covered by automated tests yet) |
| ML anomaly service | Working, tested; trained on synthetic data, not yet wired to the event stream |
| WebAuthn/FIDO2, OPA, dashboard, K8s | Planned |

## Quick start
```bash
cd backend && npm install && npm test        # 10 tests, zero external services needed

cp .env.example .env                         # set ZV_KEK_HEX=$(openssl rand -hex 32)
docker compose up --build
```

## API (Bearer token auth; dev tokens from `ZV_DEV_USERS`)
```bash
H='Authorization: Bearer change-me-admin-token'
curl -X PUT  localhost:8080/v1/secrets/prod/db -H "$H" -H 'content-type: application/json' -d '{"value":"s3cr3t"}'
curl -X POST localhost:8080/v1/secrets/prod/db/lease -H "$H" -H 'content-type: application/json' -d '{"ttlSeconds":30}'
curl -X POST localhost:8080/v1/leases/redeem -H "$H" -H 'content-type: application/json' -d '{"token":"<token>"}'
curl localhost:8080/v1/audit/verify -H "$H"
```
Second redemption of the same single-use token returns 401 `replayed`.

## Docs
[Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Roadmap](docs/ROADMAP.md)

## License
MIT
