# Architecture

```
Client -> API (Express: helmet, rate limit, validation, auth)
            -> VaultService  (orchestrates every request)
                 1. Policy (RBAC now; OPA/Rego planned)  -- default deny, every decision audited
                 2. Envelope crypto (AES-256-GCM, per-secret DEK wrapped by KEK, AAD = ns/name)
                 3. LeaseManager (Ed25519-signed, short-TTL, single-use JIT tokens; jti revocation)
                 4. AuditChain (append-only SHA-256 hash chain)
            -> Stores: MongoDB (secrets, audit) / Redis (leases)  [in-memory fallback for dev/tests]
ML service (FastAPI): Isolation Forest + autoencoder ensemble scoring access-event features.
```

## Data flow: reading a secret
1. `POST /v1/secrets/:ns/:name/lease` - policy check, lease issued, `lease.issue` audited.
2. `POST /v1/leases/redeem` - signature, expiry, revocation, single-use checked; secret decrypted; `lease.redeem` audited.
3. Replays, expired, revoked or forged tokens are rejected and audited as `lease.redeem.denied`.

## Key design decisions
- **AAD binding**: ciphertext is cryptographically tied to its `namespace/name`; copying a blob to another slot fails to decrypt.
- **KEK rotation** without re-encrypting data: `rewrapDek`.
- **Plaintext never logged**: asserted in tests.
- **Store interfaces** (`put/get/consume/revoke`, `append/last/all`) keep logic testable and backends swappable.
