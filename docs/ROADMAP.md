# Roadmap

## Done (this repo)
- [x] AES-256-GCM envelope encryption, AAD binding, KEK rotation
- [x] Hash-chained audit log + verification endpoint
- [x] JIT leases: Ed25519-signed, TTL-capped, single-use, revocable
- [x] RBAC with namespace scoping, default deny; mirrored Rego policy
- [x] Express API (helmet, rate limit, validation), Mongo + Redis adapters
- [x] ML anomaly service (Isolation Forest + autoencoder) with tests
- [x] Docker Compose, CI (tests, npm audit, Trivy)

## Next
- [ ] WebAuthn/FIDO2 registration + authentication (replace dev authenticator) - e.g. @simplewebauthn/server
- [ ] OPA sidecar integration (bundle already drafted in policies/)
- [ ] Wire audit events -> Redis Streams -> ML service -> alerts
- [ ] React dashboard (secret CRUD, RBAC visualiser, audit stream, D3 lineage graph)
- [ ] Rotation scheduler; KMS/HSM-backed KEK
- [ ] Integration tests against real Mongo/Redis; k6 load tests; ZAP scan
- [ ] Kubernetes manifests, signed images (cosign), Grafana/OpenTelemetry
- [ ] Anchor audit head hash externally

## Research extensions
Formal policy verification, ZK access proofs, Shamir-shared KEK custody, post-quantum (ML-KEM/ML-DSA) credentials, adversarial robustness for anomaly detection.
