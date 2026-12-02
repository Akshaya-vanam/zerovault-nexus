# Threat model (STRIDE-oriented summary)

| Threat | Risk | Mitigation | Status |
|---|---|---|---|
| Credential theft | Critical | Short-TTL single-use leases; WebAuthn (planned) | Leases done; WebAuthn planned |
| Insider threat | High | Hash-chained audit; role separation; anomaly detection | Audit + RBAC done; ML service standalone, not yet wired to the event stream |
| Replay | Medium | Unique jti, atomic single-use consume, revocation | Done, tested |
| Privilege escalation | High | Server-side default-deny policy, audited decisions | Done (RBAC); OPA planned |
| Ciphertext swapping | High | AAD binds ciphertext to namespace/name | Done, tested |
| Audit tampering | High | SHA-256 chain, `/v1/audit/verify` | Done, tested. A DB admin who rewrites the *whole* chain is not detected; anchor the head hash externally (planned) |
| API abuse | High | Rate limit, body limit, input validation, helmet | Done; ZAP in CI planned |
| Supply chain | Medium | Trivy + npm audit in CI | Done; cosign signing planned |

## Known limitations (be upfront about these)
- KEK is loaded from an env var; production should use a KMS/HSM.
- The dev static-token authenticator is not production authentication.
- The hash chain gives tamper-*evidence*, not tamper-proofing.
- Not independently audited. Do not protect real production secrets yet.
