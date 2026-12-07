# Changelog

## 1.0.0 - 2026-12-07

Initial independent release of cert-broker core.

- ACME DNS-01 issuance through Route 53.
- Optional private-CA certificate issuance.
- mTLS client login registry with rotation and revocation.
- Default per-login DNS subtree authorization.
- Controlled per-login full-name regex policies with bounded, fail-closed matching.
- Multi-name CSR validation and normalized API responses.
- Containerized server and administration CLI.
- Core unit and TLS integration tests.
