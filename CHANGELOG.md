# Changelog

## 1.0.1 - 2026-12-07

- Add Apache License 2.0.
- Add tagged multi-architecture GHCR publication with SBOM and provenance.
- Add release policy and rollback documentation.
- Reorganize detailed API and architecture documentation under `docs/`.
- Add a container quick start and example environment file.
- Cross-link the Caddy and dehydrated client integrations.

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
