# Changelog

## 1.2.0 - 2026-12-07

- Add mTLS-protected `/healthz`, `/readyz`, and Prometheus `/metrics` endpoints.
- Add loopback-only unauthenticated `/status` for container readiness probes.
- Add the built-in Docker healthcheck and Python status probe.
- Publish JSON Schemas for operational response contracts.
- Add bounded request, authorization, issuance, latency, and uptime metrics.
- Document operational endpoint exposure and readiness semantics.

## 1.0.1 - 2026-12-07

- Add Apache License 2.0.
- Add tagged multi-architecture GHCR publication with SBOM and provenance.
- Add release policy and rollback documentation.
- Reorganize detailed API and architecture documentation under `docs/`.
- Add a container quick start and example environment file.
- Cross-link the Caddy issuer and standalone CSR client (then named cert-broker-dehydrated).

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
