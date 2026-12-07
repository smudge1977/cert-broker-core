# cert-broker core

A containerized certificate broker that issues and renews TLS certificates over mutual TLS. A caller generates and retains its service private key, submits a signed CSR to the broker, and receives a validated certificate chain.

The broker supports:

- ACME DNS-01 issuance through Route 53;
- private-CA issuance for controlled internal deployments;
- per-login mTLS credential pinning and revocation;
- default `<login>.<BROKER_DOMAIN>` authorization;
- optional per-login full-name regular-expression policies;
- synchronous, request-correlated JSON responses;
- multi-architecture container publishing.

## Repository scope

This repository owns the reusable broker product: Python service, container image, public `/renew` API, security behavior, and core tests. Deployment-specific DNS, ingress, proxy, email, and infrastructure configuration belong in consuming repositories.

## Quick start

Create a local Python environment and run the tests:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
pytest
```

Build the container:

```sh
docker build -t cert-broker-core:local .
```

Required runtime configuration starts with:

```text
BROKER_DOMAIN=example.com
BROKER_HOSTNAME=broker.example.com
CERT_SOURCE=route53
ACME_DIRECTORY_URL=https://acme-v02.api.letsencrypt.org/directory
ACME_CONTACT_EMAIL=admin@example.com
```

Route 53 credentials and optional network settings are documented with the API and deployment integration.

## API and architecture

- [Certificate renewal API](api.md)
- [Architecture](docs/ARCHITECTURE.md)

## Authorization

By default, login `site1` may request `site1.example.com` and names below that subtree. A deployment can configure an explicit `CONTROLLED_LOGIN_POLICIES` JSON mapping to replace the default only for selected logins:

```text
CONTROLLED_LOGIN_POLICIES={"caddy":[".*"]}
```

Regexes match the complete DNS name, but all names must still be valid, non-wildcard names within `BROKER_DOMAIN`. See [the API contract](api.md) for details.

## Caddy integration

The Caddy issuer module is maintained separately in [smudge1977/caddy-cert-broker](https://github.com/smudge1977/caddy-cert-broker). It preserves the served private key on the Caddy host and submits only a CSR to this broker over mutual TLS.

## Container images

Published releases are available from GitHub Container Registry as:

```text
ghcr.io/smudge1977/cert-broker-core
```

Consumers should pin an immutable version or digest rather than `latest`.

## Security

- Only CSRs leave the client host; private service keys remain with the caller.
- Broker HTTPS server verification must not be disabled.
- Login certificates are checked against the active registry serial after TLS verification.
- Every requested CN/SAN is authorized before issuer or DNS work begins.
- Regex policy matching is bounded and fail-closed.

## Version

The initial independent product release is `1.0.0`.
