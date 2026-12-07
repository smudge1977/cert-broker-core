# Architecture

## Why use a broker?

- Keep DNS and ACME credentials in one controlled place.
- Allow certificate-dependent hosts to run without DNS or cloud API access.
- Keep each service private key on its originating host; only CSRs cross the boundary.
- Avoid distributing broad DNS-provider credentials to service hosts.
- Authorize and audit every requested CN/SAN before ACME or DNS work begins.
- Support restricted or offline-facing hosts with only a narrow broker mTLS connection.
- Revoke broker access independently by replacing or removing a login certificate.
- Give Caddy and other clients one stable issuance contract.

## Runtime

The core service is a single Python container that exposes the HTTP renewal endpoint documented in [API.md](API.md).

- One broker instance serves one base domain.
- Route 53 DNS-01 mode obtains publicly trusted certificates from ACME.
- Local-CA mode signs authorized CSRs with a private persistent issuer CA.
- Mutual TLS is terminated in-process by Python `ssl` and `ThreadingHTTPServer`.
- Client login certificates are signed by a broker-managed CA; the registry pins the active serial per login.
- Requests are synchronous and carry a `request_id` in responses and audit logs.
- Persistent state is stored under `DATA_DIR`; login state can be separated with `CLIENTS_DIR`.

## Issuance boundary

The caller creates and retains its service private key. Only the PKCS#10 CSR is posted to the broker. The broker validates the mTLS identity, parses and validates all requested DNS names, applies the login authorization policy, and only then invokes the configured issuer.

The Route 53 issuer owns ACME account state and DNS credentials. Caddy or other clients never receive DNS credentials.

## Authorization

An unconfigured login is restricted to `<login>.<BROKER_DOMAIN>` and descendants. A configured controlled login instead uses its list of full-name regex policies. Every name must still be a valid non-wildcard DNS name and remain within `BROKER_DOMAIN` independently of regex matching.

## Trust separation

Three trust decisions remain separate:

1. The HTTPS broker server certificate and hostname.
2. The CA that signs mTLS login certificates.
3. The public or private CA that signs service certificates.

## Caddy integration

The separately maintained Caddy issuer module posts CSRs to the same `/renew` contract and retains served private keys locally. See the product README for the integration link.

## Operational endpoints

Liveness, readiness, and metrics share the broker's mTLS listener rather than creating a second unauthenticated service. `/healthz` checks process responsiveness, `/readyz` checks local CA and server-certificate prerequisites, and `/metrics` exposes bounded in-process Prometheus counters and summaries.

Readiness deliberately excludes external ACME and DNS reachability to prevent upstream failures from triggering restart loops. Request and issuer failures remain visible in metrics and structured logs.

Metric labels are fixed enumerations only; authenticated login IDs, DNS names, request IDs, serials, CSRs, and credentials are never exported. Monitoring systems should present a dedicated broker login certificate or reach a network-restricted listener with an authorized credential.

## Future runtime adapters

Future serverless or alternate runtime adapters should reuse issuance, authorization, and storage primitives rather than duplicating broker behavior. Any new adapter must preserve the same mTLS identity mapping, CSR boundary, authorization checks, and concurrency-safe persistence contract.
