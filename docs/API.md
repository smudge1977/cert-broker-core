# Certificate renewal API

This document defines the HTTP contract implemented by the certificate broker. The service currently exposes one operation; site private keys are generated and retained by the caller and are never sent to the broker.

## Endpoint

```text
POST https://<broker-host>/renew
```

Examples:

- `https://broker.primary.example.com/renew` — Route 53 DNS-01 with Let's Encrypt.
- `https://broker.issuer.example.com/renew` — local-CA issuance.

The HTTPS connection requires mutual TLS (mTLS). The client must present a current login certificate issued by this broker deployment's client CA. The broker validates the TLS client chain, then checks the certificate serial against the current login registry. A removed or replaced login is no longer authorized. The client must also validate the broker's HTTPS server certificate normally; do not disable TLS verification in clients.

## Request

Headers:

```http
Content-Type: application/json
```

Body:

```json
{
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n"
}
```

`csr_pem` must contain a valid PEM-encoded, signed PKCS#10 certificate signing request. The CSR must include a common name (CN) or DNS subject alternative name (SAN). The broker uses the CSR's public key; its matching private key stays with the caller.

The authenticated login ID determines the allowed name subtree. For login `lab181` and domain `issuer.example.com`, allowed names are `lab181.issuer.example.com` and any subdomain below it, such as `thing.lab181.issuer.example.com`. All names in the CN/SAN set must be within that subtree. Wildcard names are rejected. The login must be registered before a request is sent.

An operator may list specific logins in `CONTROLLED_LOGIN_POLICIES`, a JSON map from login ID to one or more full-name regular expressions. For a configured login, the regex list takes precedence over the default login subtree; a requested name must match at least one pattern. Patterns never override DNS syntax checks or the broker base-domain boundary. For example:

```dotenv
CONTROLLED_LOGIN_POLICIES={"caddy":[".*"],"automation":[".*something.*",".*\\.site\\..*"]}
```

Here `.*` permits the Caddy login to request any valid name in the configured `BROKER_DOMAIN`, including the apex if appropriate, but not names outside it. The second policy requires either `something` in the name or the literal `.site.` boundary. Every CN/SAN must pass the policy; one denied name rejects the complete renewal request with `403`. Logins absent from this configuration retain the original `<login>.<domain>` subtree policy.

The maximum request body is 64 KiB.

## Successful response

Status: `200 OK`

```json
{
  "request_id": "a1b2c3d4e5f6...",
  "type": "certificate",
  "site_id": "lab181",
  "names": [
    "lab181.issuer.example.com",
    "thing.lab181.issuer.example.com"
  ],
  "certificate_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "chain_pem": "-----BEGIN CERTIFICATE-----\n...issuer certificate(s)...\n",
  "fullchain_pem": "-----BEGIN CERTIFICATE-----\n...leaf and issuer chain...\n",
  "not_after": "2026-10-06T12:00:00+00:00"
}
```

- `certificate_pem` is the issued leaf certificate.
- `chain_pem` contains issuer certificate(s), excluding the leaf; for local-CA mode this includes the local issuing CA certificate.
- `fullchain_pem` is the leaf followed by its issuer chain, ready to install as a full chain.
- `names` lists the DNS names from the accepted CSR, normalized to lowercase and de-duplicated.
- `not_after` is the leaf certificate expiry timestamp in ISO 8601 format.
- `request_id` identifies this issuance in broker logs.

With the Route 53 issuer, the leaf is publicly trusted once validated by the ACME provider. With the local CA issuer, the client/application must separately trust the broker deployment's local issuing CA; certificates from that CA are not publicly trusted. The local CA certificate is not the mTLS client CA and neither CA private key is part of an API response.

## Errors

Responses use JSON with an `error` string. Broker-generated renewal errors also include `request_id`.

| Status | Meaning |
| --- | --- |
| `400 Bad Request` | Missing/invalid CSR, malformed JSON, invalid CSR signature, or no DNS names. |
| `403 Forbidden` | Client login is not authorized, or at least one requested DNS name is outside the login's subtree. A missing or untrusted client certificate may instead fail during the TLS handshake before HTTP is available. |
| `404 Not Found` | Path is not `/renew`. |
| `413 Payload Too Large` | Request body exceeds 64 KiB. |
| `502 Bad Gateway` | Certificate issuer failed; check broker logs using `request_id`. |

## Operational endpoints

Operational endpoints use the same HTTPS listener and therefore require a valid broker mTLS login certificate:

- `GET /healthz` returns `200` while the process can serve requests.
- `GET /readyz` returns `200` when local configuration, client CA, and broker server certificate material are loadable; otherwise it returns `503` with boolean checks.
- `GET /metrics` returns Prometheus text exposition format.

The container also starts an unauthenticated loopback-only `http://127.0.0.1:8080/status` listener for its built-in Docker healthcheck. Port 8080 is not exposed by the image. `STATUS_HOST` is intentionally restricted to loopback and `STATUS_PORT` may be changed when needed. Docker healthchecks call the bundled `cert_broker.probe` module, so no curl or external utility is required.

Response contracts:

- [healthz schema](schemas/health.schema.json)
- [readyz schema](schemas/readiness.schema.json)
- [internal status schema](schemas/status.schema.json)

Prometheus `/metrics` is defined by the Prometheus text exposition format rather than JSON Schema.

Readiness intentionally checks only local prerequisites. Transient ACME or DNS-provider outages do not make the broker unready because doing so can cause unnecessary restarts and disrupt valid requests. Issuance failures are reported through metrics and logs instead.

Metrics use fixed, bounded labels only. Login IDs, DNS names, certificate serials, request IDs, and credential material are never metric labels. The principal series cover:

- renewal requests by HTTP status and fixed outcome;
- authorization allow/deny totals;
- issuance success/failure totals and duration;
- renewal request duration;
- process uptime.

A monitoring identity should use a dedicated low-privilege broker login if probes are performed remotely. Alternatively, a deployment can restrict the existing listener to a trusted monitoring network. TCP/TLS proxies must preserve mTLS identity semantics.

Example checks:

```sh
curl --cert monitor.pem --key monitor.pem \
  https://broker.example.com/healthz

curl --cert monitor.pem --key monitor.pem \
  https://broker.example.com/metrics
```

## Renewal request example

The login PEM produced by `broker-admin add-client` contains both the mTLS client certificate and private key, so the same file can be supplied to `--cert` and `--key`:

```sh
curl --fail-with-body --silent --show-error \
  --cert ./lab181-login.pem --key ./lab181-login.pem \
  -H 'Content-Type: application/json' \
  --data-binary @request.json \
  https://broker.issuer.example.com/renew
```
