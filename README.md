# cert-broker core

```mermaid
flowchart LR
    H["Host requiring a certificate<br/>No direct internet access<br/>No ACME, DNS, or API access"]
    B["cert-broker<br/>Only broker holds ACME and Route 53/API credentials"]
    A["ACME certificate authority"]
    D["Authoritative DNS / Route 53"]

    H -->|"mTLS login<br/>CSR only"| B
    B -->|"Authorized DNS-01 challenge"| A
    B -->|"Create/delete DNS TXT records"| D
    A -->|"Validate challenge over DNS"| D
    A -->|"Signed certificate chain"| B
    B -->|"Certificate + chain"| H
```

A containerized certificate broker that keeps ACME and DNS credentials at a trusted broker while certificate-requesting hosts retain their private service keys.

## At a glance

- **Core protocol:** mTLS login plus CSR in; certificate chain out.
- **Credential boundary:** ACME and cloud/DNS API credentials exist only at the broker.
- **Authorization:** login subtree by default, with optional controlled regex policies.
- **Issuers:** ACME DNS-01 through Route 53 and optional local private CA.
- **Clients:** Caddy is maintained in [cert-broker-caddy](https://github.com/smudge1977/cert-broker-caddy), and Dehydrated-compatible acquisition/deployment is maintained in [cert-broker-dehydrated](https://github.com/smudge1977/cert-broker-dehydrated).

## Documentation

- [Certificate renewal API](docs/API.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security policy](SECURITY.md)
- [Release process](RELEASING.md)
- [Changelog](CHANGELOG.md)

Published under the [Apache License 2.0](LICENSE).

## Quick start

Copy the example environment file, replace its domain, ACME, and Route 53 values, then run the published image with persistent state:

```sh
cp broker.env.example broker.env
docker run --name cert-broker \
  --env-file broker.env \
  --volume cert-broker-data:/data \
  --publish 8443:8443 \
  --restart unless-stopped \
  ghcr.io/smudge1977/cert-broker-core:v1.2.0
```

The broker listens on port `8443` and exposes the renewal endpoint at `/renew`. The image also runs a `127.0.0.1:8080/status` readiness listener for its built-in Docker healthcheck; port 8080 is not exposed. If a proxy is used for 8443, preserve the end-to-end mTLS connection with TCP/TLS passthrough; do not terminate and re-originate it unless the identity semantics are deliberately preserved. Keep `broker.env` private because it contains the Route 53 API credentials.

For local development:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
pytest
docker build -t cert-broker-core:local .
```

Published images are available from `ghcr.io/smudge1977/cert-broker-core`. Production consumers should pin an immutable version or digest. The latest documented product release is `1.2.0`.
