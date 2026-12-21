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
- **Clients:** The Caddy issuer is maintained in [cert-broker-caddy](https://github.com/smudge1977/cert-broker-caddy); the standalone CSR client and nginx deployment helper are maintained in [cert-broker-client](https://github.com/smudge1977/cert-broker-client).

## Why no Certbot plugin?

Certbot's [authenticator and installer plugins](https://eff-certbot.readthedocs.io/en/stable/using.html#getting-certificates-and-choosing-plugins) operate within its ACME issuance and installation workflow. Cert-broker instead owns the ACME order and DNS challenge; clients submit a CSR to the broker over mTLS. An authenticator alone would not replace Certbot's ACME workflow, and an installer alone would not obtain a certificate from the broker.

There is currently no broker-backed Certbot plugin. The [Caddy issuer](https://github.com/smudge1977/cert-broker-caddy) uses Caddy's certificate lifecycle, while [cert-broker-client](https://github.com/smudge1977/cert-broker-client) provides one-shot CSR submission and an nginx deployment helper; it requires separate key and CSR generation, scheduling and deployment orchestration. It is not a Dehydrated plugin. This is a scope and design choice, not a claim that Certbot is insecure or that integration would be impossible.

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
python -m pip install -r requirements-quality.txt
pre-commit install
pre-commit run --all-files
pytest
docker build -t cert-broker-core:local .
```

The hooks check formatting, Python lint, YAML, workflows, conflict markers,
sensitive file paths, and staged secrets. Go is required to build the
secret-scanning and workflow-lint hooks. CI also scans Git history with redacted
output, audits Python dependencies, lints the production Dockerfile, and scans
the built image. To reproduce those additional checks locally, install Gitleaks
8.30.1, Hadolint 2.15.1, Trivy, and Docker, then run:

```sh
gitleaks git --redact --no-banner --log-level warn
pip-audit -r requirements-dev.txt
hadolint Dockerfile
trivy image --scanners vuln --exit-code 1 cert-broker-core:local
```

All checks must pass. If a hook reports a sensitive path, inspect staged
filenames privately; do not copy private material into an issue or log.

## Cross-client integration test

GitHub Actions runs the broker with both supported issuer paths and verifies certificates served by Caddy and nginx after the standalone CSR client deploys them. The harness currently pins the client's original `v0.1.0` release, whose package and command use the former `cert-broker-dehydrated` name; the renamed client has not yet been released. The test does not run Dehydrated or exercise automatic expiry-driven renewal. The same test can be run locally on an Ubuntu host with Docker Compose:

```sh
python3 -m pip install -r requirements-dev.txt
integration/test-integration.sh --check
integration/test-integration.sh --run --issuer both
```

The `local-ca` lane exercises the complete broker/client/deployment path without external services. The `pebble` lane runs the broker's ACME DNS-01 flow against Pebble, a local ACME test CA, and Pebble's disposable DNS challenge server. Its DNS adapter is mounted only into the integration container; it is not part of the production broker image or Route 53 provider. No AWS credentials, production DNS, or external ACME account are used. Pebble is not a production CA. The test verifies normal TLS certificate validation, the actual certificates served by both clients, and that each service private key remains outside broker storage.

To retain the temporary test credentials and Compose data for local debugging, add `--keep`; these files are sensitive test material and must not be uploaded or committed. CI always removes the temporary stack and volumes.

Published images are available from `ghcr.io/smudge1977/cert-broker-core`. Production consumers should pin an immutable version or digest. The latest documented product release is `1.2.0`.
