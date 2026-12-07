# Security policy

Report vulnerabilities privately through GitHub Security Advisories for this repository. Do not open a public issue for suspected vulnerabilities.

Include the affected version, deployment mode, reproduction steps, impact, and any proposed mitigation. Never include private keys, client certificates, cloud credentials, or production domain details.

The broker deliberately handles sensitive certificate issuance state. Keep client CA and issuer CA private keys protected, retain normal broker HTTPS verification, and pin container versions or digests in production deployments.
