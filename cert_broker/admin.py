"""Manage client logins. Run inside the container, e.g.:

  docker exec cert-broker broker-admin add-client lab181 > lab181.pem
  docker exec -i cert-broker broker-admin add-client lab181 --csr - < lab181.csr > lab181.crt
  docker exec cert-broker broker-admin list-clients
  docker exec cert-broker broker-admin remove-client lab181
    docker exec cert-broker broker-admin get-client-ca --format yaml
    docker exec cert-broker broker-admin site-config lab181

In route53 mode login lab181 may request lab181.<domain> and any name under it.
Controlled logins may override that scope with patterns from CONTROLLED_LOGIN_POLICIES.

Without --csr, stdout is the new private key followed by the cert (a single PEM that
`curl --cert` accepts). With --csr, stdout is just the cert and the key never leaves the site.
"""

import argparse
import json
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .clients import SITE_ID_RE, ClientRegistry, ClientRegistryError
from .config import Config

_ADMIN_COMMANDS = {
    "add-client",
    "remove-client",
    "list-clients",
    "get-client-ca",
    "site-config",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="broker-admin",
        description="Manage broker mTLS logins and export public broker trust material.",
        epilog=(
            "Commands and options:\n"
            "  add-client SITE_ID [--csr FILE] [--replace]\n"
            "  remove-client SITE_ID\n"
            "  list-clients\n"
            "  get-client-ca [--format {pem,yaml}]\n"
            "  site-config SITE_ID\n"
            "Command names are reserved and cannot be site IDs. Unknown commands are rejected.\n"
            "Run 'broker-admin COMMAND --help' for command details."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    add = sub.add_parser("add-client", help="issue a client login (mTLS cert)")
    add.add_argument("site_id")
    add.add_argument("--csr", help="sign this CSR file ('-' for stdin) instead of generating a key")
    add.add_argument(
        "--replace",
        action="store_true",
        help="re-issue; the previous cert stops working",
    )

    rm = sub.add_parser("remove-client", help="revoke a client login")
    rm.add_argument("site_id")

    sub.add_parser("list-clients")

    ca = sub.add_parser(
        "get-client-ca",
        help="export the public CA certificate that signs client logins",
    )
    ca.add_argument(
        "--format",
        choices=("pem", "yaml"),
        default="pem",
        help="output format (default: pem)",
    )

    site_config = sub.add_parser(
        "site-config",
        help="print copy-ready site broker settings and public CA details",
        description="Print site broker settings, public CA certificates, subjects and SHA-256 fingerprints.",
    )
    site_config.add_argument("site_id", help="authorized site login ID")

    args = parser.parse_args(argv)
    config = Config.from_env()
    registry = ClientRegistry(config.data_dir, config.clients_dir)

    if args.command == "get-client-ca":
        try:
            ca_pem = registry.ca_cert_path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot read client CA certificate: {exc}", file=sys.stderr)
            return 1
        if args.format == "yaml":
            sys.stdout.write("client_ca_pem: |\n")
            for line in ca_pem.splitlines():
                sys.stdout.write(f"  {line}\n")
        else:
            sys.stdout.write(ca_pem)
        return 0

    if args.command == "site-config":
        if not SITE_ID_RE.fullmatch(args.site_id):
            print(
                "error: site id must contain lowercase letters, digits, or hyphens",
                file=sys.stderr,
            )
            return 1

        try:
            client_ca_pem = registry.ca_cert_path.read_text(encoding="utf-8")
            client_ca = x509.load_pem_x509_certificate(client_ca_pem.encode())
            issuer_ca_pem = None
            issuer_ca = None
            if config.cert_source == "local_ca":
                issuer_path = config.data_dir / "issuer-ca" / "ca.crt"
                issuer_ca_pem = issuer_path.read_text(encoding="utf-8")
                issuer_ca = x509.load_pem_x509_certificate(issuer_ca_pem.encode())
        except OSError as exc:
            print(f"error: cannot read broker CA certificate: {exc}", file=sys.stderr)
            return 1
        except ValueError as exc:
            print(f"error: invalid broker CA certificate: {exc}", file=sys.stderr)
            return 1

        def write_pem_field(key: str, pem: str) -> None:
            sys.stdout.write(f"{key}: |\n")
            for line in pem.splitlines():
                sys.stdout.write(f"  {line}\n")

        sys.stdout.write(f"site_id: {json.dumps(args.site_id)}\n")
        sys.stdout.write(f"broker_url: {json.dumps(f'https://{config.hostname}/renew')}\n")
        if issuer_ca is not None and issuer_ca_pem is not None:
            sys.stdout.write("# Service-certificate issuer CA\n")
            sys.stdout.write(f"# Subject: {issuer_ca.subject.rfc4514_string()}\n")
            sys.stdout.write(
                f"# SHA-256: {issuer_ca.fingerprint(hashes.SHA256()).hex(':').upper()}\n"
            )
            write_pem_field("issuer_ca_pem", issuer_ca_pem)
        else:
            sys.stdout.write(
                "# Service certificates use the configured public ACME issuer; no private issuer CA to export.\n"
            )

        sys.stdout.write(
            "# mTLS client-login CA; not the service-certificate issuer or HTTPS server trust.\n"
        )
        sys.stdout.write(f"# Subject: {client_ca.subject.rfc4514_string()}\n")
        sys.stdout.write(f"# SHA-256: {client_ca.fingerprint(hashes.SHA256()).hex(':').upper()}\n")
        write_pem_field("client_ca_pem", client_ca_pem)
        if config.server_cert_file:
            sys.stdout.write(
                "# HTTPS server trust: a separate server certificate chain is configured. "
                "Verify it against trusted roots; this export does not provide its trust anchor.\n"
            )
        elif config.cert_source == "local_ca":
            sys.stdout.write(
                "# HTTPS server trust: the broker TLS certificate is issued by the service issuer CA above. "
                "That public CA can anchor both certificate flows; retain hostname verification.\n"
            )
        else:
            sys.stdout.write(
                "# HTTPS server trust: the broker TLS certificate uses ACME. "
                "Verify it using the host's normal public trust roots; do not set server_ca_pem.\n"
            )
        return 0

    if args.command == "add-client" and args.site_id in _ADMIN_COMMANDS:
        print(
            f"error: {args.site_id!r} is a broker-admin command name and cannot be used as a site id",
            file=sys.stderr,
        )
        return 2

    registry.ensure_ca()

    if args.command == "list-clients":
        print(json.dumps(registry.all(), indent=2, sort_keys=True))
        return 0

    if args.command == "remove-client":
        if not registry.remove(args.site_id):
            print(f"no such client: {args.site_id}", file=sys.stderr)
            return 1
        print(f"removed {args.site_id}", file=sys.stderr)
        return 0

    csr_pem = None
    if args.csr == "-":
        csr_pem = sys.stdin.buffer.read()
    elif args.csr:
        with open(args.csr, "rb") as fh:
            csr_pem = fh.read()

    try:
        cert_pem, key_pem = registry.add(args.site_id, csr_pem, replace=args.replace)
    except (ClientRegistryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    sys.stdout.write((key_pem or "") + cert_pem)
    patterns = (config.controlled_login_policies or {}).get(args.site_id)
    if patterns is None:
        print(
            f"issued login for {args.site_id} (names: {args.site_id}.{config.domain} and below)",
            file=sys.stderr,
        )
    else:
        print(
            f"issued controlled login for {args.site_id} (regex patterns: {json.dumps(patterns)})",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
