#!/usr/bin/env python3
"""Verify live client endpoints and the private-key custody boundary."""

import argparse
import hashlib
import json
import socket
import ssl
import subprocess
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization


DEHYDRATED_KEY_DIGEST = r"""
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives import serialization

key = serialization.load_pem_private_key(Path('/run/dehydrated/site.key').read_bytes(), password=None)
public = key.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
print(hashlib.sha256(public).hexdigest())
"""


BROKER_KEY_SCAN = r"""
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization

targets = set(sys.argv[1:])
for path in Path('/data').rglob('*'):
    if not path.is_file():
        continue
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        continue
    public = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    import hashlib
    if hashlib.sha256(public).hexdigest() in targets:
        print(f'service private key unexpectedly exists in broker storage: {path}')
        raise SystemExit(1)
print('broker storage contains neither served service private key')
"""


def spki_digest(public_key) -> str:
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def cert_fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def dehydrated_key_digest(compose: list[str]) -> str:
    result = subprocess.run(
        compose
        + [
            "exec",
            "-T",
            "dehydrated",
            "/opt/cert-broker-venv/bin/python",
            "-c",
            DEHYDRATED_KEY_DIGEST,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def tls_request(
    host: str, port: int, path: str, ca_file: Path, expected: bytes, timeout: int = 300
):
    context = ssl.create_default_context(cafile=str(ca_file))
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=host) as connection:
                    cert_der = connection.getpeercert(binary_form=True)
                    request = (
                        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                    ).encode()
                    connection.sendall(request)
                    response = bytearray()
                    while True:
                        chunk = connection.recv(4096)
                        if not chunk:
                            break
                        response.extend(chunk)
            if not response.startswith(b"HTTP/1.1 200") and not response.startswith(b"HTTP/2 200"):
                raise RuntimeError(f"{host} returned a non-200 response: {bytes(response[:120])!r}")
            if expected not in response:
                raise RuntimeError(f"{host} response did not contain expected body {expected!r}")
            return x509.load_der_x509_certificate(cert_der)
        except (OSError, ssl.SSLError, RuntimeError) as exc:
            last_error = exc
            time.sleep(2)
    raise RuntimeError(f"timed out waiting for verified HTTPS at {host}:{port}: {last_error}")


def load_leaf(path: Path) -> x509.Certificate:
    certs = x509.load_pem_x509_certificates(path.read_bytes())
    if not certs:
        raise RuntimeError(f"no certificate found in {path}")
    return certs[0]


def scan_caddy_storage(directory: Path, expected_digest: str) -> bool:
    for path in directory.rglob("*"):
        if not path.is_file():
            continue
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        except (OSError, ValueError, TypeError):
            continue
        if spki_digest(key.public_key()) == expected_digest:
            print(
                f"Caddy storage retains the key for its served certificate ({path.relative_to(directory)})"
            )
            return True
    return False


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--issuer", choices=("local-ca", "pebble"), required=True)
    parser.add_argument("--site-root", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--compose-project", required=True)
    parser.add_argument("--compose-file", action="append", required=True)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--expect-renewal-from", type=Path)
    parser.add_argument("--expect-stable-from", type=Path)
    args = parser.parse_args()

    caddy_cert = tls_request(
        "caddy.integration.test", 18443, "/", args.site_root, b"caddy-integration-ok"
    )
    dehydrated_cert = tls_request(
        "dehydrated.integration.test",
        18444,
        "/health",
        args.site_root,
        b"nginx-integration-ok",
    )
    caddy_pem = args.runtime / "caddy-served.pem"
    dehydrated_pem = args.runtime / "dehydrated-served.pem"
    caddy_pem.write_bytes(caddy_cert.public_bytes(serialization.Encoding.PEM))
    dehydrated_pem.write_bytes(dehydrated_cert.public_bytes(serialization.Encoding.PEM))

    caddy_names = caddy_cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName)
    dehydrated_names = dehydrated_cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName)
    if "caddy.integration.test" not in caddy_names:
        raise RuntimeError(f"Caddy served unexpected DNS names: {caddy_names}")
    if "dehydrated.integration.test" not in dehydrated_names:
        raise RuntimeError(f"nginx served unexpected DNS names: {dehydrated_names}")

    compose = ["docker", "compose", "-p", args.compose_project]
    for compose_file in args.compose_file:
        compose.extend(["-f", compose_file])
    caddy_digest = spki_digest(caddy_cert.public_key())
    dehydrated_digest = spki_digest(dehydrated_cert.public_key())
    if dehydrated_key_digest(compose) != dehydrated_digest:
        raise RuntimeError(
            "nginx served certificate does not match the Dehydrated-side private key"
        )

    fingerprints = {
        "caddy": cert_fingerprint(caddy_cert),
        "dehydrated": cert_fingerprint(dehydrated_cert),
    }
    if args.expect_renewal_from:
        previous = json.loads(args.expect_renewal_from.read_text(encoding="utf-8"))
        if fingerprints["caddy"] != previous["caddy"]:
            raise RuntimeError("Caddy certificate changed during the Dehydrated re-issuance test")
        if fingerprints["dehydrated"] == previous["dehydrated"]:
            raise RuntimeError("Dehydrated re-issuance did not replace the served certificate")
    if args.expect_stable_from:
        previous = json.loads(args.expect_stable_from.read_text(encoding="utf-8"))
        if fingerprints != previous:
            raise RuntimeError("a client certificate changed across rollback or service restart")

    storage = args.runtime / "caddy-storage"
    storage.mkdir(exist_ok=True)
    subprocess.run(compose + ["cp", "caddy:/data/.", str(storage)], check=True)
    if not scan_caddy_storage(storage, caddy_digest):
        raise RuntimeError(
            "Caddy storage does not contain the private key for its served certificate"
        )

    subprocess.run(
        compose
        + [
            "exec",
            "-T",
            "broker",
            "/venv/bin/python",
            "-c",
            BROKER_KEY_SCAN,
            caddy_digest,
            dehydrated_digest,
        ],
        check=True,
    )
    args.record.write_text(json.dumps(fingerprints, indent=2) + "\n", encoding="utf-8")
    print(f"Caddy served a verified certificate issued by {args.issuer}")
    print(f"nginx served a verified certificate issued by {args.issuer}")
    print("both clients retained their service private keys outside the broker")


if __name__ == "__main__":
    main()
