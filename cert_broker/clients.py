"""Client "logins": an internal CA that signs per-site mTLS client certs, plus a registry
of which site_ids exist and the serial of their current cert.

TLS verifies the chain to the CA; `authenticate` then checks the presented cert is the
*current* one for that site, so `remove` or re-issuing (`add --replace`) revokes old certs
without a CRL.
"""

import datetime
import json
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .fsutil import atomic_write
from .key_ids import reissue_ca_with_key_ids, with_ca_key_ids, with_leaf_key_ids

SITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
CLIENT_CERT_DAYS = 3650
CA_CERT_DAYS = 7300


class ClientAuthError(Exception):
    pass


class ClientRegistryError(ValueError):
    pass


def _key_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class ClientRegistry:
    def __init__(self, data_dir: Path, clients_dir: Path | None = None):
        self._dir = clients_dir or data_dir / "clients"
        self.ca_cert_path = self._dir / "ca.crt"
        self._ca_key_path = self._dir / "ca.key"
        self._registry_path = self._dir / "registry.json"

    # -- CA ---------------------------------------------------------------------------

    def ensure_ca(self) -> None:
        if self.ca_cert_path.exists() and self._ca_key_path.exists():
            # A CA created before key identifiers were added is re-issued from the same key,
            # subject and validity, so every login it already signed still chains to it.
            cert, key = self._load_ca()
            upgraded = reissue_ca_with_key_ids(cert, key)
            if upgraded is not None:
                atomic_write(self.ca_cert_path, _cert_pem(upgraded))
            return
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cert-broker client CA")])
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=CA_CERT_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        cert = with_ca_key_ids(builder, key.public_key()).sign(key, hashes.SHA256())
        atomic_write(self._ca_key_path, _key_pem(key), mode=0o600)
        atomic_write(self.ca_cert_path, _cert_pem(cert))

    def _load_ca(self) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        key = serialization.load_pem_private_key(self._ca_key_path.read_bytes(), password=None)
        assert isinstance(key, ec.EllipticCurvePrivateKey)
        return cert, key

    # -- registry ---------------------------------------------------------------------

    def all(self) -> dict[str, dict]:
        if not self._registry_path.exists():
            return {}
        return json.loads(self._registry_path.read_text(encoding="utf-8"))

    def _save(self, registry: dict[str, dict]) -> None:
        atomic_write(
            self._registry_path,
            json.dumps(registry, indent=2, sort_keys=True),
            mode=0o600,
        )

    def add(
        self, site_id: str, csr_pem: bytes | None = None, replace: bool = False
    ) -> tuple[str, str | None]:
        """Issue a client cert for site_id. Returns (cert_pem, key_pem or None if a CSR was given)."""
        if not SITE_ID_RE.match(site_id):
            raise ClientRegistryError(
                f"invalid site id {site_id!r} (lowercase letters, digits, '-')"
            )
        registry = self.all()
        if site_id in registry and not replace:
            raise ClientRegistryError(f"{site_id} already exists (use --replace to re-issue)")

        key_pem = None
        if csr_pem is not None:
            csr = x509.load_pem_x509_csr(csr_pem)
            if not csr.is_signature_valid:
                raise ClientRegistryError("CSR signature is invalid")
            public_key = csr.public_key()
        else:
            key = ec.generate_private_key(ec.SECP256R1())
            public_key = key.public_key()
            key_pem = _key_pem(key)

        ca_cert, ca_key = self._load_ca()
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, site_id)]))
            .issuer_name(ca_cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=CLIENT_CERT_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        )
        cert = with_leaf_key_ids(builder, public_key, ca_cert).sign(ca_key, hashes.SHA256())
        registry[site_id] = {
            "serial": format(cert.serial_number, "x"),
            "issued_at": now.isoformat(),
        }
        self._save(registry)
        return _cert_pem(cert), key_pem

    def remove(self, site_id: str) -> bool:
        registry = self.all()
        if registry.pop(site_id, None) is None:
            return False
        self._save(registry)
        return True

    def authenticate(self, cert_der: bytes | None) -> str:
        """Returns the site_id for a TLS-verified client cert."""
        if not cert_der:
            raise ClientAuthError("client certificate required")
        cert = x509.load_der_x509_certificate(cert_der)
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        site_id = str(cns[0].value) if cns else ""
        entry = self.all().get(site_id)
        if entry is None:
            raise ClientAuthError(f"unknown client {site_id!r}")
        if entry["serial"] != format(cert.serial_number, "x"):
            raise ClientAuthError(f"client {site_id!r} presented a superseded certificate")
        return site_id
