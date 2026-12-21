"""Issue site certificates from a persistent, instance-local CA."""

import datetime
import re
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .fsutil import atomic_write
from .key_ids import reissue_ca_with_key_ids, with_ca_key_ids, with_leaf_key_ids
from .logging_util import OpLogger

_DNS_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class LocalCaIssuer:
    """Sign authorized CSRs using a persistent CA key kept inside the data volume."""

    def __init__(self, data_dir: Path):
        self._ca_dir = data_dir / "issuer-ca"
        self.ca_cert_path = self._ca_dir / "ca.crt"
        self._ca_key_path = self._ca_dir / "ca.key"
        self._lock = threading.Lock()

    def _load_or_create_ca(self) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        if self.ca_cert_path.exists() != self._ca_key_path.exists():
            raise RuntimeError("local issuer CA is incomplete; both ca.crt and ca.key must exist")
        if not self.ca_cert_path.exists():
            key = ec.generate_private_key(ec.SECP256R1())
            now = datetime.datetime.now(datetime.timezone.utc)
            subject = x509.Name(
                [x509.NameAttribute(NameOID.COMMON_NAME, "Cert Broker Local Issuing CA")]
            )
            builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=3650))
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
            # Persist key first. If interrupted before the cert is written, fail closed
            # on next start rather than silently rotating a CA that sites may trust.
            atomic_write(
                self._ca_key_path,
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ).decode(),
                mode=0o600,
            )
            atomic_write(
                self.ca_cert_path,
                cert.public_bytes(serialization.Encoding.PEM).decode(),
                mode=0o644,
            )
            return cert, key

        cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        loaded_key = serialization.load_pem_private_key(
            self._ca_key_path.read_bytes(), password=None
        )
        cert_public_key = cert.public_key()
        if not isinstance(loaded_key, ec.EllipticCurvePrivateKey):
            raise RuntimeError("local issuer CA key must be an elliptic-curve private key")
        if not isinstance(cert_public_key, ec.EllipticCurvePublicKey):
            raise RuntimeError("local issuer CA certificate must use an elliptic-curve public key")
        key = loaded_key
        if cert_public_key.public_numbers() != key.public_key().public_numbers():
            raise RuntimeError(
                "local issuer CA certificate and key do not match or use an unsupported key"
            )
        # A CA created before key identifiers were added is re-issued from the same key,
        # subject and validity, so every leaf it already signed still chains to it.
        upgraded = reissue_ca_with_key_ids(cert, key)
        if upgraded is not None:
            atomic_write(
                self.ca_cert_path,
                upgraded.public_bytes(serialization.Encoding.PEM).decode(),
                mode=0o644,
            )
            cert = upgraded
        return cert, key

    def ensure_ca(self) -> Path:
        """Create the persistent local CA if needed and return its public certificate path."""
        with self._lock:
            self._load_or_create_ca()
        return self.ca_cert_path

    def issue(self, csr_der: bytes, names: list[str], log: OpLogger) -> str:
        """Issue a 90-day leaf certificate containing exactly the authorized DNS names."""
        if not names or any(
            len(name) > 253 or any(not _DNS_LABEL_RE.fullmatch(label) for label in name.split("."))
            for name in names
        ):
            raise ValueError("local issuer requires valid, non-wildcard DNS names")
        csr = x509.load_der_x509_csr(csr_der)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")

        with self._lock:
            ca_cert, ca_key = self._load_or_create_ca()
            now = datetime.datetime.now(datetime.timezone.utc)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
            builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(ca_cert.subject)
                .public_key(csr.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=90))
                .add_extension(
                    x509.SubjectAlternativeName([x509.DNSName(name) for name in names]),
                    critical=False,
                )
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(
                    x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                    critical=False,
                )
            )
            leaf = with_leaf_key_ids(builder, csr.public_key(), ca_cert).sign(
                ca_key, hashes.SHA256()
            )
            log.audit(f"issued locally signed certificate names={names}")
            return (
                leaf.public_bytes(serialization.Encoding.PEM).decode()
                + ca_cert.public_bytes(serialization.Encoding.PEM).decode()
            )
