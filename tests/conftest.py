import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cert_broker.clients import ClientRegistry
from cert_broker.config import Config

DOMAIN = "example.com"


def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def key_pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def make_csr_pem(common_name: str, sans: list[str] | None = None, key=None) -> bytes:
    key = key or new_key()
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]), critical=False
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def make_fullchain_pem(names: list[str], key=None) -> str:
    """Self-signed leaf + a dummy 'intermediate', standing in for an ACME fullchain."""
    key = key or new_key()
    now = datetime.datetime.now(datetime.timezone.utc)

    def build(cn: str, sans: list[str] | None):
        b = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=90))
        )
        if sans:
            b = b.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]),
                critical=False,
            )
        return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

    return build(names[0], names) + build("Fake Intermediate", None)


def client_cert_der(cert_pem: str) -> bytes:
    return x509.load_pem_x509_certificate(cert_pem.encode()).public_bytes(
        serialization.Encoding.DER
    )


@pytest.fixture
def registry(tmp_path) -> ClientRegistry:
    reg = ClientRegistry(tmp_path)
    reg.ensure_ca()
    return reg


@pytest.fixture
def route53_config(tmp_path) -> Config:
    return Config(
        domain=DOMAIN,
        cert_source="route53",
        hostname=f"ca-broker.{DOMAIN}",
        data_dir=tmp_path,
        acme_directory_url="https://acme.test/directory",
        acme_contact_email="a@example.com",
    )
