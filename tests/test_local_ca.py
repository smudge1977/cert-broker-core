import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cert_broker.local_ca import LocalCaIssuer
from cert_broker.logging_util import OpLogger
from tests.conftest import make_csr_pem


def test_local_ca_issues_csr_public_key_and_authorized_names(tmp_path):
    issuer = LocalCaIssuer(tmp_path)
    csr = x509.load_pem_x509_csr(
        make_csr_pem("lab123.issuer.example.com", sans=["thing.lab123.issuer.example.com"])
    )

    fullchain = issuer.issue(
        csr.public_bytes(serialization.Encoding.DER),
        ["lab123.issuer.example.com", "thing.lab123.issuer.example.com"],
        OpLogger("test-local-ca"),
    )
    leaf, ca_cert = x509.load_pem_x509_certificates(fullchain.encode())

    assert leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == csr.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName) == [
        "lab123.issuer.example.com",
        "thing.lab123.issuer.example.com",
    ]
    assert leaf.issuer == ca_cert.subject
    ca_public_key = ca_cert.public_key()
    assert isinstance(ca_public_key, ec.EllipticCurvePublicKey)
    ca_public_key.verify(
        leaf.signature,
        leaf.tbs_certificate_bytes,
        ec.ECDSA(leaf.signature_hash_algorithm),
    )
    assert ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert issuer.ca_cert_path.read_text().startswith("-----BEGIN CERTIFICATE-----")
    assert (issuer.ca_cert_path.parent / "ca.key").stat().st_mode & 0o777 == 0o600


def test_local_ca_is_persistent_across_issuer_instances(tmp_path):
    first = LocalCaIssuer(tmp_path)
    first_ca_path = first.ensure_ca()
    original_ca = first_ca_path.read_bytes()

    second = LocalCaIssuer(tmp_path)
    second.ensure_ca()

    assert second.ca_cert_path.read_bytes() == original_ca


def test_local_ca_rejects_wildcard_name(tmp_path):
    issuer = LocalCaIssuer(tmp_path)
    csr = x509.load_pem_x509_csr(make_csr_pem("*.issuer.example.com"))

    with pytest.raises(ValueError, match="non-wildcard"):
        issuer.issue(
            csr.public_bytes(serialization.Encoding.DER),
            ["*.issuer.example.com"],
            OpLogger("test"),
        )
