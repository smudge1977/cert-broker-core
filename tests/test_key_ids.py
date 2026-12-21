"""Every certificate the broker issues passes strict X.509 verification.

Python 3.13+ verifies TLS with VERIFY_X509_STRICT by default, which refuses a CA
without a Subject Key Identifier and a leaf without an Authority Key Identifier.
These tests run `openssl verify -x509_strict`, which applies the same checks.
"""

import datetime
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from cert_broker.clients import ClientRegistry
from cert_broker.local_ca import LocalCaIssuer
from cert_broker.logging_util import OpLogger
from tests.conftest import make_csr_pem, new_key


def _openssl_with_strict() -> str:
    path = shutil.which("openssl")
    if not path:
        pytest.skip("openssl not installed")
    help_text = subprocess.run([path, "verify", "-help"], capture_output=True, text=True)
    if "x509_strict" not in help_text.stdout + help_text.stderr:
        pytest.skip("this openssl has no -x509_strict")
    return path


def _verify(
    tmp_path, ca_pem: str, cert_pem: str, *, strict: bool, purpose: str
) -> subprocess.CompletedProcess:
    ca_file = tmp_path / "verify-ca.pem"
    cert_file = tmp_path / "verify-cert.pem"
    ca_file.write_text(ca_pem)
    cert_file.write_text(cert_pem)
    args = [
        _openssl_with_strict(),
        "verify",
        "-purpose",
        purpose,
        "-CAfile",
        str(ca_file),
    ]
    if strict:
        args.append("-x509_strict")
    return subprocess.run(args + [str(cert_file)], capture_output=True, text=True)


def _issue_leaf(issuer: LocalCaIssuer, name: str = "gw.lab123.example.com") -> str:
    csr = x509.load_pem_x509_csr(make_csr_pem(name))
    fullchain = issuer.issue(
        csr.public_bytes(serialization.Encoding.DER), [name], OpLogger("test-key-ids")
    )
    leaf, _ = x509.load_pem_x509_certificates(fullchain.encode())
    return leaf.public_bytes(serialization.Encoding.PEM).decode()


def _write_legacy_ca(ca_dir, common_name: str):
    """Write a CA the way the broker did before key identifiers: no SKI, no AKI."""
    key = new_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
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
        .sign(key, hashes.SHA256())
    )
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "ca.key").write_text(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
    )
    (ca_dir / "ca.crt").write_text(cert.public_bytes(serialization.Encoding.PEM).decode())
    return cert, key


def _legacy_leaf(ca_cert, ca_key, eku) -> str:
    """A leaf signed the old way, with no key identifiers."""
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old-site")]))
        .issuer_name(ca_cert.subject)
        .public_key(new_key().public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _has_ski(pem: str) -> bool:
    cert = x509.load_pem_x509_certificate(pem.encode())
    try:
        cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        return True
    except x509.ExtensionNotFound:
        return False


def test_new_local_ca_and_leaf_pass_strict_verify(tmp_path):
    issuer = LocalCaIssuer(tmp_path)
    leaf_pem = _issue_leaf(issuer)
    ca_pem = issuer.ca_cert_path.read_text()

    result = _verify(tmp_path, ca_pem, leaf_pem, strict=True, purpose="sslserver")
    assert result.returncode == 0, result.stdout + result.stderr


def test_new_client_ca_and_login_pass_strict_verify(tmp_path):
    registry = ClientRegistry(tmp_path)
    registry.ensure_ca()
    login_pem, _ = registry.add("site1")

    result = _verify(
        tmp_path,
        registry.ca_cert_path.read_text(),
        login_pem,
        strict=True,
        purpose="sslclient",
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_strict_verify_refuses_the_old_certificates(tmp_path):
    """Plant: the check goes red on certificates built the old way."""
    ca_cert, ca_key = _write_legacy_ca(tmp_path / "plant", "plant CA")
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode()
    leaf_pem = _legacy_leaf(ca_cert, ca_key, ExtendedKeyUsageOID.CLIENT_AUTH)

    assert _verify(tmp_path, ca_pem, leaf_pem, strict=False, purpose="sslclient").returncode == 0
    assert _verify(tmp_path, ca_pem, leaf_pem, strict=True, purpose="sslclient").returncode != 0


def test_legacy_local_ca_is_reissued_from_the_same_key_and_old_leaves_still_chain(
    tmp_path,
):
    old_ca, old_key = _write_legacy_ca(tmp_path / "issuer-ca", "Cert Broker Local Issuing CA")
    old_leaf_pem = _legacy_leaf(old_ca, old_key, ExtendedKeyUsageOID.SERVER_AUTH)

    issuer = LocalCaIssuer(tmp_path)
    new_leaf_pem = _issue_leaf(issuer)
    new_ca_pem = issuer.ca_cert_path.read_text()
    new_ca = x509.load_pem_x509_certificate(new_ca_pem.encode())

    assert _has_ski(new_ca_pem)
    assert new_ca.subject == old_ca.subject
    assert new_ca.public_key().public_numbers() == old_key.public_key().public_numbers()
    assert new_ca.not_valid_after_utc == old_ca.not_valid_after_utc
    assert (
        (tmp_path / "issuer-ca" / "ca.key")
        .read_text()
        .startswith("-----BEGIN " + "PRIVATE KEY-----")
    )
    assert (
        _verify(tmp_path, new_ca_pem, old_leaf_pem, strict=False, purpose="sslserver").returncode
        == 0
    )
    result = _verify(tmp_path, new_ca_pem, new_leaf_pem, strict=True, purpose="sslserver")
    assert result.returncode == 0, result.stdout + result.stderr

    # A second load leaves the re-issued CA untouched.
    LocalCaIssuer(tmp_path).ensure_ca()
    assert issuer.ca_cert_path.read_text() == new_ca_pem


def test_legacy_client_ca_is_reissued_and_existing_logins_still_work(tmp_path):
    clients_dir = tmp_path / "clients"
    old_ca, old_key = _write_legacy_ca(clients_dir, "cert-broker client CA")
    registry = ClientRegistry(tmp_path)
    old_login_pem = _legacy_leaf(old_ca, old_key, ExtendedKeyUsageOID.CLIENT_AUTH)

    registry.ensure_ca()
    new_ca_pem = registry.ca_cert_path.read_text()
    new_ca = x509.load_pem_x509_certificate(new_ca_pem.encode())

    assert _has_ski(new_ca_pem)
    assert new_ca.subject == old_ca.subject
    assert new_ca.public_key().public_numbers() == old_key.public_key().public_numbers()
    assert (
        _verify(tmp_path, new_ca_pem, old_login_pem, strict=False, purpose="sslclient").returncode
        == 0
    )

    new_login_pem, _ = registry.add("site1")
    result = _verify(tmp_path, new_ca_pem, new_login_pem, strict=True, purpose="sslclient")
    assert result.returncode == 0, result.stdout + result.stderr
