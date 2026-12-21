"""Subject and Authority Key Identifiers for the broker's certificates.

Python 3.13 and later verify TLS with VERIFY_X509_STRICT by default, which refuses a
CA certificate without a Subject Key Identifier and a leaf without an Authority Key
Identifier. openssl, curl and browsers accept them, so the gap only shows up in
Python clients. Every certificate the broker builds now carries both, and a CA
certificate issued before this change is re-issued from its existing key on load.
"""

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def with_ca_key_ids(builder: x509.CertificateBuilder, public_key) -> x509.CertificateBuilder:
    """Add SKI and AKI to a self-signed CA certificate."""
    return builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
    ).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key), critical=False)


def with_leaf_key_ids(
    builder: x509.CertificateBuilder, public_key, ca_cert: x509.Certificate
) -> x509.CertificateBuilder:
    """Add SKI for the leaf key and an AKI that points at the issuing CA."""
    try:
        ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
    except x509.ExtensionNotFound:
        aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())
    return builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
    ).add_extension(aki, critical=False)


def reissue_ca_with_key_ids(
    cert: x509.Certificate, key: ec.EllipticCurvePrivateKey
) -> x509.Certificate | None:
    """Return the CA certificate re-issued with SKI and AKI, or None if it already has an SKI.

    The re-issued certificate keeps the same key, subject and validity window, so every
    certificate the CA already signed still chains to it. Only the serial number changes.
    """
    try:
        cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        return None
    except x509.ExtensionNotFound:
        pass
    builder = (
        x509.CertificateBuilder()
        .subject_name(cert.subject)
        .issuer_name(cert.issuer)
        .public_key(cert.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(cert.not_valid_before_utc)
        .not_valid_after(cert.not_valid_after_utc)
    )
    for ext in cert.extensions:
        if isinstance(ext.value, (x509.SubjectKeyIdentifier, x509.AuthorityKeyIdentifier)):
            continue
        builder = builder.add_extension(ext.value, critical=ext.critical)
    return with_ca_key_ids(builder, cert.public_key()).sign(key, hashes.SHA256())
