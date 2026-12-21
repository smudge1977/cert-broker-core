"""CSR parsing and the names it requests."""

import re

from cryptography import x509
from cryptography.x509.oid import NameOID


class CsrValidationError(ValueError):
    pass


DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_dns_name(name: str) -> bool:
    if len(name) > 253 or name != name.lower() or name.startswith(".") or name.endswith("."):
        return False
    return all(DNS_LABEL_RE.fullmatch(label) for label in name.split("."))


def parse_csr(pem_bytes: bytes) -> x509.CertificateSigningRequest:
    try:
        csr = x509.load_pem_x509_csr(pem_bytes)
    except ValueError as exc:
        raise CsrValidationError(f"could not parse CSR: {exc}") from exc
    if not csr.is_signature_valid:
        raise CsrValidationError("CSR signature is invalid")
    return csr


def csr_names(csr: x509.CertificateSigningRequest) -> list[str]:
    """CN plus DNS SANs, lowercased, de-duplicated, CN first."""
    names: list[str] = []
    for cn in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        names.append(str(cn.value).lower())
    try:
        ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names.extend(n.lower() for n in ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    names = list(dict.fromkeys(names))
    if not names:
        raise CsrValidationError("CSR has no Common Name or DNS SANs")
    if any("*" in name for name in names):
        raise CsrValidationError("wildcard names are not supported")
    if any(not _valid_dns_name(name) for name in names):
        raise CsrValidationError("CSR contains an invalid DNS name")
    return names
