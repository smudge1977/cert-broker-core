import pytest
from cryptography import x509

from cert_broker.clients import ClientAuthError, ClientRegistry, ClientRegistryError
from tests.conftest import client_cert_der, make_csr_pem, new_key


def test_add_generates_key_and_authenticates(registry):
    cert_pem, key_pem = registry.add("site1")

    assert key_pem is not None and "PRIVATE KEY" in key_pem
    assert registry.authenticate(client_cert_der(cert_pem)) == "site1"


def test_add_with_csr_uses_csr_key_and_forces_cn(registry):
    key = new_key()
    cert_pem, key_pem = registry.add("site1", csr_pem=make_csr_pem("whatever", key=key))

    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    assert key_pem is None
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert cert.subject.rfc4514_string() == "CN=site1"


def test_duplicate_requires_replace_and_replace_revokes_old_cert(registry):
    old_cert, _ = registry.add("site1")
    with pytest.raises(ClientRegistryError):
        registry.add("site1")

    new_cert, _ = registry.add("site1", replace=True)

    assert registry.authenticate(client_cert_der(new_cert)) == "site1"
    with pytest.raises(ClientAuthError, match="superseded"):
        registry.authenticate(client_cert_der(old_cert))


def test_remove_revokes(registry):
    cert_pem, _ = registry.add("site1")
    assert registry.remove("site1")
    with pytest.raises(ClientAuthError, match="unknown client"):
        registry.authenticate(client_cert_der(cert_pem))


def test_cert_from_another_broker_with_same_cn_is_rejected(registry, tmp_path):
    other = ClientRegistry(tmp_path / "other")
    other.ensure_ca()
    registry.add("site1")
    foreign_cert, _ = other.add("site1")

    with pytest.raises(ClientAuthError):
        registry.authenticate(client_cert_der(foreign_cert))


def test_registries_can_share_client_ca_and_login_store(tmp_path):
    shared_dir = tmp_path / "shared-clients"
    primary = ClientRegistry(tmp_path / "primary-data", shared_dir)
    secondary = ClientRegistry(tmp_path / "secondary-data", shared_dir)
    primary.ensure_ca()
    cert_pem, _ = primary.add("lab123")

    secondary.ensure_ca()

    assert secondary.authenticate(client_cert_der(cert_pem)) == "lab123"
    assert secondary.ca_cert_path == primary.ca_cert_path


@pytest.mark.parametrize("site_id", ["../etc", "Site1", "", "a/b"])
def test_invalid_site_ids_rejected(registry, site_id):
    with pytest.raises(ClientRegistryError):
        registry.add(site_id)


def test_missing_client_cert(registry):
    with pytest.raises(ClientAuthError):
        registry.authenticate(None)
