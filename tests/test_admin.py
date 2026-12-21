import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from cert_broker.admin import main
from cert_broker.clients import ClientRegistry
from cert_broker.local_ca import LocalCaIssuer


@pytest.fixture
def admin_env(monkeypatch, tmp_path):
    monkeypatch.setenv("BROKER_DOMAIN", "example.com")
    monkeypatch.setenv("CERT_SOURCE", "local_ca")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CLIENTS_DIR", str(tmp_path / "shared-clients"))
    registry = ClientRegistry(tmp_path / "data", tmp_path / "shared-clients")
    registry.ensure_ca()
    return registry


def test_get_client_ca_exports_only_public_certificate(admin_env, capsys):
    assert main(["get-client-ca"]) == 0

    output = capsys.readouterr()
    assert output.out == admin_env.ca_cert_path.read_text()
    assert output.err == ""
    assert "PRIVATE KEY" not in output.out
    ca = x509.load_pem_x509_certificate(output.out.encode())
    cert_pem, _ = admin_env.add("lab123")
    x509.load_pem_x509_certificate(cert_pem.encode()).verify_directly_issued_by(ca)


def test_get_client_ca_yaml(admin_env, capsys):
    assert main(["get-client-ca", "--format", "yaml"]) == 0

    output = capsys.readouterr()
    ca_pem = admin_env.ca_cert_path.read_text()
    assert output.out == "client_ca_pem: |\n" + "".join(
        f"  {line}\n" for line in ca_pem.splitlines()
    )
    assert output.err == ""
    assert "PRIVATE KEY" not in output.out


def test_site_config_exports_distinct_ca_material_and_metadata(admin_env, capsys, tmp_path):
    issuer_path = LocalCaIssuer(tmp_path / "data").ensure_ca()
    issuer_pem = issuer_path.read_text()
    issuer_cert = x509.load_pem_x509_certificate(issuer_pem.encode())
    client_pem = admin_env.ca_cert_path.read_text()
    client_cert = x509.load_pem_x509_certificate(client_pem.encode())

    assert main(["site-config", "lab123"]) == 0

    output = capsys.readouterr()
    assert output.err == ""
    assert 'site_id: "lab123"' in output.out
    assert 'broker_url: "https://ca-broker.example.com/renew"' in output.out
    assert (
        "issuer_ca_pem: |\n" + "".join(f"  {line}\n" for line in issuer_pem.splitlines())
        in output.out
    )
    assert (
        "client_ca_pem: |\n" + "".join(f"  {line}\n" for line in client_pem.splitlines())
        in output.out
    )
    assert f"# Subject: {issuer_cert.subject.rfc4514_string()}" in output.out
    assert f"# SHA-256: {issuer_cert.fingerprint(hashes.SHA256()).hex(':').upper()}" in output.out
    assert f"# Subject: {client_cert.subject.rfc4514_string()}" in output.out
    assert f"# SHA-256: {client_cert.fingerprint(hashes.SHA256()).hex(':').upper()}" in output.out
    assert "HTTPS server trust:" in output.out
    assert "PRIVATE KEY" not in output.out


def test_route53_site_config_does_not_claim_a_private_issuer(
    admin_env, monkeypatch, capsys, tmp_path
):
    monkeypatch.setenv("CERT_SOURCE", "route53")
    monkeypatch.setenv("ACME_DIRECTORY_URL", "https://acme.test/directory")
    monkeypatch.setenv("ACME_CONTACT_EMAIL", "admin@example.com")

    assert main(["site-config", "lab123"]) == 0

    output = capsys.readouterr()
    assert "issuer_ca_pem:" not in output.out
    assert "configured public ACME issuer" in output.out
    assert "client_ca_pem: |" in output.out
    assert not (tmp_path / "data" / "issuer-ca").exists()


def test_root_help_lists_all_commands_and_options(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])

    assert exc_info.value.code == 0
    output = capsys.readouterr().out
    for entry in (
        "add-client",
        "remove-client",
        "list-clients",
        "get-client-ca",
        "site-config",
        "--csr FILE",
        "--replace",
        "--format {pem,yaml}",
    ):
        assert entry in output


def test_unknown_command_is_rejected_without_creating_a_login(admin_env, capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["get-client-ca-typo", "lab123"])

    assert exc_info.value.code == 2
    assert admin_env.all() == {}
    assert "invalid choice" in capsys.readouterr().err


def test_add_client_rejects_reserved_command_name_as_site_id(admin_env, capsys):
    assert main(["add-client", "get-client-ca"]) == 2

    assert admin_env.all() == {}
    assert "cannot be used as a site id" in capsys.readouterr().err


def test_get_client_ca_shared_across_broker_modes(admin_env, monkeypatch, capsys, tmp_path):
    assert main(["get-client-ca"]) == 0
    local_ca_output = capsys.readouterr().out

    monkeypatch.setenv("DATA_DIR", str(tmp_path / "route53-data"))
    monkeypatch.setenv("CERT_SOURCE", "route53")
    monkeypatch.setenv("ACME_DIRECTORY_URL", "https://acme.test/directory")
    monkeypatch.setenv("ACME_CONTACT_EMAIL", "admin@example.com")
    assert main(["get-client-ca"]) == 0
    assert capsys.readouterr().out == local_ca_output
    assert not (tmp_path / "route53-data").exists()


def test_get_client_ca_does_not_create_or_replace_missing_ca(admin_env, capsys):
    admin_env.ca_cert_path.unlink()
    ca_key_path = admin_env.ca_cert_path.with_name("ca.key")
    original_key = ca_key_path.read_bytes()

    assert main(["get-client-ca"]) == 1

    output = capsys.readouterr()
    assert output.out == ""
    assert "cannot read client CA certificate" in output.err
    assert not admin_env.ca_cert_path.exists()
    assert ca_key_path.read_bytes() == original_key


def test_get_client_ca_does_not_require_private_key(admin_env, capsys):
    admin_env.ca_cert_path.with_name("ca.key").unlink()

    assert main(["get-client-ca"]) == 0
    assert capsys.readouterr().out == admin_env.ca_cert_path.read_text()
    assert not admin_env.ca_cert_path.with_name("ca.key").exists()
