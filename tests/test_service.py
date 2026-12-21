import json
from dataclasses import replace

import pytest

from cert_broker.config import Config, ConfigError
from cert_broker.issuers import AcmeIssuer
from cert_broker.local_ca import LocalCaIssuer
from cert_broker.logging_util import OpLogger
from cert_broker.service import Broker
from tests.conftest import client_cert_der, make_csr_pem, make_fullchain_pem


class FakeAcmeIssuer:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls: list[list[str]] = []

    def issue(self, csr_der, names, log):
        if self.fail:
            raise RuntimeError("boom")
        self.calls.append(names)
        return make_fullchain_pem(names)


@pytest.fixture
def site1(registry):
    cert_pem, _ = registry.add("lab181")
    return client_cert_der(cert_pem)


def body(csr_pem: bytes) -> bytes:
    return json.dumps({"csr_pem": csr_pem.decode()}).encode()


# -- route53 / CSR mode ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("domain", "source"),
    [
        ("primary.example.com", "route53"),
        ("issuer.example.com", "local_ca"),
        ("site.issuer.example.com", "route53"),
    ],
)
def test_enst184_login_owns_base_name_on_each_broker(route53_config, registry, domain, source):
    config = replace(route53_config, domain=domain, hostname=f"broker.{domain}", cert_source=source)
    login, _ = registry.add("enst184")
    name = f"enst184.{domain}"
    issuer = LocalCaIssuer(config.data_dir) if source == "local_ca" else FakeAcmeIssuer()

    status, resp = Broker(config, registry, issuer).renew(
        client_cert_der(login), body(make_csr_pem(name))
    )

    assert status == 200
    assert resp["site_id"] == "enst184"
    assert resp["names"] == [name]
    assert "private_key_pem" not in resp


def test_csr_mode_issues_certificate(route53_config, registry, site1):
    acme = FakeAcmeIssuer()
    broker = Broker(route53_config, registry, acme=acme)

    status, resp = broker.renew(
        site1,
        body(make_csr_pem("lab181.example.com", sans=["thing.lab181.example.com"])),
    )

    assert status == 200
    assert resp["type"] == "certificate"
    assert "private_key_pem" not in resp
    assert resp["names"] == ["lab181.example.com", "thing.lab181.example.com"]
    assert resp["certificate_pem"].count("BEGIN CERTIFICATE") == 1
    assert resp["chain_pem"].count("BEGIN CERTIFICATE") == 1
    assert resp["request_id"]
    assert (route53_config.data_dir / "certs" / "lab181" / "fullchain.pem").read_text() == resp[
        "fullchain_pem"
    ]


def test_local_ca_issuer_uses_existing_renewal_response(route53_config, registry, site1):
    csr = make_csr_pem("lab181.example.com", sans=["thing.lab181.example.com"])
    status, resp = Broker(
        route53_config, registry, acme=LocalCaIssuer(route53_config.data_dir)
    ).renew(site1, body(csr))

    assert status == 200
    assert resp["type"] == "certificate"
    assert resp["names"] == ["lab181.example.com", "thing.lab181.example.com"]
    assert resp["fullchain_pem"].count("BEGIN CERTIFICATE") == 2
    assert "private_key_pem" not in resp


@pytest.mark.parametrize("name", ["thing.lab181.example.com", "a.b.lab181.example.com"])
def test_csr_mode_allows_names_under_login(route53_config, registry, site1, name):
    status, resp = Broker(route53_config, registry, acme=FakeAcmeIssuer()).renew(
        site1, body(make_csr_pem(name))
    )
    assert status == 200
    assert resp["names"] == [name]


@pytest.mark.parametrize(
    "name",
    [
        "other.example.com",
        "lab1810.example.com",
        "xlab181.example.com",
        "lab181.other.example.com",
        "lab181.example.com.evil.com",
        "example.com",
    ],
)
def test_csr_mode_rejects_names_outside_login(route53_config, registry, site1, name):
    acme = FakeAcmeIssuer()
    status, resp = Broker(route53_config, registry, acme=acme).renew(
        site1, body(make_csr_pem(name))
    )

    assert status == 403
    assert acme.calls == []


def test_csr_mode_rejects_if_any_san_outside_login(route53_config, registry, site1):
    acme = FakeAcmeIssuer()
    status, _ = Broker(route53_config, registry, acme=acme).renew(
        site1, body(make_csr_pem("lab181.example.com", sans=["lab182.example.com"]))
    )
    assert status == 403
    assert acme.calls == []


@pytest.mark.parametrize(
    ("common_name", "sans"),
    [("*.lab181.example.com", None), ("lab181.example.com", ["*.lab181.example.com"])],
)
def test_csr_mode_rejects_wildcard_names(route53_config, registry, site1, common_name, sans):
    status, _ = Broker(route53_config, registry, acme=FakeAcmeIssuer()).renew(
        site1, body(make_csr_pem(common_name, sans=sans))
    )
    assert status == 400


def test_csr_mode_requires_csr(route53_config, registry, site1):
    status, resp = Broker(route53_config, registry, acme=FakeAcmeIssuer()).renew(site1, b"{}")
    assert status == 400


def test_csr_mode_bad_json(route53_config, registry, site1):
    status, _ = Broker(route53_config, registry, acme=FakeAcmeIssuer()).renew(site1, b"not json")
    assert status == 400


def test_issuance_failure_is_502(route53_config, registry, site1):
    status, resp = Broker(route53_config, registry, acme=FakeAcmeIssuer(fail=True)).renew(
        site1, body(make_csr_pem("lab181.example.com"))
    )
    assert status == 502
    assert "boom" not in resp["error"]


def test_unregistered_client_is_403(route53_config, registry):
    status, _ = Broker(route53_config, registry, acme=FakeAcmeIssuer()).renew(None, b"{}")
    assert status == 403


# -- AcmeIssuer DNS-01 orchestration --------------------------------------------------


class FakeAcmeClient:
    def __init__(self, authz: dict, fail_wait: bool = False):
        self.authz = authz  # auth_url -> identifier, or None if already valid
        self.fail_wait = fail_wait
        self.ordered = None

    def new_order(self, names):
        self.ordered = names
        return {"authorizations": list(self.authz), "finalize": "f", "url": "o"}

    def get_dns01_challenge(self, auth_url):
        ident = self.authz[auth_url]
        return None if ident is None else (ident, f"txt-{ident}", {"url": "c"})

    def notify_challenge_ready(self, challenge):
        pass

    def wait_for_authorization(self, auth_url):
        if self.fail_wait:
            raise RuntimeError("authorization timed out")

    def finalize_and_download(self, order, csr_der):
        return "FULLCHAIN"


class FakeDns:
    def __init__(self):
        self.created, self.deleted = [], []

    def create_txt_record(self, name, value):
        self.created.append((name, value))
        return f"id-{name}"

    def delete_txt_record(self, name, record_id):
        self.deleted.append(name)


def _issuer(tmp_path, client, dns):
    issuer = AcmeIssuer("https://acme.test", "a@example.com", tmp_path, dns_factory=lambda: dns)
    issuer._client = lambda: client
    return issuer


def test_acme_issuer_creates_per_name_record_and_skips_valid_authz(tmp_path):
    client = FakeAcmeClient({"a1": "lab181.example.com", "a2": None})
    dns = FakeDns()

    result = _issuer(tmp_path, client, dns).issue(
        b"csr", ["lab181.example.com", "home.lab181.example.com"], OpLogger("t")
    )

    assert result == "FULLCHAIN"
    assert client.ordered == ["lab181.example.com", "home.lab181.example.com"]
    assert dns.created == [("_acme-challenge.lab181.example.com", "txt-lab181.example.com")]
    assert dns.deleted == ["_acme-challenge.lab181.example.com"]


def test_acme_issuer_cleans_up_txt_on_failure(tmp_path):
    dns = FakeDns()
    with pytest.raises(RuntimeError):
        _issuer(tmp_path, FakeAcmeClient({"a1": "home.example.com"}, fail_wait=True), dns).issue(
            b"csr", ["home.example.com"], OpLogger("t")
        )
    assert dns.deleted == ["_acme-challenge.home.example.com"]


# -- config ---------------------------------------------------------------------------


def test_config_rejects_wildcard_source(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "example.com")
    monkeypatch.setenv("CERT_SOURCE", "wildcard")
    with pytest.raises(ConfigError):
        Config.from_env()


def test_config_rejects_wildcard_hostname(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "example.com")
    monkeypatch.setenv("CERT_SOURCE", "route53")
    monkeypatch.setenv("ACME_DIRECTORY_URL", "https://acme.test/directory")
    monkeypatch.setenv("ACME_CONTACT_EMAIL", "a@example.com")
    monkeypatch.setenv("BROKER_HOSTNAME", "*.example.com")
    with pytest.raises(ConfigError):
        Config.from_env()


def test_config_rejects_wildcard_domain(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "*.example.com")
    monkeypatch.setenv("CERT_SOURCE", "route53")
    with pytest.raises(ConfigError):
        Config.from_env()


def test_config_route53_requires_acme_settings(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "example.com")
    monkeypatch.setenv("CERT_SOURCE", "route53")
    monkeypatch.delenv("ACME_DIRECTORY_URL", raising=False)
    with pytest.raises(ConfigError):
        Config.from_env()


def test_config_local_ca_does_not_require_acme_settings(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "issuer.example.com")
    monkeypatch.setenv("CERT_SOURCE", "local_ca")
    monkeypatch.delenv("ACME_DIRECTORY_URL", raising=False)
    monkeypatch.delenv("ACME_CONTACT_EMAIL", raising=False)
    monkeypatch.setenv("BROKER_HOSTNAME", "broker.issuer.example.com")

    config = Config.from_env()

    assert config.cert_source == "local_ca"
    assert config.hostname == "broker.issuer.example.com"


def test_config_requires_server_cert_and_key_together(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "issuer.example.com")
    monkeypatch.setenv("CERT_SOURCE", "local_ca")
    monkeypatch.setenv("SERVER_CERT_FILE", "/tls/fullchain.pem")
    monkeypatch.delenv("SERVER_KEY_FILE", raising=False)

    with pytest.raises(ConfigError, match="must be set together"):
        Config.from_env()


@pytest.mark.parametrize(
    "value",
    [
        "not-json",
        "[]",
        '{"BAD": [".*"]}',
        '{"lab181": []}',
        '{"lab181": ["["]}',
        '{"lab181": [42]}',
    ],
)
def test_config_rejects_invalid_controlled_login_policies(monkeypatch, value):
    monkeypatch.setenv("BROKER_DOMAIN", "issuer.example.com")
    monkeypatch.setenv("CERT_SOURCE", "local_ca")
    monkeypatch.setenv("CONTROLLED_LOGIN_POLICIES", value)

    with pytest.raises(ConfigError, match="CONTROLLED_LOGIN_POLICIES|controlled login"):
        Config.from_env()


def test_config_loads_multiple_patterns_per_controlled_login(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "issuer.example.com")
    monkeypatch.setenv("CERT_SOURCE", "local_ca")
    monkeypatch.setenv(
        "CONTROLLED_LOGIN_POLICIES",
        json.dumps({"lab181": [".*something.*", r".*\.site\..*"]}),
    )

    config = Config.from_env()

    assert config.controlled_login_policies == {"lab181": (".*something.*", r".*\.site\..*")}


def test_config_requires_status_listener_on_loopback(monkeypatch):
    monkeypatch.setenv("BROKER_DOMAIN", "example.com")
    monkeypatch.setenv("CERT_SOURCE", "local_ca")
    monkeypatch.setenv("STATUS_HOST", "0.0.0.0")

    with pytest.raises(ConfigError, match="STATUS_HOST must remain bound to loopback"):
        Config.from_env()
