"""Real TLS round trip: mTLS handshake against the in-process server."""

import http.client
import json
import ssl
import threading
from dataclasses import replace

import pytest

from cert_broker.server import (
    BrokerHTTPServer,
    ServerCert,
    StatusHTTPServer,
    build_ssl_context,
)
from cert_broker.probe import main as probe_main
from cert_broker.service import Broker
from tests.conftest import DOMAIN, key_pem, make_csr_pem, make_fullchain_pem, new_key


class FakeAcmeIssuer:
    def issue(self, csr_der, names, log):
        return make_fullchain_pem(names)


@pytest.fixture
def running_server(route53_config, registry, tmp_path):
    key = new_key()
    tls_dir = route53_config.data_dir / "tls"
    tls_dir.mkdir()
    (tls_dir / "server.fullchain.pem").write_text(make_fullchain_pem([f"ca-broker.{DOMAIN}"], key))
    (tls_dir / "server.key").write_text(key_pem(key))
    server_cert = ServerCert(route53_config, issuer=FakeAcmeIssuer())
    ctx = build_ssl_context(server_cert, registry)
    httpd = BrokerHTTPServer(
        ("127.0.0.1", 0), Broker(route53_config, registry, acme=FakeAcmeIssuer()), ctx
    )
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def _client_ctx(login_pem_path=None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # test server cert is self-signed
    if login_pem_path:
        ctx.load_cert_chain(str(login_pem_path))
    return ctx


def test_mtls_round_trip_csr_issuance(running_server, registry, tmp_path):
    cert_pem, key = registry.add("site1")
    login = tmp_path / "site1.pem"
    login.write_text(key + cert_pem)

    conn = http.client.HTTPSConnection(
        "127.0.0.1", running_server, context=_client_ctx(login), timeout=10
    )
    body = json.dumps({"csr_pem": make_csr_pem(f"site1.{DOMAIN}").decode()})
    conn.request("POST", "/renew", body=body, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    payload = json.loads(resp.read())

    assert resp.status == 200
    assert payload["type"] == "certificate"
    assert "private_key_pem" not in payload


def test_no_client_cert_fails_handshake(running_server):
    conn = http.client.HTTPSConnection(
        "127.0.0.1", running_server, context=_client_ctx(), timeout=10
    )
    with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
        conn.request("POST", "/renew", body=b"{}")
        conn.getresponse()


def test_unknown_path_is_404(running_server, registry, tmp_path):
    cert_pem, key = registry.add("site1")
    login = tmp_path / "site1.pem"
    login.write_text(key + cert_pem)

    conn = http.client.HTTPSConnection(
        "127.0.0.1", running_server, context=_client_ctx(login), timeout=10
    )
    conn.request("POST", "/other", body=b"{}")
    assert conn.getresponse().status == 404


def test_server_cert_uses_supplied_certificate_and_key(route53_config, tmp_path):
    key = new_key()
    cert_path = tmp_path / "wildcard.fullchain.pem"
    key_path = tmp_path / "wildcard.key"
    cert_path.write_text(make_fullchain_pem(["*.issuer.example.com"], key))
    key_path.write_text(key_pem(key))
    config = replace(route53_config, server_cert_file=cert_path, server_key_file=key_path)

    server_cert = ServerCert(config, issuer=FakeAcmeIssuer())
    server_cert.ensure()

    assert server_cert.cert_file == cert_path
    assert server_cert.key_file == key_path


def test_health_endpoint_is_available_over_mtls(running_server, registry, tmp_path):
    cert_pem, key = registry.add("site1")
    login = tmp_path / "health.pem"
    login.write_text(key + cert_pem)
    conn = http.client.HTTPSConnection(
        "127.0.0.1", running_server, context=_client_ctx(login), timeout=10
    )

    conn.request("GET", "/healthz")
    resp = conn.getresponse()

    assert resp.status == 200
    assert json.loads(resp.read()) == {"status": "ok"}


def test_readiness_reports_not_ready_when_local_ca_missing(running_server, registry, tmp_path):
    cert_pem, key = registry.add("site1")
    login = tmp_path / "ready.pem"
    login.write_text(key + cert_pem)
    registry.ca_cert_path.unlink()
    conn = http.client.HTTPSConnection(
        "127.0.0.1", running_server, context=_client_ctx(login), timeout=10
    )

    conn.request("GET", "/readyz")
    resp = conn.getresponse()
    payload = json.loads(resp.read())

    assert resp.status == 503
    assert payload["status"] == "not_ready"
    assert payload["checks"]["client_ca"] is False


def test_metrics_are_low_cardinality_and_include_renewal_result(running_server, registry, tmp_path):
    cert_pem, key = registry.add("site1")
    login = tmp_path / "metrics.pem"
    login.write_text(key + cert_pem)
    client = _client_ctx(login)
    renew = http.client.HTTPSConnection("127.0.0.1", running_server, context=client, timeout=10)
    renew.request(
        "POST",
        "/renew",
        body=json.dumps({"csr_pem": make_csr_pem(f"site1.{DOMAIN}").decode()}),
        headers={"Content-Type": "application/json"},
    )
    assert renew.getresponse().status == 200
    metrics = http.client.HTTPSConnection("127.0.0.1", running_server, context=client, timeout=10)

    metrics.request("GET", "/metrics")
    resp = metrics.getresponse()
    body = resp.read().decode()

    assert resp.status == 200
    assert resp.getheader("Content-Type") == "text/plain; version=0.0.4"
    assert 'cert_broker_requests_total{status="200",outcome="issued"} 1' in body
    assert 'cert_broker_issuance_total{result="success"} 1' in body
    assert "site1" not in body
    assert DOMAIN not in body


def test_operational_endpoints_still_require_client_certificate(running_server):
    conn = http.client.HTTPSConnection(
        "127.0.0.1", running_server, context=_client_ctx(), timeout=10
    )

    with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
        conn.request("GET", "/metrics")
        conn.getresponse()


def test_internal_status_endpoint_reports_ready_without_mtls(route53_config, registry, tmp_path):
    key = new_key()
    tls_dir = route53_config.data_dir / "tls"
    tls_dir.mkdir()
    cert_path = tls_dir / "server.fullchain.pem"
    cert_path.write_text(make_fullchain_pem([f"ca-broker.{DOMAIN}"], key))
    server = StatusHTTPServer(
        ("127.0.0.1", 0),
        Broker(route53_config, registry, FakeAcmeIssuer()),
        cert_path,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        conn.request("GET", "/status")
        response = conn.getresponse()
        payload = json.loads(response.read())
        assert response.status == 200
        assert payload == {
            "status": "ready",
            "checks": {
                "configured": True,
                "client_ca": True,
                "server_certificate": True,
            },
        }
    finally:
        server.shutdown()
        server.server_close()


def test_docker_probe_uses_status_endpoint(monkeypatch, route53_config, registry, tmp_path):
    key = new_key()
    tls_dir = route53_config.data_dir / "tls"
    tls_dir.mkdir(exist_ok=True)
    cert_path = tls_dir / "server.fullchain.pem"
    cert_path.write_text(make_fullchain_pem([f"ca-broker.{DOMAIN}"], key))
    server = StatusHTTPServer(
        ("127.0.0.1", 0), Broker(route53_config, registry, FakeAcmeIssuer()), cert_path
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("STATUS_URL", f"http://127.0.0.1:{server.server_address[1]}/status")
    try:
        assert probe_main() == 0
    finally:
        server.shutdown()
        server.server_close()


def test_config_rejection_on_invalid_tls(route53_config, registry, tmp_path):
    key = new_key()
    bad_cert_path = tmp_path / "bad_cert.pem"
    key_path = tmp_path / "server.key"
    bad_cert_path.write_text("notarealcert")
    key_path.write_text(key_pem(key))
    config = replace(
        route53_config,
        server_cert_file=bad_cert_path,
        server_key_file=key_path,
    )
    server_cert = ServerCert(config, FakeAcmeIssuer())

    with pytest.raises((ssl.SSLError, ValueError)):
        build_ssl_context(server_cert, registry)
