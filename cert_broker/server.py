"""HTTPS server with mTLS, terminated in-process (no proxy needed)."""

import datetime
import json
import logging
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .clients import ClientRegistry
from .config import Config
from .dns_providers import get_dns_provider
from .fsutil import atomic_write
from .issuers import AcmeIssuer, CertificateIssuer
from .logging_util import OpLogger
from .local_ca import LocalCaIssuer
from .metrics import readiness
from .service import Broker

MAX_BODY_BYTES = 64 * 1024
SERVER_CERT_RENEW_DAYS = 30
REFRESH_INTERVAL_S = 12 * 3600

_logger = logging.getLogger("cert_broker")


class ServerCert:
    def __init__(self, config: Config, issuer: CertificateIssuer):
        self._config = config
        self._issuer = issuer
        tls_dir = config.data_dir / "tls"
        self.cert_file = config.server_cert_file or tls_dir / "server.fullchain.pem"
        self.key_file = config.server_key_file or tls_dir / "server.key"

    def _needs_issue(self) -> bool:
        if not (self.cert_file.exists() and self.key_file.exists()):
            return True
        leaf = x509.load_pem_x509_certificates(self.cert_file.read_bytes())[0]
        remaining = leaf.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)
        return remaining < datetime.timedelta(days=SERVER_CERT_RENEW_DAYS)

    def ensure(self) -> None:
        if self._config.server_cert_file:
            if not (self.cert_file.is_file() and self.key_file.is_file()):
                raise RuntimeError(
                    "configured SERVER_CERT_FILE and SERVER_KEY_FILE must both exist"
                )
            return
        if not self._needs_issue():
            return
        log = OpLogger("server-cert")
        log.audit(f"issuing broker server cert for {self._config.hostname}")
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self._config.hostname)])
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(self._config.hostname)]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        fullchain = self._issuer.issue(
            csr.public_bytes(serialization.Encoding.DER), [self._config.hostname], log
        )
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        atomic_write(self.key_file, key_pem, mode=0o600)
        atomic_write(self.cert_file, fullchain)
        log.audit(f"broker server cert installed at {self.cert_file}")


def build_ssl_context(server_cert: ServerCert, registry: ClientRegistry) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(registry.ca_cert_path))
    ctx.load_cert_chain(str(server_cert.cert_file), str(server_cert.key_file))
    return ctx


class _Handler(BaseHTTPRequestHandler):
    server: "BrokerHTTPServer"
    server_version = "cert-broker"
    sys_version = ""
    timeout = 30  # socket timeout for reading the request; issuance time is not affected

    def setup(self) -> None:
        super().setup()
        self.connection.do_handshake()

    def _send(self, status: int, payload: dict) -> None:
        self._send_bytes(status, json.dumps(payload).encode(), "application/json")

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/renew":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send(400, {"error": "invalid Content-Length"})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._send(413, {"error": "request body too large"})
            return
        body = self.rfile.read(length)
        status, payload = self.server.broker.renew(
            self.connection.getpeercert(binary_form=True), body
        )
        self._send(status, payload)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(200, {"status": "ok"})
            return
        if self.path == "/readyz":
            is_ready, checks = readiness(
                True,
                self.server.broker.client_ca_path,
                self.server.server_cert_file,
            )
            self._send(
                200 if is_ready else 503,
                {"status": "ready" if is_ready else "not_ready", "checks": checks},
            )
            return
        if self.path == "/metrics":
            self._send_bytes(
                200,
                self.server.broker.metrics.render().encode(),
                "text/plain; version=0.0.4",
            )
            return
        self._send(404, {"error": "not found"})

    def log_message(self, format: str, *args) -> None:
        _logger.info("[http] %s %s", self.address_string(), format % args)


class BrokerHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        broker: Broker,
        ctx: ssl.SSLContext,
        server_cert: ServerCert | None = None,
    ):
        super().__init__(address, _Handler)
        self.broker = broker
        self.server_cert_file = server_cert.cert_file if server_cert else broker.server_cert_path
        # Handshake happens in the per-connection thread (_Handler.setup), not in accept().
        self.socket = ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def handle_error(self, request, client_address) -> None:
        _logger.error("[http] %s connection error: %s", client_address[0], sys.exc_info()[1])


class _StatusHandler(BaseHTTPRequestHandler):
    server: "StatusHTTPServer"
    server_version = "cert-broker-status"
    sys_version = ""

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/status":
            self._send(404, {"error": "not found"})
            return
        is_ready, checks = readiness(
            True,
            self.server.broker.client_ca_path,
            self.server.server_cert_file,
        )
        payload = {
            "status": "ready" if is_ready else "not_ready",
            "checks": checks,
        }
        self._send(200 if is_ready else 503, payload)

    def log_message(self, format: str, *args) -> None:
        _logger.info("[status] %s %s", self.address_string(), format % args)


class StatusHTTPServer(ThreadingHTTPServer):
    """No-auth operational listener; callers must bind it to container loopback."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], broker: Broker, server_cert_file):
        super().__init__(address, _StatusHandler)
        self.broker = broker
        self.server_cert_file = server_cert_file


def _refresh_loop(server_cert: ServerCert, ctx: ssl.SSLContext, stop: threading.Event) -> None:
    while not stop.wait(REFRESH_INTERVAL_S):
        try:
            server_cert.ensure()
            # Affects new handshakes only; picks up the renewed server certificate.
            ctx.load_cert_chain(str(server_cert.cert_file), str(server_cert.key_file))
        except Exception as exc:
            _logger.error("[op=server-cert] refresh failed: %s", exc)


def main() -> None:
    config = Config.from_env()
    registry = ClientRegistry(config.data_dir, config.clients_dir)
    registry.ensure_ca()

    issuer: CertificateIssuer
    if config.cert_source == "route53":
        issuer = AcmeIssuer(
            config.acme_directory_url,
            config.acme_contact_email,
            config.data_dir,
            dns_factory=lambda: get_dns_provider("route53"),
        )
    else:
        local_issuer = LocalCaIssuer(config.data_dir)
        local_issuer.ensure_ca()
        issuer = local_issuer

    server_cert = ServerCert(config, issuer)
    server_cert.ensure()
    ctx = build_ssl_context(server_cert, registry)

    stop = threading.Event()
    if not config.server_cert_file:
        threading.Thread(target=_refresh_loop, args=(server_cert, ctx, stop), daemon=True).start()

    httpd = BrokerHTTPServer(
        (config.listen_host, config.listen_port),
        Broker(config, registry, issuer),
        ctx,
        server_cert,
    )
    broker = httpd.broker
    status_httpd = StatusHTTPServer(
        (config.status_host, config.status_port), broker, server_cert.cert_file
    )
    threading.Thread(target=status_httpd.serve_forever, daemon=True).start()
    _logger.info(
        "[op=startup] cert-broker domain=%s source=%s hostname=%s listening on %s:%s status on %s:%s",
        config.domain,
        config.cert_source,
        config.hostname,
        config.listen_host,
        config.listen_port,
        config.status_host,
        config.status_port,
    )
    try:
        httpd.serve_forever()
    finally:
        stop.set()
        status_httpd.shutdown()
        status_httpd.server_close()


if __name__ == "__main__":
    main()
