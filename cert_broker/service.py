"""Request handling, independent of the HTTP/TLS layer.

The broker issues certificates for the authenticated client's CSR; the client keeps its
private key local.
"""

import datetime
import json
import uuid
from pathlib import Path
from time import monotonic

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .clients import ClientAuthError, ClientRegistry
from .config import Config
from .csr_utils import CsrValidationError, csr_names, parse_csr
from .fsutil import atomic_write
from .issuers import CertificateIssuer
from .logging_util import OpLogger
from .metrics import BrokerMetrics
from .name_policy import unauthorized_names


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def cert_payload(fullchain_pem: str) -> dict:
    certs = x509.load_pem_x509_certificates(fullchain_pem.encode())
    return {
        "certificate_pem": _pem(certs[0]),
        "chain_pem": "".join(_pem(c) for c in certs[1:]),
        "fullchain_pem": fullchain_pem,
        "not_after": certs[0].not_valid_after_utc.isoformat(),
    }


class Broker:
    def __init__(
        self,
        config: Config,
        registry: ClientRegistry,
        acme: CertificateIssuer,
    ):
        self._config = config
        self._registry = registry
        self._acme = acme
        self.metrics = BrokerMetrics()
        self.client_ca_path = registry.ca_cert_path
        self.server_cert_path = (
            config.server_cert_file or config.data_dir / "tls" / "server.fullchain.pem"
        )

    def renew(self, client_cert_der: bytes | None, body: bytes) -> tuple[int, dict]:
        request_id = uuid.uuid4().hex
        log = OpLogger(request_id)
        started = monotonic()

        def reply(status: int, payload: dict) -> tuple[int, dict]:
            return status, {"request_id": request_id, **payload}

        def observe(status: int, outcome: str, payload: dict) -> tuple[int, dict]:
            self.metrics.observe_request(status, outcome, monotonic() - started)
            return reply(status, payload)

        try:
            site_id = self._registry.authenticate(client_cert_der)
        except ClientAuthError as exc:
            self.metrics.observe_authorization(False)
            log.error(f"auth rejected: {exc}")
            return observe(403, "auth_denied", {"error": "client not authorized"})
        log.audit(f"site={site_id} request received source={self._config.cert_source}")

        try:
            csr_pem = json.loads(body or b"{}")["csr_pem"].encode()
        except (ValueError, KeyError, TypeError, AttributeError):
            log.error(f"site={site_id} missing/invalid csr_pem")
            return observe(400, "bad_request", {"error": "csr_pem is required"})
        try:
            csr = parse_csr(csr_pem)
            names = csr_names(csr)
        except CsrValidationError as exc:
            log.error(f"site={site_id} bad CSR: {exc}")
            return observe(400, "bad_csr", {"error": str(exc)})
        site_base = f"{site_id}.{self._config.domain}"
        denied = unauthorized_names(
            site_id,
            self._config.domain,
            names,
            self._config.controlled_login_policies or {},
        )
        if denied:
            self.metrics.observe_authorization(False)
            policy = (
                "controlled regex policy"
                if site_id in (self._config.controlled_login_policies or {})
                else site_base
            )
            log.error(f"site={site_id} requested denied names under {policy}: {denied}")
            return observe(
                403,
                "name_denied",
                {"error": f"requested names are not authorized for {site_id}: {denied}"},
            )

        self.metrics.observe_authorization(True)
        log.audit(f"site={site_id} issuing for names={names}")
        issuance_started = monotonic()
        try:
            fullchain_pem = self._acme.issue(
                csr.public_bytes(serialization.Encoding.DER), names, log
            )
        except Exception as exc:
            self.metrics.observe_issuance(False, monotonic() - issuance_started)
            log.error(f"site={site_id} issuance failed: {exc}")
            return observe(502, "issuance_failed", {"error": "issuance failed, see broker logs"})
        self.metrics.observe_issuance(True, monotonic() - issuance_started)

        self._store(site_id, fullchain_pem)
        payload = cert_payload(fullchain_pem)
        log.audit(f"site={site_id} issued names={names} not_after={payload['not_after']}")
        return observe(
            200,
            "issued",
            {"type": "certificate", "site_id": site_id, "names": names, **payload},
        )

    def _store(self, site_id: str, fullchain_pem: str) -> None:
        site_dir: Path = self._config.data_dir / "certs" / site_id
        atomic_write(site_dir / "fullchain.pem", fullchain_pem)
        atomic_write(
            site_dir / "issued-at.txt",
            datetime.datetime.now(datetime.timezone.utc).isoformat(),
        )
