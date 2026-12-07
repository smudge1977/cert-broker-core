"""Request handling, independent of the HTTP/TLS layer.

The broker issues certificates for the authenticated client's CSR; the client keeps its
private key local.
"""
import datetime
import json
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .clients import ClientAuthError, ClientRegistry
from .config import Config
from .csr_utils import CsrValidationError, csr_names, parse_csr
from .fsutil import atomic_write
from .issuers import CertificateIssuer
from .logging_util import OpLogger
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

    def renew(self, client_cert_der: bytes | None, body: bytes) -> tuple[int, dict]:
        request_id = uuid.uuid4().hex
        log = OpLogger(request_id)

        def reply(status: int, payload: dict) -> tuple[int, dict]:
            return status, {"request_id": request_id, **payload}

        try:
            site_id = self._registry.authenticate(client_cert_der)
        except ClientAuthError as exc:
            log.error(f"auth rejected: {exc}")
            return reply(403, {"error": "client not authorized"})
        log.audit(f"site={site_id} request received source={self._config.cert_source}")

        try:
            csr_pem = json.loads(body or b"{}")["csr_pem"].encode()
        except (ValueError, KeyError, TypeError, AttributeError):
            log.error(f"site={site_id} missing/invalid csr_pem")
            return reply(400, {"error": "csr_pem is required"})
        try:
            csr = parse_csr(csr_pem)
            names = csr_names(csr)
        except CsrValidationError as exc:
            log.error(f"site={site_id} bad CSR: {exc}")
            return reply(400, {"error": str(exc)})
        site_base = f"{site_id}.{self._config.domain}"
        denied = unauthorized_names(
            site_id,
            self._config.domain,
            names,
            self._config.controlled_login_policies or {},
        )
        if denied:
            policy = "controlled regex policy" if site_id in (self._config.controlled_login_policies or {}) else site_base
            log.error(f"site={site_id} requested denied names under {policy}: {denied}")
            return reply(403, {"error": f"requested names are not authorized for {site_id}: {denied}"})

        log.audit(f"site={site_id} issuing for names={names}")
        try:
            fullchain_pem = self._acme.issue(csr.public_bytes(serialization.Encoding.DER), names, log)
        except Exception as exc:
            log.error(f"site={site_id} issuance failed: {exc}")
            return reply(502, {"error": "issuance failed, see broker logs"})

        self._store(site_id, fullchain_pem)
        payload = cert_payload(fullchain_pem)
        log.audit(f"site={site_id} issued names={names} not_after={payload['not_after']}")
        return reply(200, {"type": "certificate", "site_id": site_id, "names": names, **payload})

    def _store(self, site_id: str, fullchain_pem: str) -> None:
        site_dir: Path = self._config.data_dir / "certs" / site_id
        atomic_write(site_dir / "fullchain.pem", fullchain_pem)
        atomic_write(site_dir / "issued-at.txt", datetime.datetime.now(datetime.timezone.utc).isoformat())
