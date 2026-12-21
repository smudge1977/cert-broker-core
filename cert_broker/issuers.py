"""Issue certificates through ACME DNS-01 using Route 53."""

import threading
from pathlib import Path
from typing import Callable, Protocol

from .acme_dns01 import AcmeClient, AcmeError, generate_account_key_pem
from .dns_providers.base import DnsProvider
from .fsutil import atomic_write
from .logging_util import OpLogger


class CertificateIssuer(Protocol):
    def issue(self, csr_der: bytes, names: list[str], log: OpLogger) -> str: ...


class AcmeIssuer:
    def __init__(
        self,
        directory_url: str,
        contact_email: str,
        data_dir: Path,
        dns_factory: Callable[[], DnsProvider],
    ):
        self._directory_url = directory_url
        self._contact_email = contact_email
        self._account_key_path = data_dir / "acme" / "account_key.pem"
        self._account_url_path = data_dir / "acme" / "account_url.txt"
        self._dns_factory = dns_factory
        # One issuance at a time: two orders for the same name would fight over the TXT record.
        self._lock = threading.Lock()

    def _client(self) -> AcmeClient:
        if not self._account_key_path.exists():
            atomic_write(self._account_key_path, generate_account_key_pem(), mode=0o600)
        account_url = (
            self._account_url_path.read_text(encoding="utf-8").strip()
            if self._account_url_path.exists()
            else None
        )
        client = AcmeClient(
            directory_url=self._directory_url,
            account_key_pem=self._account_key_path.read_text(encoding="utf-8"),
            contact_email=self._contact_email,
            account_url=account_url,
        )
        client.ensure_account()
        if not account_url:
            new_account_url = client._account_url
            if new_account_url is None:
                raise AcmeError("ACME account registration did not return an account URL")
            atomic_write(self._account_url_path, new_account_url, mode=0o600)
        return client

    def issue(self, csr_der: bytes, names: list[str], log: OpLogger) -> str:
        """Runs the full DNS-01 flow for `names` and returns the fullchain PEM."""
        with self._lock:
            acme = self._client()
            dns = self._dns_factory()
            order = acme.new_order(names)
            for auth_url in order["authorizations"]:
                challenge_info = acme.get_dns01_challenge(auth_url)
                if challenge_info is None:
                    continue
                identifier, txt_value, challenge = challenge_info
                record_name = f"_acme-challenge.{identifier}"
                record_id = None
                try:
                    log.info(f"creating TXT {record_name}")
                    record_id = dns.create_txt_record(record_name, txt_value)
                    acme.notify_challenge_ready(challenge)
                    acme.wait_for_authorization(auth_url)
                finally:
                    if record_id:
                        try:
                            dns.delete_txt_record(record_name, record_id)
                        except Exception as exc:  # cleanup is best-effort
                            log.error(f"failed to clean up TXT record {record_name}: {exc}")
            return acme.finalize_and_download(order, csr_der)
