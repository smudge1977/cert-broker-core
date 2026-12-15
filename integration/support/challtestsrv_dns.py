"""DNS-01 adapter used only by the disposable Pebble integration stack."""

import requests

from cert_broker.dns_providers.base import DnsProvider


class ChallengeTestServerDns(DnsProvider):
    def __init__(self, base_url: str):
        self._base_url = base_url.rstrip("/")

    def create_txt_record(self, name: str, value: str) -> str:
        host = name.rstrip(".") + "."
        response = requests.post(
            f"{self._base_url}/set-txt",
            json={"host": host, "value": value},
            timeout=(3, 10),
        )
        response.raise_for_status()
        return host

    def delete_txt_record(self, name: str, record_id: str) -> None:
        response = requests.post(
            f"{self._base_url}/clear-txt",
            json={"host": record_id or (name.rstrip(".") + ".")},
            timeout=(3, 10),
        )
        response.raise_for_status()
