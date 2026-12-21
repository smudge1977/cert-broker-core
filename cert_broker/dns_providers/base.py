"""DNS provider abstraction for the ACME DNS-01 challenge."""

from abc import ABC, abstractmethod


class DnsProvider(ABC):
    @abstractmethod
    def create_txt_record(self, name: str, value: str) -> str:
        """Create a TXT record, return a provider-specific record id for later deletion."""

    @abstractmethod
    def delete_txt_record(self, name: str, record_id: str) -> None:
        """Best-effort cleanup; callers should not fail the whole renewal if this fails."""
