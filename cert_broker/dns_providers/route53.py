"""Route53 DNS-01 TXT record management.

Split-horizon setup: a public hosted zone and a private hosted zone share the
same domain name. ACME's DNS-01 challenge is validated by Let's Encrypt over
public DNS, so this provider only ever creates/deletes records in the *public*
zone - it will refuse to touch a private zone even if one matches first.

TODO (not implemented yet): extend the broker to also create A records in the
private hosted zone, e.g. so a site can publish an internal address. If/when
that's built, it must reuse the same per-client name permission check as CSRs
(clients.ClientRegistry) - a site must only be able to create records for its
own registered names, never an arbitrary name in the zone.

Credentials come from the standard AWS env vars (AWS_ACCESS_KEY_ID /
AWS_SECRET_ACCESS_KEY), which boto3 picks up on its own.
"""

import os

import boto3

from .base import DnsProvider

_route53 = boto3.client("route53")


def _public_zone_id_for(record_name: str) -> str:
    # Walk up the labels of record_name until a public hosted zone matches,
    # e.g. _acme-challenge.site1.example.com -> example.com
    labels = record_name.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:]) + "."
        resp = _route53.list_hosted_zones_by_name(DNSName=candidate, MaxItems="10")
        for zone in resp.get("HostedZones", []):
            if zone["Name"] == candidate and not zone["Config"]["PrivateZone"]:
                return zone["Id"].split("/")[-1]
    raise RuntimeError(f"no public Route53 hosted zone found for {record_name}")


class Route53Dns(DnsProvider):
    def __init__(self, hosted_zone_id: str | None = None):
        # Explicit zone id (e.g. via ROUTE53_HOSTED_ZONE_ID) skips the lookup/lookup
        # ambiguity entirely; callers should prefer setting it once split-horizon
        # zones are in place, since both zones can otherwise share a matching name.
        self._hosted_zone_id = hosted_zone_id or os.environ.get("ROUTE53_HOSTED_ZONE_ID")

    def _zone_id(self, record_name: str) -> str:
        return self._hosted_zone_id or _public_zone_id_for(record_name)

    def create_txt_record(self, name: str, value: str) -> str:
        zone_id = self._zone_id(name)
        change = _route53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Changes": [
                    {
                        "Action": "UPSERT",
                        "ResourceRecordSet": {
                            "Name": name,
                            "Type": "TXT",
                            "TTL": 60,
                            "ResourceRecords": [{"Value": f'"{value}"'}],
                        },
                    }
                ]
            },
        )
        _route53.get_waiter("resource_record_sets_changed").wait(Id=change["ChangeInfo"]["Id"])
        return f"{zone_id}|{name}|{value}"

    def delete_txt_record(self, name: str, record_id: str) -> None:
        zone_id, record_name, value = record_id.split("|", 2)
        _route53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Changes": [
                    {
                        "Action": "DELETE",
                        "ResourceRecordSet": {
                            "Name": record_name,
                            "Type": "TXT",
                            "TTL": 60,
                            "ResourceRecords": [{"Value": f'"{value}"'}],
                        },
                    }
                ]
            },
        )
