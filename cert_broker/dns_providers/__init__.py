from .base import DnsProvider


def get_dns_provider(name: str) -> DnsProvider:
    if name == "route53":
        from .route53 import Route53Dns

        return Route53Dns()
    raise ValueError(f"unknown DNS provider: {name!r}")
