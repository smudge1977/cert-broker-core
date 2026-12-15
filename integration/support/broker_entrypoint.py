"""Start the broker with the test-only Pebble DNS-01 adapter installed."""

import os

from cert_broker import server
from challtestsrv_dns import ChallengeTestServerDns


url = os.environ.get("INTEGRATION_CHALLTESTSRV_URL", "").strip()
if not url:
    raise SystemExit("INTEGRATION_CHALLTESTSRV_URL is required for this test entrypoint")


def _get_test_provider(name: str):
    if name != "route53":
        raise ValueError(f"unexpected DNS provider requested by integration broker: {name!r}")
    return ChallengeTestServerDns(url)


server.get_dns_provider = _get_test_provider
server.main()
