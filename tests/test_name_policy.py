import json
from dataclasses import replace
import time

import pytest

from cert_broker.service import Broker
from tests.conftest import client_cert_der, make_csr_pem, make_fullchain_pem


class RecordingIssuer:
    def __init__(self):
        self.names: list[list[str]] = []

    def issue(self, csr_der, names, log):
        self.names.append(names)
        return make_fullchain_pem(names)


def _body(name: str, sans: list[str] | None = None) -> bytes:
    return json.dumps({"csr_pem": make_csr_pem(name, sans=sans).decode()}).encode()


def _broker(config, registry, site_id, patterns):
    cert, _ = registry.add(site_id)
    issuer = RecordingIssuer()
    config = replace(config, controlled_login_policies=patterns)
    return Broker(config, registry, issuer), client_cert_der(cert), issuer


def test_default_policy_remains_login_subtree(route53_config, registry):
    broker, cert, issuer = _broker(route53_config, registry, "lab181", {})

    status, _ = broker.renew(cert, _body("other.example.com"))

    assert status == 403
    assert issuer.names == []


@pytest.mark.parametrize("name", ["caddy-test.lab181.example.com", "example.com"])
def test_controlled_star_allows_names_in_base_domain(route53_config, registry, name):
    broker, cert, issuer = _broker(
        route53_config, registry, "caddy", {"caddy": (".*",)}
    )

    status, payload = broker.renew(cert, _body(name))

    assert status == 200
    assert payload["names"] == [name]
    assert issuer.names == [[name]]


@pytest.mark.parametrize("name", ["example.net", "example.com.evil.test"])
def test_controlled_star_rejects_names_outside_base_domain(route53_config, registry, name):
    broker, cert, issuer = _broker(
        route53_config, registry, "caddy", {"caddy": (".*",)}
    )

    status, _ = broker.renew(cert, _body(name))

    assert status == 403
    assert issuer.names == []


@pytest.mark.parametrize("name", ["has-something.example.com", "api.site.prod.example.com"])
def test_controlled_policy_matches_any_pattern(route53_config, registry, name):
    broker, cert, _ = _broker(
        route53_config,
        registry,
        "caddy",
        {"caddy": (".*something.*", r".*\.site\..*")},
    )

    assert broker.renew(cert, _body(name))[0] == 200


def test_controlled_policy_takes_precedence_over_login_subtree(route53_config, registry):
    broker, cert, issuer = _broker(
        route53_config, registry, "lab181", {"lab181": (r"only\..*",)}
    )

    status, _ = broker.renew(cert, _body("lab181.example.com"))

    assert status == 403
    assert issuer.names == []


def test_pathological_regex_match_is_bounded(route53_config, registry):
    broker, cert, issuer = _broker(
        route53_config,
        registry,
        "caddy",
        {"caddy": (r"(a+)+\.example\.com",)},
    )
    name = "a" * 26 + "b.example.com"

    started = time.monotonic()
    status, _ = broker.renew(cert, _body(name))
    elapsed = time.monotonic() - started

    assert status == 403
    assert elapsed < 0.5
    assert issuer.names == []


def test_controlled_policy_rejects_request_if_any_san_denied(route53_config, registry):
    broker, cert, issuer = _broker(
        route53_config, registry, "caddy", {"caddy": (r"allowed\..*",)}
    )

    status, _ = broker.renew(
        cert,
        _body("allowed.example.com", ["denied.example.com"]),
    )

    assert status == 403
    assert issuer.names == []
