import base64
import json

import requests

from cert_broker import acme_dns01
from cert_broker import issuers


class FakeResponse:
    def __init__(self, *, status_code=200, headers=None, payload=None, text="ok"):
        self.status_code = status_code
        self.headers = headers or {}
        self._payload = payload or {}
        self.text = text

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, *, timeout_first_post=False, bad_nonce_first_post=False):
        self.nonce_requests = 0
        self.post_nonces = []
        self.timeout_first_post = timeout_first_post
        self.bad_nonce_first_post = bad_nonce_first_post

    def get(self, url, timeout):
        return FakeResponse(payload={"newNonce": "https://acme.test/nonce"})

    def head(self, url, timeout):
        self.nonce_requests += 1
        return FakeResponse(headers={"Replay-Nonce": f"nonce-{self.nonce_requests}"})

    def post(self, url, data, headers, timeout):
        jws = json.loads(data)
        protected = json.loads(base64.urlsafe_b64decode(jws["protected"] + "=="))
        self.post_nonces.append(protected["nonce"])
        if self.timeout_first_post and len(self.post_nonces) == 1:
            raise requests.exceptions.ReadTimeout("temporary read timeout")
        if self.bad_nonce_first_post and len(self.post_nonces) == 1:
            return FakeResponse(
                status_code=400,
                headers={"Replay-Nonce": "nonce-after-bad-nonce"},
                payload={"type": "urn:ietf:params:acme:error:badNonce"},
                text="bad nonce",
            )
        return FakeResponse(headers={"Replay-Nonce": "nonce-after-response"})


def _client(monkeypatch, session):
    monkeypatch.setattr(acme_dns01.requests, "Session", lambda: session)
    monkeypatch.setattr(acme_dns01.time, "sleep", lambda _: None)
    return acme_dns01.AcmeClient(
        "https://acme.test/directory",
        acme_dns01.generate_account_key_pem(),
        "admin@example.com",
        account_url="https://acme.test/account/1",
    )


def test_acme_post_retries_read_timeout_with_fresh_nonce(monkeypatch):
    session = FakeSession(timeout_first_post=True)
    client = _client(monkeypatch, session)

    response = client._post("https://acme.test/order", {})

    assert response.status_code == 200
    assert session.post_nonces == ["nonce-1", "nonce-2"]
    assert session.nonce_requests == 2


def test_acme_post_retries_bad_nonce_with_fresh_nonce(monkeypatch):
    session = FakeSession(bad_nonce_first_post=True)
    client = _client(monkeypatch, session)

    response = client._post("https://acme.test/order", {})

    assert response.status_code == 200
    assert session.post_nonces == ["nonce-1", "nonce-after-bad-nonce"]
    assert session.nonce_requests == 1


def test_issuer_persists_and_reuses_account_url(tmp_path, monkeypatch):
    constructed = []

    class FakeClient:
        def __init__(self, directory_url, account_key_pem, contact_email, account_url=None):
            self._account_url = account_url
            constructed.append(account_url)

        def ensure_account(self):
            if self._account_url is None:
                self._account_url = "https://acme.test/account/1"

    monkeypatch.setattr(issuers, "AcmeClient", FakeClient)
    acme_issuer = issuers.AcmeIssuer(
        "https://acme.test/directory",
        "admin@example.com",
        tmp_path,
        dns_factory=lambda: None,
    )

    acme_issuer._client()
    acme_issuer._client()

    assert constructed == [None, "https://acme.test/account/1"]
    assert (tmp_path / "acme" / "account_url.txt").read_text() == "https://acme.test/account/1"
