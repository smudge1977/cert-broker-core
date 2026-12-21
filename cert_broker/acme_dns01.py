"""Minimal ACME v2 (RFC 8555) client for the DNS-01 flow, written directly against
the spec with just `cryptography` + `requests`. Handles exactly the happy path this
project needs: new account, new order, DNS-01 challenge per authorization,
finalize, download.

Not a general-purpose ACME library: no HTTP-01/TLS-ALPN-01 or multi-domain SAN
orders. ACME requests use bounded retries for transient network and server errors.
"""

import base64
import hashlib
import json
import time

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ACME_TIMEOUT = (10, 90)  # connect, response read (seconds)
ACME_MAX_ATTEMPTS = 3


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class AcmeError(RuntimeError):
    pass


class AcmeClient:
    def __init__(
        self,
        directory_url: str,
        account_key_pem: str,
        contact_email: str,
        account_url: str | None = None,
    ):
        self._directory_url = directory_url
        loaded_key = serialization.load_pem_private_key(account_key_pem.encode(), password=None)
        if not isinstance(loaded_key, ec.EllipticCurvePrivateKey):
            raise AcmeError("account key must be an EC (P-256) private key")
        self._key: ec.EllipticCurvePrivateKey = loaded_key
        self._contact_email = contact_email
        self._session = requests.Session()
        self._nonce: str | None = None
        self._directory = self._get_json(directory_url)
        self._account_url = account_url

    # -- low level HTTP/JWS plumbing -------------------------------------------------

    def _get_json(self, url: str) -> dict:
        resp = self._session.get(url, timeout=15)
        resp.raise_for_status()
        return resp.json()

    def _jwk(self) -> dict:
        numbers = self._key.public_key().public_numbers()
        size = (self._key.key_size + 7) // 8
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url(numbers.x.to_bytes(size, "big")),
            "y": _b64url(numbers.y.to_bytes(size, "big")),
        }

    def _jwk_thumbprint(self) -> str:
        jwk = self._jwk()
        canonical = json.dumps(
            {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
            separators=(",", ":"),
            sort_keys=True,
        )
        return _b64url(hashlib.sha256(canonical.encode()).digest())

    def _sign(self, payload: bytes, protected: dict) -> dict:
        protected_b64 = _b64url(json.dumps(protected).encode())
        payload_b64 = _b64url(payload) if payload != b"" else ""
        signing_input = f"{protected_b64}.{payload_b64}".encode()
        der_sig = self._key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        size = (self._key.key_size + 7) // 8
        sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
        return {
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": _b64url(sig),
        }

    def _post(self, url: str, payload: dict | bytes | str) -> requests.Response:
        body = b"" if payload == "" else json.dumps(payload).encode()
        for attempt in range(1, ACME_MAX_ATTEMPTS + 1):
            if self._nonce is None:
                try:
                    nonce_response = self._session.head(
                        self._directory["newNonce"], timeout=ACME_TIMEOUT
                    )
                    nonce_response.raise_for_status()
                    self._nonce = nonce_response.headers["Replay-Nonce"]
                except (
                    requests.exceptions.Timeout,
                    requests.exceptions.ConnectionError,
                ) as exc:
                    if attempt == ACME_MAX_ATTEMPTS:
                        raise AcmeError(
                            f"could not obtain ACME nonce after {attempt} attempts: {exc}"
                        ) from exc
                    time.sleep(min(2 ** (attempt - 1), 10))
                    continue

            protected: dict = {"alg": "ES256", "nonce": self._nonce, "url": url}
            if self._account_url:
                protected["kid"] = self._account_url
            else:
                protected["jwk"] = self._jwk()

            jws = self._sign(body, protected)
            # ACME nonces are single-use even if the response times out after the
            # server accepted the request. A retry must get a fresh nonce.
            self._nonce = None
            try:
                resp = self._session.post(
                    url,
                    data=json.dumps(jws),
                    headers={"Content-Type": "application/jose+json"},
                    timeout=ACME_TIMEOUT,
                )
            except (
                requests.exceptions.Timeout,
                requests.exceptions.ConnectionError,
            ) as exc:
                if attempt == ACME_MAX_ATTEMPTS:
                    raise AcmeError(
                        f"ACME request to {url} timed out after {attempt} attempts: {exc}"
                    ) from exc
                time.sleep(min(2 ** (attempt - 1), 10))
                continue

            self._nonce = resp.headers.get("Replay-Nonce")
            if resp.status_code < 400:
                return resp

            try:
                error_type = resp.json().get("type", "")
            except (ValueError, AttributeError):
                error_type = ""
            retryable = resp.status_code in (
                429,
                500,
                502,
                503,
                504,
            ) or error_type.endswith(":badNonce")
            if not retryable or attempt == ACME_MAX_ATTEMPTS:
                raise AcmeError(f"ACME request to {url} failed ({resp.status_code}): {resp.text}")

            retry_after = resp.headers.get("Retry-After", "")
            delay = (
                min(int(retry_after), 30) if retry_after.isdigit() else min(2 ** (attempt - 1), 10)
            )
            time.sleep(delay)

        raise AcmeError(f"ACME request to {url} failed after {ACME_MAX_ATTEMPTS} attempts")

    # -- protocol steps ---------------------------------------------------------------

    def ensure_account(self) -> None:
        if self._account_url:
            return
        resp = self._post(
            self._directory["newAccount"],
            {
                "termsOfServiceAgreed": True,
                "contact": [f"mailto:{self._contact_email}"],
            },
        )
        self._account_url = resp.headers["Location"]

    def new_order(self, domains: list[str]) -> dict:
        identifiers = [{"type": "dns", "value": domain} for domain in domains]
        resp = self._post(self._directory["newOrder"], {"identifiers": identifiers})
        order = resp.json()
        order["url"] = resp.headers["Location"]
        return order

    def get_dns01_challenge(self, auth_url: str) -> tuple[str, str, dict] | None:
        """Return (identifier, TXT value, challenge), or None if already authorized."""
        auth = self._post(auth_url, "").json()
        if auth["status"] == "valid":
            return None
        identifier = auth["identifier"]["value"]
        for challenge in auth["challenges"]:
            if challenge["type"] == "dns-01":
                token = challenge["token"]
                key_auth = f"{token}.{self._jwk_thumbprint()}"
                txt_value = _b64url(hashlib.sha256(key_auth.encode()).digest())
                return identifier, txt_value, challenge
        raise AcmeError(f"no dns-01 challenge offered for {identifier}")

    def notify_challenge_ready(self, challenge: dict) -> None:
        self._post(challenge["url"], {})

    def wait_for_authorization(self, auth_url: str, timeout_s: int = 120) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            auth = self._post(auth_url, "").json()
            if auth["status"] == "valid":
                return
            if auth["status"] == "invalid":
                raise AcmeError(f"authorization failed: {auth}")
            time.sleep(3)
        raise AcmeError("timed out waiting for authorization to become valid")

    def finalize_and_download(self, order: dict, csr_der: bytes) -> str:
        resp = self._post(order["finalize"], {"csr": _b64url(csr_der)})
        order_status = resp.json()
        deadline = time.time() + 90
        while order_status["status"] not in ("valid", "invalid") and time.time() < deadline:
            time.sleep(3)
            order_status = self._post(order["url"], "").json()
        if order_status["status"] != "valid":
            raise AcmeError(f"order did not finalize: {order_status}")
        cert_resp = self._post(order_status["certificate"], "")
        return cert_resp.text


def generate_account_key_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
