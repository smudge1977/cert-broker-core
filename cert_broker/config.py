"""Broker configuration from environment variables. One broker instance serves one domain."""

import json
import os
from dataclasses import dataclass
from pathlib import Path

import regex

from .clients import SITE_ID_RE


class ConfigError(ValueError):
    pass


MAX_NAME_PATTERNS_PER_LOGIN = 32
MAX_NAME_PATTERN_LENGTH = 512


def _controlled_login_policies(raw: str) -> dict[str, tuple[str, ...]]:
    if not raw.strip():
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"CONTROLLED_LOGIN_POLICIES must be valid JSON: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise ConfigError("CONTROLLED_LOGIN_POLICIES must be a JSON object keyed by login ID")

    policies: dict[str, tuple[str, ...]] = {}
    for site_id, patterns in value.items():
        if not isinstance(site_id, str) or not SITE_ID_RE.fullmatch(site_id):
            raise ConfigError(f"invalid controlled login ID {site_id!r}")
        if not isinstance(patterns, list) or not patterns:
            raise ConfigError(f"controlled login {site_id!r} must have a non-empty regex list")
        if len(patterns) > MAX_NAME_PATTERNS_PER_LOGIN:
            raise ConfigError(f"controlled login {site_id!r} has too many regex patterns")
        compiled: list[str] = []
        for pattern in patterns:
            if not isinstance(pattern, str) or not pattern:
                raise ConfigError(
                    f"controlled login {site_id!r} regex patterns must be non-empty strings"
                )
            if len(pattern) > MAX_NAME_PATTERN_LENGTH:
                raise ConfigError(f"controlled login {site_id!r} has an overlong regex pattern")
            try:
                regex.compile(pattern)
            except regex.error as exc:
                raise ConfigError(f"invalid regex for controlled login {site_id!r}: {exc}") from exc
            compiled.append(pattern)
        policies[site_id] = tuple(compiled)
    return policies


def _require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is required")
    return value


@dataclass(frozen=True)
class Config:
    domain: str
    cert_source: str
    hostname: str
    data_dir: Path
    clients_dir: Path | None = None
    controlled_login_policies: dict[str, tuple[str, ...]] | None = None
    listen_host: str = "0.0.0.0"
    listen_port: int = 8443
    status_host: str = "127.0.0.1"
    status_port: int = 8080
    acme_directory_url: str = ""
    acme_contact_email: str = ""
    server_cert_file: Path | None = None
    server_key_file: Path | None = None

    @classmethod
    def from_env(cls) -> "Config":
        domain = _require("BROKER_DOMAIN").lower().rstrip(".")
        if "*" in domain:
            raise ConfigError("BROKER_DOMAIN must not be a wildcard")
        cert_source = _require("CERT_SOURCE").lower()
        if cert_source not in {"route53", "local_ca"}:
            raise ConfigError(f"CERT_SOURCE must be 'route53' or 'local_ca', got {cert_source!r}")

        server_cert_file = os.environ.get("SERVER_CERT_FILE", "").strip()
        server_key_file = os.environ.get("SERVER_KEY_FILE", "").strip()
        if bool(server_cert_file) != bool(server_key_file):
            raise ConfigError("SERVER_CERT_FILE and SERVER_KEY_FILE must be set together")

        data_dir = Path(os.environ.get("DATA_DIR", "/data"))
        cfg = cls(
            domain=domain,
            cert_source=cert_source,
            hostname=os.environ.get("BROKER_HOSTNAME", f"ca-broker.{domain}").lower(),
            data_dir=data_dir,
            clients_dir=Path(os.environ.get("CLIENTS_DIR", str(data_dir / "clients"))),
            controlled_login_policies=_controlled_login_policies(
                os.environ.get("CONTROLLED_LOGIN_POLICIES", "")
            ),
            listen_host=os.environ.get("LISTEN_HOST", "0.0.0.0"),
            listen_port=int(os.environ.get("LISTEN_PORT", "8443")),
            status_host=os.environ.get("STATUS_HOST", "127.0.0.1"),
            status_port=int(os.environ.get("STATUS_PORT", "8080")),
            acme_directory_url=os.environ.get("ACME_DIRECTORY_URL", ""),
            acme_contact_email=os.environ.get("ACME_CONTACT_EMAIL", ""),
            server_cert_file=Path(server_cert_file) if server_cert_file else None,
            server_key_file=Path(server_key_file) if server_key_file else None,
        )
        if cert_source == "route53":
            _require("ACME_DIRECTORY_URL")
            _require("ACME_CONTACT_EMAIL")
        if "*" in cfg.hostname or not (
            cfg.hostname == domain or cfg.hostname.endswith(f".{domain}")
        ):
            raise ConfigError(f"BROKER_HOSTNAME {cfg.hostname} is not under {domain}")
        if cfg.status_host not in {"127.0.0.1", "::1", "localhost"}:
            raise ConfigError("STATUS_HOST must remain bound to loopback")
        return cfg
