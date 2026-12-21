"""Low-cardinality operational metrics and local readiness checks."""

import threading
from collections import Counter
from pathlib import Path
from time import monotonic

from cryptography import x509


class BrokerMetrics:
    """Thread-safe, bounded metrics; labels are fixed status/outcome values only."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: Counter[tuple[int, str]] = Counter()
        self._outcomes: Counter[str] = Counter()
        self._request_duration_count = 0
        self._request_duration_sum = 0.0
        self._issuance_duration_count = 0
        self._issuance_duration_sum = 0.0
        self._authorization_allowed = 0
        self._authorization_denied = 0
        self._started_at = monotonic()

    def observe_request(self, status: int, outcome: str, elapsed: float) -> None:
        with self._lock:
            self._requests[(status, outcome)] += 1
            self._outcomes[outcome] += 1
            self._request_duration_count += 1
            self._request_duration_sum += elapsed

    def observe_issuance(self, success: bool, elapsed: float) -> None:
        with self._lock:
            self._outcomes["issuance_success" if success else "issuance_failure"] += 1
            self._issuance_duration_count += 1
            self._issuance_duration_sum += elapsed

    def observe_authorization(self, allowed: bool) -> None:
        with self._lock:
            if allowed:
                self._authorization_allowed += 1
            else:
                self._authorization_denied += 1

    def render(self) -> str:
        with self._lock:
            requests = dict(self._requests)
            outcomes = dict(self._outcomes)
            request_duration = (
                self._request_duration_count,
                self._request_duration_sum,
            )
            issuance_duration = (
                self._issuance_duration_count,
                self._issuance_duration_sum,
            )
            authorization = (self._authorization_allowed, self._authorization_denied)
            uptime = monotonic() - self._started_at

        lines = [
            "# HELP cert_broker_uptime_seconds Process uptime in seconds.",
            "# TYPE cert_broker_uptime_seconds gauge",
            f"cert_broker_uptime_seconds {uptime:.3f}",
            "# HELP cert_broker_requests_total Renewal requests by HTTP status and outcome.",
            "# TYPE cert_broker_requests_total counter",
        ]
        for (status, outcome), count in sorted(requests.items()):
            lines.append(
                f'cert_broker_requests_total{{status="{status}",outcome="{outcome}"}} {count}'
            )
        lines.extend(
            [
                "# HELP cert_broker_authorization_total Renewal authorization decisions.",
                "# TYPE cert_broker_authorization_total counter",
                f'cert_broker_authorization_total{{result="allowed"}} {authorization[0]}',
                f'cert_broker_authorization_total{{result="denied"}} {authorization[1]}',
                "# HELP cert_broker_issuance_total Certificate issuance results.",
                "# TYPE cert_broker_issuance_total counter",
                f'cert_broker_issuance_total{{result="success"}} {outcomes.get("issuance_success", 0)}',
                f'cert_broker_issuance_total{{result="failure"}} {outcomes.get("issuance_failure", 0)}',
            ]
        )
        lines.extend(
            _summary(
                "cert_broker_request_duration_seconds",
                "Renewal request duration",
                request_duration,
            )
        )
        lines.extend(
            _summary(
                "cert_broker_issuance_duration_seconds",
                "Certificate issuer duration",
                issuance_duration,
            )
        )
        return "\n".join(lines) + "\n"


def _summary(name: str, help_text: str, values: tuple[int, float]) -> list[str]:
    count, total = values
    return [
        f"# HELP {name} {help_text} in seconds.",
        f"# TYPE {name} summary",
        f"{name}_count {count}",
        f"{name}_sum {total:.6f}",
    ]


def readiness(configured: bool, registry_ca: Path, server_cert: Path) -> tuple[bool, dict]:
    """Check only local prerequisites so upstream ACME/DNS outages do not flap readiness."""
    checks = {"configured": configured}
    for key, path in (("client_ca", registry_ca), ("server_certificate", server_cert)):
        try:
            certs = x509.load_pem_x509_certificates(path.read_bytes())
            checks[key] = bool(certs)
        except (OSError, ValueError):
            checks[key] = False
    return all(checks.values()), checks
