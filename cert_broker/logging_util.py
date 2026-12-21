"""Structured logging matching the site-script bash convention:

    [op=<OP_ID>] <message>

so broker logs (`docker logs`) and site-script logs (syslog/local) read the same
way when correlated by OP_ID. Zabbix wiring is a TODO.
"""

import logging
import sys

_logger = logging.getLogger("cert_broker")
_logger.setLevel(logging.INFO)
if not _logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(_handler)


class OpLogger:
    """Bound to a single request/operation id, mirrors log_line/log_error/log_audit."""

    def __init__(self, op_id: str):
        self.op_id = op_id

    def _line(self, level: int, msg: str) -> None:
        _logger.log(level, "[op=%s] %s", self.op_id, msg)

    def info(self, msg: str) -> None:
        self._line(logging.INFO, msg)

    def error(self, msg: str) -> None:
        self._line(logging.ERROR, msg)

    def audit(self, msg: str) -> None:
        self._line(logging.INFO, f"AUDIT {msg}")
