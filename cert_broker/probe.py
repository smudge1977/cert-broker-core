"""Minimal Docker health probe for the loopback-only status listener."""

import json
import sys
import urllib.error
import urllib.request
from os import environ


def main() -> int:
    url = environ.get("STATUS_URL", "http://127.0.0.1:8080/status")
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            payload = json.load(response)
            if response.status == 200 and payload.get("status") == "ready":
                return 0
    except (OSError, urllib.error.URLError, ValueError, json.JSONDecodeError):
        pass
    return 1


if __name__ == "__main__":
    sys.exit(main())
