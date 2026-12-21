#!/usr/bin/env python3
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: check-secret-scanner.py GITLEAKS_BINARY", file=sys.stderr)
        return 2
    with TemporaryDirectory() as directory:
        sample = "AKIA" + "Q7R3V8N6L2C9P4M5"
        Path(directory, "fixture.txt").write_text(f'token = "{sample}"\n')
        result = subprocess.run(
            [
                sys.argv[1],
                "dir",
                directory,
                "--redact",
                "--no-banner",
                "--log-level",
                "error",
                "--exit-code",
                "23",
            ],
            capture_output=True,
            check=False,
        )
    if result.returncode != 23:
        print("Secret-scanner fixture was not detected or the scanner failed.", file=sys.stderr)
        return 1
    print("Secret-scanner fixture detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
