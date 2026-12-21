#!/usr/bin/env python3
import sys
from pathlib import PurePath


def is_sensitive_path(path: str) -> bool:
    name = PurePath(path).name.lower()
    if name.endswith(".env.example") or name == ".env.example":
        return False
    return (
        name == ".env"
        or name.startswith(".env.")
        or name.endswith((".env", ".key", ".pem", ".crt", ".csr", ".p12", ".pfx", ".p8", ".jks"))
    )


def main(paths: list[str]) -> int:
    count = sum(is_sensitive_path(path) for path in paths)
    if count:
        print(f"Refusing {count} sensitive file path(s); inspect the staged files privately.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
