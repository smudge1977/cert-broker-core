import subprocess
import sys
from pathlib import Path

CHECK = Path(__file__).resolve().parents[1] / "scripts" / "check-sensitive-paths.py"


def test_sensitive_paths_rejected_without_printing_names():
    paths = ["private/example.key", "private/.env.production", "private/example.csr"]
    result = subprocess.run([sys.executable, str(CHECK), *paths], capture_output=True, text=True)
    assert result.returncode == 1
    assert all(path not in result.stdout + result.stderr for path in paths)


def test_examples_and_normal_files_are_allowed():
    result = subprocess.run(
        [sys.executable, str(CHECK), "broker.env.example", ".env.example", "README.md"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
