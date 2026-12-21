"""Exercise integration harness argument forwarding and failure cleanup without Docker."""

import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from integration import verify


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("issuer", ["local-ca", "pebble"])
@pytest.mark.parametrize("fail_at", ["startup", "verify"])
def test_failure_cleans_up_and_forwards_compose_files(tmp_path, issuer, fail_at):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    scripts = {
        "docker": r"""#!/bin/bash
printf '%s\n' "$*" >> "$DOCKER_LOG"
if [[ "$FAIL_AT" == startup && " $* " == *" up -d --build --wait broker "* ]]; then
    exit 23
fi
echo fixture
""",
        "openssl": r"""#!/bin/bash
while (($#)); do
    case "$1" in
        -out|-keyout) printf 'fixture\n' > "$2"; shift 2 ;;
        *) shift ;;
    esac
done
""",
        "curl": r"""#!/bin/bash
while (($#)); do
    if [[ "$1" == --output && "$2" != /dev/null ]]; then
        echo '{}' > "$2"
        shift 2
    else
        shift
    fi
done
""",
        "python3": r"""#!/bin/bash
if [[ "$1" == integration/verify.py ]]; then
    printf '%s\n' "$@" > "$VERIFY_LOG"
    exit 42
fi
""",
    }
    for name, content in scripts.items():
        executable = bin_dir / name
        executable.write_text(content)
        executable.chmod(0o755)

    env = os.environ | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "TMPDIR": str(tmp_path),
        "INTEGRATION_ARTIFACTS_DIR": str(tmp_path / "artifacts"),
        "DOCKER_LOG": str(tmp_path / "docker.log"),
        "VERIFY_LOG": str(tmp_path / "verify.log"),
        "FAIL_AT": fail_at,
    }
    result = subprocess.run(
        [str(ROOT / "integration/test-integration.sh"), "--run", "--issuer", issuer],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == (23 if fail_at == "startup" else 42), result.stderr
    docker_log = (tmp_path / "docker.log").read_text()
    assert "down --volumes --remove-orphans" in docker_log
    assert "unbound variable" not in result.stderr
    assert not list(tmp_path.glob("cert-broker-it.*"))
    assert list((tmp_path / "artifacts").glob("*/manifest.txt"))
    if fail_at == "verify":
        args = (tmp_path / "verify.log").read_text().splitlines()
        paths = [args[i + 1] for i, value in enumerate(args) if value == "--compose-file"]
        assert paths == ["integration/compose.yaml"] + (
            ["integration/compose.pebble.yaml"] if issuer == "pebble" else []
        )


def test_dehydrated_key_digest_is_calculated_inside_client(monkeypatch):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout="public-key-digest\n")

    monkeypatch.setattr(verify.subprocess, "run", run)
    assert verify.dehydrated_key_digest(["docker", "compose"]) == "public-key-digest"
    command, kwargs = calls[0]
    assert command[:7] == [
        "docker",
        "compose",
        "exec",
        "-T",
        "dehydrated",
        "/opt/cert-broker-venv/bin/python",
        "-c",
    ]
    assert "/run/dehydrated/site.key" in command[7]
    assert kwargs == {"check": True, "capture_output": True, "text": True}
