#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

usage() {
    cat <<'EOF'
Usage:
  integration/test-integration.sh --check
  integration/test-integration.sh --run [--issuer local-ca|pebble|both] [--keep]

--check verifies local tools and Compose syntax without starting containers.
--run executes the real broker -> Caddy and standalone CSR client/nginx certificate flow.
--issuer selects the broker issuer; both runs isolated local-CA and Pebble stacks.
--keep retains temporary credentials and data for local debugging (never use in CI).
EOF
}

ACTION=""
ISSUER="local-ca"
KEEP=0
while (($#)); do
    case "$1" in
        --check|--run)
            if [[ -n "$ACTION" ]]; then
                echo "choose only one of --check or --run" >&2
                exit 2
            fi
            ACTION="$1"
            shift
            ;;
        --issuer)
            [[ $# -ge 2 ]] || { echo "--issuer needs a value" >&2; exit 2; }
            ISSUER="$2"
            shift 2
            ;;
        --keep)
            KEEP=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

[[ -n "$ACTION" ]] || { usage >&2; exit 2; }
case "$ISSUER" in
    local-ca|pebble|both) ;;
    *) echo "unsupported issuer: $ISSUER" >&2; exit 2 ;;
esac

check_prerequisites() {
    local command
    for command in docker curl openssl python3; do
        command -v "$command" >/dev/null || { echo "missing required command: $command" >&2; return 1; }
    done
    docker compose version >/dev/null
    docker info >/dev/null
    python3 -c 'import cryptography, requests' || {
        echo "install requirements-dev.txt before running integration tests" >&2
        return 1
    }
}

if [[ "$ACTION" == "--check" ]]; then
    check_prerequisites
    INTEGRATION_DIR="${TMPDIR:-/tmp}/cert-broker-integration-check"
    export INTEGRATION_DIR
    docker compose -p cert-broker-integration-check -f integration/compose.yaml config --quiet
    docker compose -p cert-broker-integration-check \
        -f integration/compose.yaml -f integration/compose.pebble.yaml config --quiet
    echo "integration prerequisites and Compose files are valid"
    exit 0
fi

check_prerequisites

run_stack() (
    local issuer="$1"
    local project="cert-broker-it-${issuer//-/_}-$$"
    local runtime
    runtime="$(mktemp -d "${TMPDIR:-/tmp}/cert-broker-it.XXXXXX")"
    local artifacts="${INTEGRATION_ARTIFACTS_DIR:-${TMPDIR:-/tmp}/cert-broker-integration-artifacts}/$project"
    export INTEGRATION_DIR="$runtime"
    local compose_files=(-f integration/compose.yaml)
    if [[ "$issuer" == "pebble" ]]; then
        compose_files+=(-f integration/compose.pebble.yaml)
    fi
    compose() {
        docker compose -p "$project" "${compose_files[@]}" "$@"
    }

    cleanup() {
        local result=$?
        trap - EXIT
        if ((result != 0)); then
            echo "integration stack failed; collecting service status/logs" >&2
            compose ps >&2 || true
            compose logs --no-color --tail=200 >&2 || true
            mkdir -p "$artifacts"
            compose ps --all > "$artifacts/compose-ps.txt" 2>&1 || true
            compose logs --no-color --tail=500 > "$artifacts/compose.log" 2>&1 || true
            printf 'issuer=%s\nproject=%s\n' "$issuer" "$project" > "$artifacts/manifest.txt"
            echo "sanitized Compose diagnostics saved under $artifacts" >&2
        fi
        if ((KEEP)); then
            compose down --remove-orphans || true
            echo "retained integration runtime at $runtime and Compose volumes for project $project" >&2
        else
            compose down --volumes --remove-orphans || true
            rm -rf "$runtime"
        fi
        return "$result"
    }
    trap cleanup EXIT

    mkdir -p "$runtime/caddy" "$runtime/dehydrated"
    chmod 700 "$runtime" "$runtime/dehydrated"
    # The Caddy container may run as an unprivileged user. The parent runtime
    # directory remains private to the host user; these are disposable fixtures.
    chmod 755 "$runtime/caddy"
    create_test_ca "$runtime"

    if [[ "$issuer" == "pebble" ]]; then
        prepare_pebble_config "$runtime"
    fi

    echo "starting broker (${issuer} issuer)"
    compose up -d --build --wait broker

    issue_login caddy "$runtime/caddy"
    cat "$runtime/caddy/login.key" "$runtime/caddy/login.crt" > "$runtime/caddy/login.pem"
    chmod 644 "$runtime/caddy/login.pem"

    issue_login dehydrated "$runtime/dehydrated"
    cp "$runtime/broker-root.crt" "$runtime/dehydrated/broker-root.crt"
    chmod 644 "$runtime/dehydrated/broker-root.crt"

    if [[ "$issuer" == "pebble" ]]; then
        echo "waiting for the Pebble DNS and management APIs"
        curl --silent --show-error --retry 15 --retry-connrefused --retry-delay 1 \
            http://localhost:8055/ --output /dev/null
        echo "retrieving the ephemeral Pebble ACME root with TLS verification"
        curl --fail --silent --show-error --retry 15 --retry-connrefused --retry-delay 1 \
            --cacert "$runtime/broker-root.crt" \
            https://localhost:15000/roots/0 --output "$runtime/site-root.crt"
    else
        compose exec -T broker /venv/bin/python -c \
            'from pathlib import Path; print(Path("/data/issuer-ca/ca.crt").read_text(), end="")' \
            > "$runtime/site-root.crt"
    fi

    echo "starting Caddy and the standalone CSR client/nginx target"
    compose up -d --build caddy dehydrated

    echo "requesting and safely deploying the standalone client certificate"
    request_dehydrated_certificate /run/dehydrated/first.fullchain.pem
    deploy_dehydrated_certificate /run/dehydrated/first.fullchain.pem

    echo "verifying certificates actually served by both clients"
    verify_stack "$issuer" "$runtime/initial.json"

    echo "exercising standalone client re-issuance and certificate replacement"
    request_dehydrated_certificate /run/dehydrated/renewal.fullchain.pem
    deploy_dehydrated_certificate /run/dehydrated/renewal.fullchain.pem
    verify_stack "$issuer" "$runtime/renewed.json" --expect-renewal-from "$runtime/initial.json"

    echo "verifying a failed nginx configuration update rolls back safely"
    printf 'not a certificate\n' > "$runtime/dehydrated/invalid.fullchain.pem"
    if deploy_dehydrated_certificate /run/dehydrated/invalid.fullchain.pem; then
        echo "invalid fullchain unexpectedly deployed" >&2
        return 1
    fi
    verify_stack "$issuer" "$runtime/after-rollback.json" --expect-stable-from "$runtime/renewed.json"

    echo "restarting Caddy and nginx to verify certificate persistence"
    compose restart caddy dehydrated
    verify_stack "$issuer" "$runtime/after-restart.json" --expect-stable-from "$runtime/renewed.json"

    echo "${issuer} integration test passed"
)

create_test_ca() {
    local runtime="$1"
    local extensions="$runtime/server.ext"
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
        -subj "/CN=cert-broker integration root" \
        -keyout "$runtime/broker-root.key" -out "$runtime/broker-root.crt" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
    chmod 600 "$runtime/broker-root.key"

    cat > "$extensions" <<'EOF'
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:broker.integration.test,DNS:pebble,DNS:localhost,IP:127.0.0.1
EOF
    for name in broker-server pebble-server; do
        openssl req -new -newkey rsa:2048 -nodes \
            -subj "/CN=${name}" \
            -keyout "$runtime/${name}.key" -out "$runtime/${name}.csr"
        openssl x509 -req -in "$runtime/${name}.csr" \
            -CA "$runtime/broker-root.crt" -CAkey "$runtime/broker-root.key" \
            -CAcreateserial -days 2 -sha256 -extfile "$extensions" \
            -extensions server -out "$runtime/${name}.crt"
        # Container users are not the host user; the private runtime directory
        # still limits host access to this short-lived test-only key.
        chmod 644 "$runtime/${name}.key"
    done
    cp "$runtime/broker-root.crt" "$runtime/caddy/broker-root.crt"
    chmod 644 "$runtime/caddy/broker-root.crt"
}

issue_login() {
    local site_id="$1"
    local output_dir="$2"
    openssl req -new -newkey rsa:2048 -nodes \
        -subj "/CN=${site_id}" \
        -keyout "$output_dir/login.key" -out "$output_dir/login.csr"
    chmod 600 "$output_dir/login.key"
    compose exec -T broker broker-admin add-client "$site_id" --csr - \
        < "$output_dir/login.csr" > "$output_dir/login.crt"
    chmod 600 "$output_dir/login.crt" "$output_dir/login.csr"
}

request_dehydrated_certificate() {
    compose exec -T dehydrated cert-broker-dehydrated request \
        --broker-url https://broker.integration.test:8443/renew \
        --csr /run/dehydrated/site.csr \
        --client-cert /run/dehydrated/login.crt \
        --client-key /run/dehydrated/login.key \
        --server-ca /run/broker-trust/root.crt \
        --output "$1"
}

deploy_dehydrated_certificate() {
    compose exec -T dehydrated cert-broker-dehydrated deploy-nginx \
        --fullchain "$1" \
        --destination /run/dehydrated/fullchain.pem \
        --nginx-command nginx \
        --reload-command 'nginx -s reload'
}

verify_stack() {
    local issuer="$1"
    local record="$2"
    shift 2
    local verify_args=(
        --issuer "$issuer"
        --site-root "$runtime/site-root.crt"
        --runtime "$runtime"
        --compose-project "$project"
        --record "$record"
    )
    verify_args+=("$@")
    local compose_file
    for compose_file in "${compose_files[@]}"; do
        [[ "$compose_file" == "-f" ]] && continue
        verify_args+=(--compose-file "$compose_file")
    done
    python3 integration/verify.py "${verify_args[@]}"
}

prepare_pebble_config() {
    local runtime="$1"
    curl --fail --silent --show-error \
        https://raw.githubusercontent.com/letsencrypt/pebble/v2.10.1/test/config/pebble-config.json \
        --output "$runtime/pebble-config.json"
    python3 - "$runtime/pebble-config.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
config = json.loads(path.read_text(encoding="utf-8"))
pebble = config["pebble"]
pebble["certificate"] = "/run/integration/pebble-server.crt"
pebble["privateKey"] = "/run/integration/pebble-server.key"
path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
PY
}

if [[ "$ISSUER" == "both" ]]; then
    run_stack local-ca
    run_stack pebble
else
    run_stack "$ISSUER"
fi
