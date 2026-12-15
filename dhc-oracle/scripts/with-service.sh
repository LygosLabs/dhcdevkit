#!/usr/bin/env bash
# Run one command against a fresh, throwaway oracle. All state dies on exit.
set -euo pipefail
if (( $# == 0 )); then
    echo "usage: $0 COMMAND [ARGS...]" >&2
    exit 2
fi
if (( EUID == 0 )); then
    echo "Run this lab as an unprivileged user." >&2
    exit 1
fi

root=$(cd "$(dirname "$0")/.." && pwd -P)
target="$root/target"
cargo build --locked --jobs 2 --manifest-path "$root/Cargo.toml" --target-dir "$target"
umask 077
lab=$(mktemp -d "$target/lab.XXXXXXXX")
db=
server=
cleanup() {
    if [[ -n $server ]]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    if [[ -n $db ]]; then
        docker rm -fv "$db" >/dev/null
    fi
    rm -rf -- "$lab"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The image entrypoint starts a temporary database during initdb. Wait for
# PID 1 to become the final postgres process before using the private socket.
mkdir "$lab/pg"
socket=/var/run/postgresql
db=$(docker run --pull=never -d --network=none --user "$(id -u):$(id -g)" \
    -v "$lab/pg:$socket" -e "PGDATA=$socket/data" -e POSTGRES_USER=oracle \
    -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17 -c listen_addresses=)
ready=false
for ((i=0; i<150; i++)); do
    if docker exec "$db" sh -c 'test "$(head -1 "$PGDATA/postmaster.pid")" = 1 && pg_isready -q -U oracle -d postgres' 2>/dev/null; then
        ready=true
        break
    fi
    sleep 0.2
done
if [[ $ready != true ]]; then
    docker logs "$db" >&2
    exit 1
fi

DHC_TEST_DATABASE_URL="postgresql://oracle@localhost/postgres?host=$lab/pg"
DHC_ADMIN_TOKEN=$(openssl rand -hex 32)
export DHC_TEST_DATABASE_URL DHC_ADMIN_TOKEN
DHC_DATABASE_URL="$DHC_TEST_DATABASE_URL" DHC_PORT=0 TMPDIR="$lab" \
    "$target/debug/dhc-oracle" >"$lab/url" &
server=$!
for ((i=0; i<300; i++)); do
    if [[ -s $lab/url ]]; then break; fi
    kill -0 "$server"
    sleep 0.1
done
read -r DHC_URL <"$lab/url"
DHC_PORT=${DHC_URL##*:}
# First contact is acceptable only for this fresh disposable fixture.
key=$(curl --noproxy '*' -fsS "$DHC_URL/v1/key")
[[ $key =~ ^\"([0-9a-f]{96})\"$ ]]
DHC_PUBLIC_KEY=${BASH_REMATCH[1]}
export DHC_PORT DHC_URL DHC_PUBLIC_KEY
"$@"
