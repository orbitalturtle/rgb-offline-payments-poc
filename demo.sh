#!/bin/bash
# One-command demo: start the regtest stack, run Alice's and Bob's programs, stop the stack.
set -e
CWD=$(cd "$(dirname "$0")" && pwd)
for tool in docker cargo; do
    command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 1; }
done
# build first, so the stack is only up for the run itself
cargo build --manifest-path "${CWD}/Cargo.toml" --bins
BIN="${CARGO_TARGET_DIR:-${CWD}/target}/debug"
# regtest.sh start would wipe a stack that is already running
if [ -n "$(docker ps -q --filter label=com.docker.compose.project=rgbop)" ]; then
    echo "the regtest stack is already running: stop it with regtest/regtest.sh stop" >&2
    exit 1
fi
DEMO_DATA=$(mktemp -d)
export DEMO_DATA
trap '"${CWD}/regtest/regtest.sh" stop >/dev/null 2>&1; rm -rf "$DEMO_DATA"' EXIT
"${CWD}/regtest/regtest.sh" start

NAME=alice@example.com
PROXY_A=http://127.0.0.1:33000/json-rpc
PROXY_B=http://127.0.0.1:33001/json-rpc
step() { printf '\n== %s\n' "$*"; }
run() { echo "\$ $*"; "${BIN}/$1" "${@:2}"; }
mine() { "${CWD}/regtest/regtest.sh" mine 1; }

step "Alice creates a wallet and publishes her name"
run alice init $NAME 20000 $PROXY_A
echo "(looked up in a local file in this demo, not in DNS)"
step "Alice is offline from here on. Bob creates a wallet, with some tokens..."
run bob init bob@example.com
run bob fund
run bob issue 1000
step "...and pays Alice by name"
run bob pay $NAME 100
mine
step "Alice briefly changes her proxy and amount, and is offline again"
OLD_NAMES=$(cat "${DEMO_DATA}/names.json")
run alice rotate 30000 $PROXY_B
step "Bob still has the old record cached, and pays again"
echo "$OLD_NAMES" > "${DEMO_DATA}/names.json"
run bob pay $NAME 50
mine
step "Alice comes back and finds both payments"
run alice sync
step "She pays Bob, spending what she received (after getting some bitcoins for the fees)"
run alice fund
run alice pay bob@example.com 120
mine
run alice balance
step "Bob finds her payment"
run bob sync
