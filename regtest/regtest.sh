#!/bin/bash
# Start/stop the PoC regtest stack. Usage: regtest.sh start|stop|mine <n>
set -e
CWD=$(cd "$(dirname "$0")" && pwd)
COMPOSE="docker compose -f ${CWD}/compose.yaml"
BCLI="$COMPOSE exec -T -u blits bitcoind bitcoin-cli -regtest"
PORTS=(28443 33000 33001)

wait_log() { # service pattern
    for _ in $(seq 1 100); do
        $COMPOSE logs "$1" | grep -q "$2" && return 0
        sleep 1
    done
    echo "timeout waiting for $1" >&2; $COMPOSE logs "$1" >&2; exit 1
}

case "$1" in
    start)
        $COMPOSE down -v --remove-orphans
        for p in "${PORTS[@]}"; do
            if [ -n "$(ss -HOlnt "sport = :$p")" ]; then echo "port $p busy" >&2; exit 1; fi
        done
        $COMPOSE up -d
        wait_log bitcoind 'Bound to'
        wait_log proxy-a 'App is running'
        wait_log proxy-b 'App is running'
        $BCLI createwallet miner >/dev/null
        $BCLI -rpcwallet=miner -generate 111 >/dev/null
        echo "regtest stack ready"
        ;;
    stop) $COMPOSE down -v --remove-orphans ;;
    mine) $BCLI -rpcwallet=miner -generate "${2:-1}" >/dev/null ;;
    *) echo "usage: $0 start|stop|mine <n>"; exit 1 ;;
esac
