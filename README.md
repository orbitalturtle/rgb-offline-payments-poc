# rgb-offline-proxy PoC

Proof of concept of [Offline RGB Payments with Silent Payments and RGB Proxy Storage](https://gist.github.com/borismaxi/fc6938c813ebafd80aa21bf972fdccaf),
built on rgb-lib `next` (RGB 0.11.2-rc.2) and the RGB proxy protocol v1.0. Where it departs from
the spec, and why, is in [DIVERGENCES.md](DIVERGENCES.md).

## Layout

| Module | Spec | What it does |
| --- | --- | --- |
| `profile` | §4 | Receive profile, strict validation |
| `signatures` | §2, §10.2 | Input restrictions and signature checks |
| `envelope` | §8 | Context `C`, HKDF key schedule (incl. proxy IDs/keys), XChaCha20-Poly1305 envelope |
| `package` | §7 | Strict package JSON, canonical contract ID, binary consignment container |
| `proxy` | §9 | Proxy v1.0 client; payer-reserved invoice; upload + read-back gate |
| `app` | — | Persistent wallets behind the `alice` and `bob` programs |
| `hrn` | — | BIP353-style names: profile URI encoding, TXT record, DNSSEC resolver |
| `payer` | §6 | Preparation, signing, consignment export, publication, broadcast |
| `recipient` | §10 | Chain scan, fetch with proxy fallback, validation gates, receive |
| `bitcoind` | — | Minimal RPC client (recipient chain view, regtest helpers) |

Deriving, finding, receiving and spending the Silent Payments outputs (§5, §6.1, §10, §11) is done by
rgb-lib.

## Requirements

- Rust 1.94+, Docker with the compose plugin
- rgb-lib branch `silent-payments` (on top of `export-signed-consignments`) checked out at
  `../rgb-lib-sp`

## Demo

```sh
./demo.sh
```

Two separate programs, `alice` and `bob`, on a local regtest chain:

1. Alice publishes a name. Her program exits: she is offline.
2. Bob looks the name up and sends her tokens, twice (the second time from an outdated record).
3. Alice's program starts again, finds both payments on chain, fetches and validates the proofs from
   the proxies, and receives the tokens in her wallet.
4. She pays Bob's name with them. Bob's program, offline until then, finds the payment.

The names are made up: they're looked up in a local file, with no DNS or DNSSEC.
Everything after the lookup (transactions, proxies, RGB proofs) is real, on regtest.

To run the steps by hand, start the stack and use each command in its own terminal. State is kept in
`demo-data/` (`DEMO_DATA` to change it); delete it when the stack is restarted.

```sh
./regtest/regtest.sh start
cargo run --bin alice -- init alice@example.com
cargo run --bin bob -- init bob@example.com
cargo run --bin bob -- fund
cargo run --bin bob -- issue 1000
cargo run --bin bob -- pay alice@example.com 100
./regtest/regtest.sh mine 1
cargo run --bin alice -- sync      # balance: 100
cargo run --bin alice -- fund      # bitcoins for the fees
cargo run --bin alice -- pay bob@example.com 30
./regtest/regtest.sh mine 1
cargo run --bin bob -- sync        # balance: 930
./regtest/regtest.sh stop
```

To use a real name you need a DNSSEC-signed domain: `alice init` prints the TXT record to add to the
DNS zone, then `bob pay --dns <name> <amount>` resolves it for real. Lookups go to `8.8.8.8`, which
sees the name; validation is local.

## Run

```sh
./regtest/regtest.sh start          # bitcoind :28443, proxies :33000 and :33001
cargo test --lib                    # unit tests (no services needed)
cargo test --test e2e --test restart -- --ignored --nocapture --test-threads=1
./regtest/regtest.sh stop
```

The end-to-end test: a payer pays 100 units of a NIA asset to a profile while the recipient is
offline; the recipient later discovers the output from the chain alone, loses the copy on proxy A,
recovers from proxy B, validates, receives, and spends the output directly to pay another offline
recipient. A second test checks that a payment whose proof copies are gone stays proof-pending and
nothing is received.
