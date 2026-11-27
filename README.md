# rgb-offline-proxy PoC

Proof of concept of [Offline RGB Payments with Silent Payments and RGB Proxy Storage](https://gist.github.com/borismaxi/fc6938c813ebafd80aa21bf972fdccaf),
built on rgb-lib `next` (RGB 0.11.2-rc.2) and the RGB proxy protocol v1.0. Where it departs from
the spec, and why, is in [DIVERGENCES.md](DIVERGENCES.md).

## What lives where

The rgb-lib changes are in [orbitalturtle/rgb-lib#6](https://github.com/orbitalturtle/rgb-lib/pull/6).
It's a PR on our fork only: it's still a draft and hasn't been proposed upstream.

| Step | rgb-lib (`silent-payments` branch) | This PoC |
| --- | --- | --- |
| Receive address | Keys from the wallet's mnemonic | Profile: address, proxies, amount of sats |
| Pay | Pick inputs, derive the output, color, sign, create the consignment | Package and encrypt the proof, upload it to every proxy and read it back, all before broadcast |
| Broadcast | Broadcast and track; once the signed TX may be out, the payment can't be failed by mistake | Decide when: only after every proxy has the proof |
| Discover | Check whether a given TX pays the wallet | Walk the blocks and supply each TX and its prevouts |
| Receive | Validate the consignment, check contract and amount, save and settle | Derive the proxy IDs and keys, fetch and decrypt the proof, check it against the chain |
| Spend | Select, sign and account for received outputs | Nothing |

In short: rgb-lib handles keys, coins and RGB state; the PoC handles storing and finding the proofs
(proxies, encryption, formats, block scanning).

## Requirements

- Rust 1.94+, Docker with the compose plugin
- rgb-lib branch `silent-payments` (on top of `export-signed-consignments`) checked out at
  `../rgb-lib-sp`

## Demo

Two separate programs, `alice` and `bob`, pay each other on a local regtest chain. Each program
exits after every command, so the side being paid is always offline. The names are made up: they're
looked up in a local file instead of DNS. Everything else (transactions, proxies, RGB proofs) is
real.

To run the whole demo in one go:

```sh
./demo.sh
```

It also has Bob pay Alice from an outdated record, after she has changed her profile.

### Step by step

State is kept in `demo-data/` (`DEMO_DATA` to change it). Delete it when the stack is restarted.

1. Start the regtest stack.
   ```sh
   ./regtest/regtest.sh start
   ```
2. Alice creates a wallet and publishes her name. Her program exits: from now on she's offline.
   ```sh
   cargo run --bin alice -- init alice@example.com
   ```
3. Bob creates a wallet, funds it with bitcoins and issues 1000 tokens.
   ```sh
   cargo run --bin bob -- init bob@example.com
   cargo run --bin bob -- fund
   cargo run --bin bob -- issue 1000
   ```
4. Bob looks up Alice's name and pays her 100 tokens. Mine a block to confirm the payment.
   ```sh
   cargo run --bin bob -- pay alice@example.com 100
   ./regtest/regtest.sh mine 1
   ```
5. Alice comes back online. Her program finds the payment on chain, fetches the proof from the
   proxies, validates it and receives the tokens.
   ```sh
   cargo run --bin alice -- sync      # balance: 100
   ```
6. Alice gets bitcoins for the fees and pays Bob 30 of the tokens she received.
   ```sh
   cargo run --bin alice -- fund
   cargo run --bin alice -- pay bob@example.com 30
   ./regtest/regtest.sh mine 1
   ```
7. Bob, offline since his payment, finds Alice's.
   ```sh
   cargo run --bin bob -- sync        # balance: 930
   ```
8. Stop the stack.
   ```sh
   ./regtest/regtest.sh stop
   ```

### With a real name

You need a DNSSEC-signed domain: `alice init` prints the TXT record to add to the DNS zone, then
`bob pay --dns <name> <amount>` resolves it for real. Lookups go to `8.8.8.8`, which sees the name;
validation is local.

## Tests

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
