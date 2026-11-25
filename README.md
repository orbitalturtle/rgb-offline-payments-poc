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

## Run

```sh
./regtest/regtest.sh start          # bitcoind :28443, proxies :33000 and :33001
cargo test --lib                    # unit tests (no services needed)
cargo test --test e2e -- --ignored --nocapture --test-threads=1
./regtest/regtest.sh stop
```

The end-to-end test: a payer pays 100 units of a NIA asset to a profile while the recipient is
offline; the recipient later discovers the output from the chain alone, loses the copy on proxy A,
recovers from proxy B, validates, receives, and spends the output directly to pay another offline
recipient. A second test checks that a payment whose proof copies are gone stays proof-pending and
nothing is received.
