# rgb-offline-proxy PoC

Proof of concept of [Offline RGB Payments with Silent Payments and RGB Proxy Storage](https://gist.github.com/borismaxi/fc6938c813ebafd80aa21bf972fdccaf),
built on rgb-lib `next` (RGB 0.11.2-rc.2) and the RGB proxy protocol v1.0. Where it departs from
the spec, and why, is in [DIVERGENCES.md](DIVERGENCES.md).

## Layout

| Module | Spec | What it does |
| --- | --- | --- |
| `profile` | §4 | Receive profile, recipient secrets, strict validation |
| `sp` | §5, §10.1 | BIP352 derivation and scanning via `bdk_sp`; input restrictions; signature checks; payer input keys from the PSBT |
| `envelope` | §8 | Context `C`, HKDF key schedule (incl. proxy IDs/keys), XChaCha20-Poly1305 envelope |
| `package` | §7 | Strict package JSON, canonical contract ID, binary consignment container |
| `proxy` | §9 | Proxy v1.0 client; payer-reserved invoice; upload + read-back gate |
| `payer` | §6 | Placeholder/real preparation, signing, consignment export, publication, broadcast |
| `recipient` | §10, §11 | Chain scan, fetch with proxy fallback, validation gates, sweep to an ordinary wallet |
| `bitcoind` | — | Minimal RPC client (recipient chain view, regtest helpers) |

## Requirements

- Rust 1.94+, Docker with the compose plugin
- rgb-lib branch `export-signed-consignments` (`next` @ `4d87b37` plus two commits) checked out at
  `../rgb-lib`

## Run

```sh
./regtest/regtest.sh start          # bitcoind :28443, proxies :33000 and :33001
cargo test --lib                    # unit tests (no services needed)
cargo test --test e2e -- --ignored --nocapture --test-threads=1
./regtest/regtest.sh stop
```

The end-to-end test: a payer pays 100 units of a NIA asset to a profile while the recipient is
offline; the recipient later discovers the output from the chain alone, loses the copy on proxy A,
recovers from proxy B, validates, and sweeps into an ordinary rgb-lib wallet (settled balance 100).
A second test checks that a payment whose proof copies are gone stays proof-pending and cannot be
swept.
