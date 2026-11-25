# Divergences from the spec

The PoC implements [Offline RGB Payments with Silent Payments and RGB Proxy Storage](https://gist.github.com/borismaxi/fc6938c813ebafd80aa21bf972fdccaf)
(`rgb-offline-proxy/0`) on rgb-lib `next` instead of the pinned baseline. These are the decisions
that depart from the text, for the spec author to review. Open questions are at the end.

Pinned here: rgb-lib `next` @ `5ccdd14` plus the `silent-payments` branch (RGB `0.11.2-rc.2`), RGB proxy protocol `1.0`
(`rgb-proxy-server` 0.4.0), `bitcoin-silent-payments` 0.1.0.

## Why the spec could not be followed as written

rgb-lib `next` moved past two of the spec's pins:

- **RGB 0.11.2-rc.2** (rgb-lib `3a6d21e`). The spec fixes the format string `rgb-0.11.1-rc.11`.
- **Proxy protocol v1.0** (rgb-lib `db5ffbf`). The spec relies on v0.2's anonymous
  `consignment.post` under a free-form `recipient_id`. In v1.0 every upload goes under an invoice
  that was reserved first (`invoice.prepare`), each reservation has a capped expiry
  (`max_expiry_secs`, default 30 days) and quota (`max_quota`, default 100), uploads are signed with
  an Ed25519 sender key and may need proof of work, and lookups are by `transfer_id`.

## Decisions

### D1. New version identifiers

- Application protocol `rgb-offline-proxy/1` (§2 requires a new version for incompatible changes).
- RGB format `rgb-0.11.2-rc.2`.
- `server.info` must report `protocol_version` `1.0` (was `0.2`).

### D2. Payer-reserved, per-payment proxy invoice (replaces the §8/§9 mailbox)

We considered three ways to use v1.0 without changing the proxy:

| Option | Profile lifetime | Main problem |
| --- | --- | --- |
| A. Recipient reserves one public mailbox invoice per proxy, listed in the profile | ≤ 30 days, then renew and republish | Anyone can fill its quota; the offline recipient can't clear it |
| **B. Payer reserves a fresh invoice per payment (chosen)** | Unlimited, as in the spec | Fails on proxies with invoice auth (D5) |
| C. Recipient runs a proxy with a high `MAX_EXPIRY_SECS` | As configured | Needs a cooperating/self-hosted proxy; combines with A or B |

A proxy change is only needed to guarantee retention beyond `expires_at + retention_grace_secs` on
public proxies, which v1.0 rules out on purpose (bounded retention as DoS protection).

How B works, per proxy, before broadcast:

1. `invoice.prepare(invoice_id, expires_at, recipient_pk = invoice key, quota = 1)`
2. `invoice.check` (for status and the proof-of-work difficulty)
3. `consignment.post` signed by the sender key (+ proof of work if required)
4. `consignment.get(transfer_id)` read-back, comparing envelope bytes, `sender_pk`,
   `consignment_hash` and `batch`

The proxy treats `invoice_id` as opaque and can't tell a payer-made reservation from a
recipient-made one. This matches the wire protocol but not the roles it intends (`invoice.prepare`
is described as a recipient call): see question Q1.

Effects:

- The proxy no longer receives `txid`/`vout` (v1.0 has no such fields), an improvement over §9's
  metadata leak. §9's "match txid and vout before decryption" is replaced by checking the returned
  `sender_pk` against the derived one; the AEAD context still binds txid/vout.
- `transfer_id` plays the role of the spec's secret `recipient_id`: only someone who knows `S` can
  derive it. No inbox listing (`transfer.list`) is used.
- With two proxies the same `invoice_id`, keys and envelope are used on both.

### D3. Key schedule additions (§8)

Same PRK construction, salt label changed to `rgb-offline-proxy/1/kdf`. Expanded outputs, all with
`info = label || 0x00 || C`:

| Label | Use |
| --- | --- |
| `mailbox` | `invoice_id` (hex), replaces `recipient_id` |
| `payload` | AEAD key (unchanged) |
| `invoice-key` | Ed25519 seed of the invoice key (`recipient_pk` on the proxy) |
| `sender-key` | Ed25519 seed of the sender key (`sender_pk`, signs `consignment.post`) |

`transfer_id = SHA256("rgb-proxy-server/transfer/v1" || invoice_id || sender_pk)`, as the proxy
derives it (checked against the protocol's published example).

The §8 envelope format is unchanged and stored as an opaque file; the proxy's own chunked
encryption (its Appendix A) is not used.

### D4. Bounded retention per payment

Each copy is guaranteed until `expires_at + retention_grace_secs` (defaults 30 days + 1 day). The
payer reserves at the proxy's maximum expiry minus a 10-minute clock-skew margin, and records
`retained_until` per proxy. The recipient must fetch before then. §9 already left retention to
off-protocol arrangements; v1.0 makes the limit explicit and advertised. See Q2.

The recipient may call `transfer.retrieved` after backing up the proof, letting the proxy reclaim
the data after expiry.

### D5. Proxies with invoice authentication are unusable

A proxy with `PROXY_AUTH_PUBKEYS` set refuses the payer's `invoice.prepare`. Profiles must list
open proxies, or ones the recipient operates without that setting (option C).

### D6. Anyone holding `S` can delete the proxy copy

The invoice key is derived from `S`, so the payer (and anyone the payer gives a §12 receipt, since
receipts disclose `S`) can `transfer.delete` or `transfer.retrieved` the object. A payer deleting
after broadcast is no worse than a payer who never uploads, which the spec already can't prevent.
Receipt holders gaining this power is new.

Hardening, not implemented: put an Ed25519 mailbox public key `M` in the profile and use
`recipient_pk = M + tweak(S)·B`, so only the recipient can authenticate as the invoice. See Q3.

### D7. `consignment_hash` is the SHA-256 of the package plaintext

v1.0 defines it as the hash of the plaintext consignment and stores it in the clear. The PoC uses
the hash of the whole package JSON (what the envelope encrypts); the recipient checks it after
decryption. It lets the proxy confirm a guessed package, which is unlikely to matter. See Q4.

### D8. Received outputs are spent directly (replaces the §11 sweep)

rgb-lib's `silent-payments` branch finds, receives and spends Silent Payments outputs, so there is
no separate adapter wallet and no sweep transaction: a received allocation is in the balance of an
ordinary wallet and any operation can spend it, also along with ordinary allocations. This departs
from §11, where the adapter MUST keep its allocations and reservations distinct from the ordinary
wallet's balances. rgb-lib does record which outputs are Silent Payments ones, but reports a single
balance. See Q6.

§5 defines the spending key but not how the tweak reaches the signer. rgb-lib carries it in the
`PSBT_IN_SP_TWEAK` field of BIP376 (draft). It doesn't otherwise follow BIP376, which only allows
that field in version 2 PSBTs (rgb-lib's are version 0). This is internal to the wallet.

### D9. Terminal witness disclosure (§6.2)

On `next` every consignment bundle carries a full transaction (no txid-only witnesses). The rgb-lib
branch makes `create_consignments` embed the signed transaction when it's given the signed PSBT of
a donation. The payer checks it's there before publishing.

### D10. Payer funding comes from colored UTXOs

rgb-lib funds witness-receive outputs from the payer's colored UTXOs only. A payer needs colored
UTXOs carrying at least `recipient_sats` (the test creates 100,000-sat ones). Integration note,
not a protocol change.

### D11. HTTP allowed for loopback proxies

§4.2 requires HTTPS. The PoC also accepts `http://` for loopback hosts so it runs on regtest.

### D12. Shared point computed outside libsecp256k1

`bitcoin-silent-payments` wraps libsecp256k1's silent payments module, which derives and scans
outputs but never exposes the shared point `S` that §8 derives the envelope keys from. rgb-lib
computes `S` itself with secp256k1 point operations and refuses the result unless the output it
leads to matches the one libsecp256k1 derived or found.

**To revisit before going beyond the PoC:** decide how to get the per-payment secret.
libsecp256k1 hides and wipes `S` on purpose (leaking it makes the payment recognizable), yet §8
derives keys from it and §12 receipts disclose it. The code uses constant-time ECDH for the shared
point only: summing and tweaking the input keys goes through other secp256k1 functions. Leading candidate: derive the keys from a hash of the point
returned by libsecp256k1's public ECDH function, so `S` is never handled directly. A separate
encryption key in the profile would not solve finding the proof. Ask the crate and spec authors to
review the choice.

### D13. Human-readable names (proposal, not in the spec)

`alice@example.com` resolves as in BIP353 to a BIP321 URI. BIP353 carries a payment address, but a
payer needs the whole profile, so it goes inline in a custom parameter:

`bitcoin:?rgbop=<base64url, no padding>` with
`version (1) || chain || recipient_sats (u64 BE) || scan || spend || (url length (u8) || url)*`

- The parameter isn't `req-`, so it can share the single record a name may have with other
  instructions (e.g. `lno`).
- The address isn't published as `sp`: an ordinary wallet could pay plain BTC to it.
- DNSSEC, validated locally, serves as §3's authenticated channel. The domain operator can still
  replace the profile.
- Payers may use a cached record, so the recipient keeps honoring replaced profiles (amount and
  proxies). Rotation can't change the keys.
- The payer keeps the DNSSEC proof. Including it in the §12 receipt is not implemented.

### D14. RGB-specific scan and spend key path

§4 allows independently sampled keys or the pinned BIP352 derivation. rgb-lib derives them from the
wallet's mnemonic as BIP352 does, with the same purpose but RGB's coin type. A Bitcoin-only wallet
with the same mnemonic then doesn't find the outputs, which it would spend destroying their assets.
See Q7.

## Not implemented (PoC scope)

- Payer receipt and BIP374 proof (§12).
- Reorg detection and retraction (§13); the recipient trusts its own bitcoind and requires ≥1
  confirmation.
- Crash recovery: the payer persists artifacts and a state marker before publication, but there is
  no resume logic; the recipient's discoveries are saved only by the demo programs (what it received is in its
  wallet).
- RBF (§13).
- Proof of work above difficulty 24 (refused).
- Use of the package's `blinding` (§10.2): rgb-lib reads the seal from the consignment.
- Detecting that a received output was spent by another wallet with the same keys.

## Questions for the spec author

- **Q1.** Is a payer-reserved invoice (D2) acceptable? Should we ask the proxy maintainers to
  document "sender-reserved invoices" as a supported pattern?
- **Q2.** Should the profile state a minimum retention (e.g. `min_retention_secs`) that the payer
  checks against each proxy's `max_expiry_secs + retention_grace_secs` before publishing?
- **Q3.** Should the mailbox-key hardening (D6) be part of the next version, given receipts
  disclose `S`?
- **Q4.** `consignment_hash` over the package (D7) or over the binary consignment, the value the
  §12 statement already commits to?
- **Q5.** Version naming: `rgb-offline-proxy/1`, or something that marks the dependency on proxy
  v1.0?
- **Q6.** Is spending received outputs directly (D8) acceptable, dropping the §11 sweep and the
  separation of balances when the wallet itself can spend and account for these outputs?
- **Q7.** Should the profile allow, or require, an RGB-specific key path (D14)?
