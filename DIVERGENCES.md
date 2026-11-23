# Divergences from the spec

The PoC implements [Offline RGB Payments with Silent Payments and RGB Proxy Storage](https://gist.github.com/borismaxi/fc6938c813ebafd80aa21bf972fdccaf)
(`rgb-offline-proxy/0`) on rgb-lib `next` instead of the pinned baseline. These are the decisions
that depart from the text, for the spec author to review. Open questions are at the end.

Pinned here: rgb-lib `next` @ `4d87b37` (RGB `0.11.2-rc.2`), RGB proxy protocol `1.0`
(`rgb-proxy-server` 0.4.0), `bdk_sp` 0.2.0.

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

### D8. Sweep uses `color_psbt_and_consume` (§11, §14)

rgb-lib `next` still lacks both narrow capabilities from §14:

- `color_psbt` rebuilds the PSBT when it inserts the OP_RETURN output, dropping input metadata. The
  PoC restores `witness_utxo` afterwards and rechecks outputs and indices.
- There is no public way to export a consignment from a signed PSBT without consuming state. The
  PoC calls `color_psbt_and_consume` on the adapter wallet *before* signing and broadcasting, then
  swaps in the signed transaction. If the sweep is never broadcast, the adapter's RGB state is
  left consumed; the Bitcoin output and the backed-up proof are unaffected.

### D9. Terminal witness disclosure (§6.2)

On `next` every consignment bundle carries a full transaction (no txid-only witnesses). The payer
exports with `create_consignments`, which still holds the unsigned transaction, and replaces it
with the signed one (same txid) as §6.2 describes. `send_end` then embeds the signed TX itself for
donations, so only the export-before-broadcast case needs the patch.

### D10. Payer funding comes from colored UTXOs

rgb-lib funds witness-receive outputs from the payer's colored UTXOs only. A payer needs colored
UTXOs carrying at least `recipient_sats` (the test creates 100,000-sat ones). Integration note,
not a protocol change.

### D11. HTTP allowed for loopback proxies

§4.2 requires HTTPS. The PoC also accepts `http://` for loopback hosts so it runs on regtest.

## Not implemented (PoC scope)

- Payer receipt and BIP374 proof (§12).
- Reorg detection and retraction (§13); the recipient trusts its own bitcoind and requires ≥1
  confirmation.
- Crash recovery: the payer persists artifacts and a state marker before publication, but there is
  no resume logic; recipient state is in memory.
- RBF (§13).
- Proof of work above difficulty 24 (refused).
- Spec order of §10.2 steps 6–7: rgb-lib's `accept_transfer_consignment` validates and accepts in
  one call, so the amount check (step 7) runs after the state is in the adapter. A mismatch is
  reported as a validation failure and the allocation never becomes `validated`, but the adapter
  keeps the accepted state.
- Preserving other contracts' allocations on the same seal during the sweep (v0 assumes one
  contract per Silent Payments output, which the adapter tracks per discovery).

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
