//! Context, key schedule and encrypted envelope (§8), extended with the proxy v1.0 identifiers
//! and keys (DIVERGENCES.md, D2/D3).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use rand::RngCore;
use rgb_lib::bitcoin::secp256k1::PublicKey;
use sha2::Sha256;

use crate::encoding::sha256;
use crate::{Error, MAX_PACKAGE_SIZE, PROTOCOL};

/// Envelope version byte.
pub const ENVELOPE_VERSION: u8 = 0x00;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
pub const MIN_ENVELOPE_LEN: usize = 1 + NONCE_LEN + TAG_LEN;
pub const MAX_ENVELOPE_LEN: usize = MIN_ENVELOPE_LEN + MAX_PACKAGE_SIZE;

/// The 135-byte payment context `C` (§8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context(pub [u8; 135]);

impl Context {
    /// `genesis` and `txid` are the displayed hex strings, used in displayed byte order.
    pub fn new(
        genesis: &str,
        txid: &str,
        vout: u32,
        scan: &PublicKey,
        spend: &PublicKey,
    ) -> Result<Self, Error> {
        let g = hex::decode(genesis).map_err(|e| Error::InvalidPackage(e.to_string()))?;
        let t = hex::decode(txid).map_err(|e| Error::InvalidPackage(e.to_string()))?;
        if g.len() != 32 || t.len() != 32 {
            return Err(Error::InvalidPackage("bad genesis/txid length".into()));
        }
        let mut c = [0u8; 135];
        c[0] = 0x00;
        c[1..33].copy_from_slice(&g);
        c[33..65].copy_from_slice(&t);
        c[65..69].copy_from_slice(&vout.to_be_bytes());
        c[69..102].copy_from_slice(&scan.serialize());
        c[102..135].copy_from_slice(&spend.serialize());
        Ok(Self(c))
    }
}

/// Everything derived from the shared point `S` for one payment.
pub struct PaymentKeys {
    /// AEAD key for the package.
    pub payload_key: [u8; 32],
    /// Proxy invoice ID (secret lookup capability, replaces the spec's `recipient_id`).
    pub invoice_id: String,
    /// Ed25519 key of the proxy invoice (authenticates `transfer.retrieved` / `transfer.delete`).
    pub invoice_key: SigningKey,
    /// Ed25519 key of the proxy sender (signs `consignment.post`).
    pub sender_key: SigningKey,
    /// Proxy transfer ID, as the proxy derives it from `invoice_id` and the sender pubkey.
    pub transfer_id: String,
}

impl PaymentKeys {
    pub fn derive(shared: &PublicKey, ctx: &Context) -> Self {
        let salt = sha256(format!("{PROTOCOL}/kdf").as_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&salt), &shared.serialize());
        let expand = |label: &str| -> [u8; 32] {
            let mut info = Vec::with_capacity(label.len() + 1 + ctx.0.len());
            info.extend_from_slice(label.as_bytes());
            info.push(0x00);
            info.extend_from_slice(&ctx.0);
            let mut out = [0u8; 32];
            hk.expand(&info, &mut out)
                .expect("32 bytes is a valid HKDF length");
            out
        };
        let invoice_id = hex::encode(expand("mailbox"));
        let invoice_key = SigningKey::from_bytes(&expand("invoice-key"));
        let sender_key = SigningKey::from_bytes(&expand("sender-key"));
        let transfer_id = proxy_transfer_id(
            &invoice_id,
            &hex::encode(sender_key.verifying_key().to_bytes()),
        );
        Self {
            payload_key: expand("payload"),
            invoice_id,
            invoice_key,
            sender_key,
            transfer_id,
        }
    }

    pub fn sender_pk_hex(&self) -> String {
        hex::encode(self.sender_key.verifying_key().to_bytes())
    }

    pub fn invoice_pk_hex(&self) -> String {
        hex::encode(self.invoice_key.verifying_key().to_bytes())
    }
}

/// Transfer ID as defined by the proxy protocol v1.0.
pub fn proxy_transfer_id(invoice_id: &str, sender_pk_hex: &str) -> String {
    hex::encode(sha256(
        format!("rgb-proxy-server/transfer/v1{invoice_id}{sender_pk_hex}").as_bytes(),
    ))
}

/// Encrypt a package once (§8): `0x00 || nonce || ciphertext || tag`.
pub fn seal(plaintext: &[u8], key: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_PACKAGE_SIZE {
        return Err(Error::InvalidPackage("package exceeds 2 MiB".into()));
    }
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &ctx.0,
            },
        )
        .map_err(|_| Error::InvalidEnvelope("encryption failed".into()))?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Check bounds and version, then authenticate and decrypt. No plaintext escapes on failure.
pub fn open(envelope: &[u8], key: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, Error> {
    if envelope.len() < MIN_ENVELOPE_LEN || envelope.len() > MAX_ENVELOPE_LEN {
        return Err(Error::InvalidEnvelope(format!("length {}", envelope.len())));
    }
    if envelope[0] != ENVELOPE_VERSION {
        return Err(Error::InvalidEnvelope(format!("version {}", envelope[0])));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            XNonce::from_slice(&envelope[1..1 + NONCE_LEN]),
            Payload {
                msg: &envelope[1 + NONCE_LEN..],
                aad: &ctx.0,
            },
        )
        .map_err(|_| Error::Decryption)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgb_lib::bitcoin::secp256k1::{Secp256k1, SecretKey, rand::thread_rng};

    fn setup() -> (PublicKey, Context) {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let s = SecretKey::new(&mut rng).public_key(&secp);
        let scan = SecretKey::new(&mut rng).public_key(&secp);
        let spend = SecretKey::new(&mut rng).public_key(&secp);
        let ctx = Context::new(&"11".repeat(32), &"22".repeat(32), 1, &scan, &spend).unwrap();
        (s, ctx)
    }

    #[test]
    fn roundtrip_and_tamper() {
        let (s, ctx) = setup();
        let keys = PaymentKeys::derive(&s, &ctx);
        let env = seal(b"package", &keys.payload_key, &ctx).unwrap();
        assert_eq!(env.len(), MIN_ENVELOPE_LEN + 7);
        assert_eq!(open(&env, &keys.payload_key, &ctx).unwrap(), b"package");
        // re-encryption yields a different object (fresh nonce)
        assert_ne!(seal(b"package", &keys.payload_key, &ctx).unwrap(), env);
        // flipped ciphertext bit
        let mut bad = env.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(matches!(
            open(&bad, &keys.payload_key, &ctx),
            Err(Error::Decryption)
        ));
        // different context (e.g. another vout) is refused through the AAD
        let mut other = ctx.clone();
        other.0[68] ^= 1;
        assert!(open(&env, &keys.payload_key, &other).is_err());
        // unknown version
        let mut bad = env.clone();
        bad[0] = 1;
        assert!(matches!(
            open(&bad, &keys.payload_key, &ctx),
            Err(Error::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn keys_bind_to_context_and_parity() {
        let (s, ctx) = setup();
        let a = PaymentKeys::derive(&s, &ctx);
        let mut ctx2 = ctx.clone();
        ctx2.0[40] ^= 1;
        let b = PaymentKeys::derive(&s, &ctx2);
        assert_ne!(a.invoice_id, b.invoice_id);
        assert_ne!(a.payload_key, b.payload_key);
        // S and -S share x but must derive different keys (§8 keeps the parity)
        let neg = s.negate(&Secp256k1::new());
        assert_ne!(PaymentKeys::derive(&neg, &ctx).payload_key, a.payload_key);
        assert_eq!(
            a.transfer_id,
            proxy_transfer_id(&a.invoice_id, &a.sender_pk_hex())
        );
    }

    #[test]
    fn proxy_transfer_id_matches_protocol_example() {
        // example from the RGB HTTP JSON-RPC v1.0 README ("witness" row)
        assert_eq!(
            proxy_transfer_id(
                "4b4ef334f725afa5b09959a62518a09da375b0708c14f760745c241339b8d54f",
                "e11a179a775712d6763f01de1e10a6141c08f098816aa89a0da333974bf8bc2b"
            ),
            "7ac01c41928a6a114e3320aa4bcbdedb9dd7dd6915fcf993ecd5544fdce1c00f"
        );
    }
}
