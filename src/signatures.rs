//! Input restrictions (§2) and signature checks (§10.2 step 4) on a payment transaction.

use rgb_lib::bitcoin::ecdsa::Signature as EcdsaSig;
use rgb_lib::bitcoin::hashes::Hash as _;
use rgb_lib::bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr};
use rgb_lib::bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache};
use rgb_lib::bitcoin::{CompressedPublicKey, ScriptBuf, Transaction, TxOut};

use crate::Error;

/// Check the §2 input restrictions on a signed transaction, given its authenticated prevouts.
pub fn check_input_restrictions(tx: &Transaction, prevouts: &[TxOut]) -> Result<(), Error> {
    if tx.is_coinbase() {
        return Err(Error::UnsupportedInput("coinbase".into()));
    }
    if tx.input.len() != prevouts.len() {
        return Err(Error::UnsupportedInput("prevout count mismatch".into()));
    }
    for (i, (txin, prevout)) in tx.input.iter().zip(prevouts).enumerate() {
        if !txin.script_sig.is_empty() {
            return Err(Error::UnsupportedInput(format!(
                "input {i}: non-empty scriptSig"
            )));
        }
        let spk = &prevout.script_pubkey;
        let w = &txin.witness;
        if spk.is_p2wpkh() {
            let ok = w.len() == 2
                && w.nth(1).is_some_and(|pk| pk.len() == 33)
                && w.nth(0)
                    .is_some_and(|s| s.last() == Some(&(EcdsaSighashType::All as u8)));
            if !ok {
                return Err(Error::UnsupportedInput(format!(
                    "input {i}: P2WPKH witness shape"
                )));
            }
        } else if spk.is_p2tr() {
            // key path, no annex, SIGHASH_DEFAULT (64-byte signature)
            if w.len() != 1 || w.nth(0).is_none_or(|s| s.len() != 64) {
                return Err(Error::UnsupportedInput(format!(
                    "input {i}: not a P2TR key-path spend"
                )));
            }
        } else {
            return Err(Error::UnsupportedInput(format!(
                "input {i}: script type not allowed"
            )));
        }
    }
    Ok(())
}

/// Verify every input signature of `tx` against `prevouts`, under the version-0 profile
/// (P2TR key path SIGHASH_DEFAULT, P2WPKH SIGHASH_ALL). High-S ECDSA signatures are accepted,
/// as they are consensus valid (§10.2 step 4).
pub fn verify_input_signatures(tx: &Transaction, prevouts: &[TxOut]) -> Result<(), Error> {
    check_input_restrictions(tx, prevouts)?;
    let secp = Secp256k1::verification_only();
    let mut cache = SighashCache::new(tx);
    let all = Prevouts::All(prevouts);
    for (i, (txin, prevout)) in tx.input.iter().zip(prevouts).enumerate() {
        let bad = |m: &str| Error::Validation(format!("input {i} signature: {m}"));
        let spk = &prevout.script_pubkey;
        if spk.is_p2tr() {
            let sighash = cache
                .taproot_key_spend_signature_hash(
                    i,
                    &all,
                    rgb_lib::bitcoin::TapSighashType::Default,
                )
                .map_err(|e| bad(&e.to_string()))?;
            let sig = schnorr::Signature::from_slice(txin.witness.nth(0).unwrap())
                .map_err(|e| bad(&e.to_string()))?;
            let key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34])
                .map_err(|e| bad(&e.to_string()))?;
            secp.verify_schnorr(&sig, &Message::from_digest(sighash.to_byte_array()), &key)
                .map_err(|_| bad("invalid schnorr signature"))?;
        } else {
            let pk = CompressedPublicKey::from_slice(txin.witness.nth(1).unwrap())
                .map_err(|e| bad(&e.to_string()))?;
            if ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()) != *spk {
                return Err(bad("witness key does not match script"));
            }
            let sig = EcdsaSig::from_slice(txin.witness.nth(0).unwrap())
                .map_err(|e| bad(&e.to_string()))?;
            if sig.sighash_type != EcdsaSighashType::All {
                return Err(bad("sighash type must be ALL"));
            }
            let sighash = cache
                .p2wpkh_signature_hash(i, spk, prevout.value, EcdsaSighashType::All)
                .map_err(|e| bad(&e.to_string()))?;
            let mut s = sig.signature;
            s.normalize_s();
            secp.verify_ecdsa(&Message::from_digest(sighash.to_byte_array()), &s, &pk.0)
                .map_err(|_| bad("invalid ecdsa signature"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgb_lib::bitcoin::key::Keypair;
    use rgb_lib::bitcoin::secp256k1::{SecretKey, rand::thread_rng};
    use rgb_lib::bitcoin::{
        Amount, OutPoint, Sequence, TapSighashType, TxIn, Txid, Witness, absolute::LockTime,
        transaction::Version,
    };

    /// Build and sign a tx with one P2WPKH and one P2TR (output-key) input, paying `script`.
    fn signed_tx(keys: &[SecretKey; 2], dest: ScriptBuf) -> (Transaction, Vec<TxOut>) {
        let secp = Secp256k1::new();
        let wpkh =
            ScriptBuf::new_p2wpkh(&CompressedPublicKey(keys[0].public_key(&secp)).wpubkey_hash());
        let (xonly, _) = keys[1].public_key(&secp).x_only_public_key();
        let tr = ScriptBuf::new_p2tr_tweaked(
            rgb_lib::bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(xonly),
        );
        let prevouts = vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: wpkh.clone(),
            },
            TxOut {
                value: Amount::from_sat(60_000),
                script_pubkey: tr,
            },
        ];
        let ops = [
            OutPoint::new(Txid::from_byte_array([7; 32]), 1),
            OutPoint::new(Txid::from_byte_array([3; 32]), 0),
        ];
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ops
                .iter()
                .map(|op| TxIn {
                    previous_output: *op,
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..Default::default()
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: dest,
            }],
        };
        let mut cache = SighashCache::new(tx.clone());
        let h0 = cache
            .p2wpkh_signature_hash(0, &wpkh, prevouts[0].value, EcdsaSighashType::All)
            .unwrap();
        let s0 = secp.sign_ecdsa(&Message::from_digest(h0.to_byte_array()), &keys[0]);
        let h1 = cache
            .taproot_key_spend_signature_hash(1, &Prevouts::All(&prevouts), TapSighashType::Default)
            .unwrap();
        let s1 = secp.sign_schnorr(
            &Message::from_digest(h1.to_byte_array()),
            &Keypair::from_secret_key(&secp, &keys[1]),
        );
        tx.input[0].witness = Witness::p2wpkh(
            &EcdsaSig {
                signature: s0,
                sighash_type: EcdsaSighashType::All,
            },
            &keys[0].public_key(&secp),
        );
        tx.input[1].witness = Witness::from_slice(&[s1.as_ref().to_vec()]);
        (tx, prevouts)
    }

    #[test]
    fn restrictions_and_signatures() {
        let mut rng = thread_rng();
        let keys = [SecretKey::new(&mut rng), SecretKey::new(&mut rng)];
        let (tx, prevouts) = signed_tx(&keys, ScriptBuf::new());
        verify_input_signatures(&tx, &prevouts).unwrap();
        // annex / script path shape on the P2TR input
        let mut bad = tx.clone();
        let sig = bad.input[1].witness.nth(0).unwrap().to_vec();
        bad.input[1].witness = Witness::from_slice(&[sig, vec![0x50]]);
        assert!(check_input_restrictions(&bad, &prevouts).is_err());
        // a tampered output invalidates the signatures
        let mut bad = tx.clone();
        bad.output[0].value = Amount::from_sat(19_999);
        assert!(verify_input_signatures(&bad, &prevouts).is_err());
        // a high-S variant of the ECDSA signature stays valid (§10.2 step 4)
        let mut hi = tx.clone();
        let w = hi.input[0].witness.to_vec();
        let mut sig = EcdsaSig::from_slice(&w[0]).unwrap();
        let mut compact = sig.signature.serialize_compact();
        let s = SecretKey::from_slice(&compact[32..]).unwrap().negate();
        compact[32..].copy_from_slice(&s.secret_bytes());
        sig.signature =
            rgb_lib::bitcoin::secp256k1::ecdsa::Signature::from_compact(&compact).unwrap();
        hi.input[0].witness = Witness::from_slice(&[sig.to_vec(), w[1].clone()]);
        assert_ne!(hi.input[0].witness, tx.input[0].witness);
        verify_input_signatures(&hi, &prevouts).unwrap();
    }
}
