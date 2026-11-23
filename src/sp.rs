//! Silent Payments derivation (§5) and scanning (§10.1), on top of `bdk_sp`'s BIP352 primitives.
//!
//! Version 0 restricts inputs to native P2WPKH (SIGHASH_ALL) and P2TR key path without annex
//! (SIGHASH_DEFAULT), one unlabeled recipient output at counter zero (§2, §5).

use bdk_sp::receive::{compute_tweak_data, get_silentpayment_script_pubkey};
use bdk_sp::send::create_silentpayment_partial_secret;
use bdk_sp::{LexMin, compute_shared_secret, hashes::get_shared_secret};
use rgb_lib::bitcoin::bip32::Xpriv;
use rgb_lib::bitcoin::ecdsa::Signature as EcdsaSig;
use rgb_lib::bitcoin::key::{Keypair, TapTweak};
use rgb_lib::bitcoin::psbt::Psbt;
use rgb_lib::bitcoin::secp256k1::{
    Message, PublicKey, Scalar, Secp256k1, SecretKey, Signing, Verification, XOnlyPublicKey,
    schnorr,
};
use rgb_lib::bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache};
use rgb_lib::bitcoin::{CompressedPublicKey, OutPoint, ScriptBuf, Transaction, TxOut};

use crate::Error;

/// Result of a counter-zero derivation for one recipient.
#[derive(Clone, Debug)]
pub struct SpOutput {
    /// Full BIP352 shared point `S`, with its actual Y parity (§8).
    pub shared: PublicKey,
    /// `t_0`, the output tweak.
    pub tweak: SecretKey,
    /// `OP_1 <x(P)>`.
    pub script: ScriptBuf,
}

fn sp_err(e: impl std::fmt::Debug) -> Error {
    Error::SilentPayments(format!("{e:?}"))
}

fn derive_output(shared: PublicKey, spend: &PublicKey) -> SpOutput {
    let tweak = get_shared_secret(shared, 0);
    let script = get_silentpayment_script_pubkey(spend, &shared, 0, None);
    SpOutput {
        shared,
        tweak,
        script,
    }
}

/// Sender side (§5): derive the destination from the final inputs' secrets.
///
/// Each input is `(outpoint, previous scriptPubKey, secret)`, where for P2TR the secret is the
/// *output* key secret (already Taproot-tweaked); every secret is checked against its script.
pub fn sender_derive(
    inputs: &[(OutPoint, ScriptBuf, SecretKey)],
    scan: &PublicKey,
    spend: &PublicKey,
) -> Result<SpOutput, Error> {
    let secp = Secp256k1::new();
    if inputs.is_empty() {
        return Err(Error::SilentPayments("no inputs".into()));
    }
    let mut lex = LexMin::default();
    let mut spks_with_keys = Vec::with_capacity(inputs.len());
    for (outpoint, spk, sk) in inputs {
        check_key_matches_script(&secp, spk, sk)?;
        lex.update(outpoint);
        spks_with_keys.push((spk.clone(), *sk));
    }
    let lex_bytes = lex.bytes().map_err(sp_err)?;
    // a = sum(a_i) (P2TR keys normalized to even Y), q = h * a; fails on a zero aggregate
    let q = create_silentpayment_partial_secret(&lex_bytes, &spks_with_keys).map_err(sp_err)?;
    let shared = compute_shared_secret(&q, scan);
    Ok(derive_output(shared, spend))
}

fn check_key_matches_script<C: Signing>(
    secp: &Secp256k1<C>,
    spk: &ScriptBuf,
    sk: &SecretKey,
) -> Result<(), Error> {
    let pk = sk.public_key(secp);
    if spk.is_p2wpkh() {
        let expected = ScriptBuf::new_p2wpkh(&CompressedPublicKey(pk).wpubkey_hash());
        if &expected != spk {
            return Err(Error::UnsupportedInput(
                "P2WPKH key does not match script".into(),
            ));
        }
    } else if spk.is_p2tr() {
        let (xonly, _) = pk.x_only_public_key();
        if spk.as_bytes()[2..34] != xonly.serialize() {
            return Err(Error::UnsupportedInput(
                "P2TR output key does not match script".into(),
            ));
        }
    } else {
        return Err(Error::UnsupportedInput(format!(
            "script type not allowed: {spk}"
        )));
    }
    Ok(())
}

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

/// `Q = h * A` from a signed transaction's inputs (receiver side).
pub fn input_tweak_point(tx: &Transaction, prevouts: &[TxOut]) -> Result<PublicKey, Error> {
    check_input_restrictions(tx, prevouts)?;
    compute_tweak_data(tx, prevouts).map_err(sp_err)
}

/// Receiver side (§10.1): return the matching counter-zero output, if any.
///
/// Transactions outside the version-0 input profile are skipped (`Ok(None)`).
pub fn receiver_scan(
    tx: &Transaction,
    prevouts: &[TxOut],
    scan_sk: &SecretKey,
    spend: &PublicKey,
) -> Result<Option<(u32, SpOutput)>, Error> {
    if !tx.output.iter().any(|o| o.script_pubkey.is_p2tr()) {
        return Ok(None);
    }
    if check_input_restrictions(tx, prevouts).is_err() {
        return Ok(None);
    }
    let q_point = match compute_tweak_data(tx, prevouts) {
        Ok(q) => q,
        // e.g. input keys summing to infinity
        Err(_) => return Ok(None),
    };
    let out = derive_output(compute_shared_secret(scan_sk, &q_point), spend);
    let mut matches = tx
        .output
        .iter()
        .enumerate()
        .filter(|(_, o)| o.script_pubkey == out.script);
    let Some((vout, _)) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(Error::SilentPayments(
            "more than one output pays the counter-zero key".into(),
        ));
    }
    Ok(Some((vout as u32, out)))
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

use rgb_lib::bitcoin::hashes::Hash as _;

/// The recipient's spending keypair for a discovered output: `p = b_spend + t` (§5). BIP340
/// signing with a [`Keypair`] handles the parity of `P`.
pub fn spend_keypair(spend_sk: &SecretKey, tweak: &SecretKey) -> Result<Keypair, Error> {
    let p = spend_sk.add_tweak(&Scalar::from(*tweak)).map_err(sp_err)?;
    Ok(Keypair::from_secret_key(&Secp256k1::new(), &p))
}

/// Payer side: recover the secret of every PSBT input from the wallet master key, using the key
/// origins BDK records in the PSBT. P2TR secrets are returned Taproot-tweaked (output key).
pub fn psbt_input_secrets<C: Signing + Verification>(
    psbt: &Psbt,
    master: &Xpriv,
    secp: &Secp256k1<C>,
) -> Result<Vec<(OutPoint, ScriptBuf, SecretKey)>, Error> {
    let fingerprint = master.fingerprint(secp);
    let mut res = vec![];
    for (i, (txin, input)) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs).enumerate() {
        let err = |m: &str| Error::UnsupportedInput(format!("input {i}: {m}"));
        let spk = input
            .witness_utxo
            .as_ref()
            .ok_or_else(|| err("missing witness_utxo"))?
            .script_pubkey
            .clone();
        let derive =
            |fp: &rgb_lib::bitcoin::bip32::Fingerprint, path| -> Result<SecretKey, Error> {
                if *fp != fingerprint {
                    return Err(err("input not controlled by the payer"));
                }
                Ok(master
                    .derive_priv(secp, path)
                    .map_err(|e| err(&e.to_string()))?
                    .private_key)
            };
        let sk = if spk.is_p2tr() {
            if input.tap_merkle_root.is_some() {
                return Err(err("P2TR input with a script tree"));
            }
            let internal = input
                .tap_internal_key
                .ok_or_else(|| err("missing tap_internal_key"))?;
            let (_, (fp, path)) = input
                .tap_key_origins
                .get(&internal)
                .ok_or_else(|| err("missing internal key origin"))?;
            let internal_sk = derive(fp, path)?;
            let keypair = Keypair::from_secret_key(secp, &internal_sk);
            keypair.tap_tweak(secp, None).to_keypair().secret_key()
        } else if spk.is_p2wpkh() {
            let (_, (fp, path)) = input
                .bip32_derivation
                .iter()
                .next()
                .ok_or_else(|| err("missing bip32 derivation"))?;
            derive(fp, path)?
        } else {
            return Err(err("script type not allowed"));
        };
        check_key_matches_script(secp, &spk, &sk)?;
        res.push((txin.previous_output, spk, sk));
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rgb_lib::bitcoin::secp256k1::rand::thread_rng;
    use rgb_lib::bitcoin::sighash::SighashCache;
    use rgb_lib::bitcoin::{
        Amount, Sequence, TapSighashType, TxIn, Txid, Witness, absolute::LockTime,
        transaction::Version,
    };

    /// Build and sign a tx with one P2WPKH and one P2TR (output-key) input, paying `script`.
    fn signed_tx(
        keys: &[SecretKey; 2],
        dest: ScriptBuf,
    ) -> (
        Transaction,
        Vec<TxOut>,
        Vec<(OutPoint, ScriptBuf, SecretKey)>,
    ) {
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
                script_pubkey: tr.clone(),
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
        let inputs = vec![(ops[0], wpkh, keys[0]), (ops[1], tr, keys[1])];
        (tx, prevouts, inputs)
    }

    #[test]
    fn sender_and_receiver_agree() {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let (b_scan, b_spend) = (SecretKey::new(&mut rng), SecretKey::new(&mut rng));
        let (scan, spend) = (b_scan.public_key(&secp), b_spend.public_key(&secp));
        let keys = [SecretKey::new(&mut rng), SecretKey::new(&mut rng)];
        // the destination doesn't affect the inputs, so derive it from a placeholder build
        let (_, _, inputs) = signed_tx(&keys, ScriptBuf::new());
        let sent = sender_derive(&inputs, &scan, &spend).unwrap();
        let (tx, prevouts, _) = signed_tx(&keys, sent.script.clone());
        verify_input_signatures(&tx, &prevouts).unwrap();
        let (vout, found) = receiver_scan(&tx, &prevouts, &b_scan, &spend)
            .unwrap()
            .unwrap();
        assert_eq!(vout, 0);
        assert_eq!(found.shared, sent.shared);
        assert_eq!(found.script, sent.script);
        // the recipient can spend: p*G == P
        let kp = spend_keypair(&b_spend, &found.tweak).unwrap();
        assert_eq!(
            kp.x_only_public_key().0.serialize(),
            sent.script.as_bytes()[2..34]
        );
        // another recipient finds nothing
        let other = SecretKey::new(&mut rng);
        assert!(
            receiver_scan(&tx, &prevouts, &other, &spend)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn restrictions_and_signatures() {
        let mut rng = thread_rng();
        let keys = [SecretKey::new(&mut rng), SecretKey::new(&mut rng)];
        let (tx, prevouts, _) = signed_tx(&keys, ScriptBuf::new());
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
        assert_eq!(
            input_tweak_point(&hi, &prevouts).unwrap(),
            input_tweak_point(&tx, &prevouts).unwrap()
        );
    }
}
