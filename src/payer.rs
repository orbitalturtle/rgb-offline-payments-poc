//! Payer: construction (§6.1), consignment export and publication gate (§6.2), broadcast.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use rgb_lib::bitcoin::bip32::Xpriv;
use rgb_lib::bitcoin::key::TweakedPublicKey;
use rgb_lib::bitcoin::psbt::Psbt;
use rgb_lib::bitcoin::secp256k1::{Secp256k1, SecretKey, rand::thread_rng};
use rgb_lib::bitcoin::{ScriptBuf, Transaction};
use rgb_lib::no_wallet::{recipient_id_from_script_buf, script_buf_from_recipient_id};
use rgb_lib::wallet::{Online, Recipient, RgbWalletOpsOnline, Wallet, WitnessData};
use rgb_lib::{Assignment, BitcoinNetwork, ContractId, Encryption, FileContent, RgbTransfer};

use crate::Error;
use crate::encoding::sha256;
use crate::envelope::{Context, PaymentKeys, seal};
use crate::package::Package;
use crate::profile::Profile;
use crate::proxy::{ProxyClient, Publication, choose_expiry, publish_one};
use crate::sp::{SpOutput, psbt_input_secrets, sender_derive};

/// How many times to retry when input selection changes between the placeholder and the real
/// preparation (§6.1: bounded failure is valid).
const MAX_PREPARE_ATTEMPTS: usize = 3;

pub struct Payer<'a> {
    pub wallet: &'a mut Wallet,
    pub online: Online,
    /// Master key of the payer wallet, to recover each input's secret for BIP352.
    pub master: Xpriv,
    pub network: BitcoinNetwork,
    pub fee_rate: u64,
    /// Where the payment artifacts are persisted before publication.
    pub artifacts_dir: PathBuf,
}

/// Everything the payer keeps for a payment.
pub struct PaymentRecord {
    pub txid: String,
    pub vout: u32,
    pub signed_tx: Transaction,
    pub package: Package,
    pub envelope: Vec<u8>,
    pub publications: Vec<Publication>,
    /// Retained for an optional payer receipt (§12): `S` is enough to re-derive every key.
    pub shared: rgb_lib::bitcoin::secp256k1::PublicKey,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn recipient_for(
    script: &ScriptBuf,
    network: BitcoinNetwork,
    sats: u64,
    blinding: u64,
    amount: u64,
) -> Result<Recipient, Error> {
    let recipient_id = recipient_id_from_script_buf(script.clone(), network);
    // parse back the synthetic beneficiary before using it (§6.1)
    if script_buf_from_recipient_id(recipient_id.clone())?.as_ref() != Some(script) {
        return Err(Error::Construction(
            "synthetic recipient does not round-trip".into(),
        ));
    }
    Ok(Recipient {
        recipient_id,
        witness_data: Some(WitnessData {
            amount_sat: sats,
            blinding: Some(blinding),
        }),
        assignment: Assignment::Fungible(amount),
        transport_endpoints: vec![],
        public_key: None,
        encryption: Encryption::Optional,
        expiration_timestamp: None,
    })
}

/// A random P2TR placeholder of the same script type and value as the real destination.
fn placeholder_script() -> ScriptBuf {
    let secp = Secp256k1::new();
    let (xonly, _) = SecretKey::new(&mut thread_rng())
        .public_key(&secp)
        .x_only_public_key();
    ScriptBuf::new_p2tr_tweaked(TweakedPublicKey::dangerous_assume_tweaked(xonly))
}

impl Payer<'_> {
    fn begin(
        &mut self,
        asset_id: &str,
        recipient: Recipient,
        dry_run: bool,
    ) -> Result<(Psbt, Option<i32>), Error> {
        let map = HashMap::from([(asset_id.to_string(), vec![recipient])]);
        let res = self.wallet.send_begin(
            self.online,
            map,
            true, // donation: no recipient ACK (§6.2)
            self.fee_rate,
            1,
            now() + 3600,
            None,
            dry_run,
        )?;
        let psbt = Psbt::from_str(&res.psbt).map_err(|e| Error::Construction(e.to_string()))?;
        Ok((psbt, res.batch_transfer_idx))
    }

    /// Prepare a payment whose destination is derived from its own final inputs (§6.1).
    fn prepare(
        &mut self,
        sats: u64,
        asset_id: &str,
        amount: u64,
        blinding: u64,
        scan: &rgb_lib::bitcoin::secp256k1::PublicKey,
        spend: &rgb_lib::bitcoin::secp256k1::PublicKey,
    ) -> Result<(Psbt, SpOutput, i32), Error> {
        let secp = Secp256k1::new();
        for _ in 0..MAX_PREPARE_ATTEMPTS {
            // 1. side-effect-free preparation with a placeholder destination
            let placeholder =
                recipient_for(&placeholder_script(), self.network, sats, blinding, amount)?;
            let (dry, _) = self.begin(asset_id, placeholder, true)?;
            let dry_inputs = psbt_input_secrets(&dry, &self.master, &secp)?;
            let sp = sender_derive(&dry_inputs, scan, spend)?;
            // 2. the actual preparation, paying the derived destination
            let real = recipient_for(&sp.script, self.network, sats, blinding, amount)?;
            let (psbt, idx) = self.begin(asset_id, real, false)?;
            let idx =
                idx.ok_or_else(|| Error::Construction("missing batch transfer idx".into()))?;
            // 3. compare the complete final input records and recompute the destination
            let inputs = psbt_input_secrets(&psbt, &self.master, &secp)?;
            let same = inputs.len() == dry_inputs.len()
                && inputs
                    .iter()
                    .zip(&dry_inputs)
                    .all(|(a, b)| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
            if same && sender_derive(&inputs, scan, spend)?.script == sp.script {
                return Ok((psbt, sp, idx));
            }
            // inputs changed: cancel the unsigned reservation and try again
            self.wallet
                .fail_transfers(self.online, Some(idx), false, false)?;
        }
        Err(Error::Construction(
            "input selection did not converge".into(),
        ))
    }

    /// Run the whole payer flow: prepare, sign, export, publish on every proxy, broadcast.
    pub fn pay(
        &mut self,
        profile: &Profile,
        asset_id: &str,
        amount: u64,
    ) -> Result<PaymentRecord, Error> {
        let vp = profile.validate()?;
        if vp.network != self.network.into() {
            return Err(Error::InvalidProfile("profile is for another chain".into()));
        }
        if amount == 0 {
            return Err(Error::Construction("amount must be positive".into()));
        }
        let contract_id = ContractId::from_str(asset_id)
            .map_err(|_| Error::Construction("bad asset id".into()))?;
        // fail early on unusable proxies, before reserving any input
        let clients = profile
            .proxies
            .iter()
            .map(|u| ProxyClient::new(u))
            .collect::<Result<Vec<_>, _>>()?;
        for c in &clients {
            c.server_info()?;
        }

        let blinding = rand::rngs::OsRng.next_u64();
        let sats = profile.recipient_sats;
        let (psbt, sp, _idx) =
            self.prepare(sats, asset_id, amount, blinding, &vp.scan, &vp.spend)?;

        // verify the destination, value and index before signing (§6.1)
        let matching: Vec<_> = psbt
            .unsigned_tx
            .output
            .iter()
            .enumerate()
            .filter(|(_, o)| o.script_pubkey == sp.script)
            .collect();
        let [(vout, out)] = matching.as_slice() else {
            return Err(Error::Construction(
                "expected exactly one destination output".into(),
            ));
        };
        if out.value.to_sat() != sats {
            return Err(Error::Construction(
                "destination value differs from recipient_sats".into(),
            ));
        }
        let vout = *vout as u32;

        // sign: the non-witness transaction must not change
        let signed = self.wallet.sign_psbt(psbt.to_string(), None)?;
        let signed_psbt =
            Psbt::from_str(&signed).map_err(|e| Error::Construction(e.to_string()))?;
        if signed_psbt.unsigned_tx != psbt.unsigned_tx {
            return Err(Error::Construction(
                "signing changed the transaction".into(),
            ));
        }
        let tx = signed_psbt
            .clone()
            .extract_tx()
            .map_err(|e| Error::Construction(e.to_string()))?;
        let txid = tx.compute_txid();

        // export the consignment and disclose the signed witness in its terminal bundle (§6.2)
        self.wallet.create_consignments(signed.clone())?;
        let path = self
            .wallet
            .get_send_consignment_path(asset_id, &txid.to_string());
        let mut consignment =
            RgbTransfer::load_file(&path).map_err(|e| Error::Construction(e.to_string()))?;
        attach_signed_witness(&mut consignment, &tx)?;

        // package, context, keys, single encryption
        let package = Package::new(
            &profile.genesis,
            &tx,
            vout,
            &sp.script,
            &contract_id,
            amount,
            blinding,
            &consignment,
        );
        let plaintext = package.to_bytes()?;
        let ctx = Context::new(
            &profile.genesis,
            &txid.to_string(),
            vout,
            &vp.scan,
            &vp.spend,
        )?;
        let keys = PaymentKeys::derive(&sp.shared, &ctx);
        let envelope = seal(&plaintext, &keys.payload_key, &ctx)?;
        let consignment_hash = hex::encode(sha256(&plaintext));

        // choose each reservation's expiration once and persist everything before publication
        let mut expiries = vec![];
        for c in &clients {
            expiries.push(choose_expiry(&c.server_info()?));
        }
        let dir = self.artifacts_dir.join(txid.to_string());
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("signed_tx.hex"), &package.raw_tx)?;
        fs::write(dir.join("package.json"), &plaintext)?;
        fs::write(dir.join("envelope.bin"), &envelope)?;
        fs::write(dir.join("expiries.json"), serde_json::to_vec(&expiries)?)?;
        fs::write(dir.join("state"), "prepared")?;

        // publication gate: every advertised proxy must pass read-back before broadcast
        let mut publications = vec![];
        for (c, exp) in clients.iter().zip(expiries) {
            publications.push(publish_one(c, &keys, &envelope, &consignment_hash, exp)?);
        }
        fs::write(dir.join("state"), "published")?;

        // donation completion: rgb-lib embeds the signed TX, saves the transfer and broadcasts
        let res = self.wallet.send_end(self.online, signed)?;
        if res.txid != txid.to_string() {
            return Err(Error::Construction(
                "send_end broadcast another transaction".into(),
            ));
        }
        fs::write(dir.join("state"), "broadcast")?;

        Ok(PaymentRecord {
            txid: txid.to_string(),
            vout,
            signed_tx: tx,
            package,
            envelope,
            publications,
            shared: sp.shared,
        })
    }
}

/// Replace the terminal bundle's witness with the signed transaction (same txid).
pub fn attach_signed_witness(consignment: &mut RgbTransfer, tx: &Transaction) -> Result<(), Error> {
    let txid = tx.compute_txid();
    let mut found = false;
    for bundle in consignment.bundles.iter_mut() {
        if bundle.witness_id() == txid {
            bundle.tx = tx.clone();
            found = true;
        }
    }
    if !found {
        return Err(Error::Construction(
            "consignment has no bundle for the payment txid".into(),
        ));
    }
    Ok(())
}
