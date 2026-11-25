//! Payer: construction (§6.1), consignment export and publication gate (§6.2), broadcast.

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use rgb_lib::bitcoin::Transaction;
use rgb_lib::bitcoin::psbt::Psbt;
use rgb_lib::wallet::silent_payments::SilentPaymentRecipient;
use rgb_lib::wallet::{Online, Wallet};
use rgb_lib::{BitcoinNetwork, ContractId, FileContent, RgbTransfer};

use crate::Error;
use crate::encoding::sha256;
use crate::envelope::{Context, PaymentKeys, seal};
use crate::hrn::{Hrn, Resolver, profile_from_uri};
use crate::package::Package;
use crate::profile::Profile;
use crate::proxy::{ProxyClient, Publication, choose_expiry, publish_one};

pub struct Payer<'a> {
    pub wallet: &'a mut Wallet,
    pub online: Online,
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

impl Payer<'_> {
    /// Resolve a human-readable name and pay the profile it points to.
    pub fn pay_name(
        &mut self,
        name: &str,
        resolver: &dyn Resolver,
        asset_id: &str,
        amount: u64,
    ) -> Result<PaymentRecord, Error> {
        let hrn = Hrn::parse(name)?;
        let res = resolver.resolve(&hrn)?;
        let profile = profile_from_uri(&res.uri)?;
        // keep the evidence of what was resolved. Saved before paying, so that a failure here
        // can't be mistaken for a failed payment
        let dir = self
            .artifacts_dir
            .join("names")
            .join(format!("{hrn}-{}", now()));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("uri"), &res.uri)?;
        if let Some(proof) = &res.proof {
            fs::write(dir.join("dnssec_proof.bin"), proof)?;
        }
        self.pay(&profile, asset_id, amount)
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
        let begin = self.wallet.send_begin_silent_payment(
            self.online,
            asset_id.to_string(),
            SilentPaymentRecipient {
                pubkeys: vp.pubkeys,
                amount,
                amount_sat: sats,
                blinding: Some(blinding),
            },
            self.fee_rate,
            1,
            now() + 3600,
        )?;
        let vout = begin.vout;
        let psbt = Psbt::from_str(&begin.send_begin.psbt)
            .map_err(|e| Error::Construction(e.to_string()))?;

        // verify the destination and value before signing (§6.1)
        let script = match psbt.unsigned_tx.output.get(vout as usize) {
            Some(out) if out.script_pubkey.is_p2tr() && out.value.to_sat() == sats => {
                out.script_pubkey.clone()
            }
            _ => return Err(Error::Construction("unexpected destination output".into())),
        };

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

        // export the consignment: being a donation, rgb-lib embeds the signed TX in its terminal
        // bundle (§6.2), which is checked before publishing
        self.wallet.create_consignments(signed.clone())?;
        let path = self
            .wallet
            .get_send_consignment_path(asset_id, &txid.to_string());
        let consignment =
            RgbTransfer::load_file(&path).map_err(|e| Error::Construction(e.to_string()))?;
        if !consignment.bundles.iter().any(|b| b.tx == tx) {
            return Err(Error::Construction(
                "consignment does not carry the signed transaction".into(),
            ));
        }

        // package, context, keys, single encryption
        let package = Package::new(
            &profile.genesis,
            &tx,
            vout,
            &script,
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
            &vp.pubkeys.scan,
            &vp.pubkeys.spend,
        )?;
        let keys = PaymentKeys::derive(&begin.shared_secret, &ctx);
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
            shared: begin.shared_secret,
        })
    }
}
