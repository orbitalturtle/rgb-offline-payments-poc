//! Recipient: discovery (§10.1) and validation gates (§10.2). The payments are received by an
//! ordinary rgb-lib wallet, which can then spend them as any other allocation.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use rgb_lib::bitcoin::consensus::serialize;
use rgb_lib::bitcoin::{Amount, OutPoint, Witness};
use rgb_lib::wallet::silent_payments::SilentPayment;
use rgb_lib::wallet::{Online, Wallet};
use rgb_lib::{AssetSchema, ConsignmentExt};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::bitcoind::Bitcoind;
use crate::encoding::sha256;
use crate::envelope::{Context, PaymentKeys, open};
use crate::package::{DecodedPackage, Package, canonical_contract_id};
use crate::profile::ValidProfile;
use crate::proxy::ProxyClient;
use crate::signatures::verify_input_signatures;

/// Recipient-side state of a discovered output (§13).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    ProofPending(String),
    /// Received by the wallet, which settles and spends it.
    Received,
}

#[derive(Clone, Debug)]
pub struct Discovery {
    pub outpoint: OutPoint,
    pub height: u32,
    pub value: Amount,
    pub payment: SilentPayment,
    pub state: State,
    /// Filled once received.
    pub allocation: Option<Allocation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Allocation {
    pub asset_id: String,
    pub amount: u64,
    pub batch_transfer_idx: i32,
    /// Where the full validated proof is backed up.
    pub package_path: PathBuf,
}

pub struct Recipient {
    pub wallet: Wallet,
    pub online: Online,
    pub profile: ValidProfile,
    /// Profiles replaced by `rotate`, still honored: payers may hold an old one, and proofs may
    /// still be on its proxies.
    pub previous_profiles: Vec<ValidProfile>,
    pub btc: Bitcoind,
    pub data_dir: PathBuf,
    /// Keyed by outpoint, so rediscovery is idempotent (§13).
    pub discoveries: BTreeMap<OutPoint, Discovery>,
    /// Next height to scan; never advanced past unresolved data.
    pub next_height: u32,
}

impl Recipient {
    /// Replace the published profile, changing proxies or `recipient_sats` but not the keys.
    pub fn rotate(&mut self, new: ValidProfile) -> Result<(), Error> {
        if new.network != self.profile.network || new.pubkeys != self.profile.pubkeys {
            return Err(Error::InvalidProfile(
                "rotation can't change the chain or keys".into(),
            ));
        }
        let old = std::mem::replace(&mut self.profile, new);
        self.previous_profiles.push(old);
        Ok(())
    }

    /// Every profile a payer may have used, current first.
    fn profiles(&self) -> impl Iterator<Item = &ValidProfile> {
        std::iter::once(&self.profile).chain(self.previous_profiles.iter().rev())
    }

    fn ctx(&self, d: &Discovery) -> Result<Context, Error> {
        Context::new(
            &self.profile.profile.genesis,
            &d.outpoint.txid.to_string(),
            d.outpoint.vout,
            &self.profile.pubkeys.scan,
            &self.profile.pubkeys.spend,
        )
    }

    pub fn keys(&self, d: &Discovery) -> Result<PaymentKeys, Error> {
        Ok(PaymentKeys::derive(&d.payment.shared_secret, &self.ctx(d)?))
    }

    /// Scan blocks up to the tip (§10.1).
    pub fn scan(&mut self) -> Result<Vec<OutPoint>, Error> {
        let tip = self.btc.tip_height()?;
        let mut found = vec![];
        while self.next_height <= tip {
            let (_, block) = self.btc.block_at(self.next_height)?;
            for tx in block.txdata.iter().filter(|t| !t.is_coinbase()) {
                if !tx.output.iter().any(|o| o.script_pubkey.is_p2tr()) {
                    continue;
                }
                // an error here (e.g. unavailable prevout) stops the scan at this height
                let prevouts = self.btc.prevouts(tx)?;
                if let Some(payment) = self.wallet.scan_silent_payment(tx, &prevouts)? {
                    let outpoint = OutPoint::new(tx.compute_txid(), payment.outpoint.vout);
                    let value = Amount::from_sat(payment.amount_sat);
                    self.discoveries
                        .entry(outpoint)
                        .and_modify(|d| d.height = self.next_height)
                        .or_insert(Discovery {
                            outpoint,
                            height: self.next_height,
                            value,
                            payment,
                            state: State::ProofPending("not fetched".into()),
                            allocation: None,
                        });
                    found.push(outpoint);
                }
            }
            self.next_height += 1;
        }
        Ok(found)
    }

    /// Fetch and decrypt the package from the advertised proxies, in order. A missing object or a
    /// failing proxy leaves the discovery proof-pending; a bad copy doesn't stop trying the next.
    fn fetch(
        &self,
        d: &Discovery,
        keys: &PaymentKeys,
    ) -> Result<(Vec<u8>, DecodedPackage, String), Error> {
        let ctx = self.ctx(d)?;
        let mut errors = vec![];
        let mut urls: Vec<&String> = vec![];
        for url in self.profiles().flat_map(|p| &p.profile.proxies) {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        for url in urls {
            let attempt = || -> Result<Option<(Vec<u8>, DecodedPackage)>, Error> {
                let client = ProxyClient::new(url)?;
                let Some(got) = client.consignment_get(&keys.transfer_id)? else {
                    return Ok(None);
                };
                // the proxy metadata must match what we derived independently
                if got.sender_pk != keys.sender_pk_hex() || got.batch {
                    return Err(Error::Validation("proxy metadata mismatch".into()));
                }
                let plaintext = open(&got.envelope, &keys.payload_key, &ctx)?;
                if hex::encode(sha256(&plaintext)) != got.consignment_hash {
                    return Err(Error::Validation("consignment_hash mismatch".into()));
                }
                let decoded = Package::decode(&plaintext)?;
                Ok(Some((plaintext, decoded)))
            };
            match attempt() {
                Ok(Some((p, dp))) => return Ok((p, dp, url.clone())),
                Ok(None) => errors.push(format!("{url}: not found")),
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        Err(Error::ProofPending(errors.join("; ")))
    }

    /// Fetch, validate and accept one discovery (§10.2). Retryable failures keep it
    /// `ProofPending`; invalid proofs are returned as errors and never reach the wallet.
    pub fn process(&mut self, outpoint: &OutPoint) -> Result<State, Error> {
        let d = self
            .discoveries
            .get(outpoint)
            .cloned()
            .ok_or_else(|| Error::Validation("unknown discovery".into()))?;
        if !matches!(d.state, State::ProofPending(_)) {
            return Ok(d.state);
        }
        let keys = self.keys(&d)?;
        let res = self.validate(&d, &keys);
        let entry = self.discoveries.get_mut(outpoint).unwrap();
        match res {
            Ok(alloc) => {
                entry.state = State::Received;
                entry.allocation = Some(alloc);
            }
            Err(Error::ProofPending(m)) => entry.state = State::ProofPending(m),
            Err(e) => return Err(e),
        }
        Ok(entry.state.clone())
    }

    fn validate(&mut self, d: &Discovery, keys: &PaymentKeys) -> Result<Allocation, Error> {
        let txid = d.outpoint.txid;
        let fail = |m: String| Error::Validation(m);

        // 1. confirmed in the active chain; authenticated prevouts; destination recomputed
        if self.btc.confirmations(&txid)? < 1 {
            return Err(Error::ProofPending("not confirmed".into()));
        }
        let chain_tx = self.btc.transaction(&txid)?;
        let prevouts = self.btc.prevouts(&chain_tx)?;
        let chain_payment = self.wallet.scan_silent_payment(&chain_tx, &prevouts)?;
        if chain_payment.as_ref() != Some(&d.payment) {
            return Err(fail(
                "destination no longer derives from the chain transaction".into(),
            ));
        }

        // 2. proxy object, envelope and AEAD (inside fetch)
        let (plaintext, dp, _url) = self.fetch(d, keys)?;
        let p = &dp.package;

        // 3. package claims match the discovery and the profile policy
        if p.genesis != self.profile.profile.genesis
            || p.txid != txid.to_string()
            || p.vout != d.outpoint.vout
            || dp.script != chain_tx.output[d.outpoint.vout as usize].script_pubkey
        {
            return Err(fail("package does not match the discovery".into()));
        }
        if !self
            .profiles()
            .any(|p| p.profile.recipient_sats == d.value.to_sat())
        {
            return Err(fail("output value differs from recipient_sats".into()));
        }

        // 4. raw_tx: same non-witness tx, valid signatures, same BIP352 input keys
        let mut a = dp.raw_tx.clone();
        let mut b = chain_tx.clone();
        a.input.iter_mut().for_each(|i| i.witness = Witness::new());
        b.input.iter_mut().for_each(|i| i.witness = Witness::new());
        if serialize(&a) != serialize(&b) {
            return Err(fail("raw_tx differs from the chain transaction".into()));
        }
        verify_input_signatures(&dp.raw_tx, &prevouts)?;
        if self.wallet.scan_silent_payment(&dp.raw_tx, &prevouts)? != chain_payment {
            return Err(fail(
                "raw_tx witnesses yield other BIP352 input keys".into(),
            ));
        }
        // the RGB terminal witness must disclose the originally published signed transaction
        let terminal = dp
            .consignment
            .bundles
            .iter()
            .find(|b| b.witness_id() == txid)
            .ok_or_else(|| fail("no terminal bundle for the payment txid".into()))?;
        if terminal.tx != dp.raw_tx {
            return Err(fail(
                "terminal witness is not the published signed transaction".into(),
            ));
        }

        // 5. contract and schema
        if canonical_contract_id(&dp.consignment.contract_id()) != p.contract {
            return Err(fail("consignment contract differs from package".into()));
        }
        let schema: AssetSchema = dp.consignment.schema_id().try_into()?;
        if schema != AssetSchema::Nia {
            return Err(fail(format!("unsupported schema {schema}")));
        }

        // back up the complete proof before anything else (§10.2)
        let dir = self
            .data_dir
            .join("proofs")
            .join(d.outpoint.to_string().replace(':', "_"));
        fs::create_dir_all(&dir)?;
        let package_path = dir.join("package.json");
        fs::write(&package_path, &plaintext)?;
        let consignment_path = dir.join("consignment.rgb");
        fs::write(&consignment_path, &dp.consignment_bytes)?;

        // 8 (first half). the seal must still be unspent before accepting it for a new spend
        if !self.btc.is_unspent(&d.outpoint)? {
            return Err(fail("seal already spent".into()));
        }

        // 6-7. full RGB validation, which must yield exactly the package amount, saving the
        // transfer only if valid (rgb-lib)
        let asset_id = dp.contract_id.to_string();
        let batch_transfer_idx = self
            .wallet
            .receive_silent_payment(
                self.online,
                &chain_tx,
                &prevouts,
                consignment_path.to_string_lossy().to_string(),
                asset_id.clone(),
                p.amount,
                1,
            )
            .map_err(|e| match e {
                rgb_lib::Error::Network { .. } | rgb_lib::Error::Indexer { .. } => {
                    Error::ProofPending(e.to_string())
                }
                e => fail(format!("RGB validation: {e}")),
            })?;

        Ok(Allocation {
            asset_id,
            amount: p.amount,
            batch_transfer_idx,
            package_path,
        })
    }
}
