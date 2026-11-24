//! Recipient adapter: discovery (§10.1), validation gates (§10.2) and the sweep into an ordinary
//! rgb-lib wallet (§11).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use rgb_lib::bitcoin::consensus::serialize;
use rgb_lib::bitcoin::psbt::Psbt;
use rgb_lib::bitcoin::secp256k1::{Message, Secp256k1};
use rgb_lib::bitcoin::sighash::{Prevouts, SighashCache};
use rgb_lib::bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, transaction::Version,
};
use rgb_lib::no_wallet::script_buf_from_recipient_id;
use rgb_lib::wallet::rust_only::{AssetColoringInfo, ColoringInfo};
use rgb_lib::wallet::{Online, Wallet};
use rgb_lib::{AssetSchema, Assignment, ConsignmentExt, FileContent, TransferStatus};

use crate::Error;
use crate::bitcoind::Bitcoind;
use crate::encoding::sha256;
use crate::envelope::{Context, PaymentKeys, open};
use crate::package::{DecodedPackage, Package, canonical_contract_id};
use crate::profile::{RecipientSecrets, ValidProfile};
use crate::proxy::ProxyClient;
use crate::sp::{
    SpOutput, input_tweak_point, receiver_scan, spend_keypair, verify_input_signatures,
};

/// Recipient-side state of a discovered output (§13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    ProofPending(String),
    Validated,
    SweepPending(Txid),
    Swept(Txid),
}

#[derive(Clone, Debug)]
pub struct Discovery {
    pub outpoint: OutPoint,
    pub height: u32,
    pub value: Amount,
    pub sp: SpOutput,
    pub state: State,
    /// Filled once validated.
    pub allocation: Option<Allocation>,
}

#[derive(Clone, Debug)]
pub struct Allocation {
    pub asset_id: String,
    pub amount: u64,
    /// Where the full validated proof is backed up.
    pub package_path: PathBuf,
}

pub struct Recipient {
    pub secrets: RecipientSecrets,
    pub profile: ValidProfile,
    /// rgb-lib wallet used only as an RGB runtime for the Silent Payments allocations: it never
    /// owns their Bitcoin outputs (§11, §14).
    pub adapter: Wallet,
    pub adapter_online: Online,
    pub btc: Bitcoind,
    pub data_dir: PathBuf,
    /// Keyed by outpoint, so rediscovery is idempotent (§13).
    pub discoveries: BTreeMap<OutPoint, Discovery>,
    /// Next height to scan; never advanced past unresolved data.
    pub next_height: u32,
}

impl Recipient {
    fn ctx(&self, d: &Discovery) -> Result<Context, Error> {
        Context::new(
            &self.profile.profile.genesis,
            &d.outpoint.txid.to_string(),
            d.outpoint.vout,
            &self.profile.scan,
            &self.profile.spend,
        )
    }

    pub fn keys(&self, d: &Discovery) -> Result<PaymentKeys, Error> {
        Ok(PaymentKeys::derive(&d.sp.shared, &self.ctx(d)?))
    }

    /// Scan blocks up to the tip (§10.1). Needs only `b_scan` and `B_spend`.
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
                if let Some((vout, sp)) =
                    receiver_scan(tx, &prevouts, &self.secrets.scan, &self.profile.spend)?
                {
                    let outpoint = OutPoint::new(tx.compute_txid(), vout);
                    let value = tx.output[vout as usize].value;
                    self.discoveries
                        .entry(outpoint)
                        .and_modify(|d| d.height = self.next_height)
                        .or_insert(Discovery {
                            outpoint,
                            height: self.next_height,
                            value,
                            sp,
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
        for url in &self.profile.profile.proxies {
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
    /// `ProofPending`; invalid proofs are returned as errors and never become spendable.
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
                entry.state = State::Validated;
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
        match receiver_scan(
            &chain_tx,
            &prevouts,
            &self.secrets.scan,
            &self.profile.spend,
        )? {
            Some((vout, sp)) if vout == d.outpoint.vout && sp.script == d.sp.script => {}
            _ => {
                return Err(fail(
                    "destination no longer derives from the chain transaction".into(),
                ));
            }
        }

        // 2. proxy object, envelope and AEAD (inside fetch)
        let (plaintext, dp, _url) = self.fetch(d, keys)?;
        let p = &dp.package;

        // 3. package claims match the discovery and the profile policy
        if p.genesis != self.profile.profile.genesis
            || p.txid != txid.to_string()
            || p.vout != d.outpoint.vout
            || dp.script != d.sp.script
        {
            return Err(fail("package does not match the discovery".into()));
        }
        if d.value.to_sat() != self.profile.profile.recipient_sats {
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
        if input_tweak_point(&dp.raw_tx, &prevouts)? != input_tweak_point(&chain_tx, &prevouts)? {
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

        // 6. full RGB validation (rgb-lib), accepting the state into the adapter runtime
        let (_, assignments, _) = self
            .adapter
            .accept_transfer_consignment(
                self.adapter_online,
                consignment_path,
                txid.to_string(),
                d.outpoint.vout,
                p.blinding,
            )
            .map_err(|e| match e {
                rgb_lib::Error::Network { .. } | rgb_lib::Error::Indexer { .. } => {
                    Error::ProofPending(e.to_string())
                }
                e => fail(format!("RGB validation: {e}")),
            })?;

        // 7. received fungible amount, overflow-checked, equals the package amount
        let mut sum: u64 = 0;
        for a in &assignments {
            match a {
                Assignment::Fungible(v) => {
                    sum = sum
                        .checked_add(*v)
                        .ok_or_else(|| fail("amount overflow".into()))?
                }
                other => return Err(fail(format!("unexpected assignment {other:?}"))),
            }
        }
        if sum != p.amount {
            return Err(fail(format!("received {sum}, package claims {}", p.amount)));
        }

        Ok(Allocation {
            asset_id: dp.contract_id.to_string(),
            amount: sum,
            package_path,
        })
    }

    /// Sweep a validated allocation into an ordinary rgb-lib wallet (§11): one Silent Payments
    /// input, the whole allocation to a fresh witness receive of the ordinary wallet, broadcast
    /// by the ordinary wallet's out-of-band receive.
    pub fn sweep(
        &mut self,
        outpoint: &OutPoint,
        ordinary: &mut Wallet,
        ordinary_online: Online,
        fee_sats: u64,
    ) -> Result<Txid, Error> {
        let d = self
            .discoveries
            .get(outpoint)
            .cloned()
            .ok_or_else(|| Error::Validation("unknown".into()))?;
        if d.state != State::Validated {
            return Err(Error::Validation(format!(
                "cannot sweep in state {:?}",
                d.state
            )));
        }
        let alloc = d.allocation.clone().unwrap();
        if !self.btc.is_unspent(outpoint)? {
            return Err(Error::Validation("seal already spent".into()));
        }
        let dest_value = d
            .value
            .to_sat()
            .checked_sub(fee_sats)
            .filter(|v| *v >= 330)
            .ok_or_else(|| Error::Construction("received value cannot fund the sweep".into()))?;

        // ordinary-wallet witness invoice (out-of-band: no transport endpoints)
        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 86_400;
        let rcv = ordinary.witness_receive(
            None,
            None,
            Assignment::Fungible(alloc.amount),
            expiry,
            vec![],
            1,
            None,
            None,
        )?;
        let dest: ScriptBuf =
            script_buf_from_recipient_id(rcv.recipient_id.clone())?.ok_or_else(|| {
                Error::Construction("ordinary receive is not a witness receive".into())
            })?;

        let prevout = TxOut {
            value: d.value,
            script_pubkey: d.sp.script.clone(),
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: *outpoint,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(dest_value),
                script_pubkey: dest.clone(),
            }],
        };
        let mut psbt =
            Psbt::from_unsigned_tx(tx).map_err(|e| Error::Construction(e.to_string()))?;
        let contract_id = rgb_lib::ContractId::from_str(&alloc.asset_id)
            .map_err(|_| Error::Construction("asset id".into()))?;
        let coloring = ColoringInfo {
            asset_info_map: HashMap::from([(
                contract_id,
                AssetColoringInfo {
                    output_map: HashMap::from([(0, alloc.amount)]),
                    static_blinding: None,
                },
            )]),
            static_blinding: None,
            nonce: None,
        };
        // coloring leaves the RGB state untouched: it's consumed once the sweep is broadcast
        let (fascia, beneficiaries) = self.adapter.color_psbt(&mut psbt, coloring)?;
        // coloring rebuilt the PSBT (inserting the OP_RETURN): restore the input metadata and
        // recheck the destination after the index shift
        psbt.inputs[0].witness_utxo = Some(prevout.clone());
        let outs = &psbt.unsigned_tx.output;
        if outs.len() != 2
            || !outs.iter().any(|o| o.script_pubkey.is_op_return())
            || outs
                .iter()
                .filter(|o| o.script_pubkey == dest && o.value.to_sat() == dest_value)
                .count()
                != 1
        {
            return Err(Error::Construction(
                "unexpected sweep outputs after coloring".into(),
            ));
        }

        // sign the key-path spend with p = b_spend + t (BIP340 parity handled by the keypair)
        let secp = Secp256k1::new();
        let keypair = spend_keypair(&self.secrets.spend, &d.sp.tweak)?;
        let sighash = SighashCache::new(&psbt.unsigned_tx)
            .taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&[prevout]),
                TapSighashType::Default,
            )
            .map_err(|e| Error::Construction(e.to_string()))?;
        use rgb_lib::bitcoin::hashes::Hash as _;
        let sig = secp.sign_schnorr(&Message::from_digest(sighash.to_byte_array()), &keypair);
        psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&[sig.as_ref().to_vec()]));
        let signed = psbt
            .extract_tx()
            .map_err(|e| Error::Construction(e.to_string()))?;
        let sweep_txid = signed.compute_txid();

        // export the full consignment with the signed sweep as terminal witness
        let transfers = self.adapter.create_consignments_from_fascia(
            fascia.clone(),
            beneficiaries,
            Some(signed.clone()),
        )?;
        let [consignment] = transfers.as_slice() else {
            return Err(Error::Construction("expected one consignment".into()));
        };
        let dir = self.data_dir.join("sweeps").join(sweep_txid.to_string());
        fs::create_dir_all(&dir)?;
        let path = dir.join("consignment.rgb");
        consignment.save_file(&path)?;
        fs::write(dir.join("signed_tx.hex"), hex::encode(serialize(&signed)))?;

        // hand it to the ordinary wallet, which validates and broadcasts the embedded signed TX
        let res = ordinary.provide_out_of_band_consignment(
            ordinary_online,
            path.to_string_lossy().to_string(),
            vec![],
        )?;
        let ok = res.get(&rcv.batch_transfer_idx).is_some_and(|t| {
            t.failure.is_none() && t.updated_status == Some(TransferStatus::WaitingConfirmations)
        });
        if !ok {
            return Err(Error::Validation(format!(
                "ordinary wallet did not accept the sweep: {res:?}"
            )));
        }
        self.discoveries.get_mut(outpoint).unwrap().state = State::SweepPending(sweep_txid);
        self.adapter.consume_fascia(fascia, None)?;
        Ok(sweep_txid)
    }

    /// Mark a pending sweep as swept once its receive settled in the ordinary wallet.
    pub fn reconcile_sweep(&mut self, outpoint: &OutPoint, settled: bool) {
        if let Some(d) = self.discoveries.get_mut(outpoint)
            && let State::SweepPending(txid) = d.state
            && settled
        {
            d.state = State::Swept(txid);
        }
    }
}
