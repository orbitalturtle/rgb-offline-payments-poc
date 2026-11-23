//! Minimal bitcoind JSON-RPC client: the recipient's chain view (scan, prevouts, spentness).
//!
//! The PoC trusts its own bitcoind as the "Bitcoin validation model" of §3.

use std::time::Duration;

use reqwest::blocking::Client;
use rgb_lib::bitcoin::consensus::deserialize;
use rgb_lib::bitcoin::{Block, BlockHash, OutPoint, Transaction, TxOut, Txid};
use serde_json::{Value, json};

use crate::Error;

pub struct Bitcoind {
    url: String,
    user: String,
    password: String,
    http: Client,
}

impl Bitcoind {
    pub fn new(url: &str, user: &str, password: &str) -> Self {
        Self {
            url: url.into(),
            user: user.into(),
            password: password.into(),
            http: Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("client"),
        }
    }

    pub fn call_at(&self, path: &str, method: &str, params: Value) -> Result<Value, Error> {
        let body = json!({"jsonrpc": "1.0", "id": "poc", "method": method, "params": params});
        let v: Value = self
            .http
            .post(format!("{}{path}", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .json(&body)
            .send()
            .and_then(|r| r.json())
            .map_err(|e| Error::Bitcoind(format!("{method}: {e}")))?;
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            return Err(Error::Bitcoind(format!("{method}: {e}")));
        }
        Ok(v["result"].clone())
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        self.call_at("", method, params)
    }

    pub fn tip_height(&self) -> Result<u32, Error> {
        Ok(self.call("getblockcount", json!([]))?.as_u64().unwrap_or(0) as u32)
    }

    pub fn block_at(&self, height: u32) -> Result<(BlockHash, Block), Error> {
        let hash: BlockHash = serde_json::from_value(self.call("getblockhash", json!([height]))?)?;
        let hex = self.call("getblock", json!([hash.to_string(), 0]))?;
        let raw = hex::decode(hex.as_str().unwrap_or_default())
            .map_err(|e| Error::Bitcoind(e.to_string()))?;
        let block: Block = deserialize(&raw).map_err(|e| Error::Bitcoind(e.to_string()))?;
        Ok((hash, block))
    }

    pub fn transaction(&self, txid: &Txid) -> Result<Transaction, Error> {
        let hex = self.call("getrawtransaction", json!([txid.to_string(), false]))?;
        let raw = hex::decode(hex.as_str().unwrap_or_default())
            .map_err(|e| Error::Bitcoind(e.to_string()))?;
        deserialize(&raw).map_err(|e| Error::Bitcoind(e.to_string()))
    }

    /// Prevouts of `tx`, fetched from their (txindex-served) funding transactions.
    pub fn prevouts(&self, tx: &Transaction) -> Result<Vec<TxOut>, Error> {
        tx.input
            .iter()
            .map(|i| {
                let prev = self.transaction(&i.previous_output.txid)?;
                prev.output
                    .get(i.previous_output.vout as usize)
                    .cloned()
                    .ok_or_else(|| Error::Bitcoind("prevout index out of range".into()))
            })
            .collect()
    }

    /// Confirmations of a transaction in the active chain (0 if unconfirmed or unknown).
    pub fn confirmations(&self, txid: &Txid) -> Result<u32, Error> {
        match self.call("getrawtransaction", json!([txid.to_string(), true])) {
            Ok(v) => Ok(v.get("confirmations").and_then(Value::as_u64).unwrap_or(0) as u32),
            Err(_) => Ok(0),
        }
    }

    pub fn is_unspent(&self, outpoint: &OutPoint) -> Result<bool, Error> {
        let v = self.call(
            "gettxout",
            json!([outpoint.txid.to_string(), outpoint.vout, true]),
        )?;
        Ok(!v.is_null())
    }

    // --- regtest helpers ---

    pub fn mine(&self, blocks: u32) -> Result<(), Error> {
        let addr = self.call_at("/wallet/miner", "getnewaddress", json!([]))?;
        self.call("generatetoaddress", json!([blocks, addr]))?;
        Ok(())
    }

    pub fn send_to_address(&self, address: &str, btc: f64) -> Result<(), Error> {
        self.call_at("/wallet/miner", "sendtoaddress", json!([address, btc]))?;
        Ok(())
    }

    pub fn genesis_hash(&self) -> Result<String, Error> {
        Ok(self
            .call("getblockhash", json!([0]))?
            .as_str()
            .unwrap_or_default()
            .to_string())
    }
}
