//! RGB proxy protocol v1.0 client and the publication gate (§6.2, §9), using payer-reserved,
//! per-payment invoices (DIVERGENCES.md, D2).

use std::cell::Cell;
use std::io::Read;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use reqwest::blocking::{Client, multipart};
use serde_json::{Value, json};

use crate::encoding::{base64_strict, sha256};
use crate::envelope::{MAX_ENVELOPE_LEN, PaymentKeys};
use crate::{Error, PROXY_PROTOCOL_VERSION};

/// Response body cap (§9).
pub const MAX_RESPONSE_LEN: u64 = 4_194_304;
/// Margin kept below the proxy maximum expiry, for clock skew.
const EXPIRY_MARGIN_SECS: u64 = 600;
/// Highest proof of work difficulty this client computes.
const MAX_POW: u32 = 24;

pub struct ServerInfo {
    pub current_time: u64,
    pub max_expiry_secs: u64,
    pub retention_grace_secs: u64,
    pub max_file_size: u64,
}

pub struct ConsignmentGet {
    pub envelope: Vec<u8>,
    pub sender_transport_endpoint: String,
    pub sender_pk: String,
    pub consignment_hash: String,
    pub batch: bool,
}

/// Outcome of publishing on one proxy.
#[derive(Clone, Debug)]
pub struct Publication {
    pub url: String,
    pub expires_at: u64,
    /// Guaranteed retention for the recipient: `expires_at + retention_grace_secs`.
    pub retained_until: u64,
}

pub struct ProxyClient {
    url: String,
    http: Client,
    next_id: Cell<u64>,
}

fn sign_hex(key: &SigningKey, message: &str) -> String {
    hex::encode(key.sign(&sha256(message.as_bytes())).to_bytes())
}

fn num(v: &Value, field: &str) -> Option<u64> {
    v.get(field)?.as_str()?.parse().ok()
}

/// `rpc(s)://` transport form of an `http(s)://` endpoint.
pub fn transport_endpoint(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("https://") {
        format!("rpcs://{rest}")
    } else if let Some(rest) = url.strip_prefix("http://") {
        format!("rpc://{rest}")
    } else {
        url.to_string()
    }
}

fn pow_ok(transfer_id: &str, ts: &str, nonce: &str, difficulty: u32) -> bool {
    let h = sha256(format!("{transfer_id}{ts}{nonce}").as_bytes());
    let mut zeros = 0;
    for b in h {
        if b == 0 {
            zeros += 8;
        } else {
            zeros += b.leading_zeros();
            break;
        }
    }
    zeros >= difficulty
}

fn solve_pow(transfer_id: &str, ts: &str, difficulty: u32) -> String {
    (0u64..)
        .map(|n| n.to_string())
        .find(|n| pow_ok(transfer_id, ts, n, difficulty))
        .expect("a nonce exists")
}

impl ProxyClient {
    pub fn new(url: &str) -> Result<Self, Error> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            // never send the secret identifiers to another origin
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::Proxy {
                url: url.into(),
                details: e.to_string(),
            })?;
        Ok(Self {
            url: url.into(),
            http,
            next_id: Cell::new(1),
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    fn err(&self, details: impl Into<String>) -> Error {
        Error::Proxy {
            url: self.url.clone(),
            details: details.into(),
        }
    }

    fn id(&self) -> u64 {
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        id
    }

    /// Read a bounded body and check the JSON-RPC envelope. Returns `result` or the error object.
    fn parse_response(
        &self,
        resp: reqwest::blocking::Response,
        id: u64,
    ) -> Result<Result<Value, Value>, Error> {
        let status = resp.status();
        let mut body = vec![];
        resp.take(MAX_RESPONSE_LEN + 1)
            .read_to_end(&mut body)
            .map_err(|e| self.err(e.to_string()))?;
        if body.len() as u64 > MAX_RESPONSE_LEN {
            return Err(self.err("response too large"));
        }
        let v: Value = serde_json::from_slice(&body)
            .map_err(|_| self.err(format!("HTTP {status}: non-JSON response")))?;
        if v.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(self.err("bad jsonrpc version"));
        }
        let rid = v.get("id");
        if rid != Some(&json!(id)) && rid != Some(&json!(id.to_string())) {
            return Err(self.err("mismatched response id"));
        }
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            return Ok(Err(e.clone()));
        }
        if !status.is_success() {
            return Err(self.err(format!("HTTP {status}")));
        }
        v.get("result")
            .cloned()
            .map(Ok)
            .ok_or_else(|| self.err("missing result"))
    }

    fn call(&self, method: &str, params: Option<Value>) -> Result<Result<Value, Value>, Error> {
        let id = self.id();
        let mut body = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if let Some(p) = params {
            body["params"] = p;
        }
        let resp = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .map_err(|e| self.err(e.to_string()))?;
        self.parse_response(resp, id)
    }

    fn call_ok(&self, method: &str, params: Option<Value>) -> Result<Value, Error> {
        self.call(method, params)?
            .map_err(|e| self.err(format!("{method}: {e}")))
    }

    pub fn server_info(&self) -> Result<ServerInfo, Error> {
        let r = self.call_ok("server.info", None)?;
        let pv = r
            .get("protocol_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if pv != PROXY_PROTOCOL_VERSION {
            return Err(self.err(format!("unsupported protocol version {pv}")));
        }
        let get = |f: &str| num(&r, f).ok_or_else(|| self.err(format!("server.info: missing {f}")));
        Ok(ServerInfo {
            current_time: get("current_time")?,
            max_expiry_secs: get("max_expiry_secs")?,
            retention_grace_secs: get("retention_grace_secs")?,
            max_file_size: get("max_file_size")?,
        })
    }

    pub fn invoice_prepare(
        &self,
        invoice_id: &str,
        expires_at: u64,
        recipient_pk: &str,
    ) -> Result<bool, Error> {
        let params = json!({
            "invoice_id": invoice_id,
            "expires_at": expires_at.to_string(),
            "recipient_pk": recipient_pk,
            "quota": "1",
        });
        match self.call("invoice.prepare", Some(params))? {
            Ok(v) => v
                .as_bool()
                .ok_or_else(|| self.err("invoice.prepare: bad result")),
            Err(e) if e.get("code") == Some(&json!(-100)) => Err(Error::ProxyConflict {
                url: self.url.clone(),
                details: format!("invoice already reserved with other data: {e}"),
            }),
            Err(e) => Err(self.err(format!("invoice.prepare: {e}"))),
        }
    }

    /// `(status, pow_difficulty)`.
    pub fn invoice_check(&self, invoice_id: &str) -> Result<(String, u32), Error> {
        let r = self.call_ok("invoice.check", Some(json!({"invoice_ids": [invoice_id]})))?;
        let entry = r
            .get(invoice_id)
            .ok_or_else(|| self.err("invoice.check: missing entry"))?;
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let d = num(entry, "pow_difficulty").unwrap_or(0) as u32;
        Ok((status, d))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn consignment_post(
        &self,
        keys: &PaymentKeys,
        envelope: &[u8],
        consignment_hash: &str,
        mut difficulty: u32,
        current_time: u64,
    ) -> Result<bool, Error> {
        let blob_hash = hex::encode(sha256(envelope));
        let signature = sign_hex(
            &keys.sender_key,
            &format!(
                "{}{consignment_hash}{blob_hash}consignment",
                keys.transfer_id
            ),
        );
        for _attempt in 0..3 {
            if difficulty > MAX_POW {
                return Err(self.err(format!("proof of work difficulty {difficulty} above limit")));
            }
            let pow_ts = current_time.to_string();
            let pow_nonce = solve_pow(&keys.transfer_id, &pow_ts, difficulty);
            let params = json!({
                "invoice_id": keys.invoice_id,
                "transfer_id": keys.transfer_id,
                "sender_transport_endpoint": transport_endpoint(&self.url),
                "sender_pk": keys.sender_pk_hex(),
                "consignment_hash": consignment_hash,
                "batch": false,
                "file_size": envelope.len().to_string(),
                "signature": signature,
                "pow_timestamp": pow_ts,
                "pow_nonce": pow_nonce,
            });
            let id = self.id();
            // `params` must precede the file part
            let form = multipart::Form::new()
                .text("jsonrpc", "2.0")
                .text("id", id.to_string())
                .text("method", "consignment.post")
                .text("params", params.to_string())
                .part(
                    "file",
                    multipart::Part::bytes(envelope.to_vec()).file_name("envelope.bin"),
                );
            let resp = self
                .http
                .post(&self.url)
                .multipart(form)
                .send()
                .map_err(|e| self.err(e.to_string()))?;
            match self.parse_response(resp, id)? {
                Ok(v) => {
                    return v
                        .as_bool()
                        .ok_or_else(|| self.err("consignment.post: bad result"));
                }
                Err(e) if e.get("code") == Some(&json!(-114)) => {
                    difficulty = e
                        .pointer("/data/pow_difficulty")
                        .and_then(Value::as_str)
                        .and_then(|d| d.parse().ok())
                        .unwrap_or(difficulty + 1);
                }
                Err(e) if e.get("code") == Some(&json!(-100)) => {
                    return Err(Error::ProxyConflict {
                        url: self.url.clone(),
                        details: e.to_string(),
                    });
                }
                Err(e) => return Err(self.err(format!("consignment.post: {e}"))),
            }
        }
        Err(self.err("consignment.post: proof of work kept failing"))
    }

    /// `Ok(None)` when the proxy has no consignment for the transfer (yet, or anymore).
    pub fn consignment_get(&self, transfer_id: &str) -> Result<Option<ConsignmentGet>, Error> {
        match self.call("consignment.get", Some(json!({"transfer_id": transfer_id})))? {
            Ok(r) => {
                let s = |f: &str| {
                    r.get(f)
                        .and_then(Value::as_str)
                        .map(String::from)
                        .ok_or_else(|| self.err(format!("consignment.get: missing {f}")))
                };
                let envelope =
                    base64_strict(&s("consignment")?, "consignment").map_err(|e| self.err(e))?;
                if envelope.len() > MAX_ENVELOPE_LEN {
                    return Err(self.err("envelope too large"));
                }
                Ok(Some(ConsignmentGet {
                    envelope,
                    sender_transport_endpoint: s("sender_transport_endpoint")?,
                    sender_pk: s("sender_pk")?,
                    consignment_hash: s("consignment_hash")?,
                    batch: r
                        .get("batch")
                        .and_then(Value::as_bool)
                        .ok_or_else(|| self.err("missing batch"))?,
                }))
            }
            Err(e)
                if matches!(
                    e.get("code").and_then(Value::as_i64),
                    Some(-400 | -402 | -403)
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(self.err(format!("consignment.get: {e}"))),
        }
    }

    /// Recipient: mark the transfer retrieved, letting the proxy reclaim it after expiry.
    pub fn transfer_retrieved(&self, keys: &PaymentKeys) -> Result<bool, Error> {
        let sig = sign_hex(&keys.invoice_key, &format!("{}retrieved", keys.transfer_id));
        let r = self.call_ok(
            "transfer.retrieved",
            Some(json!({"transfer_id": keys.transfer_id, "signature": sig})),
        )?;
        r.as_bool()
            .ok_or_else(|| self.err("transfer.retrieved: bad result"))
    }

    /// Delete the transfer (holder of the invoice key only).
    pub fn transfer_delete(&self, keys: &PaymentKeys) -> Result<bool, Error> {
        let sig = sign_hex(&keys.invoice_key, &format!("{}delete", keys.transfer_id));
        let r = self.call_ok(
            "transfer.delete",
            Some(json!({"transfer_id": keys.transfer_id, "signature": sig})),
        )?;
        r.as_bool()
            .ok_or_else(|| self.err("transfer.delete: bad result"))
    }
}

/// Choose the invoice expiration for a proxy: as late as it allows, minus a skew margin.
pub fn choose_expiry(info: &ServerInfo) -> u64 {
    info.current_time + info.max_expiry_secs.saturating_sub(EXPIRY_MARGIN_SECS)
}

/// Reserve, upload and read back the envelope on one proxy (§6.2 gate, §9).
///
/// `expires_at` must be persisted by the caller before the first call and reused on retries, as
/// an invoice reservation cannot change.
pub fn publish_one(
    client: &ProxyClient,
    keys: &PaymentKeys,
    envelope: &[u8],
    consignment_hash: &str,
    expires_at: u64,
) -> Result<Publication, Error> {
    let info = client.server_info()?;
    if envelope.len() as u64 > info.max_file_size {
        return Err(client.err("envelope above the proxy max_file_size"));
    }
    client.invoice_prepare(&keys.invoice_id, expires_at, &keys.invoice_pk_hex())?;
    let (status, difficulty) = client.invoice_check(&keys.invoice_id)?;
    // `full` is expected when retrying after our own successful upload: the identical re-post
    // below is answered before the quota check
    if status != "available" && status != "full" {
        return Err(client.err(format!("invoice status {status} after reservation")));
    }
    client.consignment_post(
        keys,
        envelope,
        consignment_hash,
        difficulty,
        info.current_time,
    )?;
    // read-back gate: compare every byte and field, never trust the post result alone
    let got = client
        .consignment_get(&keys.transfer_id)?
        .ok_or_else(|| client.err("read-back: consignment missing"))?;
    if got.envelope != envelope
        || got.sender_pk != keys.sender_pk_hex()
        || got.consignment_hash != consignment_hash
        || got.batch
    {
        return Err(Error::ProxyConflict {
            url: client.url().into(),
            details: "read-back does not match the uploaded object".into(),
        });
    }
    Ok(Publication {
        url: client.url().into(),
        expires_at,
        retained_until: expires_at + info.retention_grace_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow() {
        let n = solve_pow("ab", "1700000000", 8);
        assert!(pow_ok("ab", "1700000000", &n, 8));
        assert!(pow_ok("ab", "1700000000", "anything", 0));
    }

    #[test]
    fn transport() {
        assert_eq!(
            transport_endpoint("http://127.0.0.1:3000/json-rpc"),
            "rpc://127.0.0.1:3000/json-rpc"
        );
        assert_eq!(
            transport_endpoint("https://p.example/json-rpc"),
            "rpcs://p.example/json-rpc"
        );
    }
}
