//! Plaintext package (§7).

use std::str::FromStr;

use rgb_lib::bitcoin::consensus::{deserialize, serialize};
use rgb_lib::bitcoin::{ScriptBuf, Transaction};
use rgb_lib::{ContractId, FileContent, RgbTransfer};
use serde::{Deserialize, Serialize};

use crate::encoding::{
    base64_encode, base64_strict, hex_exact, hex_lower, is_printable_ascii, parse_strict_json,
};
use crate::{Error, MAX_PACKAGE_SIZE, PROTOCOL, RGB_FORMAT};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub protocol: String,
    pub genesis: String,
    pub txid: String,
    pub vout: u32,
    pub script: String,
    pub contract: String,
    pub amount: u64,
    pub blinding: u64,
    pub format: String,
    pub consignment: String,
    pub raw_tx: String,
}

/// A package whose encodings are valid, with its binary fields decoded.
pub struct DecodedPackage {
    pub package: Package,
    pub contract_id: ContractId,
    pub script: ScriptBuf,
    pub consignment_bytes: Vec<u8>,
    pub consignment: RgbTransfer,
    pub raw_tx: Transaction,
}

/// Parse a canonical contract identifier (`rgb:` + Baid64, 52 chars, no checksum), refusing any
/// other spelling an RGB parser would accept.
pub fn parse_contract_id(s: &str) -> Result<ContractId, Error> {
    let bad = || Error::InvalidPackage(format!("non-canonical contract id {s}"));
    let cid = ContractId::from_str(s).map_err(|_| bad())?;
    if canonical_contract_id(&cid) != s || s.len() != 52 {
        return Err(bad());
    }
    Ok(cid)
}

pub fn canonical_contract_id(cid: &ContractId) -> String {
    cid.to_string()
}

/// Serialize a transfer as the binary `FileContent` container (prefix + magic + strict body).
pub fn consignment_to_bytes(c: &RgbTransfer) -> Vec<u8> {
    let mut out = vec![];
    c.save(&mut out).expect("writing to a vec");
    out
}

/// Parse a binary transfer container, refusing trailing or non-canonical bytes.
pub fn consignment_from_bytes(bytes: &[u8]) -> Result<RgbTransfer, Error> {
    let c =
        RgbTransfer::load(bytes).map_err(|e| Error::InvalidPackage(format!("consignment: {e}")))?;
    if consignment_to_bytes(&c) != bytes {
        return Err(Error::InvalidPackage(
            "consignment has trailing or non-canonical bytes".into(),
        ));
    }
    Ok(c)
}

impl Package {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        genesis: &str,
        tx: &Transaction,
        vout: u32,
        script: &ScriptBuf,
        contract_id: &ContractId,
        amount: u64,
        blinding: u64,
        consignment: &RgbTransfer,
    ) -> Self {
        Self {
            protocol: PROTOCOL.into(),
            genesis: genesis.into(),
            txid: tx.compute_txid().to_string(),
            vout,
            script: hex::encode(script.as_bytes()),
            contract: canonical_contract_id(contract_id),
            amount,
            blinding,
            format: RGB_FORMAT.into(),
            consignment: base64_encode(&consignment_to_bytes(consignment)),
            raw_tx: hex::encode(serialize(tx)),
        }
    }

    /// Frozen plaintext bytes, checked against the §7 size limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_PACKAGE_SIZE {
            return Err(Error::InvalidPackage(format!(
                "package is {} bytes, max {MAX_PACKAGE_SIZE}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    /// Parse and check every encoding (§7). Semantic checks against the chain and the discovery
    /// happen in the recipient (§10.2).
    pub fn decode(bytes: &[u8]) -> Result<DecodedPackage, Error> {
        if bytes.len() > MAX_PACKAGE_SIZE {
            return Err(Error::InvalidPackage("too large".into()));
        }
        let p: Package = parse_strict_json(bytes, "package")?;
        let bad = |m: String| Error::InvalidPackage(m);
        for s in [
            &p.protocol,
            &p.genesis,
            &p.txid,
            &p.script,
            &p.contract,
            &p.format,
            &p.consignment,
            &p.raw_tx,
        ] {
            if !is_printable_ascii(s) {
                return Err(bad("non-printable characters".into()));
            }
        }
        if p.protocol != PROTOCOL {
            return Err(bad(format!("protocol {}", p.protocol)));
        }
        if p.format != RGB_FORMAT {
            return Err(bad(format!("format {}", p.format)));
        }
        hex_exact(&p.genesis, 32, "genesis").map_err(bad)?;
        hex_exact(&p.txid, 32, "txid").map_err(bad)?;
        let script = ScriptBuf::from_bytes(hex_exact(&p.script, 34, "script").map_err(bad)?);
        if !script.is_p2tr() {
            return Err(bad("script is not P2TR".into()));
        }
        let contract_id = parse_contract_id(&p.contract)?;
        if p.amount == 0 {
            return Err(bad("amount must be positive".into()));
        }
        let consignment_bytes = base64_strict(&p.consignment, "consignment").map_err(bad)?;
        let consignment = consignment_from_bytes(&consignment_bytes)?;
        let raw_tx: Transaction = deserialize(&hex_lower(&p.raw_tx, "raw_tx").map_err(bad)?)
            .map_err(|e| bad(format!("raw_tx: {e}")))?;
        if raw_tx.compute_txid().to_string() != p.txid {
            return Err(bad("raw_tx does not match txid".into()));
        }
        Ok(DecodedPackage {
            package: p,
            contract_id,
            script,
            consignment_bytes,
            consignment,
            raw_tx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::parse_strict_json;

    #[test]
    fn strict_json() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct T {
            a: u64,
        }
        assert!(parse_strict_json::<T>(br#"{"a":1}"#, "t").is_ok());
        for bad in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"a":1,"b":2}"#,
            br#"{}"#,
            br#"{"a":1.0}"#,
            br#"{"a":1e2}"#,
            br#"{"a":-1}"#,
            br#"{"a":01}"#,
            b"\xef\xbb\xbf{\"a\":1}",
            br#"{"a":18446744073709551616}"#,
        ] {
            assert!(
                parse_strict_json::<T>(bad, "t").is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn contract_id_canonical() {
        let cid = ContractId::copy_from_slice([42u8; 32]).unwrap();
        let s = canonical_contract_id(&cid);
        assert_eq!(s.len(), 52, "{s}");
        assert!(s.starts_with("rgb:"));
        assert_eq!(parse_contract_id(&s).unwrap(), cid);
        assert!(parse_contract_id(&s.replace('-', "")).is_err());
    }
}
