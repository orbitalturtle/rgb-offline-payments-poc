//! Receive profile (§4.2).

use bitcoin_silent_payments::send::SpCode;
use rgb_lib::bitcoin::secp256k1::PublicKey;
use rgb_lib::bitcoin::{Network, constants::genesis_block};
use rgb_lib::wallet::silent_payments::SilentPaymentPubkeys;
use serde::{Deserialize, Serialize};

use crate::encoding::{hex_exact, is_printable_ascii};
use crate::{Error, MIN_RECIPIENT_SATS, PROTOCOL};

/// The recipient's published, reusable receive profile. Field order is the canonical order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub protocol: String,
    pub genesis: String,
    pub address: String,
    pub scan: String,
    pub spend: String,
    pub proxies: Vec<String>,
    pub recipient_sats: u64,
}

/// A profile after validation, with its keys parsed.
#[derive(Clone, Debug)]
pub struct ValidProfile {
    pub profile: Profile,
    pub network: Network,
    pub pubkeys: SilentPaymentPubkeys,
}

/// Encode a version 0 silent payment address.
fn sp_address(scan: PublicKey, spend: PublicKey, network: Network) -> String {
    // all the public test networks share an HRP, and the crate's compat layer panics on testnet4
    let network = match network {
        Network::Testnet4 => Network::Testnet,
        n => n,
    };
    SpCode::new_v0_v32(scan, spend, network).to_string()
}

fn network_from_genesis(genesis: &str) -> Option<Network> {
    [
        Network::Bitcoin,
        Network::Testnet,
        Network::Testnet4,
        Network::Signet,
        Network::Regtest,
    ]
    .into_iter()
    .find(|n| genesis_block(*n).block_hash().to_string() == genesis)
}

fn parse_pubkey(s: &str, what: &str) -> Result<PublicKey, Error> {
    let bytes = hex_exact(s, 33, what).map_err(Error::InvalidProfile)?;
    let pk =
        PublicKey::from_slice(&bytes).map_err(|e| Error::InvalidProfile(format!("{what}: {e}")))?;
    // compressed SEC1 only (from_slice also accepts 65-byte keys, excluded by the length check)
    Ok(pk)
}

/// Check a proxy endpoint URL. Public endpoints must use HTTPS; plain HTTP is accepted only for
/// loopback hosts so the PoC can run on regtest (DIVERGENCES.md, D11).
pub fn check_proxy_url(s: &str) -> Result<url::Url, Error> {
    let err = |m: &str| Error::InvalidProfile(format!("proxy {s}: {m}"));
    if !is_printable_ascii(s) {
        return Err(err("non-ASCII URL"));
    }
    let u = url::Url::parse(s).map_err(|e| err(&e.to_string()))?;
    let host = u.host_str().ok_or_else(|| err("missing host"))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(err("user information not allowed"));
    }
    if u.fragment().is_some() {
        return Err(err("fragment not allowed"));
    }
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match u.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err(err("must use https")),
    }
    Ok(u)
}

impl Profile {
    /// The profile of a wallet, given its silent payment keys.
    pub fn new(
        pubkeys: SilentPaymentPubkeys,
        network: Network,
        proxies: Vec<String>,
        recipient_sats: u64,
    ) -> Self {
        let SilentPaymentPubkeys { scan, spend } = pubkeys;
        Self {
            protocol: PROTOCOL.to_string(),
            genesis: genesis_block(network).block_hash().to_string(),
            address: sp_address(scan, spend, network),
            scan: hex::encode(scan.serialize()),
            spend: hex::encode(spend.serialize()),
            proxies,
            recipient_sats,
        }
    }

    /// Validate every field (§4.2). The caller is responsible for having obtained the profile
    /// through an authenticated channel (§3).
    pub fn validate(&self) -> Result<ValidProfile, Error> {
        let err = |m: String| Error::InvalidProfile(m);
        for s in [
            &self.protocol,
            &self.genesis,
            &self.address,
            &self.scan,
            &self.spend,
        ] {
            if !is_printable_ascii(s) {
                return Err(err("non-printable characters".into()));
            }
        }
        if self.protocol != PROTOCOL {
            return Err(err(format!("unsupported protocol {}", self.protocol)));
        }
        hex_exact(&self.genesis, 32, "genesis").map_err(err)?;
        let network = network_from_genesis(&self.genesis)
            .ok_or_else(|| err("unknown chain genesis".into()))?;
        let scan = parse_pubkey(&self.scan, "scan")?;
        let spend = parse_pubkey(&self.spend, "spend")?;
        if self.address != self.address.to_lowercase() {
            return Err(err("address must be lowercase".into()));
        }
        let code: SpCode = self
            .address
            .parse()
            .map_err(|e| err(format!("address: {e}")))?;
        if code.version() != 0
            || code.keys.scan.serialize() != scan.serialize()
            || code.keys.spend.serialize() != spend.serialize()
        {
            return Err(err("address does not encode the profile keys".into()));
        }
        // the HRP only distinguishes mainnet / test networks / regtest: the genesis picks the chain
        if sp_address(scan, spend, network) != self.address {
            return Err(err("address prefix does not match the genesis chain".into()));
        }
        if self.proxies.is_empty() || self.proxies.len() > 2 {
            return Err(err("one or two proxies required".into()));
        }
        if self.proxies.len() == 2 && self.proxies[0] == self.proxies[1] {
            return Err(err("proxies must be distinct".into()));
        }
        for p in &self.proxies {
            check_proxy_url(p)?;
        }
        if self.recipient_sats < MIN_RECIPIENT_SATS {
            return Err(err(format!("recipient_sats below {MIN_RECIPIENT_SATS}")));
        }
        Ok(ValidProfile {
            profile: self.clone(),
            network,
            pubkeys: SilentPaymentPubkeys { scan, spend },
        })
    }

    /// Canonical serialization (§12.2 rules: declared field order, no whitespace). Only printable
    /// ASCII is allowed in fields, so serde_json's escaping of `"` and `\` is the canonical one.
    pub fn canonical_json(&self) -> String {
        serde_json::to_string(self).expect("serializable")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use rgb_lib::bitcoin::secp256k1::{Secp256k1, SecretKey, rand::thread_rng};

    pub(crate) fn pubkeys() -> SilentPaymentPubkeys {
        let secp = Secp256k1::new();
        let key = || SecretKey::new(&mut thread_rng()).public_key(&secp);
        SilentPaymentPubkeys {
            scan: key(),
            spend: key(),
        }
    }

    fn profile() -> Profile {
        Profile::new(
            pubkeys(),
            Network::Regtest,
            vec!["http://127.0.0.1:33000/json-rpc".into()],
            20_000,
        )
    }

    #[test]
    fn valid_profile_roundtrip() {
        let p = profile();
        let v = p.validate().unwrap();
        assert_eq!(v.network, Network::Regtest);
        assert!(p.address.starts_with("sprt1q"));
        let parsed: Profile = serde_json::from_str(&p.canonical_json()).unwrap();
        assert_eq!(parsed, p);
    }

    #[test]
    fn all_networks() {
        for (network, hrp) in [
            (Network::Bitcoin, "sp1q"),
            (Network::Testnet, "tsp1q"),
            (Network::Testnet4, "tsp1q"),
            (Network::Signet, "tsp1q"),
            (Network::Regtest, "sprt1q"),
        ] {
            let p = Profile::new(
                pubkeys(),
                network,
                vec!["https://proxy.example.com/json-rpc".into()],
                20_000,
            );
            assert!(p.address.starts_with(hrp));
            assert_eq!(p.validate().unwrap().network, network);
        }
    }

    #[test]
    fn rejects_bad_profiles() {
        let p = profile();
        let mut q = p.clone();
        q.recipient_sats = 9_999;
        assert!(q.validate().is_err());
        let mut q = p.clone();
        q.proxies = vec!["http://proxy.example.com/json-rpc".into()];
        assert!(q.validate().is_err(), "plain http to a public host");
        let mut q = p.clone();
        q.proxies = vec![p.proxies[0].clone(), p.proxies[0].clone()];
        assert!(q.validate().is_err(), "duplicate proxies");
        let mut q = p.clone();
        q.spend = p.scan.clone();
        assert!(q.validate().is_err(), "address/key mismatch");
        let mut q = p.clone();
        q.genesis = genesis_block(Network::Bitcoin).block_hash().to_string();
        assert!(q.validate().is_err(), "regtest address on mainnet genesis");
        let mut json: serde_json::Value = serde_json::from_str(&p.canonical_json()).unwrap();
        json["extra"] = 1.into();
        assert!(
            serde_json::from_value::<Profile>(json).is_err(),
            "unknown field"
        );
    }
}
