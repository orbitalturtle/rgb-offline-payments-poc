//! BIP353-style human-readable names pointing at a receive profile (DIVERGENCES.md, D13).
//!
//! `alice@example.com` resolves to the TXT record `alice.user._bitcoin-payment.example.com`, which
//! holds a BIP321 URI carrying the whole profile in the `rgbop` parameter. The profile's address
//! is deliberately not published as `sp`: an ordinary wallet could pay plain BTC to it.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bitcoin_payment_instructions::dns_resolver::DNSHrnResolver;
use bitcoin_payment_instructions::hrn_resolution::{HrnResolution, HrnResolver, HumanReadableName};
use rgb_lib::bitcoin::Network;
use rgb_lib::bitcoin::secp256k1::PublicKey;
use rgb_lib::wallet::silent_payments::SilentPaymentPubkeys;

use crate::Error;
use crate::profile::Profile;

/// BIP321 query parameter carrying the profile.
pub const URI_PARAM: &str = "rgbop";
/// Version byte of the encoded profile.
const PROFILE_VERSION: u8 = 1;
/// Chains, indexed by their byte in the encoded profile.
const CHAINS: [Network; 5] = [
    Network::Bitcoin,
    Network::Testnet,
    Network::Testnet4,
    Network::Signet,
    Network::Regtest,
];
/// Longest character-string in a TXT record.
const TXT_CHUNK: usize = 255;
const DNS_TIMEOUT: Duration = Duration::from_secs(20);

fn err(m: impl fmt::Display) -> Error {
    Error::Hrn(m.to_string())
}

/// A `user@domain` name, lowercase so that it compares as DNS does.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Hrn(HumanReadableName);

impl Hrn {
    /// Parse `user@domain`, with or without the `₿` prefix. Non-ASCII names (homographs) are
    /// refused: they must be given in punycode.
    pub fn parse(s: &str) -> Result<Self, Error> {
        HumanReadableName::from_encoded(&s.to_lowercase())
            .map(Self)
            .map_err(|()| err(format!("{s}: invalid name")))
    }

    /// Absolute DNS name of the TXT record.
    pub fn dns_name(&self) -> String {
        format!(
            "{}.user._bitcoin-payment.{}.",
            self.0.user(),
            self.0.domain()
        )
    }

    /// The zone file line the recipient publishes.
    pub fn zone_record(&self, uri: &str, ttl: u32) -> String {
        // base64url and the URI syntax need no escaping inside quotes
        let chunks: Vec<String> = uri
            .as_bytes()
            .chunks(TXT_CHUNK)
            .map(|c| format!("\"{}\"", String::from_utf8_lossy(c)))
            .collect();
        format!("{} {ttl} IN TXT {}", self.dns_name(), chunks.join(" "))
    }
}

impl fmt::Display for Hrn {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}@{}", self.0.user(), self.0.domain())
    }
}

/// Encode a profile as a BIP321 URI. The payload is `version || chain || recipient_sats (u64 BE)
/// || scan || spend || (url length (u8) || url)*`; the other fields are derived from these.
pub fn profile_to_uri(profile: &Profile) -> Result<String, Error> {
    let vp = profile.validate()?;
    let chain = CHAINS
        .iter()
        .position(|n| *n == vp.network)
        .ok_or_else(|| err("unsupported chain"))?;
    let mut out = vec![PROFILE_VERSION, chain as u8];
    out.extend(profile.recipient_sats.to_be_bytes());
    out.extend(vp.pubkeys.scan.serialize());
    out.extend(vp.pubkeys.spend.serialize());
    for url in &profile.proxies {
        let len = u8::try_from(url.len()).map_err(|_| err("proxy URL too long"))?;
        out.push(len);
        out.extend(url.as_bytes());
    }
    Ok(format!(
        "bitcoin:?{URI_PARAM}={}",
        URL_SAFE_NO_PAD.encode(out)
    ))
}

/// Extract and validate the profile in a BIP321 URI. Other payment instructions are ignored,
/// except for required (`req-`) ones.
pub fn profile_from_uri(uri: &str) -> Result<Profile, Error> {
    if !is_bitcoin_uri(uri.as_bytes()) {
        return Err(err("not a bitcoin: URI"));
    }
    let query = uri.split_once('?').map_or("", |(_, q)| q);
    let mut payload = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = key.to_ascii_lowercase();
        if key.starts_with("req-") {
            return Err(err(format!("unsupported required parameter {key}")));
        }
        if key == URI_PARAM && payload.replace(value).is_some() {
            return Err(err(format!("duplicate {URI_PARAM} parameter")));
        }
    }
    let payload = payload.ok_or_else(|| err(format!("no {URI_PARAM} parameter")))?;
    // the engine refuses padding and non-zero trailing bits
    let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(err)?;
    decode_profile(&bytes)
}

fn decode_profile(bytes: &[u8]) -> Result<Profile, Error> {
    let mut rest = bytes;
    let mut take = |n: usize| {
        let (head, tail) = rest
            .split_at_checked(n)
            .ok_or_else(|| err("truncated profile"))?;
        rest = tail;
        Ok::<_, Error>(head)
    };
    let version = take(1)?[0];
    if version != PROFILE_VERSION {
        return Err(err(format!("unsupported profile version {version}")));
    }
    let network = *CHAINS
        .get(take(1)?[0] as usize)
        .ok_or_else(|| err("unknown chain"))?;
    let recipient_sats = u64::from_be_bytes(take(8)?.try_into().unwrap());
    let scan = PublicKey::from_slice(take(33)?).map_err(err)?;
    let spend = PublicKey::from_slice(take(33)?).map_err(err)?;
    let mut proxies = vec![];
    while let Ok(len) = take(1) {
        let url = take(len[0] as usize)?;
        proxies.push(String::from_utf8(url.to_vec()).map_err(err)?);
    }
    let pubkeys = SilentPaymentPubkeys { scan, spend };
    let profile = Profile::new(pubkeys, network, proxies, recipient_sats);
    profile.validate()?;
    Ok(profile)
}

fn is_bitcoin_uri(txt: &[u8]) -> bool {
    txt.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bitcoin:"))
}

/// Pick the payment instruction among a name's TXT records: there must be exactly one.
fn select_uri(records: Vec<Vec<u8>>) -> Result<String, Error> {
    let mut uris = records.into_iter().filter(|r| is_bitcoin_uri(r));
    let uri = uris
        .next()
        .ok_or_else(|| err("no bitcoin: record for this name"))?;
    if uris.next().is_some() {
        return Err(err("several bitcoin: records for this name"));
    }
    String::from_utf8(uri).map_err(err)
}

/// Result of a name lookup.
#[derive(Clone, Debug)]
pub struct Resolution {
    pub uri: String,
    /// RFC 9102 DNSSEC proof, kept as evidence of what the name pointed to.
    pub proof: Option<Vec<u8>>,
}

pub trait Resolver {
    fn resolve(&self, hrn: &Hrn) -> Result<Resolution, Error>;
}

/// Resolves names over DNS, validating DNSSEC locally up to the root. The recursive resolver is
/// only used for transport and can't forge records, but it learns who is being looked up.
pub struct DnssecResolver {
    /// Recursive resolver, reached over TCP.
    pub dns: SocketAddr,
}

impl Resolver for DnssecResolver {
    fn resolve(&self, hrn: &Hrn) -> Result<Resolution, Error> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        // the lookup has no timeouts of its own
        let resolver = DNSHrnResolver(self.dns);
        let lookup = resolver.resolve_hrn(&hrn.0);
        let resolution = runtime
            .block_on(async { tokio::time::timeout(DNS_TIMEOUT, lookup).await })
            .map_err(|_| err("DNS lookup timed out"))?
            .map_err(|e| err(format!("{hrn}: {e}")))?;
        match resolution {
            HrnResolution::DNSSEC { proof, result } => Ok(Resolution { uri: result, proof }),
            HrnResolution::LNURLPay { .. } => Err(err("unexpected LNURL resolution")),
        }
    }
}

/// Name lookups without DNS, for tests. Provides no authentication.
#[derive(Default)]
pub struct StaticResolver(pub HashMap<Hrn, Vec<String>>);

impl Resolver for StaticResolver {
    fn resolve(&self, hrn: &Hrn) -> Result<Resolution, Error> {
        let records = self.0.get(hrn).cloned().unwrap_or_default();
        Ok(Resolution {
            uri: select_uri(records.into_iter().map(String::into_bytes).collect())?,
            proof: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::tests::pubkeys;

    fn profile(network: Network) -> Profile {
        Profile::new(
            pubkeys(),
            network,
            vec![
                "https://proxy-a.example.com/json-rpc".into(),
                "https://proxy-b.example.com/json-rpc".into(),
            ],
            20_000,
        )
    }

    #[test]
    fn names() {
        let h = Hrn::parse("₿Alice@Example.com").unwrap();
        assert_eq!(h, Hrn::parse("alice@example.com").unwrap());
        assert_eq!(h.dns_name(), "alice.user._bitcoin-payment.example.com.");
        for bad in [
            "alice",
            "@example.com",
            "alice@",
            "a@b@example.com",
            "al ice@example.com",
            "*@example.com",
            "аlice@example.com", // Cyrillic
        ] {
            assert!(Hrn::parse(bad).is_err(), "{bad}");
        }
        let long = vec!["a".repeat(60); 4].join(".");
        assert!(Hrn::parse(&format!("alice@{long}.com")).is_err());
    }

    #[test]
    fn uri_roundtrip() {
        for network in CHAINS {
            let p = profile(network);
            let uri = profile_to_uri(&p).unwrap();
            assert_eq!(profile_from_uri(&uri).unwrap(), p);
        }
    }

    #[test]
    fn uri_with_other_instructions() {
        let p = profile(Network::Signet);
        let uri = profile_to_uri(&p).unwrap();
        let value = uri.split_once('=').unwrap().1;
        let mixed = format!("BITCOIN:?lno=lno1abc&RGBOP={value}&label=x");
        assert_eq!(profile_from_uri(&mixed).unwrap(), p);
        assert!(profile_from_uri(&format!("{uri}&req-new=1")).is_err());
        assert!(profile_from_uri(&format!("{uri}&rgbop={value}")).is_err());
        assert!(profile_from_uri("bitcoin:?sp=sp1abc").is_err());
        assert!(profile_from_uri(&format!("lightning:?rgbop={value}")).is_err());
    }

    #[test]
    fn bad_payloads() {
        let uri = profile_to_uri(&profile(Network::Regtest)).unwrap();
        let good = URL_SAFE_NO_PAD
            .decode(uri.split_once('=').unwrap().1)
            .unwrap();
        for n in 0..good.len() {
            // a cut right after the first URL is a valid single-proxy profile
            let one_proxy = 76 + 1 + good[76] as usize;
            assert_eq!(decode_profile(&good[..n]).is_ok(), n == one_proxy, "{n}");
        }
        let with = |i: usize, b: u8| {
            let mut v = good.clone();
            v[i] = b;
            v
        };
        assert!(decode_profile(&with(0, 2)).is_err(), "version");
        assert!(decode_profile(&with(1, 5)).is_err(), "chain");
        assert!(decode_profile(&with(10, 4)).is_err(), "scan key");
        let mut low = good.clone();
        low[2..10].copy_from_slice(&1u64.to_be_bytes());
        assert!(decode_profile(&low).is_err(), "recipient_sats");
    }

    #[test]
    fn record_selection() {
        let hrn = Hrn::parse("alice@example.com").unwrap();
        let uri = profile_to_uri(&profile(Network::Regtest)).unwrap();
        let resolve = |records: Vec<String>| {
            StaticResolver(HashMap::from([(hrn.clone(), records)])).resolve(&hrn)
        };
        let spf = "v=spf1 -all".to_string();
        assert_eq!(resolve(vec![spf.clone(), uri.clone()]).unwrap().uri, uri);
        assert!(resolve(vec![uri.clone(), uri.clone()]).is_err());
        assert!(resolve(vec![spf]).is_err());
        assert!(resolve(vec![]).is_err());
    }

    #[test]
    fn zone_record_chunks() {
        let hrn = Hrn::parse("alice@example.com").unwrap();
        let uri = format!("bitcoin:?{URI_PARAM}={}", "A".repeat(400));
        let rec = hrn.zone_record(&uri, 300);
        let parts: Vec<&str> = rec.split('"').skip(1).step_by(2).collect();
        assert!(rec.starts_with("alice.user._bitcoin-payment.example.com. 300 IN TXT \""));
        assert!(parts.iter().all(|p| p.len() <= 255));
        assert_eq!(parts.concat(), uri);
    }

    /// Resolves the BIP author's public name over real DNS.
    #[test]
    #[ignore = "needs internet access"]
    fn live_dnssec() {
        let resolver = DnssecResolver {
            dns: "8.8.8.8:53".parse().unwrap(),
        };
        let hrn = Hrn::parse("₿matt@mattcorallo.com").unwrap();
        let res = resolver.resolve(&hrn).unwrap();
        assert!(is_bitcoin_uri(res.uri.as_bytes()));
        // it isn't an RGB profile, so it can't be paid
        let e = profile_from_uri(&res.uri).unwrap_err().to_string();
        assert!(e.contains("no rgbop parameter"), "{e}");
        assert!(res.proof.is_some());
        // unsigned zone
        let unsigned = Hrn::parse("matt@google.com").unwrap();
        assert!(resolver.resolve(&unsigned).is_err());
    }
}
