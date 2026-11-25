//! Persistent wallets behind the `alice` and `bob` demo programs (regtest only).
//!
//! Every party has a name and can be paid, and pay others, at any time. Every command is a separate process: whatever isn't on disk is lost between them.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rgb_lib::bitcoin::{Amount, Network, OutPoint};
use rgb_lib::keys::{Keys, WitnessVersion, generate_keys};
use rgb_lib::wallet::{
    BitcoindAuth, DatabaseType, IndexerConfig, Online, OnlineOptions, RgbWalletOpsOffline,
    RgbWalletOpsOnline, SinglesigKeys, Wallet, WalletData,
};
use rgb_lib::{AssetSchema, BitcoinNetwork};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::bitcoind::Bitcoind;
use crate::hrn::{DnssecResolver, Hrn, Resolver, StaticResolver, profile_from_uri, profile_to_uri};
use crate::payer::{Payer, PaymentRecord};
use crate::profile::{Profile, ValidProfile};
use crate::recipient::{Allocation, Discovery, Recipient, State};

const BITCOIND: &str = "http://127.0.0.1:28443";
const BITCOIND_USER: &str = "user";
const BITCOIND_PASSWORD: &str = "default_password";
pub const PROXY_A: &str = "http://127.0.0.1:33000/json-rpc";
pub const PROXY_B: &str = "http://127.0.0.1:33001/json-rpc";
const FEE_RATE: u64 = 2;
const DNS: &str = "8.8.8.8:53";

fn err(m: impl std::fmt::Display) -> Error {
    Error::App(m.to_string())
}

pub fn bitcoind() -> Bitcoind {
    Bitcoind::new(BITCOIND, BITCOIND_USER, BITCOIND_PASSWORD)
}

/// Write a file readable by its owner only, atomically: a crash leaves the old or the new content.
fn save<T: Serialize>(path: &Path, value: &T) -> Result<(), Error> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(value)?)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    // make the rename itself durable
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<T, Error> {
    let bytes = fs::read(path).map_err(|e| err(format!("{}: {e}", path.display())))?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Refuse to run two processes on the same data. Released when the file is closed.
fn lock(dir: &Path) -> Result<File, Error> {
    fs::create_dir_all(dir)?;
    let f = File::create(dir.join("lock"))?;
    f.try_lock()
        .map_err(|_| err(format!("{} is in use", dir.display())))?;
    Ok(f)
}

/// Open the wallet in `dir`, creating it if needed.
fn open_wallet(dir: &Path) -> Result<(Wallet, Online), Error> {
    let dir = dir.join("wallet");
    fs::create_dir_all(&dir)?;
    let keys_path = dir.join("keys.json");
    let keys: Keys = if keys_path.exists() {
        load(&keys_path)?
    } else {
        let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
        save(&keys_path, &keys)?;
        keys
    };
    let data = WalletData {
        data_dir: dir.to_string_lossy().to_string(),
        bitcoin_network: BitcoinNetwork::Regtest,
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 5,
        supported_schemas: vec![AssetSchema::Nia],
        allow_reckless_schemas: false,
    };
    let mut w = Wallet::new(data, SinglesigKeys::from_keys(&keys, None))?;
    let online = w.go_online(OnlineOptions {
        indexer_config: IndexerConfig::Bitcoind {
            url: BITCOIND.into(),
            auth: BitcoindAuth::UserPass {
                username: BITCOIND_USER.into(),
                password: BITCOIND_PASSWORD.into(),
            },
        },
        skip_consistency_check: false,
        vanilla_sync_lookback: 20,
        failed_witness_receive_grace_secs: 604_800,
        proxy_auth_keys: HashMap::new(),
        evm_chains: HashMap::new(),
    })?;
    Ok((w, online))
}

// --- the local stand-in for DNS ---

fn names_path(root: &Path) -> PathBuf {
    root.join("names.json")
}

/// The names published in the local file standing in for DNS.
pub fn load_names(root: &Path) -> Result<StaticResolver, Error> {
    let path = names_path(root);
    let names: BTreeMap<String, Vec<String>> = if path.exists() {
        load(&path)?
    } else {
        BTreeMap::new()
    };
    let names = names
        .into_iter()
        .map(|(n, r)| Ok((Hrn::parse(&n)?, r)))
        .collect::<Result<_, Error>>()?;
    Ok(StaticResolver(names))
}

fn publish_name(root: &Path, hrn: &Hrn, uri: &str) -> Result<(), Error> {
    let mut names = load_names(root)?.0;
    names.insert(hrn.clone(), vec![uri.to_string()]);
    let names: BTreeMap<String, Vec<String>> =
        names.into_iter().map(|(h, r)| (h.to_string(), r)).collect();
    save(&names_path(root), &names)
}

// --- a party, which receives and pays ---

/// A discovery, without the shared secret: that is derived again from the chain.
#[derive(Serialize, Deserialize)]
struct SavedDiscovery {
    outpoint: OutPoint,
    height: u32,
    state: State,
    allocation: Option<Allocation>,
}

#[derive(Serialize, Deserialize)]
struct PartyState {
    name: String,
    profile: Profile,
    previous_profiles: Vec<Profile>,
    next_height: u32,
    discoveries: Vec<SavedDiscovery>,
}

pub struct Party {
    root: PathBuf,
    dir: PathBuf,
    name: Hrn,
    pub recipient: Recipient,
    _lock: File,
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join("state.json")
}

impl Party {
    /// Create a party's wallet and profile, and publish its name. Returns the TXT record.
    pub fn init(
        root: &Path,
        who: &str,
        name: &str,
        sats: u64,
        proxies: Vec<String>,
    ) -> Result<String, Error> {
        let name = Hrn::parse(name)?;
        let dir = root.join(who);
        let lock = lock(&dir)?;
        if state_path(&dir).exists() {
            return Err(err(format!("{who} already exists")));
        }
        let (wallet, online) = open_wallet(&dir)?;
        let profile = Profile::new(
            wallet.get_silent_payment_pubkeys()?,
            Network::Regtest,
            proxies,
            sats,
        );
        let btc = bitcoind();
        let party = Self {
            root: root.to_path_buf(),
            name,
            recipient: Recipient {
                wallet,
                online,
                profile: profile.validate()?,
                previous_profiles: vec![],
                next_height: btc.tip_height()? + 1,
                btc,
                data_dir: dir.join("recipient"),
                discoveries: BTreeMap::new(),
            },
            dir,
            _lock: lock,
        };
        party.save()?;
        party.publish()
    }

    /// Load a party from disk.
    pub fn open(root: &Path, who: &str) -> Result<Self, Error> {
        let dir = root.join(who);
        if !state_path(&dir).exists() {
            return Err(err(format!("no {who} here: run `{who} init <name>` first")));
        }
        let lock = lock(&dir)?;
        let s: PartyState = load(&state_path(&dir))?;
        let (wallet, online) = open_wallet(&dir)?;
        let btc = bitcoind();
        let mut discoveries = BTreeMap::new();
        for d in s.discoveries {
            let tx = btc.transaction(&d.outpoint.txid)?;
            let payment = wallet
                .scan_silent_payment(&tx, &btc.prevouts(&tx)?)?
                .filter(|p| p.outpoint.vout == d.outpoint.vout)
                .ok_or_else(|| err(format!("{} isn't a payment", d.outpoint)))?;
            let discovery = Discovery {
                outpoint: d.outpoint,
                height: d.height,
                value: Amount::from_sat(payment.amount_sat),
                payment,
                state: d.state,
                allocation: d.allocation,
            };
            discoveries.insert(d.outpoint, discovery);
        }
        Ok(Self {
            root: root.to_path_buf(),
            name: Hrn::parse(&s.name)?,
            recipient: Recipient {
                wallet,
                online,
                profile: s.profile.validate()?,
                previous_profiles: s
                    .previous_profiles
                    .iter()
                    .map(Profile::validate)
                    .collect::<Result<Vec<ValidProfile>, _>>()?,
                btc,
                data_dir: dir.join("recipient"),
                discoveries,
                next_height: s.next_height,
            },
            dir,
            _lock: lock,
        })
    }

    fn save(&self) -> Result<(), Error> {
        let r = &self.recipient;
        let state = PartyState {
            name: self.name.to_string(),
            profile: r.profile.profile.clone(),
            previous_profiles: r
                .previous_profiles
                .iter()
                .map(|p| p.profile.clone())
                .collect(),
            next_height: r.next_height,
            discoveries: r
                .discoveries
                .values()
                .map(|d| SavedDiscovery {
                    outpoint: d.outpoint,
                    height: d.height,
                    state: d.state.clone(),
                    allocation: d.allocation.clone(),
                })
                .collect(),
        };
        save(&state_path(&self.dir), &state)
    }

    fn publish(&self) -> Result<String, Error> {
        let uri = profile_to_uri(&self.recipient.profile.profile)?;
        publish_name(&self.root, &self.name, &uri)?;
        Ok(self.name.zone_record(&uri, 300))
    }

    /// Publish a new profile under the same name and keys. Returns the TXT record.
    pub fn rotate(&mut self, sats: u64, proxies: Vec<String>) -> Result<String, Error> {
        let pubkeys = self.recipient.profile.pubkeys;
        let new = Profile::new(pubkeys, Network::Regtest, proxies, sats);
        self.recipient.rotate(new.validate()?)?;
        // saved first, so that a published profile is always honored
        self.save()?;
        self.publish()
    }

    /// Get bitcoins from the regtest miner, needed to pay.
    pub fn fund(&mut self) -> Result<(), Error> {
        let Recipient {
            wallet,
            online,
            btc,
            ..
        } = &mut self.recipient;
        btc.send_to_address(&wallet.get_address()?, 1.0)?;
        btc.mine(1)?;
        // rgb-lib funds the payment output from colored UTXOs
        wallet.create_utxos(*online, true, Some(5), Some(100_000), FEE_RATE, false)?;
        btc.mine(1)
    }

    /// Issue an asset. Returns its ID.
    pub fn issue(&mut self, amount: u64) -> Result<String, Error> {
        Ok(self
            .recipient
            .wallet
            .issue_asset_nia("POC".into(), "PoC asset".into(), 0, vec![amount])?
            .asset_id)
    }

    fn refresh(&mut self) -> Result<(), Error> {
        let online = self.recipient.online;
        self.recipient.wallet.refresh(online, None, vec![], false)?;
        Ok(())
    }

    /// Scan the chain and receive the payments found. Returns the discoveries whose proof was
    /// refused, which don't stop the others.
    pub fn sync(&mut self) -> Result<Vec<(OutPoint, Error)>, Error> {
        let scanned = self.recipient.scan();
        // progress made before a scan error is kept
        self.save()?;
        scanned?;
        let mut refused = vec![];
        let outpoints: Vec<OutPoint> = self.recipient.discoveries.keys().copied().collect();
        for outpoint in outpoints {
            if let Err(e) = self.recipient.process(&outpoint) {
                refused.push((outpoint, e));
            }
            self.save()?;
        }
        self.refresh()?;
        Ok(refused)
    }

    /// Pay a name with the only asset held, from any of its allocations: received ones are spent
    /// as the others are.
    pub fn pay(
        &mut self,
        name: &str,
        amount: u64,
        resolver: &dyn Resolver,
    ) -> Result<PaymentRecord, Error> {
        self.refresh()?;
        let balances = self.balances()?;
        let [(asset_id, ..)] = balances.as_slice() else {
            return Err(err("expected to hold exactly one asset"));
        };
        Payer {
            wallet: &mut self.recipient.wallet,
            online: self.recipient.online,
            network: BitcoinNetwork::Regtest,
            fee_rate: FEE_RATE,
            artifacts_dir: self.dir.join("artifacts"),
        }
        .pay_name(name, resolver, asset_id, amount)
    }

    /// Settled balances: asset ID, ticker and amount.
    pub fn balances(&self) -> Result<Vec<(String, String, u64)>, Error> {
        let assets = self.recipient.wallet.list_assets(vec![])?;
        Ok(assets
            .nia
            .unwrap_or_default()
            .into_iter()
            .map(|a| (a.asset_id, a.ticker, a.balance.settled))
            .collect())
    }
}

/// Where the demo programs keep their data.
pub fn data_root() -> PathBuf {
    std::env::var_os("DEMO_DATA").map_or_else(|| PathBuf::from("demo-data"), PathBuf::from)
}

// --- command line ---

fn usage(who: &str) -> Error {
    err(format!(
        "usage: {who} init <name> [<sats> <proxy>...] | rotate <sats> <proxy>... | fund | \
         issue <amount> | sync | resolve [--dns] <name> | pay [--dns] <name> <amount> | balance"
    ))
}

fn print_balances(party: &Party) -> Result<(), Error> {
    let balances = party.balances()?;
    if balances.is_empty() {
        println!("balance: nothing yet");
    }
    for (asset_id, ticker, amount) in balances {
        println!("balance: {amount} {ticker} ({asset_id})");
    }
    Ok(())
}

/// Run one command of the program of the given party.
pub fn run(who: &str) -> Result<(), Error> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let root = data_root();
    // never falls back from one to the other: only DNS is authenticated
    let dns = args.iter().position(|a| a == "--dns");
    if let Some(i) = dns {
        args.remove(i);
    }
    let resolver = || -> Result<Box<dyn Resolver>, Error> {
        Ok(match dns {
            Some(_) => Box::new(DnssecResolver {
                dns: DNS.parse().map_err(err)?,
            }),
            None => Box::new(load_names(&root)?),
        })
    };
    let open = || Party::open(&root, who);
    let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let number = |s: &str| s.parse::<u64>().map_err(|e| err(format!("{s}: {e}")));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["init", name] => {
            let proxies = owned(&[PROXY_A, PROXY_B]);
            println!("{}", Party::init(&root, who, name, 20_000, proxies)?);
        }
        ["init", name, sats, proxies @ ..] => {
            let proxies = owned(proxies);
            println!("{}", Party::init(&root, who, name, number(sats)?, proxies)?);
        }
        ["rotate", sats, proxies @ ..] => {
            println!("{}", open()?.rotate(number(sats)?, owned(proxies))?);
        }
        ["fund"] => open()?.fund()?,
        ["issue", amount] => {
            println!("issued {amount} POC ({})", open()?.issue(number(amount)?)?);
        }
        ["sync"] => {
            let mut party = open()?;
            for (outpoint, e) in party.sync()? {
                println!("{outpoint}: {e}");
            }
            for d in party.recipient.discoveries.values() {
                match (&d.state, &d.allocation) {
                    (State::ProofPending(why), _) => {
                        println!("{}: payment, waiting for a proof ({why})", d.outpoint);
                    }
                    (State::Received, a) => {
                        let amount = a.as_ref().map_or(0, |a| a.amount);
                        println!("{}: received {amount} units", d.outpoint);
                    }
                }
            }
            print_balances(&party)?;
        }
        ["resolve", name] => {
            let res = resolver()?.resolve(&Hrn::parse(name)?)?;
            println!("{}", res.uri);
            println!("{}", profile_from_uri(&res.uri)?.canonical_json());
        }
        ["pay", name, amount] => {
            let rec = open()?.pay(name, number(amount)?, resolver()?.as_ref())?;
            println!("paid {amount} POC to {name} in {}:{}", rec.txid, rec.vout);
        }
        ["balance"] => {
            let mut party = open()?;
            party.refresh()?;
            print_balances(&party)?;
        }
        _ => return Err(usage(who)),
    }
    Ok(())
}
