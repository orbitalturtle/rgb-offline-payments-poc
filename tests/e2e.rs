//! End-to-end regtest run. Needs the stack from `regtest/regtest.sh start`:
//!
//!     cargo test --test e2e -- --ignored --nocapture

use std::collections::HashMap;
use std::path::Path;

use rgb_lib::bitcoin::{Network, OutPoint};
use rgb_lib::keys::{WitnessVersion, generate_keys};
use rgb_lib::wallet::{
    BitcoindAuth, DatabaseType, IndexerConfig, Online, OnlineOptions, RgbWalletOpsOffline,
    RgbWalletOpsOnline, SinglesigKeys, Wallet, WalletData,
};
use rgb_lib::{AssetSchema, BitcoinNetwork};
use rgb_offline_proxy_poc::bitcoind::Bitcoind;
use rgb_offline_proxy_poc::payer::Payer;
use rgb_offline_proxy_poc::profile::Profile;
use rgb_offline_proxy_poc::proxy::ProxyClient;
use rgb_offline_proxy_poc::recipient::{Recipient, State};

const BITCOIND: &str = "http://127.0.0.1:28443";
const PROXY_A: &str = "http://127.0.0.1:33000/json-rpc";
const PROXY_B: &str = "http://127.0.0.1:33001/json-rpc";
const FEE_RATE: u64 = 2;

fn btc() -> Bitcoind {
    Bitcoind::new(BITCOIND, "user", "default_password")
}

fn wallet(dir: &Path, name: &str) -> (Wallet, Online) {
    let data_dir = dir.join(name);
    std::fs::create_dir_all(&data_dir).unwrap();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let data = WalletData {
        data_dir: data_dir.to_string_lossy().to_string(),
        bitcoin_network: BitcoinNetwork::Regtest,
        database_type: DatabaseType::Sqlite,
        max_allocations_per_utxo: 5,
        supported_schemas: vec![AssetSchema::Nia],
        allow_reckless_schemas: false,
    };
    let mut w = Wallet::new(data, SinglesigKeys::from_keys(&keys, None)).unwrap();
    let online = w
        .go_online(OnlineOptions {
            indexer_config: IndexerConfig::Bitcoind {
                url: BITCOIND.into(),
                auth: BitcoindAuth::UserPass {
                    username: "user".into(),
                    password: "default_password".into(),
                },
            },
            skip_consistency_check: false,
            vanilla_sync_lookback: 20,
            failed_witness_receive_grace_secs: 604_800,
            proxy_auth_keys: HashMap::new(),
            evm_chains: HashMap::new(),
        })
        .unwrap();
    (w, online)
}

fn fund(w: &mut Wallet, online: Online, btc: &Bitcoind) {
    btc.send_to_address(&w.get_address().unwrap(), 1.0).unwrap();
    btc.mine(1).unwrap();
    w.create_utxos(online, true, Some(3), Some(100_000), FEE_RATE, false)
        .unwrap();
    btc.mine(1).unwrap();
}

fn profile(w: &Wallet) -> Profile {
    Profile::new(
        w.get_silent_payment_pubkeys().unwrap(),
        Network::Regtest,
        vec![PROXY_A.into(), PROXY_B.into()],
        20_000,
    )
}

fn payer<'a>(wallet: &'a mut Wallet, online: Online, dir: &Path) -> Payer<'a> {
    Payer {
        wallet,
        online,
        network: BitcoinNetwork::Regtest,
        fee_rate: FEE_RATE,
        artifacts_dir: dir.join("payer-artifacts"),
    }
}

fn recipient(
    wallet: Wallet,
    online: Online,
    profile: &Profile,
    dir: &Path,
    next_height: u32,
) -> Recipient {
    Recipient {
        wallet,
        online,
        profile: profile.validate().unwrap(),
        previous_profiles: vec![],
        btc: btc(),
        data_dir: dir.join("recipient"),
        discoveries: Default::default(),
        next_height,
    }
}

fn rcv_with_other_keys(dir: &Path) -> Profile {
    profile(&wallet(dir, "other-keys").0)
}

fn spendable(w: &Wallet, asset_id: &str) -> u64 {
    w.get_asset_balance(asset_id.to_string()).unwrap().spendable
}

/// A funded payer holding 1000 units of a NIA asset. rgb-lib funds the witness output from
/// colored UTXOs, so they must carry at least `recipient_sats`.
fn funded_payer(dir: &Path, btc: &Bitcoind) -> (Wallet, Online, String) {
    let (mut w, online) = wallet(dir, "payer");
    fund(&mut w, online, btc);
    let asset = w
        .issue_asset_nia("POC".into(), "PoC asset".into(), 0, vec![1000])
        .unwrap();
    (w, online, asset.asset_id)
}

#[test]
#[ignore = "needs the regtest stack"]
fn offline_payment_end_to_end() {
    let btc = btc();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();

    // payer: funded rgb-lib wallet holding a NIA asset
    let (mut payer_w, payer_online, asset_id) = funded_payer(dir, &btc);

    // recipient: publishes a reusable profile, notes its scan start height, goes offline
    let (rcv_w, rcv_online) = wallet(dir, "recipient");
    let rcv_profile = profile(&rcv_w);
    println!("profile: {}", rcv_profile.canonical_json());
    let start_height = btc.tip_height().unwrap() + 1;

    // payer pays 100 units without any recipient interaction
    let record = payer(&mut payer_w, payer_online, dir)
        .pay(&rcv_profile, &asset_id, 100)
        .unwrap();
    println!(
        "payment {}:{} published on {:?}",
        record.txid, record.vout, record.publications
    );
    assert_eq!(record.publications.len(), 2);
    btc.mine(1).unwrap();
    payer_w.refresh(payer_online, None, vec![], false).unwrap();
    assert_eq!(spendable(&payer_w, &asset_id), 900);

    // recipient comes back, and replaces the profile that was paid
    let mut rcv = recipient(rcv_w, rcv_online, &rcv_profile, dir, start_height);
    let mut new_profile = rcv_profile.clone();
    new_profile.recipient_sats = 30_000;
    new_profile.proxies.truncate(1);
    rcv.rotate(new_profile.validate().unwrap()).unwrap();
    assert!(
        rcv.rotate(rcv_with_other_keys(dir).validate().unwrap())
            .is_err()
    );
    let found = rcv.scan().unwrap();
    let outpoint = OutPoint::new(record.txid.parse().unwrap(), record.vout);
    assert_eq!(
        found,
        vec![outpoint],
        "the payment is discovered from the chain alone"
    );
    // rescanning the same blocks is idempotent
    rcv.next_height = start_height;
    rcv.scan().unwrap();
    assert_eq!(rcv.discoveries.len(), 1);

    // lose the copy on proxy A (the recipient holds the invoice key): recovery must use proxy B
    let keys = rcv.keys(&rcv.discoveries[&outpoint]).unwrap();
    let proxy_a = ProxyClient::new(PROXY_A).unwrap();
    assert!(proxy_a.transfer_delete(&keys).unwrap());
    assert!(
        proxy_a
            .consignment_get(&keys.transfer_id)
            .unwrap()
            .is_none()
    );

    assert_eq!(rcv.process(&outpoint).unwrap(), State::Received);
    let alloc = rcv.discoveries[&outpoint].allocation.clone().unwrap();
    assert_eq!(
        (alloc.asset_id.as_str(), alloc.amount),
        (asset_id.as_str(), 100)
    );
    // receiving is idempotent too, also with the discoveries lost
    rcv.next_height = start_height;
    rcv.discoveries.clear();
    rcv.scan().unwrap();
    assert_eq!(rcv.process(&outpoint).unwrap(), State::Received);
    assert_eq!(
        rcv.discoveries[&outpoint]
            .allocation
            .as_ref()
            .unwrap()
            .batch_transfer_idx,
        alloc.batch_transfer_idx
    );
    rcv.wallet.refresh(rcv_online, None, vec![], false).unwrap();
    assert_eq!(spendable(&rcv.wallet, &asset_id), 100);

    // the recipient is done with the proxy copy on B
    assert!(
        ProxyClient::new(PROXY_B)
            .unwrap()
            .transfer_retrieved(&keys)
            .unwrap()
    );

    // the recipient spends the received output directly, paying another offline recipient
    fund(&mut rcv.wallet, rcv_online, &btc);
    let (other_w, other_online) = wallet(dir, "other");
    let other_profile = profile(&other_w);
    let start_height = btc.tip_height().unwrap() + 1;
    let spend = payer(&mut rcv.wallet, rcv_online, dir)
        .pay(&other_profile, &asset_id, 30)
        .unwrap();
    assert!(
        spend
            .signed_tx
            .input
            .iter()
            .any(|i| i.previous_output == outpoint)
    );
    println!("spend {}", spend.txid);
    btc.mine(1).unwrap();
    rcv.wallet.refresh(rcv_online, None, vec![], false).unwrap();
    assert_eq!(spendable(&rcv.wallet, &asset_id), 70);

    let outpoint = OutPoint::new(spend.txid.parse().unwrap(), spend.vout);
    let mut other = recipient(
        other_w,
        other_online,
        &other_profile,
        &dir.join("other-data"),
        start_height,
    );
    assert_eq!(other.scan().unwrap(), vec![outpoint]);
    assert_eq!(other.process(&outpoint).unwrap(), State::Received);
    other
        .wallet
        .refresh(other_online, None, vec![], false)
        .unwrap();
    assert_eq!(spendable(&other.wallet, &asset_id), 30);
}

#[test]
#[ignore = "needs the regtest stack"]
fn missing_proof_stays_pending() {
    let btc = btc();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let (mut payer_w, payer_online, asset_id) = funded_payer(dir, &btc);
    let (rcv_w, rcv_online) = wallet(dir, "recipient");
    let rcv_profile = profile(&rcv_w);
    let start_height = btc.tip_height().unwrap() + 1;
    let record = payer(&mut payer_w, payer_online, dir)
        .pay(&rcv_profile, &asset_id, 50)
        .unwrap();
    btc.mine(1).unwrap();

    let mut recipient = recipient(rcv_w, rcv_online, &rcv_profile, dir, start_height);
    let outpoint = OutPoint::new(record.txid.parse().unwrap(), record.vout);
    assert_eq!(recipient.scan().unwrap(), vec![outpoint]);

    // every copy disappears: the output is still owned, but its RGB state can't be validated
    let keys = recipient.keys(&recipient.discoveries[&outpoint]).unwrap();
    for url in [PROXY_A, PROXY_B] {
        assert!(
            ProxyClient::new(url)
                .unwrap()
                .transfer_delete(&keys)
                .unwrap()
        );
    }
    let state = recipient.process(&outpoint).unwrap();
    assert!(
        matches!(state, State::ProofPending(ref m) if m.contains("not found")),
        "{state:?}"
    );
    assert!(
        recipient
            .wallet
            .list_assets(vec![])
            .unwrap()
            .nia
            .unwrap_or_default()
            .is_empty()
    );
    // the identical object can't be posted again under a deleted transfer ID
    let err = rgb_offline_proxy_poc::proxy::publish_one(
        &ProxyClient::new(PROXY_A).unwrap(),
        &keys,
        &record.envelope,
        &hex::encode(rgb_offline_proxy_poc::encoding::sha256(
            &record.package.to_bytes().unwrap(),
        )),
        record.publications[0].expires_at,
    );
    assert!(err.is_err(), "{err:?}");
}
