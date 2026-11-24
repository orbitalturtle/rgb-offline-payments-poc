//! End-to-end regtest run. Needs the stack from `regtest/regtest.sh start`:
//!
//!     cargo test --test e2e -- --ignored --nocapture

use std::collections::HashMap;
use std::path::Path;

use rgb_lib::bdk_wallet::keys::bip39::Mnemonic;
use rgb_lib::bitcoin::bip32::Xpriv;
use rgb_lib::bitcoin::{Network, NetworkKind, OutPoint};
use rgb_lib::keys::{Keys, WitnessVersion, generate_keys};
use rgb_lib::wallet::{
    BitcoindAuth, DatabaseType, IndexerConfig, Online, OnlineOptions, RgbWalletOpsOffline,
    RgbWalletOpsOnline, SinglesigKeys, Wallet, WalletData,
};
use rgb_lib::{AssetSchema, BitcoinNetwork};
use rgb_offline_proxy_poc::bitcoind::Bitcoind;
use rgb_offline_proxy_poc::payer::Payer;
use rgb_offline_proxy_poc::profile::RecipientSecrets;
use rgb_offline_proxy_poc::proxy::ProxyClient;
use rgb_offline_proxy_poc::recipient::{Recipient, State};

const BITCOIND: &str = "http://127.0.0.1:28443";
const PROXY_A: &str = "http://127.0.0.1:33000/json-rpc";
const PROXY_B: &str = "http://127.0.0.1:33001/json-rpc";
const FEE_RATE: u64 = 2;

fn btc() -> Bitcoind {
    Bitcoind::new(BITCOIND, "user", "default_password")
}

fn wallet(dir: &Path, name: &str) -> (Wallet, Online, Keys) {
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
    (w, online, keys)
}

fn master(keys: &Keys) -> Xpriv {
    let seed = Mnemonic::parse(&keys.mnemonic).unwrap().to_seed("");
    Xpriv::new_master(NetworkKind::Test, &seed).unwrap()
}

/// A funded payer holding 1000 units of a NIA asset. rgb-lib funds the witness output from
/// colored UTXOs, so they must carry at least `recipient_sats`.
fn funded_payer(dir: &Path, btc: &Bitcoind) -> (Wallet, Online, Keys, String) {
    let (mut w, online, keys) = wallet(dir, "payer");
    btc.send_to_address(&w.get_address().unwrap(), 1.0).unwrap();
    btc.mine(1).unwrap();
    w.create_utxos(online, true, Some(3), Some(100_000), FEE_RATE, false)
        .unwrap();
    btc.mine(1).unwrap();
    let asset = w
        .issue_asset_nia("POC".into(), "PoC asset".into(), 0, vec![1000])
        .unwrap();
    (w, online, keys, asset.asset_id)
}

#[test]
#[ignore = "needs the regtest stack"]
fn offline_payment_end_to_end() {
    let btc = btc();
    let tmp = tempfile::tempdir().unwrap();

    // payer: funded rgb-lib wallet holding a NIA asset
    let (mut payer_w, payer_online, payer_keys, asset_id) = funded_payer(tmp.path(), &btc);

    // recipient: publishes a reusable profile, notes its scan start height, goes offline
    let secrets = RecipientSecrets::generate();
    let profile = secrets.profile(
        Network::Regtest,
        vec![PROXY_A.into(), PROXY_B.into()],
        20_000,
    );
    let vp = profile.validate().unwrap();
    println!("profile: {}", profile.canonical_json());
    let start_height = btc.tip_height().unwrap() + 1;

    // payer pays 100 units without any recipient interaction
    let mut payer = Payer {
        wallet: &mut payer_w,
        online: payer_online,
        master: master(&payer_keys),
        network: BitcoinNetwork::Regtest,
        fee_rate: FEE_RATE,
        artifacts_dir: tmp.path().join("payer-artifacts"),
    };
    let record = payer.pay(&profile, &asset_id, 100).unwrap();
    println!(
        "payment {}:{} published on {:?}",
        record.txid, record.vout, record.publications
    );
    assert_eq!(record.publications.len(), 2);
    btc.mine(1).unwrap();
    payer_w.refresh(payer_online, None, vec![], false).unwrap();
    assert_eq!(
        payer_w.get_asset_balance(asset_id.clone()).unwrap().settled,
        900
    );

    // recipient comes back: a separate adapter runtime and an ordinary wallet
    let (adapter, adapter_online, _) = wallet(tmp.path(), "adapter");
    let (mut ordinary, ordinary_online, _) = wallet(tmp.path(), "ordinary");
    let mut recipient = Recipient {
        secrets: secrets.clone(),
        profile: vp,
        adapter,
        adapter_online,
        btc: Bitcoind::new(BITCOIND, "user", "default_password"),
        data_dir: tmp.path().join("recipient"),
        discoveries: Default::default(),
        next_height: start_height,
    };
    let found = recipient.scan().unwrap();
    let outpoint = OutPoint::new(record.txid.parse().unwrap(), record.vout);
    assert_eq!(
        found,
        vec![outpoint],
        "the payment is discovered from the chain alone"
    );
    // rescanning the same blocks is idempotent
    recipient.next_height = start_height;
    recipient.scan().unwrap();
    assert_eq!(recipient.discoveries.len(), 1);

    // lose the copy on proxy A (the recipient holds the invoice key): recovery must use proxy B
    let keys = recipient.keys(&recipient.discoveries[&outpoint]).unwrap();
    assert!(
        ProxyClient::new(PROXY_A)
            .unwrap()
            .transfer_delete(&keys)
            .unwrap()
    );
    assert!(
        ProxyClient::new(PROXY_A)
            .unwrap()
            .consignment_get(&keys.transfer_id)
            .unwrap()
            .is_none()
    );

    assert_eq!(recipient.process(&outpoint).unwrap(), State::Validated);
    let alloc = recipient.discoveries[&outpoint].allocation.clone().unwrap();
    assert_eq!(
        (alloc.asset_id.as_str(), alloc.amount),
        (asset_id.as_str(), 100)
    );

    // a sweep failing before its broadcast leaves the RGB state unspent, so it can be retried
    let mut wrong_online = ordinary_online;
    wrong_online.id = wrong_online.id.wrapping_add(1);
    assert!(
        recipient
            .sweep(&outpoint, &mut ordinary, wrong_online, 1_000)
            .is_err()
    );
    assert_eq!(recipient.discoveries[&outpoint].state, State::Validated);

    // sweep into the ordinary wallet, which broadcasts it
    let sweep_txid = recipient
        .sweep(&outpoint, &mut ordinary, ordinary_online, 1_000)
        .unwrap();
    println!("sweep {sweep_txid}");
    btc.mine(1).unwrap();
    ordinary
        .refresh(ordinary_online, None, vec![], false)
        .unwrap();
    let balance = ordinary.get_asset_balance(asset_id.clone()).unwrap();
    assert_eq!(balance.settled, 100);
    recipient.reconcile_sweep(&outpoint, balance.settled == 100);
    assert_eq!(
        recipient.discoveries[&outpoint].state,
        State::Swept(sweep_txid)
    );

    // the recipient is done with the proxy copy on B
    assert!(
        ProxyClient::new(PROXY_B)
            .unwrap()
            .transfer_retrieved(&keys)
            .unwrap()
    );
}

#[test]
#[ignore = "needs the regtest stack"]
fn missing_proof_stays_pending() {
    let btc = btc();
    let tmp = tempfile::tempdir().unwrap();
    let (mut payer_w, payer_online, payer_keys, asset_id) = funded_payer(tmp.path(), &btc);
    let secrets = RecipientSecrets::generate();
    let profile = secrets.profile(
        Network::Regtest,
        vec![PROXY_A.into(), PROXY_B.into()],
        20_000,
    );
    let start_height = btc.tip_height().unwrap() + 1;
    let record = Payer {
        wallet: &mut payer_w,
        online: payer_online,
        master: master(&payer_keys),
        network: BitcoinNetwork::Regtest,
        fee_rate: FEE_RATE,
        artifacts_dir: tmp.path().join("payer-artifacts"),
    }
    .pay(&profile, &asset_id, 50)
    .unwrap();
    btc.mine(1).unwrap();

    let (adapter, adapter_online, _) = wallet(tmp.path(), "adapter");
    let (mut ordinary, ordinary_online, _) = wallet(tmp.path(), "ordinary");
    let mut recipient = Recipient {
        secrets,
        profile: profile.validate().unwrap(),
        adapter,
        adapter_online,
        btc: Bitcoind::new(BITCOIND, "user", "default_password"),
        data_dir: tmp.path().join("recipient"),
        discoveries: Default::default(),
        next_height: start_height,
    };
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
            .sweep(&outpoint, &mut ordinary, ordinary_online, 1_000)
            .is_err()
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
