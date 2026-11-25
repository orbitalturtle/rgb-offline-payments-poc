//! Parties reloaded from disk between every step. Needs the stack from
//! `regtest/regtest.sh start`:
//!
//!     cargo test --test restart -- --ignored --nocapture

use std::fs;

use rgb_offline_proxy_poc::app::{PROXY_A, PROXY_B, Party, bitcoind, load_names};
use rgb_offline_proxy_poc::recipient::State;

const ALICE: &str = "₿alice@example.com";
const BOB: &str = "bob@example.com";

#[test]
#[ignore = "needs the regtest stack"]
fn state_survives_restarts_and_crashes() {
    let btc = bitcoind();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let alice = || Party::open(root, "alice").unwrap();
    let bob = || Party::open(root, "bob").unwrap();
    let balance = |p: &Party| p.balances().unwrap()[0].2;

    let proxy_a = || vec![PROXY_A.to_string()];
    let record = Party::init(root, "alice", ALICE, 20_000, proxy_a()).unwrap();
    assert!(record.contains("bitcoin:?rgbop="));
    assert!(
        Party::init(root, "alice", ALICE, 20_000, proxy_a()).is_err(),
        "an existing party is never replaced"
    );
    Party::init(root, "bob", BOB, 20_000, proxy_a()).unwrap();
    bob().fund().unwrap();
    bob().issue(1000).unwrap();

    // pays the current record, then an outdated one
    let old_names = load_names(root).unwrap();
    bob().pay(ALICE, 100, &old_names).unwrap();
    btc.mine(1).unwrap();
    alice().rotate(30_000, vec![PROXY_B.into()]).unwrap();
    bob().pay(ALICE, 50, &old_names).unwrap();
    btc.mine(1).unwrap();
    // ... and the new one
    let new_names = load_names(root).unwrap();
    bob().pay(ALICE, 7, &new_names).unwrap();
    btc.mine(1).unwrap();
    assert!(bob().sync().unwrap().is_empty());
    assert_eq!(balance(&bob()), 843);

    // crash after receiving, before saving: nothing is received twice
    let state_path = root.join("alice/state.json");
    let before_sync = fs::read(&state_path).unwrap();
    for _ in 0..2 {
        fs::write(&state_path, &before_sync).unwrap();
        let mut alice = alice();
        assert!(Party::open(root, "alice").is_err(), "one process at a time");
        assert!(alice.sync().unwrap().is_empty());
        let states: Vec<State> = alice
            .recipient
            .discoveries
            .values()
            .map(|d| d.state.clone())
            .collect();
        assert_eq!(states, vec![State::Received; 3]);
        assert_eq!(balance(&alice), 157);
    }

    // what was received is spent after a restart, and the change is kept
    alice().fund().unwrap();
    let received: Vec<_> = alice().recipient.discoveries.keys().copied().collect();
    let record = alice().pay(BOB, 120, &new_names).unwrap();
    assert!(
        record
            .signed_tx
            .input
            .iter()
            .any(|i| received.contains(&i.previous_output))
    );
    btc.mine(1).unwrap();
    assert!(alice().sync().unwrap().is_empty());
    assert_eq!(balance(&alice()), 37);
    assert!(bob().sync().unwrap().is_empty());
    assert_eq!(balance(&bob()), 963);
}
