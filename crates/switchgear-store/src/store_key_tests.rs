//! Replicated client-key registry (versions, tombstones, legacy migration) and atomic
//! request health accounting.

use super::*;
use crate::fsutil::faults;
use std::sync::Arc;
use switchgear_core::ProviderKind;

fn cluster_crypto() -> VaultCrypto {
    VaultCrypto::from_psk(&SecretString::new("cluster-test-psk-0123456789")).unwrap()
}

fn open(dir: &Path, node: &str) -> FileStore {
    FileStore::open_or_init(dir, node).unwrap()
}

fn account(id: &str) -> AccountConfig {
    AccountConfig {
        id: AccountId::new(id),
        provider: ProviderKind::Anthropic,
        label: format!("label-{id}"),
        email: None,
        capacity_weight: 1.0,
        priority: 100,
        allow_overage: false,
        enabled: true,
        has_session_limit: None,
    }
}

fn accepts(store: &FileStore, key: &SecretString) -> bool {
    store.verify_client_key(key.expose_secret()).is_some()
}

// ----- client-key registry ----------------------------------------------------------

#[test]
fn mint_and_revoke_bump_the_version_and_persist_in_state_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    let v0 = store.cluster_version();
    let key = store.mint_client_key("laptop").unwrap();
    let v1 = store.cluster_version();
    assert!(v1 > v0, "mint must take a new version");
    assert_eq!(store.client_key_registry()["laptop"].version, v1);

    assert!(store.revoke_client_key("laptop").unwrap());
    let v2 = store.cluster_version();
    assert!(v2 > v1, "revoke must take a new version");
    let entry = &store.client_key_registry()["laptop"];
    assert_eq!(entry.version, v2);
    assert!(entry.key.is_none(), "revocation leaves a tombstone");
    assert!(!accepts(&store, &key));
    assert!(store.client_key_names().is_empty());
    assert!(store.key_ring().client_keys.is_empty());
    // Revoking again (or a name never minted) changes nothing.
    assert!(!store.revoke_client_key("laptop").unwrap());
    assert!(!store.revoke_client_key("never").unwrap());
    assert_eq!(store.cluster_version(), v2);

    let other = store.mint_client_key("desktop").unwrap();
    drop(store);
    let store = open(&dir, "node-a");
    assert!(accepts(&store, &other));
    assert!(!accepts(&store, &key));
    assert!(store.client_key_registry()["laptop"].key.is_none());
    // keys.enc holds only local secrets now; client keys live in state.enc.
    let local = VaultCrypto::from_psk(&load_or_create_master_key(&dir).unwrap()).unwrap();
    let raw = fs::read(dir.join(KEYS_FILE)).unwrap();
    let env = parse_envelope(&raw, KEYS_FILE).unwrap();
    let plain = local.decrypt(&env, KEYS_AAD).unwrap();
    let text = String::from_utf8(plain).unwrap();
    assert!(!text.contains("client_keys"), "{}", text.len());
    assert!(!text.contains(other.expose_secret()));
}

#[test]
fn failed_commit_of_mint_or_revoke_is_an_error_and_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    let key = store.mint_client_key("laptop").unwrap();
    let before = store.cluster_version();

    faults::allow_renames(Some(0));
    let revoked = store.revoke_client_key("laptop");
    let minted = store.mint_client_key("desktop");
    faults::allow_renames(None);
    assert!(matches!(revoked, Err(StoreError::Io(_))), "never Ok(true)");
    assert!(matches!(minted, Err(StoreError::Io(_))));
    assert!(
        accepts(&store, &key),
        "a failed revoke keeps the key active"
    );
    assert_eq!(store.client_key_names(), vec!["laptop".to_string()]);
    assert_eq!(store.cluster_version(), before);
    drop(store);

    let store = open(&dir, "node-a");
    assert!(accepts(&store, &key));
    assert_eq!(store.cluster_version(), before);
}

#[test]
fn legacy_client_keys_in_keys_file_migrate_into_versioned_registry() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    let v_before = store.cluster_version();
    drop(store);

    // Rewrite keys.enc the way the previous release did, with client keys inside it.
    let local = VaultCrypto::from_psk(&load_or_create_master_key(&dir).unwrap()).unwrap();
    let raw = fs::read(dir.join(KEYS_FILE)).unwrap();
    let env = parse_envelope(&raw, KEYS_FILE).unwrap();
    let mut stored: StoredKeyRing =
        serde_json::from_slice(&local.decrypt(&env, KEYS_AAD).unwrap()).unwrap();
    stored
        .client_keys
        .insert("laptop".into(), "sgk_legacy_laptop_value".into());
    stored
        .client_keys
        .insert("ci".into(), "sgk_legacy_ci_value".into());
    let plain = to_zeroizing_json(&stored).unwrap();
    let env = local.encrypt(&plain, KEYS_AAD).unwrap();
    atomic_write(&dir.join(KEYS_FILE), env.to_json().as_bytes()).unwrap();
    let mgmt = stored.to_local_keys().management_key;
    drop(stored);

    let store = open(&dir, "node-a");
    assert_eq!(
        store.verify_client_key("sgk_legacy_laptop_value"),
        Some("laptop".into())
    );
    assert_eq!(
        store.verify_client_key("sgk_legacy_ci_value"),
        Some("ci".into())
    );
    assert!(store.verify_management_key(mgmt.expose_secret()));
    let registry = store.client_key_registry();
    assert!(registry.values().all(|k| k.version > v_before));
    assert_ne!(registry["ci"].version, registry["laptop"].version);
    assert!(store.cluster_version() >= registry["laptop"].version);

    // The migrated keys replicate like any other.
    let crypto = cluster_crypto();
    let peer_dir = tempfile::tempdir().unwrap();
    let peer = open(peer_dir.path(), "node-b");
    let snap = store
        .export_replication_snapshot(&crypto, "node-a")
        .unwrap();
    let outcome = peer.apply_replication_snapshot(&crypto, &snap).unwrap();
    assert_eq!(outcome.client_keys_updated, vec!["ci", "laptop"]);
    assert!(peer.verify_client_key("sgk_legacy_ci_value").is_some());

    // A revoke after migration survives reopening: the legacy copy is gone from keys.enc.
    assert!(store.revoke_client_key("laptop").unwrap());
    drop(store);
    let store = open(&dir, "node-a");
    assert!(store.verify_client_key("sgk_legacy_laptop_value").is_none());
    assert!(store.verify_client_key("sgk_legacy_ci_value").is_some());
}

#[test]
fn replicated_registry_merges_by_version_and_tombstones_win() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();

    let laptop_v1 = a.mint_client_key("laptop").unwrap();
    let ci = a.mint_client_key("ci").unwrap();
    let stale = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    let outcome = b.apply_replication_snapshot(&crypto, &stale).unwrap();
    assert_eq!(outcome.client_keys_updated, vec!["ci", "laptop"]);
    assert!(outcome.changed_anything());
    assert!(accepts(&b, &laptop_v1) && accepts(&b, &ci));

    // hub-b takes over (new generation), rotates laptop and revokes ci.
    b.bump_generation().unwrap();
    let laptop_v2 = b.mint_client_key("laptop").unwrap();
    assert!(b.revoke_client_key("ci").unwrap());

    // The stale snapshot from hub-a cannot restore either key on hub-b, and hub-b
    // reports that hub-a is behind so reconcile pushes the newer registry back.
    let outcome = b.apply_replication_snapshot(&crypto, &stale).unwrap();
    assert!(outcome.client_keys_updated.is_empty());
    assert!(outcome.sender_is_behind);
    assert!(!accepts(&b, &laptop_v1), "rotated-away key must stay dead");
    assert!(!accepts(&b, &ci), "revoked key must stay dead");
    assert!(accepts(&b, &laptop_v2));

    // hub-a adopts hub-b's newer registry.
    let fresh = b.export_replication_snapshot(&crypto, "hub-b").unwrap();
    let outcome = a.apply_replication_snapshot(&crypto, &fresh).unwrap();
    assert_eq!(outcome.client_keys_updated, vec!["ci", "laptop"]);
    assert!(!accepts(&a, &laptop_v1));
    assert!(!accepts(&a, &ci));
    assert!(accepts(&a, &laptop_v2));
    assert!(a.client_key_registry()["ci"].key.is_none());

    // Equal registries: nothing to adopt and nobody is behind on keys.
    let again = b.export_replication_snapshot(&crypto, "hub-b").unwrap();
    let outcome = a.apply_replication_snapshot(&crypto, &again).unwrap();
    assert!(outcome.client_keys_updated.is_empty());
}

#[test]
fn receiver_holding_a_key_the_sender_lacks_reports_sender_behind() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();
    b.bump_generation().unwrap();
    b.mint_client_key("only-on-b").unwrap();
    // Push a's version past b's so the global marks don't decide it.
    for _ in 0..3 {
        a.upsert_account(account("acct-a")).unwrap();
    }
    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    assert!(snap.version > b.cluster_version());
    let outcome = b.apply_replication_snapshot(&crypto, &snap).unwrap();
    assert!(outcome.sender_is_behind);
}

#[test]
fn snapshot_with_client_key_newer_than_itself_is_rejected() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();
    a.mint_client_key("laptop").unwrap();
    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    let mut payload = open_snapshot(&crypto, &snap).unwrap();
    let future = CredentialVersion::new(snap.version.generation + 5, 1);
    payload.client_keys.insert(
        "forged".into(),
        StoredClientKey {
            version: future,
            key: Some("sgk_forged".into()),
        },
    );
    let plain = to_zeroizing_json(&payload).unwrap();
    let forged = ReplicatedSnapshot {
        envelope: crypto
            .encrypt(&plain, snapshot_aad(snap.version, "hub-a").as_bytes())
            .unwrap(),
        ..snap
    };
    let err = b.apply_replication_snapshot(&crypto, &forged).unwrap_err();
    assert!(err.to_string().contains("newer than the snapshot"), "{err}");
    assert!(b.verify_client_key("sgk_forged").is_none());
    assert!(b.client_key_names().is_empty());
}

#[test]
fn client_keys_travel_only_inside_the_encrypted_envelope() {
    let crypto = cluster_crypto();
    let tmp = tempfile::tempdir().unwrap();
    let a = open(tmp.path(), "hub-a");
    let key = a.mint_client_key("secret-name-laptop").unwrap();
    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    let wire = serde_json::to_string(&snap).unwrap();
    assert!(!wire.contains(key.expose_secret()));
    assert!(!wire.contains("secret-name-laptop"));
    let state_file = fs::read_to_string(tmp.path().join(STATE_FILE)).unwrap();
    assert!(!state_file.contains(key.expose_secret()));
    assert!(!format!("{:?}", a.client_key_registry()).contains(key.expose_secret()));
}

// ----- atomic request health --------------------------------------------------------

#[test]
fn late_success_keeps_a_cooldown_recorded_after_it_started() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let id = AccountId::new("acct-a");
    store.upsert_account(account("acct-a")).unwrap();

    let t0 = Utc::now();
    let started_slow = t0;
    let t_429 = t0 + chrono::Duration::seconds(2);
    let until = t0 + chrono::Duration::minutes(30);
    store
        .record_request_failure(
            &id,
            Some(until),
            Some("rate limited by upstream (429)".into()),
            "rate limited by upstream (429)".into(),
            t_429,
        )
        .unwrap();
    // The slow request that started before the 429 finishes successfully afterwards.
    store
        .record_request_success(&id, started_slow, t0 + chrono::Duration::seconds(5))
        .unwrap();
    let h = store.get_account(&id).unwrap().health;
    assert_eq!(h.total_success, 1);
    assert_eq!(h.total_failed, 1);
    assert_eq!(h.consecutive_failures, 0);
    assert_eq!(
        h.cooldown_until,
        Some(until),
        "newer 429 cooldown must survive"
    );
    assert!(h.cooldown_reason.unwrap().contains("429"));

    // A request that started after the 429 was recorded may clear it.
    store
        .record_request_success(&id, t_429 + chrono::Duration::seconds(1), Utc::now())
        .unwrap();
    let h = store.get_account(&id).unwrap().health;
    assert_eq!(h.total_success, 2);
    assert_eq!(h.cooldown_until, None);
    assert_eq!(h.cooldown_reason, None);
}

#[test]
fn failure_never_shortens_a_longer_cooldown() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let id = AccountId::new("acct-a");
    store.upsert_account(account("acct-a")).unwrap();
    let now = Utc::now();
    let long = now + chrono::Duration::hours(2);
    store
        .record_request_failure(&id, Some(long), None, "first".into(), now)
        .unwrap();
    store
        .record_request_failure(
            &id,
            Some(now + chrono::Duration::minutes(1)),
            None,
            "second".into(),
            now,
        )
        .unwrap();
    store
        .record_request_failure(&id, None, None, "third".into(), now)
        .unwrap();
    let h = store.get_account(&id).unwrap().health;
    assert_eq!(h.cooldown_until, Some(long));
    assert_eq!(h.cooldown_reason.as_deref(), Some("first"));
    assert_eq!(h.last_error.as_deref(), Some("third"));
    assert_eq!(h.consecutive_failures, 3);
    assert_eq!(h.total_failed, 3);
}

#[test]
fn concurrent_outcomes_never_lose_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(open(tmp.path(), "node-a"));
    let id = AccountId::new("acct-a");
    store.upsert_account(account("acct-a")).unwrap();
    let rev_before = store.observation_rev();
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            let id = id.clone();
            std::thread::spawn(move || {
                for _ in 0..10 {
                    let now = Utc::now();
                    if i % 2 == 0 {
                        store.record_request_success(&id, now, now).unwrap();
                    } else {
                        store
                            .record_request_failure(&id, None, None, "x".into(), now)
                            .unwrap();
                    }
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let h = store.get_account(&id).unwrap().health;
    assert_eq!(h.total_success, 40);
    assert_eq!(h.total_failed, 40);
    assert_eq!(store.observation_rev(), rev_before + 80);
}

#[test]
fn request_outcomes_for_unknown_accounts_error() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let id = AccountId::new("ghost");
    let now = Utc::now();
    assert!(matches!(
        store.record_request_success(&id, now, now),
        Err(StoreError::AccountNotFound(_))
    ));
    assert!(matches!(
        store.record_request_failure(&id, None, None, "x".into(), now),
        Err(StoreError::AccountNotFound(_))
    ));
}
