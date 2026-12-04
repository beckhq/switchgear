//! Client-key scopes and account tags: persistence, replication, tombstones, and loading
//! state written before either existed.

use super::*;
use switchgear_core::ProviderKind;

fn cluster_crypto() -> VaultCrypto {
    VaultCrypto::from_psk(&SecretString::new("cluster-test-psk-0123456789")).unwrap()
}

fn open(dir: &Path, node: &str) -> FileStore {
    FileStore::open_or_init(dir, node).unwrap()
}

fn account(id: &str, tags: &[&str]) -> AccountConfig {
    AccountConfig {
        id: AccountId::new(id),
        provider: ProviderKind::Anthropic,
        label: id.to_string(),
        email: None,
        capacity_weight: 1.0,
        priority: 100,
        allow_overage: false,
        enabled: true,
        has_session_limit: None,
        tags: tags.iter().map(|t| t.to_string()).collect(),
        base_url: None,
    }
}

fn work_scope() -> ClientKeyScope {
    ClientKeyScope {
        allowed_accounts: vec![AccountId::new("acct-b"), AccountId::new(" acct-a ")],
        allowed_tags: vec!["Work".into(), "ci".into(), "work".into()],
        ..ClientKeyScope::default()
    }
}

fn normalized_work_scope() -> ClientKeyScope {
    ClientKeyScope {
        allowed_accounts: vec![AccountId::new("acct-a"), AccountId::new("acct-b")],
        allowed_tags: vec!["ci".into(), "work".into()],
        ..ClientKeyScope::default()
    }
}

/// Decrypts `state.enc` into JSON, lets `edit` change it, and writes it back encrypted.
fn rewrite_state(dir: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let local = VaultCrypto::from_psk(&load_or_create_master_key(dir).unwrap()).unwrap();
    let raw = fs::read(dir.join(STATE_FILE)).unwrap();
    let env = parse_envelope(&raw, STATE_FILE).unwrap();
    let plain = local.decrypt(&env, STATE_AAD).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    edit(&mut value);
    let plain = serde_json::to_vec(&value).unwrap();
    let env = local.encrypt(&plain, STATE_AAD).unwrap();
    fs::write(dir.join(STATE_FILE), env.to_json()).unwrap();
}

#[test]
fn scoped_key_persists_normalized_and_reloads() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    let v0 = store.cluster_version();
    let key = store
        .mint_client_key_with_scope("work-laptop", work_scope())
        .unwrap();
    let open_key = store.mint_client_key("laptop").unwrap();
    assert!(store.cluster_version() > v0);

    let (name, scope) = store.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(name, "work-laptop");
    assert_eq!(scope, normalized_work_scope());
    let (name, scope) = store
        .verify_client_key_scoped(open_key.expose_secret())
        .unwrap();
    assert_eq!(name, "laptop");
    assert!(scope.is_unrestricted());
    assert_eq!(
        store.verify_client_key(key.expose_secret()).as_deref(),
        Some("work-laptop")
    );
    assert!(store.verify_client_key_scoped("sgk_wrong").is_none());

    drop(store);
    let store = open(&dir, "node-a");
    assert_eq!(
        store.client_key_scope("work-laptop"),
        Some(normalized_work_scope())
    );
    assert_eq!(
        store.client_key_scope("laptop"),
        Some(ClientKeyScope::default())
    );
    assert_eq!(store.client_key_scope("never"), None);
    assert_eq!(
        store.client_key_summaries(),
        vec![
            ("laptop".to_string(), ClientKeyScope::default()),
            ("work-laptop".to_string(), normalized_work_scope()),
        ]
    );
    let listed = format!("{:?}", store.client_key_summaries());
    assert!(!listed.contains(key.expose_secret()));
    assert!(!listed.contains(open_key.expose_secret()));
}

#[test]
fn blank_scope_entries_are_rejected_not_dropped() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    for scope in [
        ClientKeyScope {
            allowed_accounts: Vec::new(),
            allowed_tags: vec!["  ".into()],
            ..ClientKeyScope::default()
        },
        ClientKeyScope {
            allowed_accounts: vec![AccountId::new("")],
            allowed_tags: Vec::new(),
            ..ClientKeyScope::default()
        },
    ] {
        let err = store
            .mint_client_key_with_scope("work-laptop", scope)
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)), "{err}");
    }
    assert!(store.client_key_names().is_empty());
}

#[test]
fn revoking_a_scoped_key_leaves_a_plain_tombstone() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let key = store
        .mint_client_key_with_scope("work-laptop", work_scope())
        .unwrap();
    assert!(store.revoke_client_key("work-laptop").unwrap());
    assert!(
        store
            .verify_client_key_scoped(key.expose_secret())
            .is_none()
    );
    assert_eq!(store.client_key_scope("work-laptop"), None);
    assert!(store.client_key_summaries().is_empty());
    let entry = &store.client_key_registry()["work-laptop"];
    assert!(entry.key.is_none());
    assert!(entry.scope.is_unrestricted());
}

#[test]
fn scopes_and_tags_replicate_and_survive_failover() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();

    a.upsert_account(account("acct-a", &["Work", " work "]))
        .unwrap();
    a.upsert_account(account("acct-b", &[])).unwrap();
    let key = a
        .mint_client_key_with_scope("work-laptop", work_scope())
        .unwrap();
    let tagged = a
        .set_account_tags(&AccountId::new("acct-b"), vec!["personal".into()])
        .unwrap();
    assert_eq!(tagged.config.tags, vec!["personal".to_string()]);
    assert_eq!(tagged.version, a.cluster_version());

    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    let wire = serde_json::to_string(&snap).unwrap();
    assert!(!wire.contains("allowed_tags"), "scopes travel encrypted");
    assert!(!wire.contains("personal"), "tags travel encrypted");
    let outcome = b.apply_replication_snapshot(&crypto, &snap).unwrap();
    assert_eq!(outcome.client_keys_updated, vec!["work-laptop"]);

    let (name, scope) = b.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(name, "work-laptop");
    assert_eq!(scope, normalized_work_scope());
    let tags_of = |s: &FileStore, id: &str| s.get_account(&AccountId::new(id)).unwrap().config.tags;
    assert_eq!(tags_of(&b, "acct-a"), vec!["work".to_string()]);
    assert_eq!(tags_of(&b, "acct-b"), vec!["personal".to_string()]);

    // hub-b takes over as Primary, re-scopes the key and clears a tag; hub-a reconciles.
    b.bump_generation().unwrap();
    let narrowed = ClientKeyScope {
        allowed_accounts: vec![AccountId::new("acct-a")],
        allowed_tags: Vec::new(),
        ..ClientKeyScope::default()
    };
    let key2 = b
        .mint_client_key_with_scope("work-laptop", narrowed.clone())
        .unwrap();
    b.set_account_tags(&AccountId::new("acct-a"), Vec::new())
        .unwrap();
    let back = b.export_replication_snapshot(&crypto, "hub-b").unwrap();
    a.apply_replication_snapshot(&crypto, &back).unwrap();
    assert!(a.verify_client_key(key.expose_secret()).is_none());
    assert_eq!(
        a.verify_client_key_scoped(key2.expose_secret()).unwrap().1,
        narrowed
    );
    assert!(tags_of(&a, "acct-a").is_empty());

    // Replaying the old snapshot cannot restore the old scope or tags.
    a.apply_replication_snapshot(&crypto, &snap).unwrap();
    assert_eq!(a.client_key_scope("work-laptop"), Some(narrowed));
    assert!(tags_of(&a, "acct-a").is_empty());

    // Revocation replicates as a tombstone.
    b.revoke_client_key("work-laptop").unwrap();
    let revoked = b.export_replication_snapshot(&crypto, "hub-b").unwrap();
    a.apply_replication_snapshot(&crypto, &revoked).unwrap();
    assert!(a.verify_client_key(key2.expose_secret()).is_none());
    assert_eq!(a.client_key_scope("work-laptop"), None);
}

#[test]
fn set_account_tags_persists_and_errors_for_unknown_accounts() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a", &[])).unwrap();
    let before = store.cluster_version();
    let rec = store
        .set_account_tags(
            &AccountId::new("acct-a"),
            vec![" CI ".into(), "work".into(), "ci".into(), "".into()],
        )
        .unwrap();
    assert_eq!(rec.config.tags, vec!["ci".to_string(), "work".to_string()]);
    assert!(store.cluster_version() > before);
    assert!(matches!(
        store.set_account_tags(&AccountId::new("missing"), vec!["work".into()]),
        Err(StoreError::AccountNotFound(_))
    ));
    drop(store);
    let store = open(&dir, "node-a");
    assert_eq!(
        store
            .get_account(&AccountId::new("acct-a"))
            .unwrap()
            .config
            .tags,
        vec!["ci".to_string(), "work".to_string()]
    );
}

#[test]
fn state_written_before_scopes_and_tags_loads_unrestricted_and_untagged() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a", &[])).unwrap();
    let key = store.mint_client_key("laptop").unwrap();
    drop(store);

    // Strip every `scope` and `tags` field, as a pre-scope build would have written it.
    rewrite_state(&dir, |state| {
        for entry in state["client_keys"].as_object_mut().unwrap().values_mut() {
            entry.as_object_mut().unwrap().remove("scope");
        }
        for record in state["accounts"].as_array_mut().unwrap() {
            record["config"].as_object_mut().unwrap().remove("tags");
        }
        let text = state.to_string();
        assert!(!text.contains("scope") && !text.contains("tags"), "{text}");
    });

    let store = open(&dir, "node-a");
    let (name, scope) = store.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(name, "laptop");
    assert!(scope.is_unrestricted());
    assert!(
        store
            .get_account(&AccountId::new("acct-a"))
            .unwrap()
            .config
            .tags
            .is_empty()
    );
}

#[test]
fn snapshot_from_a_pre_scope_hub_applies_cleanly() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();
    a.upsert_account(account("acct-a", &[])).unwrap();
    let key = a.mint_client_key("laptop").unwrap();
    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();

    let aad = snapshot_aad(snap.version, &snap.hub_id);
    let plain = crypto.decrypt(&snap.envelope, aad.as_bytes()).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    for entry in value["client_keys"].as_object_mut().unwrap().values_mut() {
        entry.as_object_mut().unwrap().remove("scope");
    }
    for record in value["accounts"].as_array_mut().unwrap() {
        record["config"].as_object_mut().unwrap().remove("tags");
    }
    let legacy = ReplicatedSnapshot {
        envelope: crypto
            .encrypt(&serde_json::to_vec(&value).unwrap(), aad.as_bytes())
            .unwrap(),
        ..snap
    };
    b.apply_replication_snapshot(&crypto, &legacy).unwrap();
    let (_, scope) = b.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert!(scope.is_unrestricted());
    assert!(!scope.has_limits());
}

#[test]
fn legacy_state_and_snapshot_without_key_limit_fields_deserialize_cleanly() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dir_a = ta.path().join("state");
    let a = open(&dir_a, "hub-a");
    a.bump_generation().unwrap();
    let key = a
        .mint_client_key_with_scope("work-laptop", work_scope())
        .unwrap();
    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    drop(a);

    // Strip the v0.2 limit fields from a persisted scope object in state.enc.
    rewrite_state(&dir_a, |state| {
        let entry = &mut state["client_keys"]["work-laptop"]["scope"];
        let obj = entry.as_object_mut().unwrap();
        obj.remove("background");
        obj.remove("paused");
        obj.remove("max_requests_per_hour");
        obj.remove("max_tokens_per_hour");
    });

    let a = open(&dir_a, "hub-a");
    let (_, loaded) = a.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(loaded, normalized_work_scope());
    assert!(!loaded.background);
    assert!(!loaded.paused);
    assert_eq!(loaded.max_requests_per_hour, None);
    assert_eq!(loaded.max_tokens_per_hour, None);

    // Also strip them from a replication snapshot payload and apply on Standby.
    let aad = snapshot_aad(snap.version, &snap.hub_id);
    let plain = crypto.decrypt(&snap.envelope, aad.as_bytes()).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    let obj = value["client_keys"]["work-laptop"]["scope"]
        .as_object_mut()
        .unwrap();
    obj.remove("background");
    obj.remove("paused");
    obj.remove("max_requests_per_hour");
    obj.remove("max_tokens_per_hour");
    let legacy_snap = ReplicatedSnapshot {
        envelope: crypto
            .encrypt(&serde_json::to_vec(&value).unwrap(), aad.as_bytes())
            .unwrap(),
        ..snap
    };

    let b = open(tb.path(), "hub-b");
    b.apply_replication_snapshot(&crypto, &legacy_snap).unwrap();
    let (_, replicated) = b.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(replicated, normalized_work_scope());
    assert!(!replicated.has_limits());
}

#[test]
fn update_client_key_scope_persists_and_replicates_without_rotating_secret() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let dir_a = ta.path().join("state");
    let a = open(&dir_a, "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();

    let key = a.mint_client_key("overnight-bot").unwrap();

    // Sync initial active key to Standby.
    let snap1 = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    b.apply_replication_snapshot(&crypto, &snap1).unwrap();
    let (_, before_b) = b.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert!(!before_b.paused);
    assert!(!before_b.background);

    // Update limits & pause on Primary without changing the secret.
    let v_before = a.cluster_version();
    let updated_scope = ClientKeyScope {
        allowed_accounts: vec![AccountId::new(" acct-a ")],
        allowed_tags: vec!["Night".into()],
        background: true,
        paused: true,
        max_requests_per_hour: Some(120),
        max_tokens_per_hour: Some(500_000),
    };
    let returned = a
        .update_client_key_scope("overnight-bot", updated_scope)
        .unwrap();
    assert!(a.cluster_version() > v_before);
    assert_eq!(returned.allowed_accounts, vec![AccountId::new("acct-a")]);
    assert_eq!(returned.allowed_tags, vec!["night".to_string()]);
    assert!(returned.background);
    assert!(returned.paused);
    assert_eq!(returned.max_requests_per_hour, Some(120));
    assert_eq!(returned.max_tokens_per_hour, Some(500_000));

    // Reopen Primary from disk and verify secret & updated scope survive.
    drop(a);
    let a = open(&dir_a, "hub-a");
    let (name, persisted) = a.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(name, "overnight-bot");
    assert_eq!(persisted, returned);

    // Replicate to Standby; key secret is unchanged, scope update still propagates.
    let snap2 = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    let outcome = b.apply_replication_snapshot(&crypto, &snap2).unwrap();
    assert_eq!(outcome.client_keys_updated, vec!["overnight-bot"]);
    let (name_b, scope_b) = b.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(name_b, "overnight-bot");
    assert_eq!(scope_b, returned);

    // Unpause and clear caps; verify replication again.
    let unpaused = ClientKeyScope {
        paused: false,
        background: true,
        ..ClientKeyScope::default()
    };
    let returned2 = a
        .update_client_key_scope("overnight-bot", unpaused)
        .unwrap();
    let snap3 = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    let outcome2 = b.apply_replication_snapshot(&crypto, &snap3).unwrap();
    assert_eq!(outcome2.client_keys_updated, vec!["overnight-bot"]);
    let (_, scope_b2) = b.verify_client_key_scoped(key.expose_secret()).unwrap();
    assert_eq!(scope_b2, returned2);
    assert!(!scope_b2.paused);
    assert!(scope_b2.background);

    // Unknown and revoked keys fail with NotFound; blank entries fail with InvalidInput.
    assert!(matches!(
        a.update_client_key_scope("missing", ClientKeyScope::default()),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        a.update_client_key_scope(
            "overnight-bot",
            ClientKeyScope {
                allowed_tags: vec!["  ".into()],
                ..ClientKeyScope::default()
            }
        ),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(a.revoke_client_key("overnight-bot").unwrap());
    assert!(matches!(
        a.update_client_key_scope("overnight-bot", ClientKeyScope::default()),
        Err(StoreError::NotFound(_))
    ));
}
