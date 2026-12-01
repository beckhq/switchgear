use super::*;
use switchgear_core::ProviderKind;

const REFRESH_V1: &str = "rt-test-refresh-token-gen1-AAAA";
const REFRESH_V2: &str = "rt-test-refresh-token-gen2-BBBB";
const ACCESS_V1: &str = "at-test-access-token-gen1-CCCC";
const ACCESS_V2: &str = "at-test-access-token-gen2-DDDD";

fn cluster_crypto() -> VaultCrypto {
    VaultCrypto::from_psk(&SecretString::new("cluster-test-psk-0123456789")).unwrap()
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

fn oauth(access: &str, refresh: &str) -> AccountCredentials {
    AccountCredentials::OAuth(OAuthTokens {
        access_token: SecretString::new(access),
        refresh_token: Some(SecretString::new(refresh)),
        expires_at: None,
        scopes: vec!["user:inference".into()],
        token_type: "Bearer".into(),
        last_refresh: None,
    })
}

fn refresh_of(store: &FileStore, id: &str) -> String {
    match store.get_credentials(&AccountId::new(id)).unwrap() {
        AccountCredentials::OAuth(t) => t.refresh_token.unwrap().expose_secret().to_string(),
        AccountCredentials::ApiKey(_) => panic!("expected oauth"),
    }
}

fn open(dir: &Path, node: &str) -> FileStore {
    FileStore::open_or_init(dir, node).unwrap()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_creates_private_layout_and_round_trips() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    let v = store
        .update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    let client = store.mint_client_key("laptop").unwrap();
    let mgmt = store.key_ring().management_key;
    store
        .set_cluster_psk(Some(VaultCrypto::generate_psk()))
        .unwrap();

    #[cfg(unix)]
    {
        assert_eq!(mode(&dir), 0o700);
        for f in [
            MASTER_KEY_FILE,
            ACCOUNTS_FILE,
            VAULT_FILE,
            KEYS_FILE,
            CLUSTER_FILE,
        ] {
            assert_eq!(mode(&dir.join(f)), 0o600, "{f}");
        }
    }
    // No temp files left behind by atomic writes.
    let mut names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            ACCOUNTS_FILE,
            CLUSTER_FILE,
            KEYS_FILE,
            MASTER_KEY_FILE,
            VAULT_FILE
        ]
    );
    drop(store);

    let reopened = open(&dir, "node-a");
    assert_eq!(reopened.cluster_version(), v);
    assert_eq!(refresh_of(&reopened, "acct-a"), REFRESH_V1);
    assert_eq!(
        reopened.verify_client_key(client.expose_secret()),
        Some("laptop".into())
    );
    assert!(reopened.verify_management_key(mgmt.expose_secret()));
    assert!(reopened.key_ring().cluster_psk.is_some());
    let rec = reopened.get_account(&AccountId::new("acct-a")).unwrap();
    assert_eq!(rec.auth_type, "oauth");
    assert_eq!(rec.version, v);
    assert!(rec.last_refresh.is_some());
}

#[cfg(unix)]
#[test]
fn reopen_tightens_loose_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    drop(open(&dir, "node-a"));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(dir.join(MASTER_KEY_FILE), fs::Permissions::from_mode(0o644)).unwrap();
    drop(open(&dir, "node-a"));
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(MASTER_KEY_FILE)), 0o600);
}

#[test]
fn versions_and_generations_are_monotonic() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    assert_eq!(store.cluster_version(), CredentialVersion::new(0, 0));
    assert_eq!(
        store.bump_generation().unwrap(),
        CredentialVersion::new(1, 1)
    );
    let rec = store.upsert_account(account("acct-a")).unwrap();
    assert_eq!(rec.version, CredentialVersion::new(1, 2));
    let id = AccountId::new("acct-a");
    assert_eq!(
        store
            .update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1))
            .unwrap(),
        CredentialVersion::new(1, 3)
    );
    // Passive observations don't consume a sequence number.
    store.update_quota(&id, QuotaSnapshot::default()).unwrap();
    store.record_health(&id, AccountHealth::default()).unwrap();
    assert_eq!(store.cluster_version(), CredentialVersion::new(1, 3));
    let rec = store.set_account_enabled(&id, false).unwrap();
    assert!(!rec.config.enabled);
    assert_eq!(rec.version, CredentialVersion::new(1, 4));
    assert_eq!(
        store.bump_generation().unwrap(),
        CredentialVersion::new(2, 1)
    );
}

#[test]
fn unknown_account_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let id = AccountId::new("missing");
    assert!(matches!(
        store.update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1)),
        Err(StoreError::AccountNotFound(_))
    ));
    assert!(store.set_account_enabled(&id, true).is_err());
    // A failed mutation changes nothing.
    assert_eq!(store.cluster_version(), CredentialVersion::default());
}

#[test]
fn client_keys_mint_verify_revoke() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let a = store.mint_client_key("a").unwrap();
    let b = store.mint_client_key("b").unwrap();
    assert!(a.expose_secret().starts_with("sgk_"));
    assert_eq!(store.verify_client_key(a.expose_secret()), Some("a".into()));
    assert_eq!(store.verify_client_key(b.expose_secret()), Some("b".into()));
    assert_eq!(store.verify_client_key("sgk_wrong"), None);
    assert!(!store.verify_management_key(a.expose_secret()));
    assert!(store.revoke_client_key("a").unwrap());
    assert!(!store.revoke_client_key("a").unwrap());
    assert_eq!(store.verify_client_key(a.expose_secret()), None);
}

#[test]
fn tampered_vault_file_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    store
        .update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    drop(store);

    let raw = fs::read_to_string(dir.join(VAULT_FILE)).unwrap();
    let mut env = EncryptedEnvelope::from_json(&raw).unwrap();
    let mut ct =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &env.ct).unwrap();
    ct[5] ^= 0xff;
    env.ct = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct);
    fs::write(dir.join(VAULT_FILE), env.to_json()).unwrap();

    let err = FileStore::open_or_init(&dir, "node-a").unwrap_err();
    assert!(matches!(err, StoreError::Crypto), "{err}");
}

#[test]
fn swapped_secret_files_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    store
        .update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    drop(store);
    // keys.enc's ciphertext is bound to its own file name.
    fs::copy(dir.join(KEYS_FILE), dir.join(VAULT_FILE)).unwrap();
    assert!(matches!(
        FileStore::open_or_init(&dir, "node-a"),
        Err(StoreError::Crypto)
    ));
}

#[test]
fn secrets_never_leak_to_disk_debug_or_snapshots() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    store
        .update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    let client = store.mint_client_key("laptop").unwrap();
    let psk = VaultCrypto::generate_psk();
    store.set_cluster_psk(Some(psk.clone())).unwrap();
    let keys = store.key_ring();

    let secrets = [
        ACCESS_V1.to_string(),
        REFRESH_V1.to_string(),
        client.expose_secret().to_string(),
        keys.management_key.expose_secret().to_string(),
        psk.expose_secret().to_string(),
    ];

    let crypto = cluster_crypto();
    let snapshot = store
        .export_replication_snapshot(&crypto, "node-a")
        .unwrap();
    let mut haystacks = vec![
        format!("{store:?}"),
        format!("{keys:?}"),
        format!("{crypto:?}"),
        format!("{:?}", store.get_credentials(&AccountId::new("acct-a"))),
        format!("{snapshot:?}"),
        serde_json::to_string(&snapshot).unwrap(),
        serde_json::to_string(&store.list_accounts()).unwrap(),
    ];
    for f in [ACCOUNTS_FILE, VAULT_FILE, KEYS_FILE, CLUSTER_FILE] {
        haystacks.push(String::from_utf8_lossy(&fs::read(dir.join(f)).unwrap()).into_owned());
    }
    // Errors from tampered data stay generic too.
    let mut bad = snapshot.clone();
    bad.hub_id = "node-b".into();
    haystacks.push(
        store
            .apply_replication_snapshot(&crypto, &bad)
            .unwrap_err()
            .to_string(),
    );

    for hay in &haystacks {
        for secret in &secrets {
            assert!(!hay.contains(secret.as_str()), "secret leaked into: {hay}");
        }
    }
}

#[test]
fn snapshot_replicates_and_round_trips_through_json() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();
    a.upsert_account(account("acct-a")).unwrap();
    let v = a
        .update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();

    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    let wire: ReplicatedSnapshot =
        serde_json::from_str(&serde_json::to_string(&snap).unwrap()).unwrap();
    let out = b.apply_replication_snapshot(&crypto, &wire).unwrap();
    assert_eq!(out.adopted, vec![AccountId::new("acct-a")]);
    assert_eq!(out.records_updated, vec![AccountId::new("acct-a")]);
    assert!(out.rejected_stale.is_empty());
    assert_eq!(out.local_version_after, v);
    assert_eq!(b.cluster_version(), v);
    assert_eq!(b.credentials_version(&AccountId::new("acct-a")), Some(v));
    assert_eq!(refresh_of(&b, "acct-a"), REFRESH_V1);

    // Re-applying is a no-op.
    let again = b.apply_replication_snapshot(&crypto, &wire).unwrap();
    assert!(!again.changed_anything());
    assert!(again.rejected_stale.is_empty());

    // Survives a restart of the receiver.
    drop(b);
    let b = open(tb.path(), "hub-b");
    assert_eq!(refresh_of(&b, "acct-a"), REFRESH_V1);
    assert_eq!(b.cluster_version(), v);
}

#[test]
fn snapshot_tampering_and_aad_mismatch_are_rejected() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();
    a.upsert_account(account("acct-a")).unwrap();
    a.update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();

    // Inflating the version to win fencing breaks the AAD binding.
    let mut inflated = snap.clone();
    inflated.version = CredentialVersion::new(99, 1);
    assert!(matches!(
        b.apply_replication_snapshot(&crypto, &inflated),
        Err(StoreError::Crypto)
    ));

    let mut renamed = snap.clone();
    renamed.hub_id = "hub-evil".into();
    assert!(matches!(
        b.apply_replication_snapshot(&crypto, &renamed),
        Err(StoreError::Crypto)
    ));

    let mut flipped = snap.clone();
    let mut ct = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &flipped.credentials.ct,
    )
    .unwrap();
    ct[0] ^= 1;
    flipped.credentials.ct = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct);
    assert!(matches!(
        b.apply_replication_snapshot(&crypto, &flipped),
        Err(StoreError::Crypto)
    ));

    let wrong_psk = VaultCrypto::from_psk(&SecretString::new("a-different-cluster-psk")).unwrap();
    assert!(matches!(
        b.apply_replication_snapshot(&wrong_psk, &snap),
        Err(StoreError::Crypto)
    ));

    // Nothing was applied by any rejected attempt.
    assert!(b.list_accounts().is_empty());
    assert_eq!(b.cluster_version(), CredentialVersion::default());
}

#[test]
fn fencing_rejects_stale_snapshot_and_keeps_rotated_refresh_token() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let id = AccountId::new("acct-a");

    // hub-a is Primary at generation 1 and replicates its token to hub-b.
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();
    a.upsert_account(account("acct-a")).unwrap();
    let v1 = a
        .update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    let old_snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    b.apply_replication_snapshot(&crypto, &old_snap).unwrap();

    // hub-b takes over at generation 2 and rotates the (single-use) refresh token.
    assert_eq!(b.bump_generation().unwrap(), CredentialVersion::new(2, 1));
    let v2 = b
        .update_credentials(&id, oauth(ACCESS_V2, REFRESH_V2))
        .unwrap();
    assert!(v2 > v1);

    // A late snapshot from the old Primary must not roll the token back.
    let out = b.apply_replication_snapshot(&crypto, &old_snap).unwrap();
    assert!(out.snapshot_was_stale());
    assert!(out.adopted.is_empty());
    assert!(out.records_updated.is_empty());
    assert_eq!(out.rejected_stale, vec![id.clone()]);
    assert_eq!(out.local_version_after, v2);
    assert_eq!(refresh_of(&b, "acct-a"), REFRESH_V2);
    assert_eq!(b.credentials_version(&id), Some(v2));

    // Even after the old Primary keeps writing at generation 1 (higher seq), it loses.
    a.update_credentials(&id, oauth("at-stale", "rt-stale"))
        .unwrap();
    a.update_credentials(&id, oauth("at-stale2", "rt-stale2"))
        .unwrap();
    let busy_old = a.export_replication_snapshot(&crypto, "hub-a").unwrap();
    assert!(busy_old.version.seq > v2.seq);
    let out = b.apply_replication_snapshot(&crypto, &busy_old).unwrap();
    assert_eq!(out.rejected_stale, vec![id.clone()]);
    assert_eq!(refresh_of(&b, "acct-a"), REFRESH_V2);

    // The other direction: hub-a adopts hub-b's newer generation.
    let new_snap = b.export_replication_snapshot(&crypto, "hub-b").unwrap();
    let out = a.apply_replication_snapshot(&crypto, &new_snap).unwrap();
    assert_eq!(out.adopted, vec![id.clone()]);
    assert_eq!(refresh_of(&a, "acct-a"), REFRESH_V2);
    assert_eq!(a.cluster_version(), v2);
    assert_eq!(a.credentials_version(&id), Some(v2));
}

#[test]
fn equal_version_takes_fresher_quota_only() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let id = AccountId::new("acct-a");
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    a.bump_generation().unwrap();
    a.upsert_account(account("acct-a")).unwrap();
    b.apply_replication_snapshot(
        &crypto,
        &a.export_replication_snapshot(&crypto, "hub-a").unwrap(),
    )
    .unwrap();

    let quota = QuotaSnapshot {
        observed_at: Some(Utc::now()),
        ..QuotaSnapshot::default()
    };
    a.update_quota(&id, quota.clone()).unwrap();
    let out = b
        .apply_replication_snapshot(
            &crypto,
            &a.export_replication_snapshot(&crypto, "hub-a").unwrap(),
        )
        .unwrap();
    assert!(out.records_updated.is_empty());
    assert_eq!(b.get_account(&id).unwrap().quota, quota);
}

#[test]
fn cluster_mark_never_trails_vault_on_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.bump_generation().unwrap();
    store.upsert_account(account("acct-a")).unwrap();
    let v = store
        .update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    drop(store);
    // Simulate a crash that lost the cluster.json write.
    let stale = ClusterState {
        node_id: "node-a".into(),
        version: CredentialVersion::new(1, 1),
    };
    fs::write(dir.join(CLUSTER_FILE), serde_json::to_vec(&stale).unwrap()).unwrap();
    let store = open(&dir, "node-a");
    assert_eq!(store.cluster_version(), v);
}

#[test]
fn node_id_follows_configuration() {
    let tmp = tempfile::tempdir().unwrap();
    drop(open(tmp.path(), "node-a"));
    let store = open(tmp.path(), "node-renamed");
    assert_eq!(store.node_id(), "node-renamed");
    assert!(FileStore::open_or_init(tmp.path(), " ").is_err());
}
