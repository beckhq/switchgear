use super::*;
use crate::fsutil::faults;
use switchgear_core::{ProviderKind, WindowState, WindowStatus};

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
        tags: Vec::new(),
        base_url: None,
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
        chatgpt_account_id: None,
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
        for f in [MASTER_KEY_FILE, STATE_FILE, KEYS_FILE, LOCK_FILE] {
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
        vec![LOCK_FILE, KEYS_FILE, MASTER_KEY_FILE, STATE_FILE]
    );
    drop(store);

    let reopened = open(&dir, "node-a");
    // Minting the client key took the next version after the credentials.
    assert_eq!(reopened.cluster_version(), v.next_seq());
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
fn tampered_state_file_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    store
        .update_credentials(&AccountId::new("acct-a"), oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    drop(store);

    let raw = fs::read_to_string(dir.join(STATE_FILE)).unwrap();
    let mut env = EncryptedEnvelope::from_json(&raw).unwrap();
    let mut ct =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &env.ct).unwrap();
    ct[5] ^= 0xff;
    env.ct = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct);
    fs::write(dir.join(STATE_FILE), env.to_json()).unwrap();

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
    fs::copy(dir.join(KEYS_FILE), dir.join(STATE_FILE)).unwrap();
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
    for f in [STATE_FILE, KEYS_FILE] {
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
        &flipped.envelope.ct,
    )
    .unwrap();
    ct[0] ^= 1;
    flipped.envelope.ct = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct);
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
fn node_id_follows_configuration() {
    let tmp = tempfile::tempdir().unwrap();
    drop(open(tmp.path(), "node-a"));
    let store = open(tmp.path(), "node-renamed");
    assert_eq!(store.node_id(), "node-renamed");
    assert!(FileStore::open_or_init(tmp.path(), " ").is_err());
}

// ----- finding 1: one atomic commit per mutation ------------------------------

#[test]
fn credential_change_commits_accounts_vault_and_mark_in_one_rename() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let id = AccountId::new("acct-a");
    let store = open(&dir, "node-a");
    store.bump_generation().unwrap();
    store.upsert_account(account("acct-a")).unwrap();
    let before = store.cluster_version();

    // The old layout needed three renames (vault.enc, accounts.json, cluster.json);
    // a crash after the first left credentials ahead of their record and the mark.
    faults::allow_renames(Some(1));
    let v = store.update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1));
    faults::allow_renames(None);
    let v = v.unwrap();
    assert!(v > before);
    drop(store);

    let store = open(&dir, "node-a");
    assert_eq!(store.credentials_version(&id), Some(v));
    assert_eq!(store.get_account(&id).unwrap().version, v);
    assert_eq!(store.cluster_version(), v);
}

#[test]
fn failed_commit_changes_neither_memory_nor_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let id = AccountId::new("acct-a");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    let v1 = store
        .update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();

    faults::allow_renames(Some(0));
    let err = store.update_credentials(&id, oauth(ACCESS_V2, REFRESH_V2));
    faults::allow_renames(None);
    assert!(matches!(err, Err(StoreError::Io(_))));
    assert_eq!(store.cluster_version(), v1);
    assert_eq!(store.credentials_version(&id), Some(v1));
    assert_eq!(refresh_of(&store, "acct-a"), REFRESH_V1);
    drop(store);

    let store = open(&dir, "node-a");
    assert_eq!(store.cluster_version(), v1);
    assert_eq!(refresh_of(&store, "acct-a"), REFRESH_V1);
    let leftovers: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn rename_with_failed_dir_fsync_counts_as_committed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let id = AccountId::new("acct-a");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    store
        .update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();

    // The rename already happened, so the next open sees the new token: memory must too,
    // or this process would keep serving (and fencing with) the superseded one.
    faults::fail_dir_sync(true);
    let v2 = store.update_credentials(&id, oauth(ACCESS_V2, REFRESH_V2));
    faults::fail_dir_sync(false);
    let v2 = v2.unwrap();
    assert_eq!(refresh_of(&store, "acct-a"), REFRESH_V2);
    assert_eq!(store.cluster_version(), v2);
    drop(store);

    let store = open(&dir, "node-a");
    assert_eq!(refresh_of(&store, "acct-a"), REFRESH_V2);
    assert_eq!(store.cluster_version(), v2);
}

// ----- finding 2: exclusive directory lock -------------------------------------

#[test]
fn second_open_of_same_directory_is_refused_until_first_drops() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let first = open(&dir, "node-a");
    first.upsert_account(account("acct-a")).unwrap();

    let err = FileStore::open_or_init(&dir, "node-a").unwrap_err();
    assert!(
        matches!(err, StoreError::Locked(ref p) if p == &dir),
        "{err}"
    );
    assert!(err.to_string().contains("in use"));
    // The refused open wrote nothing: the first handle's state is intact.
    assert_eq!(first.list_accounts().len(), 1);

    drop(first);
    let second = open(&dir, "node-a");
    assert_eq!(second.list_accounts().len(), 1);
    #[cfg(unix)]
    assert_eq!(mode(&dir.join(LOCK_FILE)), 0o600);
}

#[test]
fn lock_is_taken_before_master_key_is_created() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    ensure_private_dir(&dir).unwrap();
    // Another process holds the directory before anything exists.
    let other = try_lock_file(&dir.join(LOCK_FILE)).unwrap().unwrap();
    assert!(matches!(
        FileStore::open_or_init(&dir, "node-a"),
        Err(StoreError::Locked(_))
    ));
    assert!(!dir.join(MASTER_KEY_FILE).exists());
    assert!(!dir.join(STATE_FILE).exists());
    drop(other);
    drop(open(&dir, "node-a"));
    assert!(dir.join(MASTER_KEY_FILE).exists());
}

// ----- finding 3: the whole snapshot is authenticated ---------------------------

/// Encrypts `payload` the way an exporter holding the cluster key would.
fn seal(
    crypto: &VaultCrypto,
    payload: &SnapshotPayload,
    header: (&str, CredentialVersion, u64),
) -> ReplicatedSnapshot {
    let (hub_id, version, observation_rev) = header;
    let plain = to_zeroizing_json(payload).unwrap();
    ReplicatedSnapshot {
        hub_id: hub_id.into(),
        version,
        observation_rev,
        exported_at: Utc::now(),
        envelope: crypto
            .encrypt(&plain, snapshot_aad(version, hub_id).as_bytes())
            .unwrap(),
    }
}

fn open_payload(crypto: &VaultCrypto, snap: &ReplicatedSnapshot) -> SnapshotPayload {
    open_snapshot(crypto, snap).unwrap()
}

#[test]
fn snapshot_metadata_cannot_be_altered_or_smuggled() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = open(ta.path(), "hub-a");
    let b = open(tb.path(), "hub-b");
    let id = AccountId::new("acct-a");
    a.bump_generation().unwrap();
    a.upsert_account(account("acct-a")).unwrap();
    a.update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    let snap = a.export_replication_snapshot(&crypto, "hub-a").unwrap();

    // No account settings travel in plaintext any more.
    let wire = serde_json::to_value(&snap).unwrap();
    let text = wire.to_string();
    assert!(
        !text.contains("allow_overage") && !text.contains("acct-a"),
        "{text}"
    );

    // The old format's plaintext `accounts` list (here with overage switched on) is refused.
    let mut smuggled = wire.clone();
    let mut record = serde_json::to_value(a.get_account(&id).unwrap()).unwrap();
    record["config"]["allow_overage"] = serde_json::Value::Bool(true);
    smuggled["accounts"] = serde_json::Value::Array(vec![record]);
    assert!(serde_json::from_value::<ReplicatedSnapshot>(smuggled).is_err());

    // The observation counter in the header must match the authenticated copy.
    let mut bumped = snap.clone();
    bumped.observation_rev += 1;
    assert!(matches!(
        b.apply_replication_snapshot(&crypto, &bumped),
        Err(StoreError::InvalidInput(_))
    ));

    // Even a key holder can't ship a record newer than the snapshot (to win fencing later)...
    let mut payload = open_payload(&crypto, &snap);
    payload.accounts[0].version =
        CredentialVersion::new(snap.version.generation, snap.version.seq + 5);
    payload.accounts[0].config.allow_overage = true;
    let inflated = seal(
        &crypto,
        &payload,
        ("hub-a", snap.version, snap.observation_rev),
    );
    assert!(matches!(
        b.apply_replication_snapshot(&crypto, &inflated),
        Err(StoreError::InvalidInput(_))
    ));

    // ...or an envelope whose contents disagree with the header it's bound to.
    let mut payload = open_payload(&crypto, &snap);
    payload.hub_id = "hub-other".into();
    let mismatched = seal(
        &crypto,
        &payload,
        ("hub-a", snap.version, snap.observation_rev),
    );
    assert!(matches!(
        b.apply_replication_snapshot(&crypto, &mismatched),
        Err(StoreError::InvalidInput(_))
    ));
    let mut payload = open_payload(&crypto, &snap);
    payload.version = CredentialVersion::new(1, 1);
    let mismatched = seal(
        &crypto,
        &payload,
        ("hub-a", snap.version, snap.observation_rev),
    );
    assert!(b.apply_replication_snapshot(&crypto, &mismatched).is_err());

    assert!(b.list_accounts().is_empty());
    assert_eq!(b.cluster_version(), CredentialVersion::default());

    // The genuine snapshot still applies, with the sender's real settings.
    b.apply_replication_snapshot(&crypto, &snap).unwrap();
    assert!(!b.get_account(&id).unwrap().config.allow_overage);
    assert_eq!(refresh_of(&b, "acct-a"), REFRESH_V1);
}

// ----- finding 4 (store side): report what the sender is missing -----------------

#[test]
fn apply_reports_sender_behind_even_when_global_versions_tie() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let id = AccountId::new("acct-a");
    let receiver = open(ta.path(), "hub-r");
    let peer = open(tb.path(), "hub-p");
    receiver.bump_generation().unwrap();
    receiver.bump_generation().unwrap(); // (2,1)
    receiver.upsert_account(account("acct-a")).unwrap(); // (2,2)
    receiver
        .update_credentials(&id, oauth("at-3", "rt-3"))
        .unwrap();
    receiver
        .update_credentials(&id, oauth("at-4", "rt-4"))
        .unwrap();
    let v5 = receiver
        .update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();
    assert_eq!(v5, CredentialVersion::new(2, 5));
    peer.apply_replication_snapshot(
        &crypto,
        &receiver
            .export_replication_snapshot(&crypto, "hub-r")
            .unwrap(),
    )
    .unwrap();
    for n in 6..10 {
        receiver
            .update_credentials(&id, oauth(&format!("at-{n}"), &format!("rt-{n}")))
            .unwrap();
    }
    let v10 = receiver
        .update_credentials(&id, oauth(ACCESS_V2, REFRESH_V2))
        .unwrap();
    assert_eq!(v10, CredentialVersion::new(2, 10));

    // The partitioned peer promotes itself at generation 3 with acct-a still at (2,5).
    assert_eq!(
        peer.bump_generation().unwrap(),
        CredentialVersion::new(3, 1)
    );
    let out = receiver
        .apply_replication_snapshot(
            &crypto,
            &peer.export_replication_snapshot(&crypto, "hub-p").unwrap(),
        )
        .unwrap();
    assert_eq!(out.rejected_stale, vec![id.clone()]);
    assert_eq!(out.local_version_after, CredentialVersion::new(3, 1));
    assert_eq!(receiver.credentials_version(&id), Some(v10));
    assert_eq!(refresh_of(&receiver, "acct-a"), REFRESH_V2);
    // Globals now tie at (3,1), but the peer is still missing acct-a's newer token.
    assert!(out.sender_is_behind);

    // Once the peer adopts it, nothing is withheld any more.
    let back = peer
        .apply_replication_snapshot(
            &crypto,
            &receiver
                .export_replication_snapshot(&crypto, "hub-r")
                .unwrap(),
        )
        .unwrap();
    assert_eq!(back.adopted, vec![id.clone()]);
    assert_eq!(refresh_of(&peer, "acct-a"), REFRESH_V2);
    let settled = receiver
        .apply_replication_snapshot(
            &crypto,
            &peer.export_replication_snapshot(&crypto, "hub-p").unwrap(),
        )
        .unwrap();
    assert!(!settled.sender_is_behind);
}

// ----- findings 5 and 6: observations ---------------------------------------------

fn window(
    utilization: f64,
    status: WindowStatus,
    reset_at: DateTime<Utc>,
    secs: u64,
) -> WindowState {
    WindowState {
        utilization,
        reset_at: Some(reset_at),
        status,
        window_secs: secs,
    }
}

#[test]
fn observations_bump_observation_rev_but_not_the_version() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("state");
    let id = AccountId::new("acct-a");
    let store = open(&dir, "node-a");
    store.upsert_account(account("acct-a")).unwrap();
    let version = store.cluster_version();
    assert_eq!(store.observation_rev(), 0);

    let now = Utc::now();
    let quota = QuotaSnapshot {
        observed_at: Some(now),
        session_5h: Some(window(
            0.99,
            WindowStatus::AllowedWarning,
            now + chrono::Duration::hours(2),
            18_000,
        )),
        ..QuotaSnapshot::default()
    };
    store.update_quota(&id, quota.clone()).unwrap();
    assert_eq!(store.observation_rev(), 1);
    // Re-reporting the same observation changes nothing and isn't replicated again.
    store.update_quota(&id, quota).unwrap();
    assert_eq!(store.observation_rev(), 1);

    let health = AccountHealth {
        consecutive_failures: 1,
        ..AccountHealth::default()
    };
    store.record_health(&id, health.clone()).unwrap();
    assert_eq!(store.observation_rev(), 2);
    store.record_health(&id, health).unwrap();
    assert_eq!(store.observation_rev(), 2);

    assert_eq!(store.cluster_version(), version);
    assert_eq!(store.replication_mark(), (version, 2));
    let snap = store
        .export_replication_snapshot(&cluster_crypto(), "node-a")
        .unwrap();
    assert_eq!((snap.version, snap.observation_rev), (version, 2));
    drop(store);
    assert_eq!(open(&dir, "node-a").observation_rev(), 2);
}

#[test]
fn partial_quota_observation_keeps_other_caps() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let id = AccountId::new("acct-a");
    store.upsert_account(account("acct-a")).unwrap();
    let t = Utc::now();
    let weekly = window(
        0.80,
        WindowStatus::Allowed,
        t + chrono::Duration::days(3),
        604_800,
    );
    let opus = window(
        0.95,
        WindowStatus::AllowedWarning,
        t + chrono::Duration::days(3),
        604_800,
    );
    store
        .update_quota(
            &id,
            QuotaSnapshot {
                observed_at: Some(t),
                session_5h: Some(window(
                    0.10,
                    WindowStatus::Allowed,
                    t + chrono::Duration::hours(4),
                    18_000,
                )),
                weekly_7d: Some(weekly.clone()),
                model_buckets: BTreeMap::from([("opus".to_string(), opus.clone())]),
                ..QuotaSnapshot::default()
            },
        )
        .unwrap();

    // A later response that only reports the session window.
    let later = t + chrono::Duration::seconds(30);
    let session = window(
        0.20,
        WindowStatus::Allowed,
        t + chrono::Duration::hours(4),
        18_000,
    );
    store
        .update_quota(
            &id,
            QuotaSnapshot {
                observed_at: Some(later),
                session_5h: Some(session.clone()),
                ..QuotaSnapshot::default()
            },
        )
        .unwrap();
    let quota = store.get_account(&id).unwrap().quota;
    assert_eq!(quota.session_5h, Some(session));
    assert_eq!(quota.weekly_7d, Some(weekly));
    assert_eq!(quota.model_buckets.get("opus"), Some(&opus));
    assert_eq!(quota.observed_at, Some(later));
}

#[test]
fn older_concurrent_observation_cannot_regress_exhausted_reading() {
    let tmp = tempfile::tempdir().unwrap();
    let store = open(tmp.path(), "node-a");
    let id = AccountId::new("acct-a");
    store.upsert_account(account("acct-a")).unwrap();
    let t = Utc::now();
    let reset = t + chrono::Duration::hours(3);
    let exhausted = window(0.99, WindowStatus::Rejected, reset, 18_000);
    store
        .update_quota(
            &id,
            QuotaSnapshot {
                observed_at: Some(t),
                session_5h: Some(exhausted.clone()),
                ..QuotaSnapshot::default()
            },
        )
        .unwrap();
    let rev = store.observation_rev();

    // A request that started earlier finishes late with a lower, allowed reading.
    store
        .update_quota(
            &id,
            QuotaSnapshot {
                observed_at: Some(t - chrono::Duration::seconds(5)),
                session_5h: Some(window(0.40, WindowStatus::Allowed, reset, 18_000)),
                ..QuotaSnapshot::default()
            },
        )
        .unwrap();
    let quota = store.get_account(&id).unwrap().quota;
    assert_eq!(quota.session_5h, Some(exhausted));
    assert_eq!(quota.observed_at, Some(t));
    assert_eq!(store.observation_rev(), rev);
}

#[test]
fn chatgpt_account_id_persists_replicates_and_loads_legacy_state_without_it() {
    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let crypto = cluster_crypto();

    // 1. Round-trip chatgpt_account_id to disk and replicate to a peer store.
    {
        let store_a = open(tmp_a.path(), "hub-a");
        let mut cfg = account("codex-a");
        cfg.provider = ProviderKind::OpenAi;
        store_a.upsert_account(cfg).unwrap();
        let codex_creds = AccountCredentials::OAuth(OAuthTokens {
            access_token: SecretString::new(ACCESS_V1),
            refresh_token: Some(SecretString::new(REFRESH_V1)),
            expires_at: None,
            scopes: vec!["openid".into()],
            token_type: "Bearer".into(),
            last_refresh: None,
            chatgpt_account_id: Some("acct-chatgpt-workspace-42".into()),
        });
        store_a
            .update_credentials(&AccountId::new("codex-a"), codex_creds)
            .unwrap();

        let snap = store_a
            .export_replication_snapshot(&crypto, "hub-a")
            .unwrap();
        let store_b = open(tmp_b.path(), "hub-b");
        let outcome = store_b.apply_replication_snapshot(&crypto, &snap).unwrap();
        assert_eq!(outcome.adopted, vec![AccountId::new("codex-a")]);
        match store_b.get_credentials(&AccountId::new("codex-a")).unwrap() {
            AccountCredentials::OAuth(tokens) => {
                assert_eq!(
                    tokens.chatgpt_account_id.as_deref(),
                    Some("acct-chatgpt-workspace-42")
                );
            }
            AccountCredentials::ApiKey(_) => panic!("expected oauth"),
        }
    }

    // Reopen hub-a from disk and confirm chatgpt_account_id survived state.enc persistence.
    {
        let reopened = open(tmp_a.path(), "hub-a");
        match reopened
            .get_credentials(&AccountId::new("codex-a"))
            .unwrap()
        {
            AccountCredentials::OAuth(tokens) => {
                assert_eq!(
                    tokens.chatgpt_account_id.as_deref(),
                    Some("acct-chatgpt-workspace-42")
                );
            }
            AccountCredentials::ApiKey(_) => panic!("expected oauth"),
        }
    }

    // 2. Backwards compatibility: a legacy state.enc written BEFORE chatgpt_account_id
    //    existed (field absent from the encrypted JSON) deserializes seamlessly as None.
    let legacy_dir = tempfile::tempdir().unwrap();
    let master_key = VaultCrypto::generate_psk();
    fs::write(
        legacy_dir.path().join(MASTER_KEY_FILE),
        master_key.expose_secret().as_bytes(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(legacy_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            legacy_dir.path().join(MASTER_KEY_FILE),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let local = VaultCrypto::from_psk(&master_key).unwrap();
    let now = Utc::now();
    let legacy_record = AccountRecord {
        config: account("legacy-claude"),
        quota: QuotaSnapshot::default(),
        health: AccountHealth::default(),
        version: CredentialVersion::new(1, 2),
        created_at: now,
        updated_at: now,
        last_refresh: Some(now),
        auth_type: "oauth".into(),
    };
    let legacy_json = serde_json::json!({
        "format": STATE_FORMAT,
        "cluster": {
            "node_id": "legacy-node",
            "version": { "generation": 1, "seq": 2 }
        },
        "observation_rev": 0,
        "accounts": [legacy_record],
        "credentials": {
            "legacy-claude": {
                "version": { "generation": 1, "seq": 2 },
                "credentials": {
                    "type": "oauth",
                    "access_token": ACCESS_V2,
                    "refresh_token": REFRESH_V2,
                    "expires_at": null,
                    "scopes": ["user:inference"],
                    "token_type": "Bearer",
                    "last_refresh": now
                }
            }
        }
    });
    let env = local
        .encrypt(legacy_json.to_string().as_bytes(), STATE_AAD)
        .unwrap();
    fs::write(legacy_dir.path().join(STATE_FILE), env.to_json().as_bytes()).unwrap();

    let loaded = open(legacy_dir.path(), "legacy-node");
    match loaded
        .get_credentials(&AccountId::new("legacy-claude"))
        .unwrap()
    {
        AccountCredentials::OAuth(tokens) => {
            assert_eq!(tokens.access_token.expose_secret(), ACCESS_V2);
            assert_eq!(tokens.refresh_token.unwrap().expose_secret(), REFRESH_V2);
            assert_eq!(tokens.chatgpt_account_id, None);
        }
        AccountCredentials::ApiKey(_) => panic!("expected oauth"),
    }
}

#[test]
fn deleted_accounts_replicate_as_tombstones_and_cannot_be_resurrected() {
    let crypto = cluster_crypto();
    let (ta, tb) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let primary = open(ta.path(), "hub-primary");
    let standby = open(tb.path(), "hub-standby");

    let id = AccountId::new("acct-temp");
    primary.bump_generation().unwrap();
    primary.upsert_account(account("acct-temp")).unwrap();
    primary
        .update_credentials(&id, oauth(ACCESS_V1, REFRESH_V1))
        .unwrap();

    // 1. Replicate live account to standby.
    let snap1 = primary
        .export_replication_snapshot(&crypto, "hub-primary")
        .unwrap();
    standby.apply_replication_snapshot(&crypto, &snap1).unwrap();
    assert!(standby.get_account(&id).is_some());
    assert!(standby.get_credentials(&id).is_some());

    // Capture a stale snapshot from standby BEFORE deletion.
    let stale_standby_snap = standby
        .export_replication_snapshot(&crypto, "hub-standby")
        .unwrap();

    // 2. Delete account on primary and replicate to standby.
    assert!(primary.remove_account(&id).unwrap());
    assert!(primary.get_account(&id).is_none());
    assert!(primary.get_credentials(&id).is_none());

    let del_snap = primary
        .export_replication_snapshot(&crypto, "hub-primary")
        .unwrap();
    let outcome = standby
        .apply_replication_snapshot(&crypto, &del_snap)
        .unwrap();
    assert_eq!(outcome.accounts_deleted, vec![id.clone()]);
    assert!(standby.get_account(&id).is_none());
    assert!(standby.get_credentials(&id).is_none());

    // 3. Replaying standby's stale pre-deletion snapshot onto primary MUST NOT resurrect it
    // and MUST report `sender_is_behind = true` so reconciliation pushes the tombstone back.
    let replay = primary
        .apply_replication_snapshot(&crypto, &stale_standby_snap)
        .unwrap();
    assert!(primary.get_account(&id).is_none());
    assert!(primary.get_credentials(&id).is_none());
    assert!(replay.rejected_stale.contains(&id));
    assert!(replay.sender_is_behind);

    // 4. Tombstones persist across reopen.
    drop(primary);
    let primary = open(ta.path(), "hub-primary");
    primary
        .apply_replication_snapshot(&crypto, &stale_standby_snap)
        .unwrap();
    assert!(primary.get_account(&id).is_none());

    // 5. Re-creating the same account ID at a higher version cleanly supersedes the tombstone.
    primary.upsert_account(account("acct-temp")).unwrap();
    primary
        .update_credentials(&id, oauth(ACCESS_V2, REFRESH_V2))
        .unwrap();
    let recreate_snap = primary
        .export_replication_snapshot(&crypto, "hub-primary")
        .unwrap();
    let recreate_out = standby
        .apply_replication_snapshot(&crypto, &recreate_snap)
        .unwrap();
    assert!(recreate_out.records_updated.contains(&id));
    assert!(recreate_out.adopted.contains(&id));
    assert!(standby.get_account(&id).is_some());
    assert!(standby.get_credentials(&id).is_some());
}
