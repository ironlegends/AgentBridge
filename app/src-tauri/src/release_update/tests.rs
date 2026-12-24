use super::*;
use ring::{rand::{SystemRandom, SecureRandom}, signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING}};
use serde_json::{json, Value};
use sha2::Digest;
use std::{fs, io::Cursor};

const VERSION: &str = "2.12.0";
const TAG: &str = "v2.12.0";
const CURRENT: &str = "2.11.0";
const WINDOWS: &str = "x86_64-pc-windows-msvc";
const MAC: &str = "aarch64-apple-darwin";
const LINUX: &str = "x86_64-unknown-linux-gnu";
const WIN_NAME: &str = "agent-bridge-2.12.0-windows-x64-aaaaaaaaaaaa.zip";
const MAC_NAME: &str = "agent-bridge-desktop-2.12.0-aarch64-apple-darwin-aaaaaaaaaaaa.zip";
const LINUX_NAME: &str = "agent-bridge-desktop-2.12.0-x86_64-unknown-linux-gnu-aaaaaaaaaaaa.deb";
const PAYLOAD: &[u8] = b"qualified desktop fixture";

fn digest(bytes: &[u8]) -> String { hex::encode(sha2::Sha256::digest(bytes)) }
fn signing_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key.as_ref(), &rng).unwrap()
}
fn index() -> Value {
    json!({"schema":1,"channel":"stable","version":VERSION,
        "source":{"commit":"a".repeat(40),"tree":"b".repeat(40)},"core_schema_version":8,
        "packages":[
            {"target":WINDOWS,"name":WIN_NAME,"bytes":PAYLOAD.len(),"sha256":digest(PAYLOAD)},
            {"target":MAC,"name":MAC_NAME,"bytes":3,"sha256":digest(b"mac")},
            {"target":LINUX,"name":LINUX_NAME,"bytes":5,"sha256":digest(b"linux")}
        ]})
}
fn signed(key: &EcdsaKeyPair, index: Value, extra: &str) -> SignedUpdate {
    let index = serde_json::to_vec(&index).unwrap();
    let sums = format!("{}  update-v1.json\n{}  {WIN_NAME}\n{}  {MAC_NAME}\n{}  {LINUX_NAME}\n{extra}",
        digest(&index), digest(PAYLOAD), digest(b"mac"), digest(b"linux")).into_bytes();
    let signature = key.sign(&SystemRandom::new(), &sums).unwrap().as_ref().to_vec();
    SignedUpdate { index, sums, signature }
}

#[test]
fn signed_index_binds_every_desktop_to_the_stable_release() {
    let key = signing_key();
    let verify = |input, tag, target, current| verify_update(input, key.public_key().as_ref(), tag, target, current);
    for (target, name) in [(WINDOWS, WIN_NAME), (MAC, MAC_NAME), (LINUX, LINUX_NAME)] {
        let update = verify(signed(&key, index(), ""), TAG, target, CURRENT).unwrap().unwrap();
        assert_eq!(update.offer.name, name);
        assert_eq!(update.offer.target, target);
        assert_eq!(update.offer.version, VERSION);
        assert_eq!(update.offer.source_commit, "a".repeat(40));
        assert_eq!(update.offer.source_tree, "b".repeat(40));
        assert_eq!(update.offer.core_schema_version, 8);
        assert_eq!(update.offer.metadata_sha256, digest(&update.signed.index));
        let bytes = match target { WINDOWS => PAYLOAD, MAC => b"mac", _ => b"linux" };
        assert_eq!(update.offer.bytes, bytes.len() as u64);
        assert_eq!(update.offer.sha256, digest(bytes));
    }
    assert!(verify(signed(&key, index(), ""), TAG, WINDOWS, "2.9.0").unwrap().is_some());
    assert!(verify(signed(&key, index(), ""), TAG, WINDOWS, VERSION).unwrap().is_none());
    assert!(verify(signed(&key, index(), ""), TAG, WINDOWS, "2.13.0").unwrap().is_none());
    assert!(verify(signed(&key, index(), ""), "v2.13.0", WINDOWS, CURRENT).is_err());
    assert!(verify(signed(&key, index(), ""), TAG, "aarch64-pc-windows-msvc", CURRENT).is_err());
    let mut tampered = signed(&key, index(), ""); tampered.signature[0] ^= 1;
    assert!(verify(tampered, TAG, WINDOWS, CURRENT).is_err());
    let mut tampered = signed(&key, index(), ""); tampered.index.push(b' ');
    assert!(verify(tampered, TAG, WINDOWS, CURRENT).is_err());
    let duplicate = format!("{}  {}\n", digest(PAYLOAD), WIN_NAME.to_ascii_uppercase());
    assert!(verify(signed(&key, index(), &duplicate), TAG, WINDOWS, CURRENT).is_err());
    for (field, bad) in [("channel", json!("development")), ("source", json!({"commit":"c".repeat(40),"tree":"b".repeat(40)}))] {
        let mut altered = index(); altered[field] = bad;
        assert!(verify(signed(&key, altered, ""), TAG, WINDOWS, CURRENT).is_err());
    }
    let mut altered = index(); altered["packages"][0]["sha256"] = json!("0".repeat(64));
    assert!(verify(signed(&key, altered, ""), TAG, WINDOWS, CURRENT).is_err());
    assert_eq!(hex::encode(sha2::Sha256::digest(release_key().unwrap())), "9acf8a338d3d91e9915971cfee297e1fb748050348c0da0b821844f32169693c");
}

struct PrivateFixture(PathBuf);
impl Drop for PrivateFixture {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}
impl PrivateFixture {
    fn new() -> Self {
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::var_os("HOME").unwrap()).unwrap();
        #[cfg(windows)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        #[cfg(windows)]
        let base = PathBuf::from(base.to_str().unwrap().strip_prefix(r"\\?\").unwrap_or(base.to_str().unwrap()));
        let mut nonce = [0; 16];
        SystemRandom::new().fill(&mut nonce).unwrap();
        let root = Self(base.join(format!("ab-release-update-{}", hex::encode(nonce))));
        ensure_private_dir(&root.0).unwrap();
        root
    }
}

#[test]
fn staged_update_retains_signed_bytes_and_refuses_bad_payload_or_replay() {
    let root = PrivateFixture::new();
    let root_path = root.0.clone();
    let key = signing_key();
    let update = verify_update(signed(&key, index(), ""), key.public_key().as_ref(), TAG, WINDOWS, CURRENT).unwrap().unwrap();
    let wrong = vec![b'x'; PAYLOAD.len()];
    for input in [wrong.as_slice(), &PAYLOAD[..PAYLOAD.len()-1], b"qualified desktop fixture plus excess"] {
        assert!(stage_verified(&root_path, &update, Cursor::new(input)).is_err());
        assert!(read_high_water(&root_path).unwrap().is_none());
        assert!(!fs::read_dir(&root_path).unwrap().filter_map(Result::ok)
            .any(|entry| entry.path().join(WIN_NAME).exists()));
    }
    let directory = stage_verified(&root_path, &update, Cursor::new(PAYLOAD)).unwrap();
    assert_eq!(fs::read(directory.join(WIN_NAME)).unwrap(), PAYLOAD);
    assert_eq!(fs::read(directory.join("update-v1.json")).unwrap(), update.signed.index);
    assert_eq!(fs::read(directory.join("SHA256SUMS")).unwrap(), update.signed.sums);
    assert_eq!(fs::read(directory.join("SHA256SUMS.sig")).unwrap(), update.signed.signature);
    let high = read_high_water(&root_path).unwrap().unwrap();
    assert_eq!(high.version, VERSION);
    assert_eq!(high.metadata_sha256, update.offer.metadata_sha256);
    assert!(check_high_water(&update.offer, Some(&high)).is_ok());
    let mut replay = update.offer.clone(); replay.version = CURRENT.into();
    assert!(check_high_water(&replay, Some(&high)).is_err());
    replay.version = VERSION.into(); replay.metadata_sha256 = "f".repeat(64);
    assert!(check_high_water(&replay, Some(&high)).is_err());
}

#[test]
fn update_discovery_restricts_stable_tags_and_cdn_redirects() {
    let tag = |value, draft, prerelease| serde_json::to_vec(&json!({"tag_name":value,"draft":draft,"prerelease":prerelease})).unwrap();
    assert_eq!(latest_tag(&tag(TAG, false, false)).unwrap(), TAG);
    for bad in [tag(TAG, true, false), tag(TAG, false, true), tag("v2.12.0-dev", false, false), tag("../v2.12.0", false, false)] {
        assert!(latest_tag(&bad).is_err());
    }
    assert!(allowed_asset_redirect(&url::Url::parse("https://release-assets.githubusercontent.com/object?expires=1").unwrap()));
    for bad in ["http://release-assets.githubusercontent.com/object", "https://release-assets.githubusercontent.com.evil.invalid/object",
        "https://user@release-assets.githubusercontent.com/object", "https://release-assets.githubusercontent.com:8443/object", "https://127.0.0.1/object"] {
        assert!(!allowed_asset_redirect(&url::Url::parse(bad).unwrap()), "{bad}");
    }
}

#[test]
fn update_storage_uses_only_private_owner_settings_and_refuses_overlap() {
    use crate::state::{save_settings_to_disk, PanelSettings};
    let fixture = PrivateFixture::new();
    let app = fixture.0.join("app");
    let settings = ensure_private_dir(&fixture.0.join("settings")).unwrap();
    let stage = settings.join("updates");
    let path = |name: &str| fixture.0.join(name).display().to_string();
    let mut cached = PanelSettings { settings_dir: path("settings"), workspace: path("project"),
        database_path: path("db/missions.sqlite"), lifecycle_dir: path("lifecycle"),
        oauth_state_dir: path("oauth"), ..PanelSettings::default() };
    save_settings_to_disk(&app, &cached).unwrap();
    assert_eq!(update_root(&AppRuntime::new(app.clone())).unwrap(), stage);
    assert!(!stage.exists());

    cached.workspace = path("settings");
    save_settings_to_disk(&app, &cached).unwrap();
    assert!(update_root(&AppRuntime::new(app.clone())).is_err());
    cached.workspace = path("project");
    save_settings_to_disk(&app, &cached).unwrap();
    fs::write(app.join("operator-connection.json"), "{}").unwrap();
    assert!(update_root(&AppRuntime::new(app.clone())).is_err());

    // The native owning panel uses its validated configuration, not the legacy cache.
    let native = ensure_private_dir(&fixture.0.join("native-settings")).unwrap().join("updates");
    let mut args = vec!["gemini".into(), "workstation".into(), path("db/missions.sqlite"), path("oauth"),
        "https://workstation.example.invalid".into(), "18855".into(), "--project".into(), path("project"),
        "--profile".into(), "read-only".into(), "--missions-state".into(), path("missions"),
        "--missions-origin".into(), "https://missions.example.invalid".into(), "--settings-dir".into(),
        path("native-settings"), "--lifecycle-dir".into(), path("lifecycle")];
    let config = app.join("workstation-app.json");
    fs::write(&config, json!({"version":1,"arguments":&args}).to_string()).unwrap();
    assert_eq!(update_root(&AppRuntime::new(app.clone())).unwrap(), native);
    args[7] = path("native-settings");
    fs::write(&config, json!({"version":1,"arguments":args}).to_string()).unwrap();
    assert!(update_root(&AppRuntime::new(app.clone())).is_err());
    assert!(!native.exists());
    assert!(!app.join("updates").exists());
}
