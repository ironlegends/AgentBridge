use crate::state::AppRuntime;
use agent_bridge_lifecycle::private_store::{ensure_private_dir, lock_exclusive, open_private_file, verify_private_dir, OpenMode};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{blocking::{Client, Response}, redirect::Policy, StatusCode};
use ring::{rand::{SecureRandom, SystemRandom}, signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fs, io::{self, Read, Write}, path::{Path, PathBuf}, sync::Arc, time::Duration};
use url::Url;

const INDEX: &str = "update-v1.json";
const SUMS: &str = "SHA256SUMS";
const SIGNATURE: &str = "SHA256SUMS.sig";
const LATEST: &str = "https://api.github.com/repos/ironlegends/AgentBridge/releases/latest";
const DOWNLOAD: &str = "https://github.com/ironlegends/AgentBridge/releases/download";
const MAX_METADATA: u64 = 512 * 1024;
const MAX_ARCHIVE: u64 = 768 * 1024 * 1024;
const WINDOWS: &str = "x86_64-pc-windows-msvc";
const LINUX: &str = "x86_64-unknown-linux-gnu";
const MACOS: &str = "aarch64-apple-darwin";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateOffer {
    version: String,
    target: String,
    name: String,
    bytes: u64,
    sha256: String,
    source_commit: String,
    source_tree: String,
    core_schema_version: u32,
    metadata_sha256: String,
}
#[derive(Serialize)]
pub(crate) struct UpdateDownload { directory: PathBuf, instructions: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source { commit: String, tree: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package { target: String, name: String, bytes: u64, sha256: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index { schema: u32, channel: String, version: String, source: Source, core_schema_version: u32, packages: Vec<Package> }
struct SignedUpdate { index: Vec<u8>, sums: Vec<u8>, signature: Vec<u8> }
struct VerifiedUpdate { offer: UpdateOffer, signed: SignedUpdate }
struct HighWater { version: String, metadata_sha256: String }

fn error(message: &str) -> String { message.into() }
fn version(value: &str) -> Result<[u32; 3], String> {
    let mut parts = value.split('.');
    let mut parsed = [0; 3];
    for item in &mut parsed {
        let part = parts.next().filter(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()) && (*p == "0" || !p.starts_with('0')))
            .ok_or("Invalid stable release version.")?;
        *item = part.parse().map_err(|_| "Invalid stable release version.")?;
    }
    if parts.next().is_some() { return Err(error("Invalid stable release version.")); }
    Ok(parsed)
}
fn hex_digest(value: &[u8]) -> String { hex::encode(Sha256::digest(value)) }
fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn release_key() -> Result<Vec<u8>, String> {
    let pem = include_str!("../../../licenses/agent-bridge-release-public.pem");
    let body = pem.lines().filter(|line| !line.starts_with("-----")).collect::<String>();
    let raw = STANDARD.decode(body).map_err(|_| "Invalid embedded release key.")?;
    let prefix = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00";
    if raw.len() != prefix.len() + 65 || !raw.starts_with(prefix) || raw[prefix.len()] != 4 {
        return Err(error("Invalid embedded P-256 release key."));
    }
    Ok(raw[prefix.len()..].to_vec())
}
fn latest_tag(bytes: &[u8]) -> Result<String, String> {
    #[derive(Deserialize)]
    struct Latest { tag_name: String, draft: bool, prerelease: bool }
    let latest: Latest = serde_json::from_slice(bytes).map_err(|_| "Invalid release metadata.")?;
    if latest.draft || latest.prerelease { return Err(error("Refusing a non-stable release.")); }
    version(latest.tag_name.strip_prefix('v').ok_or("Invalid stable release tag.")?)?;
    Ok(latest.tag_name)
}
fn allowed_asset_redirect(url: &Url) -> bool {
    url.scheme() == "https" && url.host_str() == Some("release-assets.githubusercontent.com")
        && url.port_or_known_default() == Some(443) && url.username().is_empty()
        && url.password().is_none() && url.fragment().is_none()
}
fn package_name(target: &str, version: &str, commit: &str) -> Result<String, String> {
    let short = &commit[..12];
    match target {
        WINDOWS => Ok(format!("agent-bridge-{version}-windows-x64-{short}.zip")),
        LINUX => Ok(format!("agent-bridge-desktop-{version}-{target}-{short}.deb")),
        MACOS => Ok(format!("agent-bridge-desktop-{version}-{target}-{short}.zip")),
        _ => Err(error("Unsupported desktop update target.")),
    }
}
fn verify_update(signed: SignedUpdate, key: &[u8], tag: &str, target: &str, current: &str) -> Result<Option<VerifiedUpdate>, String> {
    if signed.sums.len() as u64 > MAX_METADATA || signed.index.len() as u64 > MAX_METADATA || signed.signature.len() > 1024 {
        return Err(error("Signed update metadata exceeds its size limit."));
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key).verify(&signed.sums, &signed.signature)
        .map_err(|_| "Invalid Agent Bridge release signature.")?;
    let text = std::str::from_utf8(&signed.sums).map_err(|_| "Invalid signed checksum list.")?;
    let text = text.strip_suffix('\n').ok_or("Invalid signed checksum list.")?;
    let mut sums = BTreeMap::new();
    let mut folded = BTreeSet::new();
    for line in text.split('\n') {
        let (sha, name) = line.split_once("  ").ok_or("Malformed signed checksum record.")?;
        if !valid_hex(sha, 64) || name.len() > 255 || !name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            || name.eq_ignore_ascii_case(SUMS) || name.eq_ignore_ascii_case(SIGNATURE) || !folded.insert(name.to_ascii_lowercase()) {
            return Err(error("Malformed or duplicate signed checksum record."));
        }
        sums.insert(name, sha);
    }
    let metadata_sha256 = hex_digest(&signed.index);
    if sums.get(INDEX).copied() != Some(metadata_sha256.as_str()) { return Err(error("Signed update index digest differs.")); }
    let index: Index = serde_json::from_slice(&signed.index).map_err(|_| "Invalid signed update index.")?;
    if index.schema != 1 || index.channel != "stable" || tag.strip_prefix('v') != Some(index.version.as_str())
        || !valid_hex(&index.source.commit, 40) || !valid_hex(&index.source.tree, 40) || index.core_schema_version == 0 {
        return Err(error("Signed release version, source or channel differs."));
    }
    let newer = version(&index.version)? > version(current)?;
    let mut packages = BTreeMap::new();
    for package in index.packages {
        if package.name != package_name(&package.target, &index.version, &index.source.commit)?
            || package.bytes == 0 || package.bytes > MAX_ARCHIVE || !valid_hex(&package.sha256, 64)
            || sums.get(package.name.as_str()).copied() != Some(package.sha256.as_str())
            || packages.insert(package.target.clone(), package).is_some() {
            return Err(error("Signed desktop package identity differs."));
        }
    }
    if packages.len() != 3 { return Err(error("Incomplete stable desktop package inventory.")); }
    let package = packages.remove(target).ok_or("Unsupported desktop update target.")?;
    if !newer { return Ok(None); }
    drop(sums);
    let offer = UpdateOffer { version: index.version, target: package.target, name: package.name, bytes: package.bytes,
        sha256: package.sha256, source_commit: index.source.commit, source_tree: index.source.tree,
        core_schema_version: index.core_schema_version, metadata_sha256 };
    Ok(Some(VerifiedUpdate { offer, signed }))
}

fn check_high_water(offer: &UpdateOffer, high: Option<&HighWater>) -> Result<(), String> {
    if let Some(high) = high {
        let offered = version(&offer.version)?;
        let previous = version(&high.version)?;
        if offered < previous || (offered == previous && offer.metadata_sha256 != high.metadata_sha256) {
            return Err(error("Refusing an older or changed previously accepted update."));
        }
    }
    Ok(())
}
fn read_high_water(root: &Path) -> Result<Option<HighWater>, String> {
    if matches!(fs::symlink_metadata(root), Err(e) if e.kind() == io::ErrorKind::NotFound) { return Ok(None); }
    verify_private_dir(root).map_err(|_| "Update folder is not private.")?;
    let mut pins = BTreeMap::new();
    for entry in fs::read_dir(root).map_err(|_| "Cannot read update history.")? {
        let entry = entry.map_err(|_| "Cannot read update history.")?;
        let name = entry.file_name();
        let Some(pin) = name.to_str().and_then(|n| n.strip_prefix(".verified-")) else { continue };
        let (v, sha) = pin.split_once('-').ok_or("Invalid update history.")?;
        if !valid_hex(sha, 64) || open_private_file(&entry.path(), OpenMode::Read).map_err(|_| "Invalid update history.")?
            .metadata().map_err(|_| "Invalid update history.")?.len() != 0 { return Err(error("Invalid update history.")); }
        if let Some(old) = pins.insert(version(v)?, HighWater { version: v.into(), metadata_sha256: sha.into() }) {
            if sha != old.metadata_sha256 { return Err(error("Conflicting update history.")); }
        }
    }
    Ok(pins.into_values().next_back())
}
fn archive_digest(reader: impl Read, mut output: impl Write, expected: u64) -> Result<String, String> {
    let mut reader = reader.take(expected + 1);
    let mut hash = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut count = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|_| "Update download failed.")?;
        if n == 0 { break; }
        count += n as u64;
        if count > expected { return Err(error("Update archive exceeds signed size.")); }
        hash.update(&buf[..n]);
        output.write_all(&buf[..n]).map_err(|_| "Cannot stage update archive.")?;
    }
    if count != expected { return Err(error("Update archive size differs.")); }
    Ok(hex::encode(hash.finalize()))
}
fn stage_verified(root: &Path, update: &VerifiedUpdate, reader: impl Read) -> Result<PathBuf, String> {
    let root = ensure_private_dir(root).map_err(|_| "Cannot create private update folder.")?;
    let _lock = lock_exclusive(&root.join(".update-lock"), true).map_err(|_| "Another update is in progress.")?
        .ok_or("Cannot lock update folder.")?;
    check_high_water(&update.offer, read_high_water(&root)?.as_ref())?;
    let mut nonce = [0; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| "Cannot create update staging identity.")?;
    let dir = root.join(format!("update-{}-{}", update.offer.version, hex::encode(nonce)));
    if fs::symlink_metadata(&dir).is_ok() { return Err(error("Update staging already exists.")); }
    let dir = ensure_private_dir(&dir).map_err(|_| "Cannot create private update staging.")?;
    let archive = dir.join(&update.offer.name);
    let pending = dir.join(".download");
    let mut created = Vec::new();
    let result = (|| {
        let mut file = open_private_file(&pending, OpenMode::CreateNew).map_err(|_| "Cannot open private download.")?;
        created.push(pending.clone());
        let digest = archive_digest(reader, &mut file, update.offer.bytes)?;
        if digest != update.offer.sha256 { return Err(error("Downloaded archive digest differs.")); }
        file.sync_all().map_err(|_| "Cannot persist verified download.")?;
        for (name, data) in [(INDEX, &update.signed.index), (SUMS, &update.signed.sums), (SIGNATURE, &update.signed.signature)] {
            let path = dir.join(name);
            let mut metadata = open_private_file(&path, OpenMode::CreateNew).map_err(|_| "Cannot stage signed update metadata.")?;
            created.push(path);
            metadata.write_all(data).and_then(|_| metadata.sync_all()).map_err(|_| "Cannot persist signed update metadata.")?;
        }
        drop(file);
        fs::hard_link(&pending, &archive).map_err(|_| "Cannot publish update without overwriting.")?;
        fs::remove_file(&pending).map_err(|_| "Cannot finalize staged archive.")?;
        let published = open_private_file(&archive, OpenMode::Read).map_err(|_| "Cannot reopen verified archive.")?;
        if archive_digest(published, io::sink(), update.offer.bytes)? != update.offer.sha256 {
            return Err(error("Staged archive changed; do not install."));
        }
        let pin = root.join(format!(".verified-{}-{}", update.offer.version, update.offer.metadata_sha256));
        match fs::symlink_metadata(&pin) {
            Ok(_) => {},
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                open_private_file(&pin, OpenMode::CreateNew).map_err(|_| "Cannot save update history.")?
                    .sync_all().map_err(|_| "Cannot persist update history.")?;
            },
            Err(_) => return Err(error("Cannot inspect update history.")),
        }
        let high = read_high_water(&root)?.ok_or("Cannot verify saved update history.")?;
        if high.version != update.offer.version || high.metadata_sha256 != update.offer.metadata_sha256 {
            return Err(error("Saved update history differs."));
        }
        Ok(dir.clone())
    })();
    // Do not purge an uncertain published archive or unknown directory entries.
    if result.is_err() && fs::symlink_metadata(&archive).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        && verify_private_dir(&dir).is_ok() {
        for path in created.into_iter().rev() {
            if open_private_file(&path, OpenMode::Read).is_ok() { let _ = fs::remove_file(path); }
        }
        let _ = fs::remove_dir(&dir);
    }
    result
}

fn client() -> Result<Client, String> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().map_err(|_| "Cannot initialize update TLS.")?
        .with_root_certificates(roots).with_no_client_auth();
    Client::builder().https_only(true).no_proxy().redirect(Policy::none()).retry(reqwest::retry::never())
        .tls_backend_preconfigured(tls).connect_timeout(Duration::from_secs(5))
        .user_agent(concat!("Agent-Bridge/", env!("CARGO_PKG_VERSION"))).build()
        .map_err(|_| error("Cannot initialize release check."))
}
fn request(client: &Client, url: &str, asset: bool, timeout: Duration) -> Result<Response, String> {
    let mut response = client.get(url).timeout(timeout).send().map_err(|_| "Cannot reach the official release server.")?;
    if response.status().is_redirection() && asset {
        let redirect = response.headers().get(reqwest::header::LOCATION).and_then(|h| h.to_str().ok())
            .and_then(|h| Url::parse(h).ok()).filter(allowed_asset_redirect).ok_or("Unexpected release download redirect.")?;
        response = client.get(redirect).timeout(timeout).send().map_err(|_| "Cannot download official release.")?;
    }
    if response.status() != StatusCode::OK { return Err(error("Official signed release metadata or archive unavailable.")); }
    Ok(response)
}
fn metadata(client: &Client, url: &str, asset: bool, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    request(client, url, asset, Duration::from_secs(30))?.take(limit + 1).read_to_end(&mut bytes)
        .map_err(|_| "Cannot read release metadata.")?;
    if bytes.len() as u64 > limit { return Err(error("Release metadata exceeds its size limit.")); }
    Ok(bytes)
}
fn asset_url(tag: &str, name: &str) -> String { format!("{DOWNLOAD}/{tag}/{name}") }
fn discover(client: &Client, root: &Path) -> Result<Option<VerifiedUpdate>, String> {
    let current = env!("CARGO_PKG_VERSION");
    if option_env!("AGENT_BRIDGE_RELEASE_CHANNEL") != Some("stable") {
        return Err(error("Updates are available from stable desktop builds only."));
    }
    let target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => WINDOWS, ("linux", "x86_64") => LINUX, ("macos", "aarch64") => MACOS,
        _ => return Err(error("Unsupported desktop update target.")),
    };
    let tag = latest_tag(&metadata(client, LATEST, false, MAX_METADATA)?)?;
    if version(&tag[1..])? <= version(current)? { return Ok(None); }
    let signed = SignedUpdate {
        sums: metadata(client, &asset_url(&tag, SUMS), true, MAX_METADATA)?,
        signature: metadata(client, &asset_url(&tag, SIGNATURE), true, 1024)?,
        index: metadata(client, &asset_url(&tag, INDEX), true, MAX_METADATA)?,
    };
    let result = verify_update(signed, &release_key()?, &tag, target, current)?;
    if let Some(update) = &result { check_high_water(&update.offer, read_high_water(root)?.as_ref())?; }
    Ok(result)
}

fn physical(path: &Path) -> Result<PathBuf, String> {
    if !crate::operator_connection::local_absolute_path(path) {
        return Err(error("Update storage requires absolute local paths."));
    }
    let mut parent = path;
    let mut missing = Vec::new();
    let mut result = loop {
        match fs::canonicalize(parent) {
            Ok(real) => break real,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(parent.file_name().ok_or("Cannot resolve update storage path.")?);
                parent = parent.parent().ok_or("Cannot resolve update storage path.")?;
            }
            Err(_) => return Err(error("Cannot resolve update storage path.")),
        }
    };
    for part in missing.into_iter().rev() { result.push(part); }
    #[cfg(windows)]
    { result = PathBuf::from(result.to_string_lossy().to_lowercase()); }
    Ok(result)
}
fn update_root(runtime: &AppRuntime) -> Result<PathBuf, String> {
    let mut protected = Vec::new();
    let settings = if runtime.native_config.is_configured() {
        let config = runtime.native_config.require()?;
        // NativeConfig validates the fixed Workstation argument layout.
        let path = |index: usize| config.arguments.get(index).map(PathBuf::from).ok_or("Invalid local Workstation configuration.");
        for index in [2, 3, 7, 11, 17] { protected.push(path(index)?); }
        if let Some(tunnel) = &config.tunnel {
            protected.extend([tunnel.program.clone(), tunnel.profile_dir.clone(), tunnel.state_dir.clone(), tunnel.dpapi_key_path.clone()]);
        }
        path(15)?
    } else {
        if runtime.operator.is_configured() {
            return Err(error("Updates require the local owning panel, not a legacy attached panel."));
        }
        let s = runtime.settings.lock().map_err(|_| "Local settings unavailable.")?;
        protected.extend([&s.workspace, &s.database_path, &s.lifecycle_dir, &s.oauth_state_dir].into_iter()
            .filter(|value| !value.is_empty()).map(PathBuf::from));
        PathBuf::from(&s.settings_dir)
    };
    // Workstation file capabilities protect the entire configured settings directory.
    let root = verify_private_dir(&settings).map_err(|_| "Updates require a private operator settings directory.")?.join("updates");
    let comparable = physical(&root)?;
    for p in protected {
        let p = physical(&p)?;
        if comparable.starts_with(&p) || p.starts_with(&comparable) { return Err(error("Update folder overlaps configured Workstation data.")); }
    }
    Ok(root)
}
pub(crate) fn check(runtime: &AppRuntime) -> Result<Option<UpdateOffer>, String> {
    Ok(discover(&client()?, &update_root(runtime)?)?.map(|update| update.offer))
}
pub(crate) fn download(runtime: &AppRuntime, expected: &UpdateOffer) -> Result<UpdateDownload, String> {
    let root = update_root(runtime)?;
    let client = client()?;
    let update = discover(&client, &root)?.filter(|u| &u.offer == expected).ok_or("Release changed; check again before downloading.")?;
    let root = update_root(runtime)?;
    let response = request(&client, &asset_url(&format!("v{}", update.offer.version), &update.offer.name), true, Duration::from_secs(300))?;
    if response.content_length().is_some_and(|bytes| bytes != update.offer.bytes) { return Err(error("Download length differs from signed package.")); }
    let directory = stage_verified(&root, &update, response)?;
    let mut instructions = match update.offer.target.as_str() {
        WINDOWS => "Quit Agent Bridge. Reverify the signed ZIP, then use managed Update or extract a new portable directory.",
        MACOS => "Quit Agent Bridge. Reverify the signed ZIP, then install the app under local macOS policy.",
        _ => "Quit Agent Bridge. Reverify the signed package, then install it with your package manager.",
    }.to_owned();
    if update.offer.core_schema_version != agent_bridge_core::CURRENT_SCHEMA_VERSION {
        instructions.push_str(" The Core schema changes: follow the migration guide before launch.");
    }
    instructions.push_str(" Keep existing private data and reauthorize only changed authority. See Quick Start.");
    Ok(UpdateDownload { directory, instructions })
}

#[cfg(test)]
mod tests;
