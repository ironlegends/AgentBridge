//! Test-only update contract; implementation follows the RED qualification.
use std::{io::Read, path::{Path, PathBuf}};

#[derive(Clone)]
struct UpdateOffer {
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
struct SignedUpdate { index: Vec<u8>, sums: Vec<u8>, signature: Vec<u8> }
struct VerifiedUpdate { offer: UpdateOffer, signed: SignedUpdate }
struct HighWater { version: String, metadata_sha256: String }

fn verify_update(_: SignedUpdate, _: &[u8], _: &str, _: &str, _: &str) -> Result<Option<VerifiedUpdate>, String> {
    Err("release update is not implemented".into())
}
fn release_key() -> Result<Vec<u8>, String> { Err("release update is not implemented".into()) }
fn latest_tag(_: &[u8]) -> Result<String, String> { Err("release update is not implemented".into()) }
fn allowed_asset_redirect(_: &url::Url) -> bool { false }
fn stage_verified(_: &Path, _: &VerifiedUpdate, _: impl Read) -> Result<PathBuf, String> { Err("release update is not implemented".into()) }
fn read_high_water(_: &Path) -> Result<Option<HighWater>, String> { Ok(None) }
fn check_high_water(_: &UpdateOffer, _: Option<&HighWater>) -> Result<(), String> { Err("release update is not implemented".into()) }

#[cfg(test)]
mod tests;
