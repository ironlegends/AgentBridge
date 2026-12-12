//! Read-only Skills extension (SEP-2640) over the private revision store.
//! Only publish frontmatter that can be represented faithfully in JSON.
use super::*;
use base64::Engine;
use regex::Regex;
use std::sync::LazyLock;

const SCHEME: &str = "skill://";
const MAX_RESOURCES: usize = 512;
const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
// Leave room in a 1 MiB frame for JSON escaping, the envelope and metadata.
const MAX_FILE_BYTES: u64 = 384 * 1024;
const MAX_ENTRY_BYTES: usize = 768 * 1024;
const PAGE_BYTES: usize = 256 * 1024;

fn unknown() -> SkillError {
    SkillError::new(SkillErrorCode::NotFound, "unknown skill resource")
}

/// Preserve only URI unreserved bytes and the path separator.
fn encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            write!(out, "%{b:02X}").expect("write to string");
        }
    }
    out
}

/// Accept one-line scalars with unambiguous YAML 1.1 and 1.2 types.
fn scalar(raw: &str) -> Option<Value> {
    let v = raw.trim_matches(' ');
    if v.is_empty() { return Some(Value::Null); }
    if let Some(inner) = v.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        return (!inner.contains(['"', '\\'])).then(|| json!(inner));
    }
    if let Some(inner) = v.strip_prefix('\'') {
        let inner = inner.strip_suffix('\'')?;
        return (!inner.replace("''", "").contains('\'')).then(|| json!(inner.replace("''", "'")));
    }
    if v.starts_with(['?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '%', '@', '`'])
        || v == "-" || v.starts_with("- ") || v.ends_with(':') || v.contains(": ") || v.contains(" #")
        || v == "=" || v == "<<" {
        return None;
    }
    static AMBIGUOUS: LazyLock<Regex> = LazyLock::new(|| Regex::new(
        r"^(?i:yes|no|on|off|y|n)$|^[-+]?\.(?i:inf|nan)$|^[-+]\.|^[-+]?0[0-9oxb]|^\d{4}-\d{1,2}-\d{1,2}|^[-+.0-9][^ ]*[_:]|^[-+]?[0-9.]+[eE]"
    ).unwrap());
    static INTEGER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[-+]?[0-9]+$").unwrap());
    static DECIMAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[-+]?(\.[0-9]+|[0-9]+\.[0-9]*)$").unwrap());
    if AMBIGUOUS.is_match(v) {
        return None;
    }
    Some(match v {
        "null" | "Null" | "NULL" | "~" => Value::Null,
        "true" | "True" | "TRUE" => json!(true),
        "false" | "False" | "FALSE" => json!(false),
        _ if INTEGER.is_match(v) => json!(v.parse::<i64>().ok()?),
        _ if DECIMAL.is_match(v) =>
            Value::Number(serde_json::Number::from_f64(v.parse().ok()?)?),
        _ => json!(v),
    })
}

fn exact_frontmatter(text: &str) -> Option<Map<String, Value>> {
    let mut lines = text.lines();
    if lines.next()? != "---" { return None; }
    let mut fields = Map::<String, Value>::new();
    let mut in_metadata = false;
    for line in lines {
        if line == "---" {
            let valid = |key: &str, max| fields.get(key).and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty() && value.chars().count() <= max);
            return (valid("name", 64) && valid("description", 1024)
                && (!fields.contains_key("compatibility") || valid("compatibility", 500))
                && ["license", "allowed-tools"].iter().all(|key| fields.get(*key).is_none_or(Value::is_string))
                && fields.get("metadata").is_none_or(|map| map.as_object().is_some_and(|m| !m.is_empty())))
                .then_some(fields);
        }
        // Reject ambiguous line breaks and indentation even in comments.
        if line.chars().any(|c| c.is_control() || c.is_whitespace() && c != ' ' || matches!(c, '\u{feff}' | '\u{fffe}' | '\u{ffff}')) {
            return None;
        }
        if line.trim_matches(' ').is_empty() || line.starts_with('#') { continue; }
        let nested = in_metadata && line.starts_with("  ");
        let (key, raw) = if nested { &line[2..] } else { line }.split_once(':')?;
        let plain = key.len() <= 1024 && key.starts_with(|c: char| c.is_ascii_alphabetic())
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && scalar(key)?.as_str() == Some(key);
        if !plain || !(raw.is_empty() || raw.starts_with(' ')) { return None; }
        in_metadata = nested || key == "metadata";
        let value = if !nested && in_metadata && raw.trim().is_empty() { json!({}) } else { scalar(raw)? };
        let map = if nested { fields.get_mut("metadata")?.as_object_mut()? } else { &mut fields };
        if (nested && !value.is_string()) || map.insert(key.to_owned(), value).is_some() { return None; }
    }
    None
}

struct PublishedSkill {
    entry: Value,
    entry_bytes: usize,
    files: Vec<ManifestFileEntry>,
    skill_md: Vec<u8>,
}

fn valid_name(name: &str) -> bool {
    name.len() <= 64 && name.split('-').all(|part| !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

impl SkillManager {
    /// Read the active inventory selected by the operator. Cursors name the
    /// last skill returned and remain usable after that skill is revoked.
    pub fn mcp(&self, method: &str, uri: Option<&str>, cursor: Option<&str>) -> Result<Value, SkillError> {
        let registry = self.load_registry()?;
        if registry.operator_id != self.config.operator_id {
            return Err(SkillError::new(SkillErrorCode::CorruptStore, "skill store owner mismatch"));
        }
        match method {
            "skills/list" | "resources/list" => {
                if cursor.is_some_and(|name| !valid_name(name)) {
                    return Err(SkillError::new(SkillErrorCode::InvalidInput, "invalid skill cursor"));
                }
                let resources = method == "resources/list";
                let mut result = json!({});
                let mut items = Vec::new();
                let mut bytes = 0;
                let mut last = None;
                use std::ops::Bound::{Excluded, Unbounded};
                let start = cursor.map_or(Unbounded, Excluded);
                for (name, record) in registry.skills.range::<str, _>((start, Unbounded)) {
                    // A single damaged or unrepresentable revision stays unpublished.
                    let Ok(skill) = self.published_skill(name, record) else { continue };
                    let group_start = items.len();
                    if resources {
                        for (index, file) in skill.files.iter().enumerate() {
                            let uri = &skill.entry["resources"][index]["uri"];
                            let item = if index == 0 {
                                json!({"uri": uri, "size": file.bytes, "name": name, "mimeType": "text/markdown",
                                    "description": skill.entry["frontmatter"]["description"]})
                            } else {
                                json!({"uri": uri, "size": file.bytes, "name": file.path.rsplit('/').next()})
                            };
                            bytes += item.to_string().len() + 1;
                            items.push(item);
                        }
                    } else {
                        bytes += skill.entry_bytes;
                        items.push(skill.entry);
                    }
                    if group_start > 0 && bytes > PAGE_BYTES {
                        items.truncate(group_start);
                        result["nextCursor"] = json!(last);
                        break;
                    }
                    last = Some(name);
                }
                result[if resources { "resources" } else { "skills" }] = Value::Array(items);
                Ok(result)
            }
            "skills/get" | "resources/read" => {
                let uri = uri.ok_or_else(unknown)?;
                let (name, path) = uri.strip_prefix(SCHEME).and_then(|rest| rest.split_once('/')).ok_or_else(unknown)?;
                if method == "skills/get" && path != SKILL_ENTRYPOINT { return Err(unknown()); }
                let record = registry.skills.get(name).ok_or_else(unknown)?;
                let skill = self.published_skill(name, record)?;
                if method == "skills/get" {
                    return Ok(Value::Object(Map::from_iter([("skill".into(), skill.entry)])));
                }
                // Match only an emitted URI. No client-supplied path reaches the filesystem.
                let index = skill.entry["resources"].as_array().and_then(|files|
                    files.iter().position(|item| item["uri"] == uri)).ok_or_else(unknown)?;
                let file = &skill.files[index];
                let bytes = if index == 0 { skill.skill_md } else {
                    self.verified(name, record.active_version.as_deref().ok_or_else(unknown)?, file)?
                };
                Ok(match std::str::from_utf8(&bytes) {
                    Ok(text) if !text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r')) => {
                        let mime = if file.path.ends_with(".md") { "text/markdown" } else { "text/plain" };
                        json!({"contents": [{"uri": uri, "mimeType": mime, "text": text}]})
                    }
                    _ => json!({"contents": [{"uri": uri, "mimeType": "application/octet-stream",
                        "blob": base64::engine::general_purpose::STANDARD.encode(bytes)}]}),
                })
            }
            _ => Err(SkillError::new(SkillErrorCode::InvalidInput, "unsupported MCP skill method")),
        }
    }

    fn published_skill(&self, name: &str, record: &SkillRecord) -> Result<PublishedSkill, SkillError> {
        if record.revoked || !valid_name(name) { return Err(unknown()); }
        let version = record.active_version.as_deref().ok_or_else(unknown)?;
        let digest = strip_sha256_prefix(version).filter(|hex| is_hex_64(hex)).ok_or_else(unknown)?;
        let revision = record.revisions.get(version).filter(|r| r.version == version).ok_or_else(unknown)?;
        let manifest = self.load_revision_manifest(name, version)?;
        let limits = &self.config.limits;
        let mut files = manifest.files;
        if files.len() > MAX_RESOURCES.min(limits.max_files) || files.len() != revision.file_count
            || manifest.source_kind != revision.source_kind
            || record.import_source.as_ref().is_some_and(|source| source != &manifest.source_ref) {
            return Err(unknown());
        }

        // Bind every path, size and file digest to the approved package before
        // publishing any of them. Only the requested bytes need to be read.
        let mut total = 0;
        for file in &files {
            if file.bytes > MAX_FILE_BYTES.min(limits.max_single_file_bytes)
                || file.path == SKILL_ENTRYPOINT && file.bytes > limits.max_skill_md_bytes
                || !is_hex_64(&file.sha256) { return Err(unknown()); }
            total += file.bytes;
        }
        let entries = files.iter().map(|f| (f.path.as_str(), f.bytes, f.sha256.as_str()));
        if total > MAX_TOTAL_BYTES.min(limits.max_total_bytes) || total != revision.total_bytes
            || compute_canonical_package_digest(entries) != digest { return Err(unknown()); }

        let index = files.iter().position(|f| f.path == SKILL_ENTRYPOINT).ok_or_else(unknown)?;
        files[..=index].rotate_right(1);
        let skill_md = self.verified(name, version, &files[0])?;
        let frontmatter = std::str::from_utf8(&skill_md).ok().and_then(exact_frontmatter)
            .filter(|fields| fields["name"] == name).ok_or_else(unknown)?;
        let resources: Vec<_> = files.iter().map(|file| json!({
            "uri": format!("{SCHEME}{name}/{}", encode(&file.path)),
            "digest": format!("sha256:{}", file.sha256), "size": file.bytes,
        })).collect();
        let mut entry = json!({"uri": resources[0]["uri"]});
        entry["frontmatter"] = Value::Object(frontmatter);
        entry["resources"] = Value::Array(resources);
        let entry_bytes = entry.to_string().len();
        if entry_bytes > MAX_ENTRY_BYTES { return Err(unknown()); }
        Ok(PublishedSkill {entry, entry_bytes, files, skill_md})
    }

    fn verified(&self, name: &str, version: &str, file: &ManifestFileEntry) -> Result<Vec<u8>, SkillError> {
        let segments = validate_relative_segments(&file.path, false, 512, "resource_path")?;
        let files = open_dir_nofollow(&self.open_revision_dir(name, version)?, FILES_DIR_NAME)?;
        let bytes = read_file_bounded(&mut open_nested_file_nofollow(&files, &segments)?, file.bytes, &file.path)?;
        if bytes.len() as u64 != file.bytes || !ct_eq(sha256_hex(&bytes).as_bytes(), file.sha256.as_bytes()) {
            return Err(SkillError::new(SkillErrorCode::CorruptStore, "skill resource integrity mismatch"));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontmatter_is_published_only_when_rendered_exactly() {
        let fm = |body: &str| exact_frontmatter(&format!("---\nname: a\ndescription: d\n{body}---\n# A\n"));
        for (body, expected) in [
            ("", json!({"name":"a","description":"d"})),
            ("license: Apache-2.0\r\n", json!({"name":"a","description":"d","license":"Apache-2.0"})),
            ("metadata:\n  author: example\n  version: \"1.0\"\nlicense: MIT\n",
                json!({"name":"a","description":"d","metadata":{"author":"example","version":"1.0"},"license":"MIT"})),
            ("x: 'it''s'\ns: \"q\"\nz: 3\nw: 1.5\nv: true\nu:\n", json!({"name":"a","description":"d",
                "x":"it's","s":"q","z":3,"w":1.5,"v":true,"u":null})),
            ("t: 3 easy steps\n", json!({"name":"a","description":"d","t":"3 easy steps"})),
        ] {
            assert_eq!(fm(body).map(Value::Object), Some(expected), "{body:?}");
        }
        for field in [
            "metadata:\n  version: a\n  version: b", "metadata:", "metadata:\n  author: a\n  nested:\n    key: b",
            "metadata:\n  version: 2", "metadata: hello", "compatibility: 123", "license: false", "allowed-tools: true",
            "tags: [a]", "when: 2026-01-01", "ok: yes", "mode: 0o7", "note: a: b", "note: a #c", "q: \"a\\n\"",
            "name: b", "Key:x", "num: 1_000", "num: 08", "num: 1e5", "num: -.5", "num: =", "num: <<",
            "t:\tx", "t: a\u{2028}b", "t: a\u{a0}", "t: a\rb", "# \u{feff}", "true: x", "y: x", "_k: x",
        ] {
            assert!(fm(&format!("{field}\n")).is_none(), "{field:?}");
        }
        for prefix in ["", "metadata:\n  "] {
            let key = "x".repeat(1024);
            assert!(fm(&format!("{prefix}{key}: text\n")).is_some());
            assert!(fm(&format!("{prefix}{key}x: text\n")).is_none());
        }
        for ch in ['\u{fffe}', '\u{ffff}'] {
            assert!(fm(&format!("note: a{ch}b\n")).is_none());
            assert!(fm(&format!("# {ch}\n")).is_none());
        }
        assert_eq!(exact_frontmatter("---\nname: a\n---\n"), None);
        assert_eq!(exact_frontmatter("name: a\ndescription: d\n"), None);
        for description in ["'   '".to_owned(), "é".repeat(1025)] {
            assert!(exact_frontmatter(&format!("---\nname: a\ndescription: {description}\n---\n")).is_none());
        }
        assert!(fm(&format!("compatibility: {}\n", "a".repeat(501))).is_none());
        assert_eq!(encode("docs/a b%é.md"), "docs/a%20b%25%C3%A9.md");
    }
}
