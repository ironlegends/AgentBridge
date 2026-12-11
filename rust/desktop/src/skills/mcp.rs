//! Publication MCP des révisions actives (extension Skills, SEP-2640).
//!
//! Lecture seule : rien n'est exécuté, chaque fichier lu est vérifié contre
//! son empreinte du manifeste. Le frontmatter doit être rendu à l'identique ;
//! une compétence dont le frontmatter sort du sous-ensemble YAML compris ici
//! (une clé et un scalaire par ligne) n'est pas publiée.
use super::*;
use base64::Engine;

const SCHEME: &str = "skill://";
const MAX_RESOURCES: usize = 512;
const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
/// Un fichier plus gros ne tiendrait pas, encodé, dans une réponse HTTP de 1 Mio.
const MAX_FILE_BYTES: u64 = 384 * 1024;
/// Taille sérialisée visée par page de liste ; une entrée n'est jamais coupée.
const PAGE_BYTES: usize = 256 * 1024;

fn unknown(uri: &str) -> SkillError {
    SkillError::new(SkillErrorCode::NotFound, format!("unknown skill resource '{uri}'"))
}

/// Encode tout octet hors des caractères non réservés d'URI, `/` compris.
fn encode(path: &str) -> String {
    path.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

/// Décodage strict : chaque `%` porte deux chiffres hexadécimaux et l'URI doit
/// être la forme canonique produite par `encode`.
fn decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw.get(i + 1..i + 3).filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok().filter(|path| encode(path) == raw)
}

/// Un scalaire YAML 1.2 sur une ligne, ou `None` s'il pourrait se lire
/// autrement ailleurs (dates, octal, `yes`, structures, échappements).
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
    let pattern = |re: &str| regex::Regex::new(re).is_ok_and(|re| re.is_match(v));
    // YAML 1.1 (PyYAML) et 1.2 lisent ces formes différemment : non publiées.
    if pattern(r"^(?i:yes|no|on|off|y|n)$|^[-+]?\.(?i:inf|nan)$|^[-+]\.|^[-+]?0[0-9oxb]|^\d{4}-\d{1,2}-\d{1,2}|^[-+.0-9][^ ]*[_:]|^[-+]?[0-9.]+[eE]") {
        return None;
    }
    Some(match v {
        "null" | "Null" | "NULL" | "~" => Value::Null,
        "true" | "True" | "TRUE" => json!(true),
        "false" | "False" | "FALSE" => json!(false),
        _ if pattern(r"^[-+]?[0-9]+$") => json!(v.parse::<i64>().ok()?),
        _ if pattern(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$") =>
            Value::Number(serde_json::Number::from_f64(v.parse().ok()?)?),
        _ => json!(v),
    })
}

/// Le frontmatter rendu en JSON, identique à ce qu'un analyseur YAML lirait.
fn exact_frontmatter(text: &str) -> Option<Map<String, Value>> {
    let mut lines = text.lines();
    if lines.next()? != "---" { return None; }
    let mut fields = Map::new();
    for line in lines {
        if line == "---" {
            let text = |key| fields.get(key).is_some_and(Value::is_string);
            return (text("name") && text("description")).then_some(fields);
        }
        // Tabulations, sauts de ligne Unicode, espaces insécables et BOM : lus
        // différemment selon l'analyseur, donc refusés partout, commentaires compris.
        if line.chars().any(|c| c.is_control() || c.is_whitespace() && c != ' ' || c == '\u{feff}') { return None; }
        if line.trim_matches(' ').is_empty() || line.starts_with('#') { continue; }
        let (key, raw) = line.split_once(':')?;
        let plain = key.starts_with(|c: char| c.is_ascii_alphabetic())
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && scalar(key) == Some(json!(key));
        if !plain || !(raw.is_empty() || raw.starts_with(' ')) { return None; }
        if fields.insert(key.to_owned(), scalar(raw)?).is_some() { return None; }
    }
    None
}

/// Une page de `key` : des entrées entières jusqu'à `PAGE_BYTES`, au moins une.
fn page(key: &str, entries: Vec<Value>, view: impl Fn(&Value) -> Value) -> Value {
    let (mut items, mut bytes) = (Vec::new(), 0);
    for entry in &entries {
        let item = view(entry);
        bytes += item.to_string().len();
        if !items.is_empty() && bytes > PAGE_BYTES { break; }
        items.push(item);
    }
    let mut result = json!({});
    if items.len() < entries.len() { result["nextCursor"] = entries[items.len() - 1]["frontmatter"]["name"].clone(); }
    result[key] = Value::Array(items);
    result
}

impl SkillManager {
    /// Répond à `skills/list`, `skills/get`, `resources/list` ou `resources/read`.
    /// Les listes sont paginées par nom : `cursor` est le dernier nom déjà servi.
    pub fn mcp(&self, method: &str, uri: Option<&str>, cursor: Option<&str>) -> Result<Value, SkillError> {
        let uri = || uri.ok_or_else(|| SkillError::new(SkillErrorCode::InvalidInput, "missing uri"));
        match method {
            "skills/list" => Ok(page("skills", self.mcp_entries(cursor)?, Value::clone)),
            "skills/get" => {
                let uri = uri()?;
                let (name, path) = uri.strip_prefix(SCHEME).and_then(|rest| rest.split_once('/'))
                    .ok_or_else(|| unknown(uri))?;
                let version = self.active_version(name).ok_or_else(|| unknown(uri))?;
                match (path, self.mcp_entry(name, &version)?) {
                    (SKILL_ENTRYPOINT, Some(entry)) => Ok(json!({"skill": entry})),
                    _ => Err(unknown(uri)),
                }
            }
            "resources/list" => Ok(page("resources", self.mcp_entries(cursor)?, |entry| json!({
                "uri": entry["uri"], "name": entry["frontmatter"]["name"],
                "description": entry["frontmatter"]["description"], "mimeType": "text/markdown",
                "size": entry["resources"][0]["size"],
            }))),
            "resources/read" => self.mcp_read(uri()?),
            _ => Err(SkillError::new(SkillErrorCode::InvalidInput, "unsupported MCP skill method")),
        }
    }

    fn active_version(&self, name: &str) -> Option<String> {
        let record = self.load_registry().ok()?.skills.remove(name)?;
        record.active_version.filter(|_| !record.revoked)
    }

    /// Une compétence illisible ou non conforme est omise, pas l'ensemble.
    fn mcp_entries(&self, after: Option<&str>) -> Result<Vec<Value>, SkillError> {
        let registry = self.load_registry()?;
        Ok(registry.skills.iter().filter(|(name, record)| !record.revoked && after.is_none_or(|after| name.as_str() > after))
            .filter_map(|(name, record)| self.mcp_entry(name, record.active_version.as_ref()?).ok().flatten())
            .collect())
    }

    fn mcp_entry(&self, name: &str, version: &str) -> Result<Option<Value>, SkillError> {
        // Noms Agent Skills seulement : ils forment l'autorité de l'URI.
        let named = name.len() <= 64 && regex::Regex::new("^[a-z0-9]+(-[a-z0-9]+)*$").is_ok_and(|re| re.is_match(name));
        if !named { return Ok(None); }
        let manifest = self.load_revision_manifest(name, version)?;
        let total: u64 = manifest.files.iter().map(|file| file.bytes).sum();
        if manifest.files.len() > MAX_RESOURCES || total > MAX_TOTAL_BYTES
            || manifest.files.iter().any(|file| file.bytes > MAX_FILE_BYTES) { return Ok(None); }
        let skill_md = self.verified(name, version, &manifest, SKILL_ENTRYPOINT)?;
        let Some(frontmatter) = std::str::from_utf8(&skill_md).ok().and_then(exact_frontmatter)
            .filter(|fields| fields["name"] == name) else { return Ok(None) };
        // `SKILL.md` en tête : `resources/list` y lit sa taille.
        let mut files: Vec<_> = manifest.files.iter().collect();
        files.sort_by_key(|file| file.path != SKILL_ENTRYPOINT);
        let resources: Vec<Value> = files.iter().map(|file| json!({
            "uri": format!("{SCHEME}{name}/{}", encode(&file.path)),
            "digest": format!("sha256:{}", file.sha256), "size": file.bytes,
        })).collect();
        Ok(Some(json!({"uri": format!("{SCHEME}{name}/{SKILL_ENTRYPOINT}"),
            "frontmatter": frontmatter, "resources": resources})))
    }

    fn mcp_read(&self, uri: &str) -> Result<Value, SkillError> {
        let (name, path) = uri.strip_prefix(SCHEME).and_then(|rest| rest.split_once('/'))
            .and_then(|(name, path)| Some((name, decode(path)?))).ok_or_else(|| unknown(uri))?;
        let version = self.active_version(name).ok_or_else(|| unknown(uri))?;
        // Seule une compétence publiée est lisible, et seulement ses fichiers listés.
        if self.mcp_entry(name, &version)?.is_none() { return Err(unknown(uri)); }
        let manifest = self.load_revision_manifest(name, &version)?;
        let file = manifest.files.iter().find(|file| file.path == path).ok_or_else(|| unknown(uri))?;
        let bytes = self.verified(name, &version, &manifest, &path)?;
        let mime = if path.ends_with(".md") { "text/markdown" } else if file.is_utf8 { "text/plain" }
            else { "application/octet-stream" };
        let mut content = json!({"uri": uri, "mimeType": mime});
        match String::from_utf8(bytes) {
            // Un texte porteur de caractères de contrôle part en blob, intact.
            Ok(text) if file.is_utf8 && !text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r')) =>
                content["text"] = json!(text),
            other => content["blob"] = json!(base64::engine::general_purpose::STANDARD
                .encode(other.map_or_else(|error| error.into_bytes(), String::into_bytes))),
        }
        Ok(json!({"contents": [content]}))
    }

    /// Octets d'un fichier listé, refusés s'ils ne correspondent plus au manifeste.
    fn verified(&self, name: &str, version: &str, manifest: &RevisionManifest, path: &str) -> Result<Vec<u8>, SkillError> {
        let entry = manifest.files.iter().find(|file| file.path == path)
            .ok_or_else(|| SkillError::new(SkillErrorCode::CorruptStore, "manifest lacks a listed file"))?;
        let segments: Vec<String> = path.split('/').map(str::to_owned).collect();
        let files = open_dir_nofollow(&self.open_revision_dir(name, version)?, FILES_DIR_NAME)?;
        let bytes = read_file_bounded(&mut open_nested_file_nofollow(&files, &segments)?,
            self.config.limits.max_single_file_bytes.max(self.config.limits.max_skill_md_bytes), path)?;
        if bytes.len() as u64 != entry.bytes || !ct_eq(sha256_hex(&bytes).as_bytes(), entry.sha256.as_bytes()) {
            return Err(SkillError::new(SkillErrorCode::CorruptStore, format!("integrity mismatch reading '{path}'")));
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
            ("", Some(json!({"name":"a","description":"d"}))),
            ("license: Apache-2.0\r\n", Some(json!({"name":"a","description":"d","license":"Apache-2.0"}))),
            ("x: 'it''s'\ns: \"q\"\nz: 3\nw: 1.5\nv: true\nu:\n", Some(json!({"name":"a","description":"d",
                "x":"it's","s":"q","z":3,"w":1.5,"v":true,"u":null}))),
            ("metadata:\n  version: 2\n", None), ("tags: [a]\n", None), ("when: 2026-01-01\n", None),
            ("ok: yes\n", None), ("mode: 0o7\n", None), ("note: a: b\n", None), ("note: a #c\n", None),
            ("q: \"a\\n\"\n", None), ("name: b\n", None), ("Key:x\n", None), ("num: 1_000\n", None),
            ("num: 08\n", None), ("num: 1e5\n", None), ("num: -.5\n", None), ("num: =\n", None), ("num: <<\n", None),
            ("t:\tx\n", None), ("t: a\u{2028}b\n", None), ("t: a\u{a0}\n", None), ("t: a\rb\n", None),
            ("# \u{feff}\n", None), ("true: x\n", None), ("y: x\n", None), ("_k: x\n", None), ("t: 3 easy steps\n", Some(json!({"name":"a","description":"d","t":"3 easy steps"}))),
        ] {
            assert_eq!(fm(body).map(Value::Object), expected, "{body:?}");
        }
        assert_eq!(exact_frontmatter("---\nname: a\n---\n"), None);
        assert_eq!(exact_frontmatter("name: a\ndescription: d\n"), None);
        assert_eq!(decode(&encode("docs/a b%é.md")).as_deref(), Some("docs/a b%é.md"));
        assert_eq!(decode("a%2"), None);
        assert_eq!(decode("a%+1"), None);
        assert_eq!(decode("a%2e"), None);
    }
}
