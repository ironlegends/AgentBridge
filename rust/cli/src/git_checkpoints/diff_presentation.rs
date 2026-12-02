//! Pure diff presentation, sensitive file selection, and secret redaction.

use serde_json::{json, Value};

pub fn is_sensitive_diff_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    if segments.iter().any(|seg| *seg == ".env" || seg.starts_with(".env.")) {
        return true;
    }
    let file = segments.last().copied().unwrap_or("");
    if matches!(
        file,
        ".npmrc"
            | ".pypirc"
            | ".netrc"
            | ".git-credentials"
            | ".htpasswd"
            | "id_rsa"
            | "id_dsa"
            | "id_ecdsa"
            | "id_ed25519"
            | "authorized_keys"
            | "known_hosts"
            | "credentials.json"
            | "secrets.json"
            | "token.json"
            | "tokens.json"
            | "oauth.json"
            | "oauth-workstation.json"
            | "enrollment.json"
            | "enrollment-workstation.json"
            | "appsettings.local.json"
            | "appsettings.development.json"
    ) {
        return true;
    }
    [
        ".key",
        ".pem",
        ".p12",
        ".pfx",
        ".p8",
        ".jks",
        ".kdbx",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".db-wal",
        ".db-shm",
        ".secret",
        ".credentials",
        ".env",
    ]
    .iter()
    .any(|ext| file.ends_with(ext))
}

pub fn redact_diff_text(input: &str) -> (String, bool) {
    let mut changed = false;
    let mut out_lines = Vec::new();
    let mut in_private_key = false;

    for line in input.lines() {
        let diff_prefix = if line.starts_with('+') || line.starts_with('-') || line.starts_with(' ') {
            &line[..1]
        } else {
            ""
        };
        let body = &line[diff_prefix.len()..];
        let upper = body.to_ascii_uppercase();
        if upper.contains("BEGIN ") && upper.contains("PRIVATE KEY") {
            in_private_key = true;
            changed = true;
            out_lines.push(format!("{diff_prefix}[REDACTED PRIVATE KEY]"));
            continue;
        }
        if in_private_key {
            changed = true;
            if upper.contains("END ") && upper.contains("PRIVATE KEY") {
                in_private_key = false;
            }
            continue;
        }
        let (masked, line_changed) = redact_inline_secrets(body);
        if line_changed {
            changed = true;
        }
        out_lines.push(format!("{diff_prefix}{masked}"));
    }

    let mut joined = out_lines.join("\n");
    if input.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    (joined, changed)
}

fn redact_inline_secrets(line: &str) -> (String, bool) {
    // Content can resemble diff metadata. Apply the same redaction to all
    // lines, including hunk context, rather than trusting a textual prefix.
    let mut changed = false;

    if let Some((left, right)) = split_sensitive_assignment(line) {
        let trimmed = right.trim();
        if !trimmed.is_empty() && trimmed != "[REDACTED]" && trimmed != "\"[REDACTED]\"" {
            let _ = right;
            return (format!("{left}[REDACTED]"), true);
        }
    }

    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < line.len() {
        let rest = &line[i..];
        let boundary = i == 0
            || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
        if boundary {
            if let Some(len) = match_bearer_token(rest) {
                out.push_str("Bearer [REDACTED]");
                i += len;
                changed = true;
                continue;
            }
            if let Some(len) = match_prefixed_secret(rest) {
                out.push_str("[REDACTED]");
                i += len;
                changed = true;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, changed)
}

fn split_sensitive_assignment(line: &str) -> Option<(&str, &str)> {
    for (idx, ch) in line.char_indices() {
        if ch != '=' && ch != ':' {
            continue;
        }
        let prefix = &line[..idx];
        let key_part = prefix
            .trim_end_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .next()
            .unwrap_or("");
        let lower = key_part.to_ascii_lowercase();
        let sensitive = matches!(
            lower.as_str(),
            "password"
                | "passwd"
                | "passphrase"
                | "secret"
                | "client_secret"
                | "api_key"
                | "apikey"
                | "access_token"
                | "refresh_token"
                | "private_key"
                | "auth_token"
                | "bearer_token"
                | "token"
        );
        if !sensitive {
            continue;
        }
        let after = &line[idx + 1..];
        let value_start = after.len() - after.trim_start().len();
        return Some((&line[..idx + 1 + value_start], &after[value_start..]));
    }
    None
}

fn match_bearer_token(rest: &str) -> Option<usize> {
    let prefix = if rest.as_bytes().get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"bearer ")) {
        7
    } else {
        return None;
    };
    let tail = &rest[prefix..];
    let token_len = tail
        .bytes()
        .take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';'))
        .count();
    (token_len >= 8).then_some(prefix + token_len)
}

fn match_prefixed_secret(rest: &str) -> Option<usize> {
    let prefixes = [
        concat!("gh", "p_"),
        concat!("gh", "o_"),
        concat!("github", "_pat_"),
        "sk-",
        "AIza",
    ];
    for prefix in prefixes {
        if let Some(after) = rest.strip_prefix(prefix) {
            let min_tail = if prefix == "sk-" { 16 } else { 12 };
            let tail_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if tail_len >= min_tail {
                return Some(prefix.len() + tail_len);
            }
        }
    }
    None
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

pub(super) fn sensitive_diff_response(rel: &str, staged: bool) -> Value {
    json!({
        "path": rel,
        "staged": staged,
        "diff": "",
        "redacted": true,
        "diff_redacted_reason": "sensitive_file",
        "truncated": false,
        "binary": false,
    })
}

pub(super) fn decode_git_diff_stdout(stdout: &[u8]) -> (String, bool) {
    match std::str::from_utf8(stdout) {
        Ok(text) => {
            let binary = text.contains("Binary files ") && text.contains(" differ");
            (text.to_owned(), binary)
        }
        Err(_) => (String::new(), true),
    }
}

pub(super) fn format_untracked_diff_bytes(rel: &str, buf: &[u8]) -> (String, bool) {
    if buf.contains(&0) {
        return (String::new(), true);
    }
    let Ok(text) = std::str::from_utf8(buf) else {
        return (String::new(), true);
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut diff = format!("--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{} @@\n", lines.len());
    for line in lines {
        diff.push('+');
        diff.push_str(line);
        diff.push('\n');
    }
    (diff, false)
}

pub(super) fn present_diff_response(
    rel: &str,
    staged: bool,
    raw_text: &str,
    binary: bool,
    max_diff_bytes: usize,
) -> Value {
    if binary {
        return json!({
            "path": rel,
            "staged": staged,
            "diff": "",
            "redacted": false,
            "truncated": false,
            "binary": true,
        });
    }

    let (redacted_text, redacted) = redact_diff_text(raw_text);
    let (bounded, truncated) = truncate_utf8_bytes(&redacted_text, max_diff_bytes);
    json!({
        "path": rel,
        "staged": staged,
        "diff": bounded,
        "redacted": redacted,
        "truncated": truncated,
        "binary": false,
    })
}
