//! Local operator adapter bindings, not Git backend state or MCP authority.
use crate::git_checkpoints::{GitError, PublicationConfirmation};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
pub enum ReceiptKind { Restore, Push, PullRequest }

impl ReceiptKind {
    fn field(self) -> &'static str {
        match self {
            Self::Restore => "preview_fingerprint",
            Self::Push | Self::PullRequest => "confirmation_id",
        }
    }
    fn domain(self) -> &'static str {
        match self {
            Self::Restore => "restore",
            Self::Push => "push",
            Self::PullRequest => "pr",
        }
    }
}

fn stale() -> GitError {
    GitError::new(409, "GIT_REPOSITORY_CHANGED", "Refresh Changes and confirm again.")
}

fn hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The view includes the physical repository and the current authority epoch.
/// The private adapter key is never returned. Fixed hexadecimal receipts and
/// domain separation prevent transplanting a receipt across views or actions.
/// The backend still independently checks the original plan/fingerprint.
pub struct ReceiptScope<'a> {
    key: &'a str,
    view: &'a str,
    kind: ReceiptKind,
}

impl<'a> ReceiptScope<'a> {
    pub fn new(key: &'a str, view: &'a str, kind: ReceiptKind) -> Self {
        Self { key, view, kind }
    }

    fn tag(&self, raw: &str) -> String {
        // Fixed-shape input with the secret last, not a secret-prefix hash.
        hex::encode(Sha256::digest(format!("agent-bridge-git-receipt-v1:{}:{}:{}:{}",
            self.kind.domain(), self.view, raw, self.key).as_bytes()))
    }

    pub fn seal_reply(&self, mut reply: Value) -> Result<Value, GitError> {
        if let Some(value) = reply.get_mut(self.kind.field()) {
            if !value.is_null() {
                let raw = value.as_str().filter(|raw| hex64(raw)).ok_or_else(stale)?;
                *value = json!(format!("{raw}.{}", self.tag(raw)));
            }
        }
        Ok(reply)
    }

    pub fn open<'b>(&self, sealed: &'b str) -> Result<&'b str, GitError> {
        let (raw, tag) = sealed.split_once('.').ok_or_else(stale)?;
        if !hex64(raw) || !hex64(tag) {
            return Err(stale());
        }
        let expected = self.tag(raw);
        if tag.bytes().zip(expected.bytes()).fold(0u8, |difference, (a, b)| difference | (a ^ b)) != 0 {
            return Err(stale());
        }
        Ok(raw)
    }

    pub fn open_publication(&self, confirmation: Option<PublicationConfirmation>)
        -> Result<Option<PublicationConfirmation>, GitError>
    {
        confirmation.map(|confirmation| {
            // Preserve the backend's existing exact request contract; change
            // only the adapter-bound ID before handing it back to Git.
            let mut value = serde_json::to_value(confirmation).map_err(|_| stale())?;
            let raw = self.open(value["id"].as_str().ok_or_else(stale)?)?.to_owned();
            value["id"] = json!(raw);
            serde_json::from_value(value).map_err(|_| stale())
        }).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_cannot_cross_adapter_view_or_action() {
        let key = "a".repeat(64);
        let raw = "b".repeat(64);
        let view = format!("{}.{}", "c".repeat(64), "d".repeat(64));
        let newer = format!("{}.{}", "c".repeat(64), "e".repeat(64));
        let scope = ReceiptScope::new(&key, &view, ReceiptKind::Push);
        let sealed = scope.seal_reply(json!({"confirmation_id":raw})).unwrap();
        let id = sealed["confirmation_id"].as_str().unwrap();
        assert_eq!(scope.open(id).unwrap(), raw);
        assert!(scope.open(&raw).is_err());
        assert!(ReceiptScope::new(&key, &newer, ReceiptKind::Push).open(id).is_err());
        assert!(ReceiptScope::new(&key, &view, ReceiptKind::PullRequest).open(id).is_err());
        assert!(ReceiptScope::new("other", &view, ReceiptKind::Push).open(id).is_err());
        let request = serde_json::from_value(json!({"id":id,"confirm":"PUSH"})).unwrap();
        let opened = scope.open_publication(Some(request)).unwrap().unwrap();
        assert_eq!(serde_json::to_value(opened).unwrap(), json!({"id":raw,"confirm":"PUSH"}));
    }
}
