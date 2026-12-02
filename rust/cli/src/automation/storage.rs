//! Private scheduler configuration and state persistence (`schedules.json`
//! and `schedules.state.json`) stored exclusively inside operator settings.

use crate::runtime::RuntimeError;
use agent_bridge_missions::automation::{PersistedSchedulerState, ScheduleCatalogue};
use std::fs;
use std::path::Path;

pub(super) fn save_persisted_state(
    settings: &Path,
    state: &PersistedSchedulerState,
) -> Result<(), RuntimeError> {
    let bytes = state.encode().map_err(|_| "SCHEDULE_STATE_UNAVAILABLE")?;
    agent_bridge_lifecycle::write_operator_setting_state(settings, "schedules.state.json", &bytes)
        .map_err(|_| "SCHEDULE_STATE_UNAVAILABLE".into())
}

pub(super) fn load_schedule_catalogue(
    settings_dir: &Path,
) -> Result<(bool, ScheduleCatalogue), RuntimeError> {
    let path = settings_dir.join("schedules.json");
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((false, ScheduleCatalogue::empty()));
        }
        Err(_) => return Err("SCHEDULE_CATALOGUE_UNAVAILABLE".into()),
        Ok(_) => {}
    }
    let bytes = agent_bridge_lifecycle::read_operator_setting(settings_dir, "schedules.json")
        .map_err(|_| "SCHEDULE_CATALOGUE_UNAVAILABLE")?;
    let cat = ScheduleCatalogue::decode(&bytes).map_err(|e| format!("{e}"))?;
    Ok((true, cat))
}

pub(super) fn persisted_state_exists(settings_dir: &Path) -> Result<bool, RuntimeError> {
    match fs::symlink_metadata(settings_dir.join("schedules.state.json")) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("SCHEDULE_STATE_UNAVAILABLE".into()),
        Ok(_) => Ok(true),
    }
}

pub(super) fn load_persisted_state(
    settings_dir: &Path,
) -> Result<PersistedSchedulerState, RuntimeError> {
    if !persisted_state_exists(settings_dir)? {
        return Ok(PersistedSchedulerState::default());
    }
    let bytes = agent_bridge_lifecycle::read_operator_setting(settings_dir, "schedules.state.json")
        .map_err(|_| "SCHEDULE_STATE_UNAVAILABLE")?;
    PersistedSchedulerState::decode(&bytes).map_err(|e| format!("{e}").into())
}

// A stop has already fenced new review admission before reaching this
// bounded wait. Do not wait indefinitely for a caller that owns Core.
pub(crate) fn lock_stop_database(database: &crate::runtime::SharedCoreDatabase)
    -> Result<std::sync::MutexGuard<'_, agent_bridge_core::CoreDatabase>, RuntimeError> {
    use std::sync::TryLockError;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match database.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Err("AGENT_MISSION_UNAVAILABLE".into()),
        }
    }
}

/// A Core-completed subtask is not proof of a manager's cleanup. Check the
/// durable ledger independently of definition name, current adapter, and
/// actor handles, while the caller still owns the Core status observation.
pub(super) fn confirm_qualified_completion(
    settings: &Path, db: &agent_bridge_core::CoreDatabase, mission_id: &str, subtask_id: &str,
) -> Result<(), &'static str> {
    #[cfg(windows)]
    {
        let receipts = ReviewReceipts::load(settings).map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE")?;
        if let Some(receipt) = receipts.records.get(subtask_id)
            .filter(|receipt| receipt.mission_id == mission_id) {
            return if !receipt.cleanup_confirmed || matches!(receipt.status,
                ReceiptStatus::ReconciliationRequired | ReceiptStatus::CleanupPending) {
                Err("AGENT_MISSION_RECONCILIATION_REQUIRED")
            } else {
                Ok(())
            };
        }
    }
    #[cfg(not(windows))]
    match fs::symlink_metadata(settings.join("agent-reviews.state.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        // This platform cannot qualify a Windows review ledger.
        _ => return Err("AGENT_RECEIPTS_UNAVAILABLE"),
    }

    // Backward compatibility: manually completed work with no review intent
    // remains valid. An old intent without a cleanup ledger is not proof of
    // termination, even when the subtask's status was later changed.
    let key = format!("local-maintenance-codex-review-{subtask_id}-in_progress");
    let prior: i64 = db.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM operations WHERE mission_id=?1 AND idempotency_key=?2)",
        [mission_id, key.as_str()], |row| row.get(0),
    ).map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE")?;
    if prior != 0 { Err("AGENT_MISSION_RECONCILIATION_REQUIRED") } else { Ok(()) }
}

// No source, credentials, context handles, provider text or executable paths.
// Entries are keyed by the approved subtask, not a reusable definition name.
#[cfg(windows)]
mod review_receipts {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    const FILE: &str = "agent-reviews.state.json";
    const MAX_RECORDS: usize = 256;

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReviewReceipt {
        pub(crate) mission_id: String,
        pub(crate) run_id: String,
        pub(crate) task_revision: i64,
        pub(crate) status: ReceiptStatus,
        pub(crate) cleanup_confirmed: bool,
        pub(crate) exit_code: Option<i32>,
    }
    #[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum ReceiptStatus {
        ReconciliationRequired, Completed, Failed, Stopped, Stuck,
        ProtocolRefused, AssignmentChanged, CatalogueChanged, CleanupPending,
    }
    impl ReceiptStatus {
        pub(crate) fn terminal(code: &str) -> Self {
            match code {
                "completed" => Self::Completed, "failed" => Self::Failed,
                "stopped" => Self::Stopped, "stuck" => Self::Stuck,
                "protocol_refused" => Self::ProtocolRefused,
                "assignment_changed" => Self::AssignmentChanged,
                "catalogue_changed" => Self::CatalogueChanged,
                "cleanup_pending" => Self::CleanupPending,
                _ => Self::ReconciliationRequired,
            }
        }
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReviewReceipts {
        version: u32,
        pub(crate) records: BTreeMap<String, ReviewReceipt>,
    }
    impl Default for ReviewReceipts {
        fn default() -> Self { Self { version: 1, records: BTreeMap::new() } }
    }
    impl ReviewReceipts {
        fn valid(&self) -> bool {
            self.version == 1 && self.records.len() <= MAX_RECORDS && self.records.iter().all(|(sub, r)| {
                agent_bridge_missions::valid_id("sub", sub)
                    && agent_bridge_missions::valid_id("mis", &r.mission_id)
                    && r.run_id.len() == 32 && r.run_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    && r.task_revision >= 1
                    && (r.cleanup_confirmed || (r.status == ReceiptStatus::ReconciliationRequired && r.exit_code.is_none()))
            })
        }
        pub(crate) fn load(settings: &Path) -> Result<Self, RuntimeError> {
            match fs::symlink_metadata(settings.join(FILE)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
                Err(_) => return Err("AGENT_RECEIPTS_UNAVAILABLE".into()),
                Ok(_) => {},
            }
            let bytes = agent_bridge_lifecycle::read_agent_review_state(settings)
                .map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE")?;
            let text = std::str::from_utf8(&bytes).map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE")?;
            let parsed = agent_bridge_gateway::modern::parse_unique(text).map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE")?;
            let value: Self = serde_json::from_value(parsed).map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE")?;
            if !value.valid() { return Err("AGENT_RECEIPTS_UNAVAILABLE".into()); }
            Ok(value)
        }
        pub(crate) fn save(&self, settings: &Path) -> Result<(), RuntimeError> {
            if !self.valid() { return Err("AGENT_RECEIPTS_UNAVAILABLE".into()); }
            let bytes = serde_json::to_vec(self).map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE")?;
            agent_bridge_lifecycle::write_agent_review_state(settings, &bytes)
                .map_err(|_| "AGENT_RECEIPTS_UNAVAILABLE".into())
        }
        pub(crate) fn reserve(&mut self, subtask: &str, receipt: ReviewReceipt) -> Result<(), RuntimeError> {
            if self.records.contains_key(subtask) { return Err("AGENT_MISSION_RECONCILIATION_REQUIRED".into()); }
            if self.records.len() >= MAX_RECORDS { return Err("AGENT_RECEIPTS_UNAVAILABLE".into()); }
            self.records.insert(subtask.to_owned(), receipt);
            Ok(())
        }
    }
    #[cfg(test)]
    #[test]
    fn unresolved_intent_round_trip_never_claims_cleanup_or_accepts_a_second_run() {
        let sub = format!("sub_{}", "a".repeat(32));
        let mut ledger = ReviewReceipts::default();
        let receipt = ReviewReceipt { mission_id: format!("mis_{}", "b".repeat(32)),
            run_id: "c".repeat(32), task_revision: 2, status: ReceiptStatus::ReconciliationRequired,
            cleanup_confirmed: false, exit_code: None };
        ledger.reserve(&sub, receipt.clone()).unwrap();
        let bytes = serde_json::to_vec(&ledger).unwrap();
        let mut recovered: ReviewReceipts = serde_json::from_slice(&bytes).unwrap();
        assert!(recovered.valid());
        assert!(!recovered.records[&sub].cleanup_confirmed);
        assert!(recovered.records[&sub].status == ReceiptStatus::ReconciliationRequired);
        assert!(recovered.reserve(&sub, receipt).is_err());
        assert!(!String::from_utf8(bytes).unwrap().contains("context_handle"));
    }

}
#[cfg(windows)]
pub(crate) use review_receipts::{ReceiptStatus, ReviewReceipt, ReviewReceipts};
