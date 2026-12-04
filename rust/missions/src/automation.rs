//! Deterministic Goal-and-Loop execution and recurring local schedule
//! coordination built directly on Core schema-v7 missions, subtasks,
//! checkpoints, and scheduler_control.
//!
//! Shared authority, clock, targets and handoff types live here. The private
//! goal_loop module owns iteration policy and execution; schedule owns UTC
//! rules, admission and persisted scheduler state. Public paths stay here.

mod goal_loop;
mod schedule;

pub use goal_loop::{
    LoopLimits, sanitize_reason_code, LoopNotification, LoopNotifier, NoopNotifier, LoopStopReason, IterationRequest, IterationOutcome, IterationControl, LoopExecutor, LoopEvent, LoopRunSummary, GoalLoopTarget, GoalLoopConfig, run_goal_loop,
};

pub use schedule::{
    MissedRunPolicy, ScheduleWeekday, ScheduleRule, ScheduleConfig, ScheduleCatalogue, ScheduleRunStatus, ScheduleRunResult, PersistedScheduleState, PersistedSchedulerState, ScheduleRefusal, ScheduleRunLease, ScheduleView, SchedulerSnapshot, AutomationScheduler,
};

use crate::store::{sha256_hex, valid_id};
use crate::subtask::MissionSubtask;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_CONCURRENT_LIMIT: usize = 16;
pub const MAX_SCHEDULES: usize = 64;
pub const MAX_LOOP_EVENTS: usize = 64;
pub const MAX_SCHEDULE_EVENTS: usize = 16;
pub const MAX_RECENT_LOOPS: usize = 20;
pub const MAX_HANDOFF_BYTES: usize = 4096;
pub const MAX_CATALOGUE_BYTES: usize = 65_536;
pub const EMERGENCY_STOP_SCOPE: &str = "global";
const AUTOMATION_SCOPE: &str = "automation";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AutomationError {
    pub code: &'static str,
    pub message: String,
}

impl AutomationError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl fmt::Display for AutomationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AutomationError {}

impl From<crate::BridgeError> for AutomationError {
    fn from(err: crate::BridgeError) -> Self {
        Self::new(err.code, err.message)
    }
}

impl From<rusqlite::Error> for AutomationError {
    fn from(_: rusqlite::Error) -> Self {
        Self::new("DATABASE_ERROR", "SQLite scheduler or mission operation failed.")
    }
}

/// Time source abstraction enabling deterministic unit and integration tests.
pub trait AutomationClock: Send + Sync {
    fn now_unix_secs(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl AutomationClock for SystemClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Deterministic test clock controlled explicitly by test suites.
#[derive(Debug)]
pub struct ManualClock {
    now: AtomicU64,
}

impl ManualClock {
    pub fn new(unix_secs: u64) -> Self {
        Self { now: AtomicU64::new(unix_secs) }
    }

    pub fn set(&self, unix_secs: u64) {
        self.now.store(unix_secs, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_secs: u64) {
        self.now.fetch_add(delta_secs, Ordering::SeqCst);
    }
}

impl AutomationClock for ManualClock {
    fn now_unix_secs(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

pub fn format_utc_rfc3339(unix_secs: u64) -> String {
    let clamped = unix_secs.min(i64::MAX as u64) as i64;
    DateTime::<Utc>::from_timestamp(clamped, 0)
        .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
        .to_rfc3339()
}

/// Permission level mirror matching `agent_bridge_desktop::DesktopProfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutomationProfile {
    ReadOnly,
    WorkspaceWrite,
    FullControl,
    FullyUnlocked,
}

impl AutomationProfile {
    pub fn rank(self) -> u8 {
        match self {
            Self::ReadOnly => 0,
            Self::WorkspaceWrite => 1,
            Self::FullControl => 2,
            Self::FullyUnlocked => 3,
        }
    }

    pub fn exceeds(self, ceiling: Self) -> bool {
        self.rank() > ceiling.rank()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::FullControl => "full-control",
            Self::FullyUnlocked => "fully-unlocked",
        }
    }
}

/// Minimal contract matching #169 (`agents.json`) approved local definitions.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsCatalogue {
    pub version: u32,
    pub max_concurrent: usize,
    pub definitions: Vec<ApprovedAgentDefinition>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedAgentDefinition {
    pub name: String,
    pub approved: bool,
    pub executable: String,
    pub sha256: String,
    pub arguments: Vec<String>,
    pub model: String,
    pub effort: String,
    pub max_concurrent: usize,
}

#[derive(Debug, Clone)]
pub struct ValidatedAgentsCatalogue {
    pub digest: String,
    pub max_concurrent: usize,
    pub approved_names: HashSet<String>,
}

impl ValidatedAgentsCatalogue {
    pub fn empty_unconfigured() -> Self {
        Self {
            digest: String::new(),
            max_concurrent: 1,
            approved_names: HashSet::new(),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AutomationError> {
        if bytes.len() > MAX_CATALOGUE_BYTES {
            return Err(AutomationError::new("AGENT_CATALOGUE_LIMIT", "Agents catalogue exceeds limit."));
        }
        let raw: AgentsCatalogue = serde_json::from_slice(bytes)
            .map_err(|_| AutomationError::new("AGENT_CATALOGUE_INVALID", "Invalid agents catalogue JSON."))?;
        if raw.version != 1 || !(1..=MAX_CONCURRENT_LIMIT).contains(&raw.max_concurrent) {
            return Err(AutomationError::new("AGENT_CATALOGUE_INVALID", "Invalid agents catalogue version or concurrency limit."));
        }
        let mut approved_names = HashSet::new();
        for def in raw.definitions {
            if !valid_identifier(&def.name, 96) {
                return Err(AutomationError::new("AGENT_DEFINITION_INVALID", "Invalid agent definition name."));
            }
            if def.approved {
                if def.executable.is_empty()
                    || def.sha256.len() != 64
                    || !def.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    || !(1..=raw.max_concurrent).contains(&def.max_concurrent)
                {
                    return Err(AutomationError::new("AGENT_DEFINITION_INVALID", "Invalid approved agent definition."));
                }
                let lower = def.name.to_ascii_lowercase();
                if !approved_names.insert(lower) {
                    return Err(AutomationError::new("AGENT_DEFINITION_DUPLICATE", "Duplicate approved agent definition."));
                }
            }
        }
        Ok(Self {
            digest: sha256_hex(bytes),
            max_concurrent: raw.max_concurrent,
            approved_names,
        })
    }

    pub fn is_approved(&self, definition: &str) -> bool {
        self.approved_names.contains(&definition.to_ascii_lowercase())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionTemplate {
    pub goal: String,
    pub subtasks: Vec<String>,
}

impl MissionTemplate {
    pub fn validate(&self) -> Result<(), AutomationError> {
        if !safe_static_text(&self.goal, 1, 512) {
            return Err(AutomationError::new("INVALID_MISSION_TEMPLATE", "Template goal must be 1..=512 non-control chars."));
        }
        if !(1..=16).contains(&self.subtasks.len()) {
            return Err(AutomationError::new("INVALID_MISSION_TEMPLATE", "Template requires 1..=16 subtasks."));
        }
        for subtask in &self.subtasks {
            if !safe_static_text(subtask, 1, 256) {
                return Err(AutomationError::new("INVALID_MISSION_TEMPLATE", "Template subtask must be 1..=256 non-control chars."));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExistingMissionTarget {
    pub mission_id: String,
    pub subtask_id: String,
}

impl ExistingMissionTarget {
    pub fn validate(&self) -> Result<(), AutomationError> {
        if !valid_id("mis", &self.mission_id) || !valid_id("sub", &self.subtask_id) {
            return Err(AutomationError::new(
                "INVALID_EXISTING_MISSION_TARGET",
                "Existing mission target requires valid mission_id and subtask_id.",
            ));
        }
        Ok(())
    }
}

fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && !value.to_ascii_lowercase().contains("ctx_")
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn safe_static_text(value: &str, min_len: usize, max_len: usize) -> bool {
    let trimmed = value.trim();
    trimmed.len() >= min_len
        && value.len() <= max_len
        && !value.chars().any(char::is_control)
}

/// Redacted handoff projection aligned with the 4096-byte safe boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedHandoff {
    pub handoff: String,
    pub truncated: bool,
    pub max_bytes: usize,
}

pub trait HandoffProjector: Send + Sync {
    fn project(&self, conn: &Connection, mission_id: &str) -> Result<RedactedHandoff, AutomationError>;
}

#[derive(Debug, Default)]
pub struct MinimalRedactedHandoff;

impl HandoffProjector for MinimalRedactedHandoff {
    fn project(&self, conn: &Connection, mission_id: &str) -> Result<RedactedHandoff, AutomationError> {
        if !valid_id("mis", mission_id) {
            return Err(AutomationError::new("INVALID_MISSION_ID", "Malformed mission ID for handoff."));
        }
        let mission: Option<(String, i64)> = conn
            .query_row(
                "SELECT status, current_revision FROM missions WHERE mission_id=?1",
                [mission_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (status, revision) = mission.ok_or_else(|| {
            AutomationError::new("MISSION_NOT_FOUND", "Mission missing during handoff projection.")
        })?;

        let mut cp_stmt = conn.prepare(
            "SELECT summary FROM mission_checkpoints WHERE mission_id=?1 \
             AND (summary GLOB 'loop:*' OR summary GLOB 'handoff:*') \
             ORDER BY revision DESC LIMIT 3",
        )?;
        let checkpoints: Vec<String> = cp_stmt
            .query_map([mission_id], |r| r.get::<_, String>(0))?
            .filter_map(std::result::Result::ok)
            .map(|s| s.chars().take(96).collect())
            .collect();

        let mut sub_stmt = conn.prepare(
            "WITH latest AS (SELECT MAX(event_seq) AS event_seq FROM events \
              WHERE mission_id=?1 AND event_type='mission.subtask' GROUP BY payload_redacted) \
             SELECT o.result_json FROM latest JOIN events e ON e.event_seq=latest.event_seq \
             JOIN operations o ON o.operation_id=e.operation_id AND o.mission_id=e.mission_id \
             ORDER BY e.event_seq LIMIT 21",
        )?;
        let mut open_ids = Vec::new();
        let mut completed_count = 0usize;
        let mut truncated = false;
        let mut rows = sub_stmt.query([mission_id])?;
        while let Some(row) = rows.next()? {
            if open_ids.len() + completed_count >= 20 {
                truncated = true;
                break;
            }
            let raw: String = row.get(0)?;
            if let Ok(sub) = serde_json::from_str::<MissionSubtask>(&raw) {
                if sub.status == "completed" {
                    completed_count += 1;
                } else {
                    open_ids.push(sub.subtask_id);
                }
            }
        }

        // Project strictly safe identifiers, counters, and closed checkpoint codes.
        let mut value = serde_json::json!({
            "mission_id": mission_id,
            "status": status,
            "revision": revision,
            "completed_subtasks": completed_count,
            "open_subtasks": open_ids,
            "recent_checkpoints": checkpoints,
            "truncated": truncated,
        });
        let mut encoded = serde_json::to_string(&value).unwrap_or_default();
        if encoded.len() > MAX_HANDOFF_BYTES {
            truncated = true;
            value["truncated"] = serde_json::Value::Bool(true);
            value["open_subtasks"] = serde_json::Value::Array(Vec::new());
            value["recent_checkpoints"] = serde_json::Value::Array(Vec::new());
            encoded = serde_json::to_string(&value).unwrap_or_default();
            if encoded.len() > MAX_HANDOFF_BYTES {
                encoded.truncate(MAX_HANDOFF_BYTES);
                while !encoded.is_char_boundary(encoded.len()) {
                    encoded.pop();
                }
            }
        }
        Ok(RedactedHandoff {
            handoff: encoded,
            truncated,
            max_bytes: MAX_HANDOFF_BYTES,
        })
    }
}

pub fn read_emergency_stop(conn: &Connection) -> Result<bool, AutomationError> {
    let flagged: i64 = conn.query_row(
        "SELECT COALESCE(MAX(emergency_stop), 0) FROM scheduler_control WHERE scope IN (?1, ?2)",
        params![EMERGENCY_STOP_SCOPE, AUTOMATION_SCOPE],
        |row| row.get(0),
    )?;
    Ok(flagged != 0)
}

pub fn write_emergency_stop(
    conn: &Connection,
    stopped: bool,
    now_unix: u64,
) -> Result<(), AutomationError> {
    let ts = format_utc_rfc3339(now_unix);
    conn.execute(
        "INSERT INTO scheduler_control(scope, emergency_stop, updated_at) VALUES(?1, ?2, ?3) \
         ON CONFLICT(scope) DO UPDATE SET emergency_stop=excluded.emergency_stop, updated_at=excluded.updated_at",
        params![EMERGENCY_STOP_SCOPE, i64::from(stopped), ts],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
