//! UTC slot rules, validated configuration, persisted state and scheduler admission.

use super::{
    format_utc_rfc3339, read_emergency_stop, safe_static_text, valid_identifier,
    write_emergency_stop, AutomationError, AutomationProfile, ExistingMissionTarget,
    LoopEvent, LoopLimits, LoopRunSummary, LoopStopReason, MissionTemplate,
    ValidatedAgentsCatalogue, MAX_CATALOGUE_BYTES, MAX_CONCURRENT_LIMIT,
    MAX_RECENT_LOOPS, MAX_SCHEDULES, MAX_SCHEDULE_EVENTS,
};
use chrono::{DateTime, Datelike, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissedRunPolicy {
    Skip,
    RunOnceOnStart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleWeekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl ScheduleWeekday {
    fn to_chrono(self) -> chrono::Weekday {
        match self {
            Self::Mon => chrono::Weekday::Mon,
            Self::Tue => chrono::Weekday::Tue,
            Self::Wed => chrono::Weekday::Wed,
            Self::Thu => chrono::Weekday::Thu,
            Self::Fri => chrono::Weekday::Fri,
            Self::Sat => chrono::Weekday::Sat,
            Self::Sun => chrono::Weekday::Sun,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScheduleRule {
    EveryMinutes { minutes: u32 },
    DailyUtc { hour: u8, minute: u8 },
    WeeklyUtc { weekday: ScheduleWeekday, hour: u8, minute: u8 },
}

impl ScheduleRule {
    pub fn validate(&self) -> Result<(), AutomationError> {
        match *self {
            Self::EveryMinutes { minutes } => {
                if !(1..=10_080).contains(&minutes) {
                    return Err(AutomationError::new("INVALID_SCHEDULE_RULE", "Interval minutes must be 1..=10080."));
                }
            }
            Self::DailyUtc { hour, minute } => {
                if hour > 23 || minute > 59 {
                    return Err(AutomationError::new("INVALID_SCHEDULE_RULE", "Daily UTC rule requires hour 0..=23 and minute 0..=59."));
                }
            }
            Self::WeeklyUtc { hour, minute, .. } => {
                if hour > 23 || minute > 59 {
                    return Err(AutomationError::new("INVALID_SCHEDULE_RULE", "Weekly UTC rule requires hour 0..=23 and minute 0..=59."));
                }
            }
        }
        Ok(())
    }

    pub fn summary(&self) -> String {
        match *self {
            Self::EveryMinutes { minutes } => format!("every {minutes}m"),
            Self::DailyUtc { hour, minute } => format!("daily {hour:02}:{minute:02} UTC"),
            Self::WeeklyUtc { weekday, hour, minute } => {
                format!("weekly {} {hour:02}:{minute:02} UTC", weekday.as_str())
            }
        }
    }

    /// Most recent UTC schedule slot at or before `unix_secs`.
    pub fn most_recent_slot(&self, unix_secs: u64) -> Option<u64> {
        match *self {
            Self::EveryMinutes { minutes } => {
                let period = u64::from(minutes).saturating_mul(60);
                if period == 0 { None } else { Some(unix_secs - (unix_secs % period)) }
            }
            Self::DailyUtc { hour, minute } => {
                let dt = DateTime::<Utc>::from_timestamp(unix_secs.min(i64::MAX as u64) as i64, 0)?;
                let today_slot = dt
                    .date_naive()
                    .and_hms_opt(u32::from(hour), u32::from(minute), 0)?
                    .and_utc()
                    .timestamp();
                if today_slot <= unix_secs as i64 {
                    u64::try_from(today_slot).ok()
                } else {
                    u64::try_from(today_slot - 86_400).ok()
                }
            }
            Self::WeeklyUtc { weekday, hour, minute } => {
                let dt = DateTime::<Utc>::from_timestamp(unix_secs.min(i64::MAX as u64) as i64, 0)?;
                let cur_day = dt.weekday().num_days_from_monday() as i64;
                let target_day = weekday.to_chrono().num_days_from_monday() as i64;
                let days_back = (cur_day - target_day).rem_euclid(7);
                let candidate_date = dt.date_naive() - chrono::Duration::days(days_back);
                let candidate_ts = candidate_date
                    .and_hms_opt(u32::from(hour), u32::from(minute), 0)?
                    .and_utc()
                    .timestamp();
                if candidate_ts <= unix_secs as i64 {
                    u64::try_from(candidate_ts).ok()
                } else {
                    u64::try_from(candidate_ts - 7 * 86_400).ok()
                }
            }
        }
    }

    /// Next UTC schedule slot strictly after `after_unix_secs`.
    pub fn next_slot(&self, after_unix_secs: u64) -> Option<u64> {
        let recent = self.most_recent_slot(after_unix_secs)?;
        let step = match *self {
            Self::EveryMinutes { minutes } => u64::from(minutes).saturating_mul(60),
            Self::DailyUtc { .. } => 86_400,
            Self::WeeklyUtc { .. } => 7 * 86_400,
        };
        recent.checked_add(step)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub definition: String,
    pub profile: AutomationProfile,
    pub rule: ScheduleRule,
    pub missed_policy: MissedRunPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_template: Option<MissionTemplate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_mission: Option<ExistingMissionTarget>,
    pub loop_limits: LoopLimits,
}

impl ScheduleConfig {
    pub fn validate(&self) -> Result<(), AutomationError> {
        if !valid_identifier(&self.id, 64) {
            return Err(AutomationError::new("INVALID_SCHEDULE", "Invalid schedule identifier."));
        }
        if !safe_static_text(&self.label, 1, 120) {
            return Err(AutomationError::new("INVALID_SCHEDULE", "Invalid schedule label."));
        }
        if !valid_identifier(&self.definition, 96) {
            return Err(AutomationError::new("INVALID_SCHEDULE", "Invalid schedule definition name."));
        }
        self.rule.validate()?;
        match (&self.mission_template, &self.existing_mission) {
            (Some(template), None) => template.validate()?,
            (None, Some(existing)) => existing.validate()?,
            _ => {
                return Err(AutomationError::new(
                    "INVALID_SCHEDULE_TARGET",
                    "Schedule must specify exactly one of mission_template or existing_mission.",
                ));
            }
        }
        self.loop_limits.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleCatalogue {
    pub version: u32,
    pub max_concurrent: usize,
    pub schedules: Vec<ScheduleConfig>,
}

impl ScheduleCatalogue {
    pub fn empty() -> Self {
        Self { version: 1, max_concurrent: 1, schedules: Vec::new() }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AutomationError> {
        if bytes.len() > MAX_CATALOGUE_BYTES {
            return Err(AutomationError::new("SCHEDULE_CATALOGUE_LIMIT", "Schedule catalogue exceeds limit."));
        }
        let cat: Self = serde_json::from_slice(bytes)
            .map_err(|_| AutomationError::new("SCHEDULE_CATALOGUE_INVALID", "Invalid schedule catalogue JSON."))?;
        if cat.version != 1
            || !(1..=MAX_CONCURRENT_LIMIT).contains(&cat.max_concurrent)
            || cat.schedules.len() > MAX_SCHEDULES
        {
            return Err(AutomationError::new("SCHEDULE_CATALOGUE_INVALID", "Invalid schedule catalogue header or count."));
        }
        let mut ids = HashSet::new();
        for item in &cat.schedules {
            item.validate()?;
            if !ids.insert(item.id.clone()) {
                return Err(AutomationError::new("DUPLICATE_SCHEDULE", "Duplicate schedule identifier."));
            }
        }
        Ok(cat)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleRunStatus {
    Completed,
    Stopped,
    Refused,
    SkippedMissed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleRunResult {
    pub status: ScheduleRunStatus,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
    pub iterations: u32,
    pub finished_at_utc: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedScheduleState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled_override: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scheduled_slot: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_mission_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_result: Option<ScheduleRunResult>,
    #[serde(default)]
    pub recent_events: Vec<LoopEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedSchedulerState {
    pub version: u32,
    #[serde(default)]
    pub emergency_stop: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_unix: Option<u64>,
    #[serde(default)]
    pub schedules: BTreeMap<String, PersistedScheduleState>,
    #[serde(default)]
    pub recent_loops: Vec<LoopRunSummary>,
}

impl Default for PersistedSchedulerState {
    fn default() -> Self {
        Self {
            version: 1,
            emergency_stop: false,
            last_seen_unix: None,
            schedules: BTreeMap::new(),
            recent_loops: Vec::new(),
        }
    }
}

impl PersistedSchedulerState {
    pub fn decode(bytes: &[u8]) -> Result<Self, AutomationError> {
        let parsed: Self = serde_json::from_slice(bytes)
            .map_err(|_| AutomationError::new("SCHEDULE_STATE_INVALID", "Invalid persisted schedule state."))?;
        if parsed.version != 1 {
            return Err(AutomationError::new("SCHEDULE_STATE_INVALID", "Unsupported schedule state version."));
        }
        Ok(parsed)
    }

    pub fn encode(&self) -> Result<Vec<u8>, AutomationError> {
        serde_json::to_vec(self)
            .map_err(|_| AutomationError::new("SCHEDULE_STATE_ENCODE", "Failed to serialize schedule state."))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleRefusal {
    NotFound,
    Disabled,
    EmergencyStopped,
    AlreadyRunning,
    ConcurrencyLimitReached,
    DefinitionNotApproved,
    ProfileCeilingExceeded,
    TemplateAdmissionRefused(&'static str),
    StateUnavailable,
    SlotAlreadyClaimed,
}

impl ScheduleRefusal {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::NotFound => "SCHEDULE_NOT_FOUND",
            Self::Disabled => "SCHEDULE_DISABLED",
            Self::EmergencyStopped => "EMERGENCY_STOP_ACTIVE",
            Self::AlreadyRunning => "SCHEDULE_ALREADY_RUNNING",
            Self::ConcurrencyLimitReached => "CONCURRENCY_LIMIT_REACHED",
            Self::DefinitionNotApproved => "DEFINITION_NOT_APPROVED",
            Self::ProfileCeilingExceeded => "PROFILE_CEILING_EXCEEDED",
            Self::TemplateAdmissionRefused(code) => code,
            Self::StateUnavailable => "SCHEDULE_STATE_UNAVAILABLE",
            Self::SlotAlreadyClaimed => "SCHEDULE_SLOT_ALREADY_CLAIMED",
        }
    }
}

pub struct ScheduleRunLease {
    pub schedule: ScheduleConfig,
    pub scheduled_slot: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScheduleView {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub definition: String,
    pub definition_approved: bool,
    pub profile: AutomationProfile,
    pub profile_allowed: bool,
    pub rule: ScheduleRule,
    pub rule_summary: String,
    pub missed_policy: MissedRunPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_mission_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_subtask_id: Option<String>,
    pub running: bool,
    pub pending_catchup: bool,
    pub next_run_utc: Option<String>,
    pub last_result: Option<ScheduleRunResult>,
    pub recent_events: Vec<LoopEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchedulerSnapshot {
    pub configured: bool,
    pub emergency_stop: bool,
    pub max_concurrent: usize,
    pub active_count: usize,
    pub schedules: Vec<ScheduleView>,
    pub recent_loops: Vec<LoopRunSummary>,
}

/// Deterministic in-memory scheduler state paired with restart-recoverable JSON state.
#[derive(Clone)]
pub struct AutomationScheduler {
    configured: bool,
    catalogue: ScheduleCatalogue,
    agents: ValidatedAgentsCatalogue,
    startup_ceiling: AutomationProfile,
    state: PersistedSchedulerState,
    active_schedules: HashSet<String>,
    pending_catchup: HashSet<String>,
}

impl AutomationScheduler {
    pub fn new(
        configured: bool,
        catalogue: ScheduleCatalogue,
        agents: ValidatedAgentsCatalogue,
        startup_ceiling: AutomationProfile,
        state: PersistedSchedulerState,
    ) -> Self {
        Self {
            configured,
            catalogue,
            agents,
            startup_ceiling,
            state,
            active_schedules: HashSet::new(),
            pending_catchup: HashSet::new(),
        }
    }

    pub fn effective_max_concurrent(&self) -> usize {
        self.catalogue
            .max_concurrent
            .min(self.agents.max_concurrent)
            .clamp(1, MAX_CONCURRENT_LIMIT)
    }

    pub fn is_emergency_stopped(&self) -> bool {
        self.state.emergency_stop
    }

    pub fn active_count(&self) -> usize {
        self.active_schedules.len()
    }

    /// Immutable registered identifiers for the native reduction selector.
    pub fn registered_schedule_ids(&self) -> impl Iterator<Item=&str> {
        self.catalogue.schedules.iter().map(|schedule| schedule.id.as_str())
    }

    pub fn is_template_schedule(&self, schedule_id: &str) -> bool {
        self.catalogue.schedules.iter().any(|schedule|
            schedule.id == schedule_id && schedule.mission_template.is_some())
    }

    /// Reconciles missed slots across Bridge restarts without duplicating catch-up work.
    pub fn recover_on_start(&mut self, db: &Connection, now_unix: u64) -> Result<(), AutomationError> {
        let db_stop = read_emergency_stop(db)?;
        self.state.emergency_stop |= db_stop;
        let baseline = self.state.last_seen_unix;

        for schedule in &self.catalogue.schedules {
            let entry = self.state.schedules.entry(schedule.id.clone()).or_default();
            let enabled = entry.enabled_override.unwrap_or(schedule.enabled);
            let latest_slot = schedule.rule.most_recent_slot(now_unix);
            let reference = entry.last_scheduled_slot.or(baseline);

            if !enabled {
                if let Some(slot) = latest_slot {
                    entry.last_scheduled_slot.get_or_insert(slot);
                }
                continue;
            }

            if let (Some(prev), Some(slot)) = (reference, latest_slot) {
                if slot > prev {
                    match schedule.missed_policy {
                        MissedRunPolicy::Skip => {
                            entry.last_scheduled_slot = Some(slot);
                            entry.last_result = Some(ScheduleRunResult {
                                status: ScheduleRunStatus::SkippedMissed,
                                reason: "missed_slots_skipped".into(),
                                mission_id: entry.last_mission_id.clone(),
                                iterations: 0,
                                finished_at_utc: format_utc_rfc3339(now_unix),
                            });
                        }
                        MissedRunPolicy::RunOnceOnStart => {
                            if !self.state.emergency_stop {
                                self.pending_catchup.insert(schedule.id.clone());
                            } else {
                                entry.last_scheduled_slot = Some(slot);
                            }
                        }
                    }
                }
            } else if let Some(slot) = latest_slot {
                entry.last_scheduled_slot = Some(slot);
            }
        }

        self.state.last_seen_unix = Some(now_unix);
        Ok(())
    }

    pub fn persistable_state(&self) -> &PersistedSchedulerState {
        &self.state
    }

    pub fn set_enabled(&mut self, schedule_id: &str, enabled: bool) -> Result<(), AutomationError> {
        if !self.catalogue.schedules.iter().any(|s| s.id == schedule_id) {
            return Err(AutomationError::new("SCHEDULE_NOT_FOUND", "Unknown schedule identifier."));
        }
        let entry = self.state.schedules.entry(schedule_id.to_owned()).or_default();
        entry.enabled_override = Some(enabled);
        if !enabled {
            self.pending_catchup.remove(schedule_id);
        }
        Ok(())
    }

    pub fn set_emergency_stop(
        &mut self,
        conn: &Connection,
        stopped: bool,
        now_unix: u64,
    ) -> Result<(), AutomationError> {
        write_emergency_stop(conn, stopped, now_unix)?;
        self.stage_emergency_stop(stopped);
        Ok(())
    }

    pub fn stage_emergency_stop(&mut self, stopped: bool) {
        self.state.emergency_stop = stopped;
        if stopped {
            self.pending_catchup.clear();
        }
    }

    pub fn due_schedule_ids(&self, now_unix: u64) -> Vec<(String, Option<u64>)> {
        if self.state.emergency_stop {
            return Vec::new();
        }
        let mut due = Vec::new();
        for schedule in &self.catalogue.schedules {
            let entry = self.state.schedules.get(&schedule.id);
            let enabled = entry.and_then(|e| e.enabled_override).unwrap_or(schedule.enabled);
            if !enabled {
                continue;
            }
            if self.pending_catchup.contains(&schedule.id) {
                let slot = schedule.rule.most_recent_slot(now_unix);
                due.push((schedule.id.clone(), slot));
                continue;
            }
            if let Some(slot) = schedule.rule.most_recent_slot(now_unix) {
                let already_ran = entry
                    .and_then(|e| e.last_scheduled_slot)
                    .is_some_and(|prev| slot <= prev);
                if !already_ran {
                    due.push((schedule.id.clone(), Some(slot)));
                }
            }
        }
        due
    }

    pub fn try_begin_run(
        &mut self,
        schedule_id: &str,
        scheduled_slot: Option<u64>,
        manual: bool,
        now_unix: u64,
    ) -> Result<ScheduleRunLease, ScheduleRefusal> {
        let Some(schedule) = self.catalogue.schedules.iter().find(|s| s.id == schedule_id).cloned() else {
            return Err(ScheduleRefusal::NotFound);
        };
        if self.state.emergency_stop {
            return Err(ScheduleRefusal::EmergencyStopped);
        }
        let enabled = self
            .state
            .schedules
            .get(schedule_id)
            .and_then(|e| e.enabled_override)
            .unwrap_or(schedule.enabled);
        if !manual && !enabled {
            return Err(ScheduleRefusal::Disabled);
        }
        if !self.agents.is_approved(&schedule.definition) {
            return Err(ScheduleRefusal::DefinitionNotApproved);
        }
        if schedule.profile.exceeds(self.startup_ceiling) {
            return Err(ScheduleRefusal::ProfileCeilingExceeded);
        }
        if self.active_schedules.contains(schedule_id) {
            return Err(ScheduleRefusal::AlreadyRunning);
        }
        if !manual && scheduled_slot.is_some_and(|slot| {
            self.state.schedules.get(schedule_id).and_then(|entry| entry.last_scheduled_slot)
                .is_some_and(|previous| slot <= previous)
        }) {
            return Err(ScheduleRefusal::SlotAlreadyClaimed);
        }
        if self.active_schedules.len() >= self.effective_max_concurrent() {
            return Err(ScheduleRefusal::ConcurrencyLimitReached);
        }

        self.active_schedules.insert(schedule.id.clone());
        self.pending_catchup.remove(&schedule.id);
        let entry = self.state.schedules.entry(schedule.id.clone()).or_default();
        if let Some(slot) = scheduled_slot {
            entry.last_scheduled_slot = Some(slot);
        }
        self.state.last_seen_unix = Some(now_unix);
        Ok(ScheduleRunLease { schedule, scheduled_slot })
    }

    /// Release an admitted slot when a template was refused before any
    /// mission was prepared. Do not replace the last execution receipt.
    /// Keep an already persisted slot claim to prevent replay after restart.
    pub fn abandon_uncreated_run(&mut self, lease: ScheduleRunLease) {
        self.active_schedules.remove(&lease.schedule.id);
    }

    pub fn finish_run(&mut self, lease: ScheduleRunLease, summary: &LoopRunSummary, now_unix: u64) {
        self.active_schedules.remove(&lease.schedule.id);
        self.state.last_seen_unix = Some(now_unix);

        let entry = self.state.schedules.entry(lease.schedule.id.clone()).or_default();
        entry.last_run_unix = Some(now_unix);
        entry.last_mission_id = Some(summary.mission_id.clone());
        let status = if summary.stop_reason == LoopStopReason::Completed {
            ScheduleRunStatus::Completed
        } else {
            ScheduleRunStatus::Stopped
        };
        entry.last_result = Some(ScheduleRunResult {
            status,
            reason: summary.detail_code.clone().unwrap_or_else(|| summary.stop_reason.as_code().to_owned()),
            mission_id: Some(summary.mission_id.clone()),
            iterations: summary.iterations,
            finished_at_utc: summary.finished_at_utc.clone(),
        });
        entry.recent_events = summary
            .events
            .iter()
            .rev()
            .take(MAX_SCHEDULE_EVENTS)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        if self.state.recent_loops.len() >= MAX_RECENT_LOOPS {
            self.state.recent_loops.remove(0);
        }
        self.state.recent_loops.push(summary.clone());
    }

    pub fn record_refusal(&mut self, schedule_id: &str, refusal: ScheduleRefusal, now_unix: u64) {
        if let Some(entry) = self.state.schedules.get_mut(schedule_id) {
            entry.last_result = Some(ScheduleRunResult {
                status: ScheduleRunStatus::Refused,
                reason: refusal.as_code().to_owned(),
                mission_id: entry.last_mission_id.clone(),
                iterations: 0,
                finished_at_utc: format_utc_rfc3339(now_unix),
            });
        } else if self.catalogue.schedules.iter().any(|s| s.id == schedule_id) {
            self.state.schedules.insert(
                schedule_id.to_owned(),
                PersistedScheduleState {
                    last_result: Some(ScheduleRunResult {
                        status: ScheduleRunStatus::Refused,
                        reason: refusal.as_code().to_owned(),
                        mission_id: None,
                        iterations: 0,
                        finished_at_utc: format_utc_rfc3339(now_unix),
                    }),
                    ..Default::default()
                },
            );
        }
    }

    pub fn snapshot(&self, now_unix: u64) -> SchedulerSnapshot {
        let schedules = self
            .catalogue
            .schedules
            .iter()
            .map(|schedule| {
                let entry = self.state.schedules.get(&schedule.id);
                let enabled = entry.and_then(|e| e.enabled_override).unwrap_or(schedule.enabled);
                let next_run_utc = if enabled && !self.state.emergency_stop {
                    schedule.rule.next_slot(now_unix).map(format_utc_rfc3339)
                } else {
                    None
                };
                ScheduleView {
                    id: schedule.id.clone(),
                    label: schedule.label.clone(),
                    enabled,
                    definition: schedule.definition.clone(),
                    definition_approved: self.agents.is_approved(&schedule.definition),
                    profile: schedule.profile,
                    profile_allowed: !schedule.profile.exceeds(self.startup_ceiling),
                    rule: schedule.rule.clone(),
                    rule_summary: schedule.rule.summary(),
                    missed_policy: schedule.missed_policy,
                    target_mission_id: schedule.existing_mission.as_ref().map(|t| t.mission_id.clone()),
                    target_subtask_id: schedule.existing_mission.as_ref().map(|t| t.subtask_id.clone()),
                    running: self.active_schedules.contains(&schedule.id),
                    pending_catchup: self.pending_catchup.contains(&schedule.id),
                    next_run_utc,
                    last_result: entry.and_then(|e| e.last_result.clone()),
                    recent_events: entry.map(|e| e.recent_events.clone()).unwrap_or_default(),
                }
            })
            .collect();

        SchedulerSnapshot {
            configured: self.configured,
            emergency_stop: self.state.emergency_stop,
            max_concurrent: self.effective_max_concurrent(),
            active_count: self.active_schedules.len(),
            schedules,
            recent_loops: self.state.recent_loops.iter().rev().cloned().collect(),
        }
    }
}
