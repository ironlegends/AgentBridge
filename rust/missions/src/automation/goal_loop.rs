//! Bounded goal-loop policy, live supervision, execution and mission receipts.

use super::{
    format_utc_rfc3339, read_emergency_stop, AutomationClock, AutomationError,
    AutomationProfile, HandoffProjector, MissionTemplate, RedactedHandoff,
    MAX_LOOP_EVENTS,
};
use crate::mission::{checkpoint_mission, get_mission, transition_mission, CreateMissionRequest, TransitionMissionRequest, create_mission};
use crate::store::{create_context, digest_json, new_id, open_subtasks_exist, sha256_hex, valid_id};
use crate::subtask::{assign_subtask, create_subtask, list_subtasks, update_subtask, AssignSubtaskRequest, CreateSubtaskRequest, ListSubtasksRequest, MissionSubtask, UpdateSubtaskRequest};
use agent_bridge_core::CoreDatabase;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopLimits {
    pub max_iterations: u32,
    pub max_duration_secs: u64,
    pub no_progress_limit: u32,
    #[serde(default = "default_repeated_error_limit")]
    pub repeated_error_limit: u32,
}

fn default_repeated_error_limit() -> u32 {
    2
}

impl Default for LoopLimits {
    fn default() -> Self {
        Self {
            max_iterations: 10,
            max_duration_secs: 900,
            no_progress_limit: 3,
            repeated_error_limit: 2,
        }
    }
}

impl LoopLimits {
    pub fn validate(&self) -> Result<(), AutomationError> {
        if !(1..=100).contains(&self.max_iterations) {
            return Err(AutomationError::new("INVALID_LOOP_LIMITS", "max_iterations must be 1..=100."));
        }
        if !(1..=86_400).contains(&self.max_duration_secs) {
            return Err(AutomationError::new("INVALID_LOOP_LIMITS", "max_duration_secs must be 1..=86400."));
        }
        if !(1..=20).contains(&self.no_progress_limit) {
            return Err(AutomationError::new("INVALID_LOOP_LIMITS", "no_progress_limit must be 1..=20."));
        }
        if !(1..=10).contains(&self.repeated_error_limit) {
            return Err(AutomationError::new("INVALID_LOOP_LIMITS", "repeated_error_limit must be 1..=10."));
        }
        Ok(())
    }
}

/// Sanitize executor/runtime error codes so arbitrary messages, URLs, paths, or
/// tokens never leak into checkpoints, loop events, or operator UI.
pub fn sanitize_reason_code(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
    {
        trimmed.to_owned()
    } else {
        "unexpected-error".to_owned()
    }
}

/// Redacted notification hook boundary. Zero network behavior by default.
#[derive(Debug, Clone, Serialize)]
pub struct LoopNotification {
    pub mission_id: String,
    pub schedule_id: Option<String>,
    pub stop_reason: LoopStopReason,
    pub iterations: u32,
}

pub trait LoopNotifier: Send + Sync {
    fn notify(&self, event: &LoopNotification);
}

#[derive(Debug, Default)]
pub struct NoopNotifier;

impl LoopNotifier for NoopNotifier {
    fn notify(&self, _event: &LoopNotification) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopStopReason {
    Completed,
    MeasurementStopped,
    Cancelled,
    MaxIterations,
    MaxDuration,
    NoProgress,
    ApprovalRequired,
    RepeatedError,
    EmergencyStop,
    ProfileDowngraded,
    ProfileCeilingExceeded,
    ExecutorUnavailable,
    AmbiguousEffect,
}

impl LoopStopReason {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::MeasurementStopped => "measurement_stopped",
            Self::Cancelled => "cancelled",
            Self::MaxIterations => "max_iterations",
            Self::MaxDuration => "max_duration",
            Self::NoProgress => "no_progress",
            Self::ApprovalRequired => "approval_required",
            Self::RepeatedError => "repeated_error",
            Self::EmergencyStop => "emergency_stop",
            Self::ProfileDowngraded => "profile_downgraded",
            Self::ProfileCeilingExceeded => "profile_ceiling_exceeded",
            Self::ExecutorUnavailable => "executor_unavailable",
            Self::AmbiguousEffect => "ambiguous_effect",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IterationRequest {
    pub mission_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_subtask_id: Option<String>,
    pub iteration: u32,
    pub locked_profile: AutomationProfile,
    pub definition_name: String,
    pub open_subtask_ids: Vec<String>,
    pub handoff: RedactedHandoff,
}

#[derive(Debug, Clone)]
pub enum IterationOutcome {
    /// The trusted host recorded a measurement or a known wait in the private ledger.
    Measured { seq: usize },
    Progressed {
        completed_subtask_ids: Vec<String>,
        note_code: &'static str,
    },
    NoChange {
        note_code: &'static str,
    },
    Completed {
        note_code: &'static str,
    },
    ApprovalRequired {
        reason_code: String,
    },
    Error {
        error_code: String,
    },
    Unavailable {
        reason_code: &'static str,
    },
    AmbiguousEffect {
        reason_code: String,
    },
}

/// Live supervision handle passed to executors so long-running iterations observe
/// emergency stops, profile revocations, and duration ceilings before returning.
pub struct IterationControl<'a> {
    clock: &'a dyn AutomationClock,
    started_unix: u64,
    max_duration_secs: u64,
    emergency_stopped: &'a dyn Fn() -> bool,
    profile_valid: &'a dyn Fn() -> bool,
}

impl<'a> IterationControl<'a> {
    pub fn is_emergency_stopped(&self) -> bool {
        (self.emergency_stopped)()
    }

    pub fn is_profile_valid(&self) -> bool {
        (self.profile_valid)()
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.clock.now_unix_secs().saturating_sub(self.started_unix)
    }

    pub fn remaining_duration_secs(&self) -> u64 {
        self.max_duration_secs.saturating_sub(self.elapsed_secs())
    }

    pub fn is_budget_exhausted(&self) -> bool {
        self.elapsed_secs() >= self.max_duration_secs
    }
}

pub trait LoopExecutor: Send + Sync {
    /// Read-only admission check before a fresh mission can be created.
    /// A production executor must explicitly support this target type.
    /// An iteration-level refusal is too late to prevent durable creation.
    fn admit_template(&self, _definition_name: &str) -> Result<(), &'static str> {
        Err("AGENT_MAINTENANCE_TEMPLATE_REFUSED")
    }

    /// Confirm a completed qualified subtask does not conceal an unresolved
    /// executor receipt. Called under the same Core owner as the status read;
    /// implementations must not acquire a manager/profile/stop mutex here.
    /// Executors without a separate effect ledger keep the existing behavior.
    fn confirm_qualified_completion(&self, _db: &CoreDatabase, _mission_id: &str,
        _subtask_id: &str) -> Result<(), &'static str> {
        Ok(())
    }

    fn run_iteration(&self, request: &IterationRequest) -> IterationOutcome;

    fn run_iteration_supervised(
        &self,
        request: &IterationRequest,
        _control: &IterationControl<'_>,
    ) -> IterationOutcome {
        self.run_iteration(request)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopEvent {
    pub iteration: u32,
    pub timestamp_utc: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<LoopStopReason>,
    pub completed_delta: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopRunSummary {
    pub mission_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    pub definition_name: String,
    pub locked_profile: AutomationProfile,
    pub started_at_utc: String,
    pub finished_at_utc: String,
    pub iterations: u32,
    pub stop_reason: LoopStopReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail_code: Option<String>,
    pub events: Vec<LoopEvent>,
    pub events_truncated: bool,
}

pub enum GoalLoopTarget {
    Template(MissionTemplate),
    ExistingMission {
        mission_id: String,
        actor_handle: String,
    },
    QualifiedExistingSubtask {
        mission_id: String,
        subtask_id: String,
    },
}

pub struct GoalLoopConfig<'a> {
    pub schedule_id: Option<String>,
    pub definition_name: String,
    pub target: GoalLoopTarget,
    pub locked_profile: AutomationProfile,
    pub startup_ceiling: AutomationProfile,
    pub limits: LoopLimits,
    pub clock: &'a dyn AutomationClock,
    pub executor: &'a dyn LoopExecutor,
    pub handoff: &'a dyn HandoffProjector,
    pub notifier: &'a dyn LoopNotifier,
    pub emergency_flag: &'a dyn Fn() -> bool,
    pub active_profile: &'a dyn Fn() -> Result<AutomationProfile, AutomationError>,
}

/// Runs a bounded "continue until done" loop on a single mission while enforcing
/// locked profile checks, emergency stop, approvals, repeated errors, and progress.
enum TargetRuntime {
    Owned {
        mission_id: String,
        actor_handle: String,
        actor_context_id: String,
    },
    ReadOnlyQualified {
        mission_id: String,
        subtask_id: String,
    },
}

impl TargetRuntime {
    fn mission_id(&self) -> &str {
        match self {
            Self::Owned { mission_id, .. } | Self::ReadOnlyQualified { mission_id, .. } => mission_id,
        }
    }

    fn target_subtask_id(&self) -> Option<&str> {
        match self {
            Self::Owned { .. } => None,
            Self::ReadOnlyQualified { subtask_id, .. } => Some(subtask_id),
        }
    }

    fn owned(&self) -> Option<(&str, &str)> {
        match self {
            Self::Owned { actor_handle, actor_context_id, .. } => {
                Some((actor_handle.as_str(), actor_context_id.as_str()))
            }
            Self::ReadOnlyQualified { .. } => None,
        }
    }
}

pub fn run_goal_loop(
    db: &Mutex<CoreDatabase>,
    config: GoalLoopConfig<'_>,
) -> Result<LoopRunSummary, AutomationError> {
    config.limits.validate()?;
    let started_unix = config.clock.now_unix_secs();
    let started_at_utc = format_utc_rfc3339(started_unix);

    // Validate all admission conditions before allocating a context, mission
    // or subtask, and before recording a checkpoint on a resumed mission.
    let locked_profile = config.locked_profile;
    if let GoalLoopTarget::Template(template) = &config.target {
        template.validate()?;
    }
    let check_entry = || -> Result<Option<LoopStopReason>, AutomationError> {
        Ok(if locked_profile.exceeds(config.startup_ceiling) {
            Some(LoopStopReason::ProfileCeilingExceeded)
        } else if !matches!((config.active_profile)(), Ok(cur) if !locked_profile.exceeds(cur)) {
            Some(LoopStopReason::ProfileDowngraded)
        } else if (config.emergency_flag)() || check_db_emergency(db)? {
            Some(LoopStopReason::EmergencyStop)
        } else if config.clock.now_unix_secs().saturating_sub(started_unix) >= config.limits.max_duration_secs {
            Some(LoopStopReason::MaxDuration)
        } else { None })
    };
    let unstarted = |stop_reason: LoopStopReason, detail_code: Option<String>| {
        // No target has been prepared: this is a refusal observation, not
        // an execution receipt or a notification of an executed mission.
        let mission_id = match &config.target {
            GoalLoopTarget::Template(_) => String::new(),
            GoalLoopTarget::ExistingMission { mission_id, .. }
            | GoalLoopTarget::QualifiedExistingSubtask { mission_id, .. } => mission_id.clone(),
        };
        LoopRunSummary {
            mission_id,
            schedule_id: config.schedule_id.clone(),
            definition_name: config.definition_name.clone(),
            locked_profile,
            started_at_utc: started_at_utc.clone(),
            finished_at_utc: format_utc_rfc3339(config.clock.now_unix_secs()),
            iterations: 0,
            stop_reason,
            detail_code,
            events: Vec::new(),
            events_truncated: false,
        }
    };
    if let Some(reason) = check_entry()? {
        return Ok(unstarted(reason, None));
    }
    if matches!(&config.target, GoalLoopTarget::Template(_)) {
        if let Err(code) = config.executor.admit_template(&config.definition_name) {
            return Ok(unstarted(LoopStopReason::ExecutorUnavailable, Some(sanitize_reason_code(code))));
        }
        // Admission may have waited on an executor's read-only preflight.
        if let Some(reason) = check_entry()? {
            return Ok(unstarted(reason, None));
        }
    }
    let Some(runtime) = prepare_mission_target(db, &config.target, config.emergency_flag)? else {
        return Ok(unstarted(LoopStopReason::EmergencyStop, None));
    };
    let mission_id = runtime.mission_id().to_owned();

    let mut events: Vec<LoopEvent> = Vec::new();
    let mut events_truncated = false;
    let mut iterations_run: u32 = 0;
    let mut no_progress_streak: u32 = 0;
    let mut measured_seq = 0;
    let mut error_counts: HashMap<String, u32> = HashMap::new();
    let mut detail_code: Option<String> = None;

    let push_event = |events: &mut Vec<LoopEvent>, truncated: &mut bool, event: LoopEvent| {
        if events.len() >= MAX_LOOP_EVENTS {
            events.remove(0);
            *truncated = true;
        }
        events.push(event);
    };

    let mut stop_reason: Option<LoopStopReason> = None;

    while stop_reason.is_none() {
        let now_unix = config.clock.now_unix_secs();
        let active = (config.active_profile)();
        if matches!(active, Ok(cur) if locked_profile.exceeds(cur)) || active.is_err() {
            stop_reason = Some(LoopStopReason::ProfileDowngraded);
            break;
        }
        if (config.emergency_flag)() || check_db_emergency(db)? {
            stop_reason = Some(LoopStopReason::EmergencyStop);
            break;
        }

        let (open_before, open_ids): (Vec<MissionSubtask>, Vec<String>) = match &runtime {
            TargetRuntime::Owned { actor_handle, .. } => {
                let (open, cancelled) = load_open_subtasks(db, actor_handle, &mission_id)?;
                if cancelled {
                    stop_reason = Some(LoopStopReason::Cancelled);
                    break;
                }
                if open.is_empty() {
                    mark_mission_completed_if_needed(db, actor_handle, &mission_id)?;
                    stop_reason = Some(LoopStopReason::Completed);
                    break;
                }
                let ids = open.iter().map(|s| s.subtask_id.clone()).collect();
                (open, ids)
            }
            TargetRuntime::ReadOnlyQualified { subtask_id, .. } => {
                let Some((mission_status, sub, completion_error)) = read_qualified_subtask(db, &mission_id, subtask_id, config.executor)? else {
                    detail_code = Some("AGENT_MAINTENANCE_MISSION_MISMATCH".into());
                    stop_reason = Some(LoopStopReason::ExecutorUnavailable);
                    break;
                };
                if sub.status == "completed" {
                    stop_reason = Some(if let Some(code) = completion_error {
                        detail_code = Some(sanitize_reason_code(code));
                        LoopStopReason::AmbiguousEffect
                    } else {
                        LoopStopReason::Completed
                    });
                    break;
                }
                if mission_status == "cancelled" || sub.status == "cancelled" {
                    stop_reason = Some(LoopStopReason::Cancelled);
                    break;
                }
                if mission_status != "active" {
                    detail_code = Some("AGENT_MISSION_NOT_ACTIVE".into());
                    stop_reason = Some(LoopStopReason::ExecutorUnavailable);
                    break;
                }
                if sub.status != "pending" {
                    detail_code = Some("AGENT_CODEX_FRESH_ASSIGNMENT_REQUIRED".into());
                    stop_reason = Some(LoopStopReason::AmbiguousEffect);
                    break;
                }
                (vec![sub], vec![subtask_id.clone()])
            }
        };

        if now_unix.saturating_sub(started_unix) >= config.limits.max_duration_secs {
            stop_reason = Some(LoopStopReason::MaxDuration);
            break;
        }
        if iterations_run >= config.limits.max_iterations {
            stop_reason = Some(LoopStopReason::MaxIterations);
            break;
        }

        let iteration = iterations_run + 1;
        let handoff = {
            let guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
            config.handoff.project(guard.connection(), &mission_id)?
        };

        let request = IterationRequest {
            mission_id: mission_id.clone(),
            target_subtask_id: runtime.target_subtask_id().map(str::to_owned),
            iteration,
            locked_profile,
            definition_name: config.definition_name.clone(),
            open_subtask_ids: open_ids,
            handoff,
        };

        let emerg_cb = || (config.emergency_flag)() || check_db_emergency(db).unwrap_or(true);
        let prof_cb = || matches!((config.active_profile)(), Ok(cur) if !locked_profile.exceeds(cur));
        let control = IterationControl {
            clock: config.clock,
            started_unix,
            max_duration_secs: config.limits.max_duration_secs,
            emergency_stopped: &emerg_cb,
            profile_valid: &prof_cb,
        };

        // Run iteration outside the DB lock so other operators/schedules are not starved.
        let outcome = config.executor.run_iteration_supervised(&request, &control);
        iterations_run = iteration;
        let iter_now = config.clock.now_unix_secs();

        let interrupted = if (config.emergency_flag)() || check_db_emergency(db)? {
            Some(LoopStopReason::EmergencyStop)
        } else if !matches!((config.active_profile)(), Ok(cur) if !locked_profile.exceeds(cur)) {
            Some(LoopStopReason::ProfileDowngraded)
        } else {
            None
        };
        if let Some(mut reason) = interrupted {
            // Cancellation does not turn an unconfirmed manager effect into
            // confirmed cleanup. Keep its reconciliation receipt and never
            // apply completions from an interrupted iteration.
            if let IterationOutcome::AmbiguousEffect { reason_code } = &outcome {
                detail_code = Some(sanitize_reason_code(reason_code));
                reason = LoopStopReason::AmbiguousEffect;
            }
            push_event(&mut events, &mut events_truncated, LoopEvent {
                iteration,
                timestamp_utc: format_utc_rfc3339(iter_now),
                outcome: "interrupted".into(),
                stop_reason: Some(reason),
                completed_delta: 0,
            });
            stop_reason = Some(reason);
            break;
        }

        let mut step_delta = 0usize;
        let iter_label: String;

        match outcome {
            IterationOutcome::Measured { seq } => {
                let Some((actor, _)) = runtime.owned() else {
                    return Err(AutomationError::new("MEASUREMENT_REFUSED", "Qualified reviews require their existing completion receipt."));
                };
                let mut guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
                let (streak, reason) = crate::measured::loop_progress(
                    guard.connection_mut(), actor, &mission_id, measured_seq, seq, iter_now,
                )?;
                measured_seq = seq;
                no_progress_streak = streak;
                stop_reason = reason.or_else(|| (streak >= config.limits.no_progress_limit).then_some(LoopStopReason::NoProgress));
                iter_label = format!("measurement:{seq}");
            }
            IterationOutcome::AmbiguousEffect { reason_code } => {
                let code = sanitize_reason_code(&reason_code);
                detail_code = Some(code.clone());
                iter_label = format!("ambiguous:{code}");
                stop_reason = Some(LoopStopReason::AmbiguousEffect);
            }
            IterationOutcome::ApprovalRequired { reason_code } => {
                let code = sanitize_reason_code(&reason_code);
                detail_code = Some(code);
                iter_label = "approval_required".into();
                stop_reason = Some(LoopStopReason::ApprovalRequired);
            }
            IterationOutcome::Unavailable { reason_code } => {
                let code = sanitize_reason_code(reason_code);
                detail_code = Some(code);
                iter_label = "unavailable".into();
                stop_reason = Some(LoopStopReason::ExecutorUnavailable);
            }
            IterationOutcome::Error { error_code } => {
                let code = sanitize_reason_code(&error_code);
                iter_label = format!("error:{code}");
                detail_code = Some(code.clone());
                let dirty_qualified = match &runtime {
                    TargetRuntime::ReadOnlyQualified { subtask_id, .. } => {
                        read_qualified_subtask(db, &mission_id, subtask_id, config.executor)?
                            .is_none_or(|(_, sub, _)| sub.status != "pending")
                    }
                    TargetRuntime::Owned { .. } => false,
                };
                if dirty_qualified {
                    detail_code = Some("AGENT_MISSION_RECONCILIATION_REQUIRED".into());
                    stop_reason = Some(LoopStopReason::AmbiguousEffect);
                } else {
                    let seen = error_counts.entry(code).or_insert(0);
                    *seen += 1;
                    no_progress_streak += 1;
                    if *seen >= config.limits.repeated_error_limit {
                        stop_reason = Some(LoopStopReason::RepeatedError);
                    } else if no_progress_streak >= config.limits.no_progress_limit {
                        stop_reason = Some(LoopStopReason::NoProgress);
                    }
                }
            }
            IterationOutcome::NoChange { note_code } => {
                iter_label = format!("no_change:{}", sanitize_reason_code(note_code));
                if iter_now.saturating_sub(started_unix) >= config.limits.max_duration_secs {
                    stop_reason = Some(LoopStopReason::MaxDuration);
                } else if let TargetRuntime::ReadOnlyQualified { subtask_id, .. } = &runtime {
                    match read_qualified_subtask(db, &mission_id, subtask_id, config.executor)? {
                        Some((_, _, Some(code))) => {
                            detail_code = Some(sanitize_reason_code(code));
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                        Some((_, sub, None)) if sub.status == "completed" => {
                            step_delta = 1;
                            no_progress_streak = 0;
                            stop_reason = Some(LoopStopReason::Completed);
                        }
                        Some((_, sub, _)) if sub.status == "pending" => {
                            no_progress_streak += 1;
                            if no_progress_streak >= config.limits.no_progress_limit {
                                stop_reason = Some(LoopStopReason::NoProgress);
                            }
                        }
                        _ => {
                            detail_code = Some("AGENT_CODEX_FRESH_ASSIGNMENT_REQUIRED".into());
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                    }
                } else {
                    no_progress_streak += 1;
                    if no_progress_streak >= config.limits.no_progress_limit {
                        stop_reason = Some(LoopStopReason::NoProgress);
                    }
                }
            }
            IterationOutcome::Progressed { completed_subtask_ids, note_code } => {
                iter_label = format!("progressed:{}", sanitize_reason_code(note_code));
                if let Some((actor_handle, actor_context_id)) = runtime.owned() {
                    step_delta = apply_subtask_completions(
                        db,
                        actor_handle,
                        actor_context_id,
                        &mission_id,
                        &open_before,
                        &completed_subtask_ids,
                    )?;
                    if step_delta > 0 {
                        no_progress_streak = 0;
                    } else {
                        no_progress_streak += 1;
                        if no_progress_streak >= config.limits.no_progress_limit {
                            stop_reason = Some(LoopStopReason::NoProgress);
                        }
                    }
                } else if let TargetRuntime::ReadOnlyQualified { subtask_id, .. } = &runtime {
                    match read_qualified_subtask(db, &mission_id, subtask_id, config.executor)? {
                        Some((_, _, Some(code))) => {
                            detail_code = Some(sanitize_reason_code(code));
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                        Some((_, sub, None)) if sub.status == "completed" => {
                            step_delta = 1;
                            no_progress_streak = 0;
                            stop_reason = Some(LoopStopReason::Completed);
                        }
                        Some((_, sub, _)) if sub.status == "pending" => {
                            detail_code = Some("AGENT_EFFECT_UNVERIFIED".into());
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                        _ => {
                            detail_code = Some("AGENT_MISSION_RECONCILIATION_REQUIRED".into());
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                    }
                }
            }
            IterationOutcome::Completed { note_code } => {
                iter_label = format!("completed:{}", sanitize_reason_code(note_code));
                if let Some((actor_handle, actor_context_id)) = runtime.owned() {
                    let all_open_ids: Vec<String> = open_before.iter().map(|s| s.subtask_id.clone()).collect();
                    step_delta = apply_subtask_completions(
                        db,
                        actor_handle,
                        actor_context_id,
                        &mission_id,
                        &open_before,
                        &all_open_ids,
                    )?;
                    if step_delta > 0 {
                        no_progress_streak = 0;
                    }
                } else if let TargetRuntime::ReadOnlyQualified { subtask_id, .. } = &runtime {
                    match read_qualified_subtask(db, &mission_id, subtask_id, config.executor)? {
                        Some((_, _, Some(code))) => {
                            detail_code = Some(sanitize_reason_code(code));
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                        Some((_, sub, None)) if sub.status == "completed" => {
                            step_delta = 1;
                            no_progress_streak = 0;
                            stop_reason = Some(LoopStopReason::Completed);
                        }
                        Some((_, sub, _)) if sub.status == "pending" => {
                            detail_code = Some("AGENT_EFFECT_UNVERIFIED".into());
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                        _ => {
                            detail_code = Some("AGENT_MISSION_RECONCILIATION_REQUIRED".into());
                            stop_reason = Some(LoopStopReason::AmbiguousEffect);
                        }
                    }
                }
            }
        }

        if let Some((actor_handle, _)) = runtime.owned() {
            record_loop_checkpoint(
                db,
                actor_handle,
                &mission_id,
                &format!("loop: iter {iteration} {iter_label}"),
            )?;

            if matches!(stop_reason, None | Some(LoopStopReason::MeasurementStopped)) {
                let (open_after, cancelled) = load_open_subtasks(db, actor_handle, &mission_id)?;
                if cancelled {
                    stop_reason = Some(LoopStopReason::Cancelled);
                } else if open_after.is_empty() {
                    mark_mission_completed_if_needed(db, actor_handle, &mission_id)?;
                    stop_reason = Some(LoopStopReason::Completed);
                } else if iter_now.saturating_sub(started_unix) >= config.limits.max_duration_secs {
                    stop_reason = Some(LoopStopReason::MaxDuration);
                }
            }
        } else if stop_reason.is_none()
            && iter_now.saturating_sub(started_unix) >= config.limits.max_duration_secs
        {
            stop_reason = Some(LoopStopReason::MaxDuration);
        }

        push_event(&mut events, &mut events_truncated, LoopEvent {
            iteration,
            timestamp_utc: format_utc_rfc3339(iter_now),
            outcome: iter_label,
            stop_reason,
            completed_delta: step_delta,
        });
    }

    let final_reason = stop_reason.unwrap_or(LoopStopReason::Completed);
    if let Some((actor_handle, _)) = runtime.owned() {
        let _ = record_loop_checkpoint(
            db,
            actor_handle,
            &mission_id,
            &format!("loop: stop {}", final_reason.as_code()),
        );
    }

    let finished_at_utc = format_utc_rfc3339(config.clock.now_unix_secs());
    config.notifier.notify(&LoopNotification {
        mission_id: mission_id.clone(),
        schedule_id: config.schedule_id.clone(),
        stop_reason: final_reason,
        iterations: iterations_run,
    });

    Ok(LoopRunSummary {
        mission_id,
        schedule_id: config.schedule_id,
        definition_name: config.definition_name,
        locked_profile,
        started_at_utc,
        finished_at_utc,
        iterations: iterations_run,
        stop_reason: final_reason,
        detail_code,
        events,
        events_truncated,
    })
}

fn check_db_emergency(db: &Mutex<CoreDatabase>) -> Result<bool, AutomationError> {
    let guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
    read_emergency_stop(guard.connection())
}

fn read_qualified_subtask(
    db: &Mutex<CoreDatabase>,
    mission_id: &str,
    subtask_id: &str,
    executor: &dyn LoopExecutor,
) -> Result<Option<(String, MissionSubtask, Option<&'static str>)>, AutomationError> {
    let guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
    let conn = guard.connection();
    let Some(mission_status): Option<String> = conn
        .query_row(
            "SELECT status FROM missions WHERE mission_id=?1",
            [mission_id],
            |row| row.get(0),
        )
        .optional()? else {
        return Ok(None);
    };
    let locator = format!(r#"{{"subtask_id":"{subtask_id}"}}"#);
    let raw: Option<String> = conn
        .query_row(
            "SELECT o.result_json FROM events e              JOIN operations o ON o.operation_id=e.operation_id AND o.mission_id=e.mission_id              WHERE e.mission_id=?1 AND e.event_type='mission.subtask' AND e.payload_redacted=?2              ORDER BY e.event_seq DESC LIMIT 1",
            params![mission_id, locator],
            |row| row.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let subtask: MissionSubtask = serde_json::from_str(&raw).map_err(|_| {
        AutomationError::new("SUBTASK_CORRUPT", "Failed to decode persisted subtask state.")
    })?;
    let completion_error = if subtask.status == "completed" {
        executor.confirm_qualified_completion(&guard, mission_id, subtask_id).err()
    } else {
        None
    };
    Ok(Some((mission_status, subtask, completion_error)))
}

fn prepare_mission_target(
    db: &Mutex<CoreDatabase>,
    target: &GoalLoopTarget,
    emergency_flag: &dyn Fn() -> bool,
) -> Result<Option<TargetRuntime>, AutomationError> {
    match target {
        GoalLoopTarget::Template(template) => {
            template.validate()?;
            let mut guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
            let conn = guard.connection_mut();
            // The durable stop is checked under the same Core owner as
            // creation, after waiting for that owner. No context allocated
            // for a refused template.
            if emergency_flag() || read_emergency_stop(conn)? { return Ok(None); }
            let actor = create_context(conn)?;
            let mission = create_mission(
                conn,
                &actor.context_handle,
                CreateMissionRequest {
                    goal: template.goal.clone(),
                    project_id: None,
                    actor_context_handle: actor.context_handle.clone(),
                    operation_id: new_id("op"),
                    idempotency_key: format!("loop-create-{}", new_id("key")),
                },
            )?;
            for sub_goal in &template.subtasks {
                create_subtask(
                    conn,
                    &actor.context_handle,
                    CreateSubtaskRequest {
                        mission_id: mission.mission_id.clone(),
                        goal: sub_goal.clone(),
                        idempotency_key: format!("loop-sub-{}", new_id("key")),
                        assignee_context_id: Some(actor.context_id.clone()),
                    },
                )?;
            }
            Ok(Some(TargetRuntime::Owned {
                mission_id: mission.mission_id,
                actor_handle: actor.context_handle,
                actor_context_id: actor.context_id,
            }))
        }
        GoalLoopTarget::ExistingMission { mission_id, actor_handle } => {
            let mut guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
            let conn = guard.connection_mut();
            let _ = get_mission(conn, actor_handle, mission_id)?;
            let handle_hash = sha256_hex(actor_handle.as_bytes());
            let context_id: String = conn.query_row(
                "SELECT context_id FROM agent_contexts WHERE handle_hash=?1",
                [handle_hash],
                |row| row.get(0),
            )?;
            Ok(Some(TargetRuntime::Owned {
                mission_id: mission_id.clone(),
                actor_handle: actor_handle.clone(),
                actor_context_id: context_id,
            }))
        }
        GoalLoopTarget::QualifiedExistingSubtask { mission_id, subtask_id } => {
            if !valid_id("mis", &mission_id) || !valid_id("sub", &subtask_id) {
                return Err(AutomationError::new(
                    "AGENT_MAINTENANCE_MISSION_MISMATCH",
                    "Qualified target requires valid mission and subtask IDs.",
                ));
            }
            Ok(Some(TargetRuntime::ReadOnlyQualified {
                mission_id: mission_id.clone(), subtask_id: subtask_id.clone(),
            }))
        }
    }
}

fn load_open_subtasks(
    db: &Mutex<CoreDatabase>,
    actor_handle: &str,
    mission_id: &str,
) -> Result<(Vec<MissionSubtask>, bool), AutomationError> {
    let guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
    let conn = guard.connection();
    if get_mission(conn, actor_handle, mission_id)?.status == "cancelled" {
        return Ok((Vec::new(), true));
    }
    let mut after = 0i64;
    let mut open = Vec::new();
    let mut abandoned = false;
    loop {
        let page = list_subtasks(
            conn,
            actor_handle,
            ListSubtasksRequest {
                mission_id: mission_id.to_owned(),
                limit: 20,
                after_created_revision: after,
                subtask_id: None,
            },
        )?;
        for sub in page.subtasks {
            abandoned |= sub.status == "cancelled";
            if !matches!(sub.status.as_str(), "completed" | "cancelled") {
                open.push(sub);
            }
        }
        match page.next_after_created_revision {
            Some(next) => after = next,
            None => break,
        }
    }
    let settled_with_abandonment = open.is_empty() && abandoned;
    Ok((open, settled_with_abandonment))
}

fn apply_subtask_completions(
    db: &Mutex<CoreDatabase>,
    actor_handle: &str,
    actor_context_id: &str,
    mission_id: &str,
    open_subtasks: &[MissionSubtask],
    requested_ids: &[String],
) -> Result<usize, AutomationError> {
    let mut open_map: HashMap<&str, &MissionSubtask> = HashMap::new();
    for sub in open_subtasks {
        open_map.insert(sub.subtask_id.as_str(), sub);
    }
    let mut seen = HashSet::new();
    let mut completed_count = 0usize;
    let mut guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
    let conn = guard.connection_mut();

    for raw_id in requested_ids {
        if !seen.insert(raw_id.as_str()) {
            continue;
        }
        let Some(sub) = open_map.get(raw_id.as_str()) else {
            continue;
        };
        let mut current = (*sub).clone();
        if current.assignee_context_id.as_deref() != Some(actor_context_id) {
            if current.assignee_context_id.is_none() && matches!(current.status.as_str(), "pending" | "blocked") {
                current = assign_subtask(
                    conn,
                    actor_handle,
                    AssignSubtaskRequest {
                        mission_id: mission_id.to_owned(),
                        subtask_id: current.subtask_id.clone(),
                        assignee_context_id: actor_context_id.to_owned(),
                        if_revision: current.revision,
                        idempotency_key: format!("loop-assign-{}", new_id("key")),
                    },
                )?
                .subtask;
            } else {
                continue;
            }
        }
        if matches!(current.status.as_str(), "pending" | "blocked") {
            current = update_subtask(
                conn,
                actor_handle,
                UpdateSubtaskRequest {
                    mission_id: mission_id.to_owned(),
                    subtask_id: current.subtask_id.clone(),
                    if_revision: current.revision,
                    status: "in_progress".into(),
                    idempotency_key: format!("loop-wip-{}", new_id("key")),
                    summary: None,
                },
            )?
            .subtask;
        }
        if current.status == "in_progress" {
            let _done = update_subtask(
                conn,
                actor_handle,
                UpdateSubtaskRequest {
                    mission_id: mission_id.to_owned(),
                    subtask_id: current.subtask_id.clone(),
                    if_revision: current.revision,
                    status: "completed".into(),
                    idempotency_key: format!("loop-done-{}", new_id("key")),
                    summary: Some("Completed in automation loop.".into()),
                },
            )?;
            completed_count += 1;
        }
    }
    Ok(completed_count)
}

fn record_loop_checkpoint(
    db: &Mutex<CoreDatabase>,
    actor_handle: &str,
    mission_id: &str,
    summary: &str,
) -> Result<(), AutomationError> {
    let mut guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
    let conn = guard.connection_mut();
    let mission = get_mission(conn, actor_handle, mission_id)?;
    if mission.status == "cancelled" {
        return Ok(());
    }
    let _ = checkpoint_mission(conn, actor_handle, mission_id, summary, mission.revision)?;
    Ok(())
}

fn mark_mission_completed_if_needed(
    db: &Mutex<CoreDatabase>,
    actor_handle: &str,
    mission_id: &str,
) -> Result<(), AutomationError> {
    let mut guard = db.lock().map_err(|_| AutomationError::new("DB_LOCK", "Database lock poisoned."))?;
    let conn = guard.connection_mut();
    let mission = get_mission(conn, actor_handle, mission_id)?;
    if matches!(mission.status.as_str(), "completed" | "cancelled") {
        return Ok(());
    }
    if !open_subtasks_exist(conn, mission_id)? {
        let _ = transition_mission(
            conn,
            actor_handle,
            TransitionMissionRequest {
                mission_id: mission_id.to_owned(),
                to_status: "completed".into(),
                if_revision: mission.revision,
                operation_id: new_id("op"),
                idempotency_key: format!("loop-finish-{}", new_id("key")),
            },
        )?;
    }
    Ok(())
}

/// Ensures no unused import warning for digest helper kept aligned with store.
#[allow(dead_code)]
fn _digest_alignment_check(val: &LoopEvent) -> String {
    digest_json(val).unwrap_or_default()
}
