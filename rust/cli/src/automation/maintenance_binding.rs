//! CLI and local-agent manager binding between bounded automation schedules
//! and approved Codex Rust source review (`LocalAgentManager`).

use crate::session_profile::{ProfileControl, ReviewAdmission};
use agent_bridge_missions::automation::{
    AutomationProfile, IterationControl, IterationOutcome, IterationRequest, LoopExecutor,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

const POLL_INTERVAL: Duration = Duration::from_millis(20);
const RECEIPT_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManagerPreflight {
    ReadyToStart {
        definition_name: String,
        subtask_id: String,
    },
    AlreadyCompleted {
        subtask_id: String,
    },
    Unavailable(&'static str),
    ApprovalRequired(&'static str),
    AmbiguousEffect(&'static str),
}

/// Qualified production executor wired to the existing local agent manager.
/// Refuses fresh unapproved templates, non-Codex adapters, mission/subtask
/// mismatches, missing approvals, and ambiguous/non-pending effects without retry.
pub(crate) struct MaintenanceReviewExecutor {
    profile: ProfileControl,
    admission: Option<ReviewAdmission>,
    settings_dir: Option<PathBuf>,
}

impl MaintenanceReviewExecutor {
    pub(crate) fn new(profile: ProfileControl) -> Self {
        Self { profile, admission: None, settings_dir: None }
    }

    pub(crate) fn bound(profile: ProfileControl, settings_dir: PathBuf, admission: ReviewAdmission) -> Self {
        Self { profile, admission: Some(admission), settings_dir: Some(settings_dir) }
    }

    fn status(&self) -> Value {
        self.profile
            .local_agent_command(json!({ "action": "status" }))
            .unwrap_or_else(|_| json!({ "available": false }))
    }

    fn stop_run(&self, definition_name: &str, run_id: &str) -> bool {
        if self
            .profile
            .local_agent_command(json!({
                "action": "stop",
                "definition": definition_name,
                "run_id": run_id,
            }))
            .is_ok()
        {
            return true;
        }
        // A concurrent emergency stop or profile revocation may already have
        // completed teardown for this exact run_id with confirmed cleanup.
        let status = self.status();
        let Some(row) = find_maintenance_row(&status, definition_name) else {
            return false;
        };
        let active_same = row
            .get("run")
            .and_then(|r| r.get("run_id"))
            .and_then(Value::as_str)
            == Some(run_id);
        if active_same {
            return false;
        }
        row.get("receipt")
            .filter(|r| r.get("run_id").and_then(Value::as_str) == Some(run_id))
            .is_some_and(|r| r.get("cleanup_confirmed").and_then(Value::as_bool) == Some(true)
                && r.get("receipt_persisted").and_then(Value::as_bool) != Some(false))
    }
}

impl LoopExecutor for MaintenanceReviewExecutor {
    fn admit_template(&self, definition_name: &str) -> Result<(), &'static str> {
        // The only qualified adapter is pinned to an existing assignment.
        // A template cannot manufacture a mission or a worker grant for it.
        let status = self.status();
        Err(if find_definition(&status, definition_name)
            .is_some_and(|def| def.get("adapter").and_then(Value::as_str) == Some("codex_review"))
        {
            "AGENT_MAINTENANCE_TEMPLATE_REFUSED"
        } else {
            "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED"
        })
    }

    fn confirm_qualified_completion(&self, db: &agent_bridge_core::CoreDatabase,
        mission_id: &str, subtask_id: &str) -> Result<(), &'static str> {
        let settings = self.settings_dir.as_deref().ok_or("AGENT_RECEIPTS_UNAVAILABLE")?;
        super::storage::confirm_qualified_completion(settings, db, mission_id, subtask_id)
    }

    fn run_iteration(&self, _request: &IterationRequest) -> IterationOutcome {
        IterationOutcome::Unavailable {
            reason_code: "AGENT_SUPERVISION_REQUIRED",
        }
    }

    fn run_iteration_supervised(
        &self,
        request: &IterationRequest,
        control: &IterationControl<'_>,
    ) -> IterationOutcome {
        let Some(target_subtask_id) = request.target_subtask_id.as_deref() else {
            return IterationOutcome::Unavailable {
                reason_code: self
                    .admit_template(&request.definition_name)
                    .err()
                    .unwrap_or("AGENT_MAINTENANCE_TEMPLATE_REFUSED"),
            };
        };

        if guard_tripped(control) {
            return IterationOutcome::NoChange {
                note_code: "pre_launch_guard",
            };
        }

        let status = match self.profile.local_agent_command(json!({ "action": "status" })) {
            Ok(value) => value,
            Err(err) => {
                let code = err.to_string();
                let reason = if code.contains("PROFILE") {
                    "AGENT_PROFILE_REFUSED"
                } else {
                    "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED"
                };
                return IterationOutcome::Unavailable { reason_code: reason };
            }
        };

        let (definition_name, subtask_id) = match classify_manager_status(&status, request) {
            ManagerPreflight::ReadyToStart {
                definition_name,
                subtask_id,
            } => (definition_name, subtask_id),
            ManagerPreflight::AlreadyCompleted { subtask_id } => {
                return IterationOutcome::Progressed {
                    completed_subtask_ids: vec![subtask_id],
                    note_code: "already_completed",
                };
            }
            ManagerPreflight::Unavailable(code) => {
                return IterationOutcome::Unavailable { reason_code: code };
            }
            ManagerPreflight::ApprovalRequired(code) => {
                return IterationOutcome::ApprovalRequired {
                    reason_code: code.to_owned(),
                };
            }
            ManagerPreflight::AmbiguousEffect(code) => {
                return IterationOutcome::AmbiguousEffect {
                    reason_code: code.to_owned(),
                };
            }
        };

        if target_subtask_id != subtask_id || guard_tripped(control) {
            return IterationOutcome::NoChange {
                note_code: "pre_launch_guard",
            };
        }

        let Some(admission) = self.admission.clone() else {
            return IterationOutcome::Unavailable { reason_code: "AGENT_SUPERVISION_REQUIRED" };
        };
        let started = match self.profile.start_scheduled_review(&definition_name, admission) {
            Ok(value) => value,
            Err(err) => return map_start_error(&err.to_string()),
        };

        let Some(run_id) = started.get("run_id").and_then(Value::as_str).map(str::to_owned) else {
            return IterationOutcome::AmbiguousEffect {
                reason_code: "AGENT_RUN_ID_MISSING".to_owned(),
            };
        };

        let mut missing_since: Option<Instant> = None;
        loop {
            if guard_tripped(control) {
                if self.stop_run(&definition_name, &run_id) {
                    return IterationOutcome::NoChange {
                        note_code: "interrupted_stop_confirmed",
                    };
                }
                return IterationOutcome::AmbiguousEffect {
                    reason_code: "AGENT_STOP_UNCONFIRMED".to_owned(),
                };
            }

            let status = self.status();
            let Some(row) = find_maintenance_row(&status, &definition_name) else {
                return IterationOutcome::AmbiguousEffect {
                    reason_code: "AGENT_EFFECT_UNCONFIRMED".to_owned(),
                };
            };

            let active_same = row
                .get("run")
                .and_then(|r| r.get("run_id"))
                .and_then(Value::as_str)
                == Some(run_id.as_str());
            if active_same {
                missing_since = None;
                thread::sleep(POLL_INTERVAL);
                continue;
            }

            if let Some(receipt) = row
                .get("receipt")
                .filter(|r| r.get("run_id").and_then(Value::as_str) == Some(run_id.as_str()))
            {
                // Re-check guard before treating an external stop as an ambiguous interruption.
                if guard_tripped(control)
                    && receipt.get("cleanup_confirmed").and_then(Value::as_bool) == Some(true)
                    && receipt.get("receipt_persisted").and_then(Value::as_bool) != Some(false)
                {
                    return IterationOutcome::NoChange {
                        note_code: "interrupted_stop_confirmed",
                    };
                }
                return classify_terminal_receipt(receipt, &subtask_id);
            }

            if status.get("cleanup_pending").and_then(Value::as_bool) == Some(true)
                || status
                    .get("maintenance")
                    .and_then(|m| m.get("cleanup_pending"))
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                thread::sleep(POLL_INTERVAL);
                continue;
            }

            let started_missing = *missing_since.get_or_insert_with(Instant::now);
            if started_missing.elapsed() >= RECEIPT_GRACE {
                return IterationOutcome::AmbiguousEffect {
                    reason_code: "AGENT_EFFECT_UNCONFIRMED".to_owned(),
                };
            }
            thread::sleep(POLL_INTERVAL);
        }
    }
}

fn guard_tripped(control: &IterationControl<'_>) -> bool {
    control.is_emergency_stopped() || !control.is_profile_valid() || control.is_budget_exhausted()
}

fn find_definition<'a>(status: &'a Value, name: &str) -> Option<&'a Value> {
    status
        .get("definitions")
        .and_then(Value::as_array)?
        .iter()
        .find(|item| {
            item.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
}

fn find_maintenance_row<'a>(status: &'a Value, name: &str) -> Option<&'a Value> {
    status
        .get("maintenance")?
        .get("definitions")
        .and_then(Value::as_array)?
        .iter()
        .find(|item| {
            item.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
}

pub(crate) fn classify_manager_status(
    status: &Value,
    request: &IterationRequest,
) -> ManagerPreflight {
    let Some(target_subtask_id) = request.target_subtask_id.as_deref() else {
        let is_codex = find_definition(status, &request.definition_name)
            .is_some_and(|def| def.get("adapter").and_then(Value::as_str) == Some("codex_review"));
        return ManagerPreflight::Unavailable(if is_codex {
            "AGENT_MAINTENANCE_TEMPLATE_REFUSED"
        } else {
            "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED"
        });
    };

    if request.locked_profile < AutomationProfile::FullControl {
        return ManagerPreflight::Unavailable("AGENT_PROFILE_REFUSED");
    }
    if status.get("cleanup_pending").and_then(Value::as_bool) == Some(true) {
        return ManagerPreflight::AmbiguousEffect("AGENT_CLEANUP_PENDING");
    }
    if status.get("catalogue_current").and_then(Value::as_bool) != Some(true) {
        return ManagerPreflight::Unavailable("AGENT_CATALOGUE_CHANGED");
    }
    if status.get("available").and_then(Value::as_bool) != Some(true) {
        return ManagerPreflight::Unavailable("AGENT_MANAGER_CLOSED");
    }
    if status.get("profile_allows_start").and_then(Value::as_bool) != Some(true) {
        return ManagerPreflight::Unavailable("AGENT_PROFILE_REFUSED");
    }

    let Some(def) = find_definition(status, &request.definition_name) else {
        return ManagerPreflight::Unavailable("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED");
    };
    let adapter = def.get("adapter").and_then(Value::as_str).unwrap_or("");
    if adapter == "antigravity_review" {
        return ManagerPreflight::Unavailable("AGENT_ANTIGRAVITY_ACP_UNQUALIFIED");
    }
    if adapter != "codex_review" {
        return ManagerPreflight::Unavailable("AGENT_SOURCE_REVIEW_REQUIRED");
    }

    let Some(maintenance) = status.get("maintenance").filter(|m| m.is_object()) else {
        // An unqualified platform has a Codex catalogue but no maintenance engine.
        if status["launch_available"] == false && status["launch_reason"] == "AGENT_PLATFORM_UNQUALIFIED" {
            return ManagerPreflight::Unavailable("AGENT_PLATFORM_UNQUALIFIED");
        }
        return ManagerPreflight::Unavailable("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED");
    };
    if maintenance.get("cleanup_pending").and_then(Value::as_bool) == Some(true) {
        return ManagerPreflight::AmbiguousEffect("AGENT_CLEANUP_PENDING");
    }
    if maintenance.get("available").and_then(Value::as_bool) != Some(true) {
        return ManagerPreflight::Unavailable("AGENT_MANAGER_CLOSED");
    }

    let Some(row) = find_maintenance_row(status, &request.definition_name) else {
        return ManagerPreflight::Unavailable("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED");
    };
    let row_name = row
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&request.definition_name)
        .to_owned();
    let row_adapter = row.get("adapter").and_then(Value::as_str).unwrap_or("");
    if row_adapter == "antigravity_review" {
        return ManagerPreflight::Unavailable("AGENT_ANTIGRAVITY_ACP_UNQUALIFIED");
    }
    if row_adapter != "codex_review" {
        return ManagerPreflight::Unavailable("AGENT_SOURCE_REVIEW_REQUIRED");
    }

    if row.get("mission_id").and_then(Value::as_str) != Some(request.mission_id.as_str())
        || row.get("subtask_id").and_then(Value::as_str) != Some(target_subtask_id)
    {
        return ManagerPreflight::Unavailable("AGENT_MAINTENANCE_MISSION_MISMATCH");
    }
    if row.get("receipt").is_some_and(|r| {
        matches!(r.get("status").and_then(Value::as_str),
            Some("reconciliation_required" | "cleanup_pending"))
            || r.get("cleanup_confirmed").and_then(Value::as_bool) == Some(false)
            || r.get("receipt_persisted").and_then(Value::as_bool) == Some(false)
    }) {
        return ManagerPreflight::AmbiguousEffect("AGENT_MISSION_RECONCILIATION_REQUIRED");
    }
    if row.get("preparation_uncertain").and_then(Value::as_bool) == Some(true) {
        return ManagerPreflight::AmbiguousEffect("AGENT_CONTEXT_CREATE_UNCERTAIN");
    }
    if row.get("context_id").and_then(Value::as_str).is_none() {
        return ManagerPreflight::ApprovalRequired("AGENT_PREPARATION_REQUIRED");
    }
    match row.get("membership").and_then(Value::as_str) {
        Some("attached") => {}
        Some("invited") => return ManagerPreflight::ApprovalRequired("AGENT_ATTACH_REQUIRED"),
        _ => return ManagerPreflight::ApprovalRequired("AGENT_INVITATION_REQUIRED"),
    }
    match row.get("task_status").and_then(Value::as_str) {
        None => return ManagerPreflight::ApprovalRequired("AGENT_ASSIGNMENT_REQUIRED"),
        Some("completed") => {
            return ManagerPreflight::AlreadyCompleted {
                subtask_id: target_subtask_id.to_owned(),
            };
        }
        Some("pending") => {}
        Some(_) => return ManagerPreflight::AmbiguousEffect("AGENT_CODEX_FRESH_ASSIGNMENT_REQUIRED"),
    }
    if row.get("run").is_some_and(|r| !r.is_null()) {
        return ManagerPreflight::Unavailable("AGENT_CONCURRENCY_LIMIT");
    }
    if status.get("launch_available").and_then(Value::as_bool) != Some(true) {
        let code = static_launch_reason(status.get("launch_reason").and_then(Value::as_str));
        return ManagerPreflight::Unavailable(code);
    }
    if row.get("can_start").and_then(Value::as_bool) != Some(true) {
        return ManagerPreflight::Unavailable("AGENT_CONCURRENCY_LIMIT");
    }

    ManagerPreflight::ReadyToStart {
        definition_name: row_name,
        subtask_id: target_subtask_id.to_owned(),
    }
}

fn static_launch_reason(raw: Option<&str>) -> &'static str {
    match raw {
        Some("AGENT_PLATFORM_UNQUALIFIED") => "AGENT_PLATFORM_UNQUALIFIED",
        Some("AGENT_ANTIGRAVITY_ACP_UNQUALIFIED") => "AGENT_ANTIGRAVITY_ACP_UNQUALIFIED",
        Some("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED") => "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED",
        _ => "AGENT_LIVE_ADMISSION_REFUSED",
    }
}

fn map_start_error(raw: &str) -> IterationOutcome {
    match raw {
        "AGENT_EMERGENCY_STOPPED" | "AGENT_REVIEW_GUARD_EXPIRED" | "AGENT_REVIEW_ADMISSION_BUSY" => {
            IterationOutcome::NoChange { note_code: "pre_launch_guard" }
        }
        "AGENT_RECEIPTS_UNAVAILABLE" => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_RECEIPTS_UNAVAILABLE".to_owned(),
        },
        "AGENT_PROFILE_REFUSED" | "PROFILE_REVOKED" | "PROFILE_STATE_UNAVAILABLE" => {
            IterationOutcome::Unavailable {
                reason_code: "AGENT_PROFILE_REFUSED",
            }
        }
        "AGENT_CATALOGUE_CHANGED" => IterationOutcome::Unavailable {
            reason_code: "AGENT_CATALOGUE_CHANGED",
        },
        "AGENT_CONCURRENCY_LIMIT" => IterationOutcome::Unavailable {
            reason_code: "AGENT_CONCURRENCY_LIMIT",
        },
        "AGENT_MANAGER_CLOSED" | "AGENT_MANAGER_UNAVAILABLE" => IterationOutcome::Unavailable {
            reason_code: "AGENT_MANAGER_CLOSED",
        },
        "AGENT_ADMISSION_CLOSED" | "AGENT_SUPERVISOR_UNAVAILABLE" => {
            IterationOutcome::Unavailable {
                reason_code: "AGENT_LIVE_ADMISSION_REFUSED",
            }
        }
        "AGENT_PLATFORM_UNQUALIFIED" | "AGENT_ANTIGRAVITY_ACP_UNQUALIFIED" =>
            IterationOutcome::Unavailable { reason_code: static_launch_reason(Some(raw)) },
        "AGENT_DEFINITION_UNKNOWN"
        | "AGENT_ADAPTER_UNQUALIFIED"
        | "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED" => IterationOutcome::Unavailable {
            reason_code: "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED",
        },
        "AGENT_PREPARATION_REQUIRED" => IterationOutcome::ApprovalRequired {
            reason_code: "AGENT_PREPARATION_REQUIRED".to_owned(),
        },
        "AGENT_INVITATION_REQUIRED" | "AGENT_MEMBERSHIP_REFUSED" => {
            IterationOutcome::ApprovalRequired {
                reason_code: "AGENT_INVITATION_REQUIRED".to_owned(),
            }
        }
        "AGENT_ASSIGNMENT_REQUIRED" | "AGENT_ASSIGNMENT_NOT_OPEN" => {
            IterationOutcome::ApprovalRequired {
                reason_code: "AGENT_ASSIGNMENT_REQUIRED".to_owned(),
            }
        }
        "AGENT_MISSION_NOT_ACTIVE" | "AGENT_MISSION_REFUSED" => IterationOutcome::Unavailable {
            reason_code: "AGENT_MAINTENANCE_MISSION_MISMATCH",
        },
        "AGENT_REPOSITORY_REFUSED"
        | "AGENT_CODEX_SOURCE_REFUSED"
        | "AGENT_CODEX_DIGEST_MISMATCH"
        | "AGENT_EXECUTABLE_PIN_CHANGED"
        | "AGENT_CODEX_BINARY_UNQUALIFIED" => IterationOutcome::Unavailable {
            reason_code: "AGENT_SOURCE_PIN_REFUSED",
        },
        "AGENT_CODEX_FRESH_ASSIGNMENT_REQUIRED" => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_CODEX_FRESH_ASSIGNMENT_REQUIRED".to_owned(),
        },
        "AGENT_MISSION_RECONCILIATION_REQUIRED" => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_MISSION_RECONCILIATION_REQUIRED".to_owned(),
        },
        "AGENT_PROCESS_START_FAILED" => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_PROCESS_START_FAILED".to_owned(),
        },
        _ => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_START_AMBIGUOUS".to_owned(),
        },
    }
}

fn classify_terminal_receipt(receipt: &Value, subtask_id: &str) -> IterationOutcome {
    if receipt.get("cleanup_confirmed").and_then(Value::as_bool) != Some(true)
        || receipt.get("receipt_persisted").and_then(Value::as_bool) == Some(false) {
        return IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_CLEANUP_PENDING".to_owned(),
        };
    }
    match receipt.get("status").and_then(Value::as_str) {
        Some("completed") => IterationOutcome::Progressed {
            completed_subtask_ids: vec![subtask_id.to_owned()],
            note_code: "codex_review_completed",
        },
        Some("stopped") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_MAINTENANCE_STOPPED".to_owned(),
        },
        Some("stuck") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_MAINTENANCE_STUCK".to_owned(),
        },
        Some("failed") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_MAINTENANCE_FAILED".to_owned(),
        },
        Some("protocol_refused") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_CODEX_PROTOCOL_REFUSED".to_owned(),
        },
        Some("assignment_changed") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_ASSIGNMENT_CHANGED".to_owned(),
        },
        Some("catalogue_changed") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_CATALOGUE_CHANGED".to_owned(),
        },
        Some("reconciliation_required") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_MISSION_RECONCILIATION_REQUIRED".to_owned(),
        },
        Some("cleanup_pending") => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_CLEANUP_PENDING".to_owned(),
        },
        _ => IterationOutcome::AmbiguousEffect {
            reason_code: "AGENT_EFFECT_UNCONFIRMED".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridge_missions::automation::RedactedHandoff;

    fn sample_request(subtask_id: Option<&str>, locked_profile: AutomationProfile) -> IterationRequest {
        IterationRequest {
            mission_id: format!("mis_{}", "1".repeat(32)),
            target_subtask_id: subtask_id.map(str::to_owned),
            iteration: 1,
            locked_profile,
            definition_name: "codex-review".to_owned(),
            open_subtask_ids: subtask_id.map(|id| vec![id.to_owned()]).unwrap_or_default(),
            handoff: RedactedHandoff {
                handoff: "{}".to_owned(),
                truncated: false,
                max_bytes: 4096,
            },
        }
    }

    fn ready_status(mission_id: &str, subtask_id: &str) -> Value {
        json!({
            "available": true,
            "catalogue_current": true,
            "profile_allows_start": true,
            "launch_available": true,
            "launch_reason": null,
            "cleanup_pending": false,
            "max_concurrent": 1,
            "definitions": [{
                "name": "codex-review",
                "adapter": "codex_review",
                "model": "gpt-fixture",
                "effort": "high",
                "max_concurrent": 1
            }],
            "running": [],
            "maintenance": {
                "available": true,
                "cleanup_pending": false,
                "running": [],
                "definitions": [{
                    "name": "codex-review",
                    "mission_id": mission_id,
                    "subtask_id": subtask_id,
                    "context_id": format!("ctx_{}", "a".repeat(32)),
                    "prepare_revision": 2,
                    "preparation_uncertain": false,
                    "membership": "attached",
                    "task_status": "pending",
                    "can_start": true,
                    "adapter": "codex_review",
                    "receipt": null
                }]
            }
        })
    }

    #[test]
    fn classify_manager_status_covers_template_and_all_qualification_gates() {
        let mis = format!("mis_{}", "1".repeat(32));
        let sub = format!("sub_{}", "2".repeat(32));
        let ready = ready_status(&mis, &sub);

        assert_eq!(
            classify_manager_status(&ready, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::ReadyToStart {
                definition_name: "codex-review".to_owned(),
                subtask_id: sub.clone(),
            }
        );

        assert_eq!(
            classify_manager_status(&ready, &sample_request(None, AutomationProfile::FullControl)),
            ManagerPreflight::Unavailable("AGENT_MAINTENANCE_TEMPLATE_REFUSED")
        );
        let mut plain_req = sample_request(None, AutomationProfile::WorkspaceWrite);
        plain_req.definition_name = "maint".to_owned();
        assert_eq!(
            classify_manager_status(&json!({ "available": false }), &plain_req),
            ManagerPreflight::Unavailable("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED")
        );

        assert_eq!(
            classify_manager_status(&ready, &sample_request(Some(&sub), AutomationProfile::WorkspaceWrite)),
            ManagerPreflight::Unavailable("AGENT_PROFILE_REFUSED")
        );

        let request = sample_request(Some(&sub), AutomationProfile::FullControl);
        let mut unavailable = ready.clone();
        unavailable["launch_available"] = json!(false);
        unavailable["launch_reason"] = json!("AGENT_PLATFORM_UNQUALIFIED");
        assert_eq!(
            classify_manager_status(&unavailable, &request),
            ManagerPreflight::Unavailable("AGENT_PLATFORM_UNQUALIFIED")
        );
        unavailable.as_object_mut().unwrap().remove("maintenance");
        assert_eq!(
            classify_manager_status(&unavailable, &request),
            ManagerPreflight::Unavailable("AGENT_PLATFORM_UNQUALIFIED")
        );
        unavailable["cleanup_pending"] = json!(true);
        assert_eq!(
            classify_manager_status(&unavailable, &request),
            ManagerPreflight::AmbiguousEffect("AGENT_CLEANUP_PENDING")
        );
        unavailable["cleanup_pending"] = json!(false);
        unavailable["launch_reason"] = json!("unknown");
        assert_eq!(
            classify_manager_status(&unavailable, &request),
            ManagerPreflight::Unavailable("AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED")
        );

        let mut changed = ready.clone();
        changed["catalogue_current"] = json!(false);
        assert_eq!(
            classify_manager_status(&changed, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::Unavailable("AGENT_CATALOGUE_CHANGED")
        );

        let mut cleanup = ready.clone();
        cleanup["cleanup_pending"] = json!(true);
        assert_eq!(
            classify_manager_status(&cleanup, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::AmbiguousEffect("AGENT_CLEANUP_PENDING")
        );

        let mut agy = ready.clone();
        agy["definitions"][0]["adapter"] = json!("antigravity_review");
        assert_eq!(
            classify_manager_status(&agy, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::Unavailable("AGENT_ANTIGRAVITY_ACP_UNQUALIFIED")
        );

        let mut checksum = ready.clone();
        checksum["definitions"][0]["adapter"] = json!("unqualified");
        assert_eq!(
            classify_manager_status(&checksum, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::Unavailable("AGENT_SOURCE_REVIEW_REQUIRED")
        );

        let mut wrong_sub = ready.clone();
        wrong_sub["maintenance"]["definitions"][0]["subtask_id"] =
            json!(format!("sub_{}", "9".repeat(32)));
        assert_eq!(
            classify_manager_status(&wrong_sub, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::Unavailable("AGENT_MAINTENANCE_MISSION_MISMATCH")
        );

        let mut unprepared = ready.clone();
        unprepared["maintenance"]["definitions"][0]["context_id"] = Value::Null;
        assert_eq!(
            classify_manager_status(&unprepared, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::ApprovalRequired("AGENT_PREPARATION_REQUIRED")
        );

        let mut invited = ready.clone();
        invited["maintenance"]["definitions"][0]["membership"] = json!("invited");
        assert_eq!(
            classify_manager_status(&invited, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::ApprovalRequired("AGENT_ATTACH_REQUIRED")
        );

        let mut uninvited = ready.clone();
        uninvited["maintenance"]["definitions"][0]["membership"] = Value::Null;
        assert_eq!(
            classify_manager_status(&uninvited, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::ApprovalRequired("AGENT_INVITATION_REQUIRED")
        );

        let mut unassigned = ready.clone();
        unassigned["maintenance"]["definitions"][0]["task_status"] = Value::Null;
        assert_eq!(
            classify_manager_status(&unassigned, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::ApprovalRequired("AGENT_ASSIGNMENT_REQUIRED")
        );

        for status_str in ["in_progress", "blocked"] {
            let mut non_pending = ready.clone();
            non_pending["maintenance"]["definitions"][0]["task_status"] = json!(status_str);
            assert_eq!(
                classify_manager_status(&non_pending, &sample_request(Some(&sub), AutomationProfile::FullControl)),
                ManagerPreflight::AmbiguousEffect("AGENT_CODEX_FRESH_ASSIGNMENT_REQUIRED")
            );
        }

        let mut done = ready.clone();
        done["maintenance"]["definitions"][0]["task_status"] = json!("completed");
        assert_eq!(
            classify_manager_status(&done, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::AlreadyCompleted {
                subtask_id: sub.clone(),
            }
        );

        let mut reconcile = ready.clone();
        reconcile["maintenance"]["definitions"][0]["receipt"] =
            json!({ "status": "reconciliation_required" });
        assert_eq!(
            classify_manager_status(&reconcile, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::AmbiguousEffect("AGENT_MISSION_RECONCILIATION_REQUIRED")
        );

        let mut uncertain = ready.clone();
        uncertain["maintenance"]["definitions"][0]["preparation_uncertain"] = json!(true);
        assert_eq!(
            classify_manager_status(&uncertain, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::AmbiguousEffect("AGENT_CONTEXT_CREATE_UNCERTAIN")
        );

        let mut busy = ready;
        busy["maintenance"]["definitions"][0]["can_start"] = json!(false);
        assert_eq!(
            classify_manager_status(&busy, &sample_request(Some(&sub), AutomationProfile::FullControl)),
            ManagerPreflight::Unavailable("AGENT_CONCURRENCY_LIMIT")
        );
    }
}
