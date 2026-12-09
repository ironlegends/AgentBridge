//! Opt-in portable route for the closed remote worker attempt mandate
//! ("worker_conversation_v1"). Pure database coordination: no OS guard,
//! no worktree binding, no Git verification, and no network call.
use crate::{
    capability_manifest::RemoteAttemptSelection,
    runtime::{RuntimeError, SharedCoreDatabase},
    session_profile::{ProfileControl, ReviewAuthority, ReviewStamp},
};
use agent_bridge_desktop::DesktopProfile;
use agent_bridge_gateway::{ToolCallResult, ToolDefinition, ToolDispatchError, ToolMapHandler};
use agent_bridge_missions::{
    attempts::{
        remote::{CommitStage, ReconcileDecision, RemoteScope},
        BlockReason, Coordinator, ReviewDecision,
    },
    AuthenticatedContext, BridgeError,
};
use serde_json::{json, Map, Value};

pub(crate) use crate::attempt_maintenance::TOOL_NAME;

fn text<'a>(fields: &'a Map<String, Value>, key: &str, max_chars: usize) -> Result<&'a str, BridgeError> {
    fields
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.chars().count() <= max_chars)
        .ok_or_else(|| BridgeError::new("INVALID_PAYLOAD", "Missing or invalid attempt field."))
}

fn dispatch(
    conn: &mut agent_bridge_core::CoreDatabase,
    scope: &RemoteScope,
    fields: Map<String, Value>,
    authority: &ReviewAuthority,
    stamp: ReviewStamp,
) -> Result<Value, BridgeError> {
    let action = text(&fields, "action", 64)?;
    let expected: &[&str] = match action {
        "get" => {
            let has_sub = fields.contains_key("subtask_id");
            let has_att = fields.contains_key("attempt_id");
            if has_sub == has_att {
                return Err(BridgeError::new(
                    "INVALID_PAYLOAD",
                    "Remote attempt get requires exactly one of subtask_id or attempt_id.",
                ));
            }
            if has_sub {
                &["action", "actor_context_handle", "subtask_id"]
            } else {
                &["action", "actor_context_handle", "attempt_id"]
            }
        }
        "prepare" => &[
            "action",
            "actor_context_handle",
            "subtask_id",
            "binding_id",
            "if_revision",
            "idempotency_key",
        ],
        "claim" | "heartbeat" | "recover" => &[
            "action",
            "actor_context_handle",
            "attempt_id",
            "if_revision",
            "idempotency_key",
        ],
        "block" => &[
            "action",
            "actor_context_handle",
            "attempt_id",
            "if_revision",
            "idempotency_key",
            "reason",
        ],
        "commit" => &[
            "action",
            "actor_context_handle",
            "attempt_id",
            "if_revision",
            "idempotency_key",
            "stage",
        ],
        "deposit" => &[
            "action",
            "actor_context_handle",
            "attempt_id",
            "if_revision",
            "idempotency_key",
            "result_ref",
            "result_sha256",
        ],
        "reconcile" => &[
            "action",
            "actor_context_handle",
            "attempt_id",
            "if_revision",
            "idempotency_key",
            "decision",
            "evidence_ref",
        ],
        "review" => &[
            "action",
            "actor_context_handle",
            "attempt_id",
            "if_revision",
            "idempotency_key",
            "receipt_id",
            "decision",
        ],
        _ => return Err(BridgeError::new("INVALID_PAYLOAD", "Unsupported attempt action.")),
    };
    if fields.len() != expected.len() || fields.keys().any(|key| !expected.contains(&key.as_str())) {
        return Err(BridgeError::new("INVALID_PAYLOAD", "Unexpected attempt argument."));
    }
    let actor = text(&fields, "actor_context_handle", 64)?;
    let identity = AuthenticatedContext::authenticate(conn.connection(), actor)?;
    let coordinator = Coordinator::default();
    let answer = if action == "get" {
        let observation = if fields.contains_key("subtask_id") {
            let subtask_id = text(&fields, "subtask_id", 64)?;
            coordinator
                .get_remote_by_subtask(conn.connection(), actor, scope, subtask_id)?
                .map(serde_json::to_value)
                .transpose()
                .map_err(|_| BridgeError::new("INTERNAL_ERROR", "Observation encoding failed."))?
        } else {
            let attempt_id = text(&fields, "attempt_id", 64)?;
            Some(
                serde_json::to_value(coordinator.get_remote_by_id(
                    conn.connection(),
                    actor,
                    scope,
                    attempt_id,
                )?)
                .map_err(|_| BridgeError::new("INTERNAL_ERROR", "Observation encoding failed."))?,
            )
        };
        json!({"mandate": "worker_conversation_v1", "mission_id": scope.mission_id, "observation": observation})
    } else {
        let revision = fields
            .get("if_revision")
            .and_then(Value::as_i64)
            .filter(|r| (1..=9_007_199_254_740_991).contains(r))
            .ok_or_else(|| BridgeError::new("INVALID_PAYLOAD", "Observed safe revision required."))?;
        let key = text(&fields, "idempotency_key", 256)?;
        let conn = conn.connection_mut();
        let result = if action == "prepare" {
            let subtask_id = text(&fields, "subtask_id", 64)?;
            let binding_id = text(&fields, "binding_id", 64)?;
            coordinator.prepare_remote(conn, actor, scope, subtask_id, binding_id, revision, key)?
        } else {
            let id = text(&fields, "attempt_id", 64)?;
            match action {
                "claim" => coordinator.claim_remote_guarded(
                    conn,
                    actor,
                    scope,
                    id,
                    revision,
                    key,
                    || authority.stop_changed(stamp),
                )?,
                "heartbeat" => coordinator.heartbeat_remote(conn, actor, scope, id, revision, key)?,
                "recover" => coordinator.recover_remote(conn, actor, scope, id, revision, key)?,
                "block" => {
                    let reason = match text(&fields, "reason", 32)? {
                        "quota" => BlockReason::Quota,
                        "approval" => BlockReason::Approval,
                        "unknown" => BlockReason::Unknown,
                        _ => {
                            return Err(BridgeError::new(
                                "INVALID_PAYLOAD",
                                "Unknown blocker category.",
                            ))
                        }
                    };
                    coordinator.block_remote(conn, actor, scope, id, revision, key, reason)?
                }
                "commit" => {
                    let stage = match text(&fields, "stage", 32)? {
                        "single" => CommitStage::Single,
                        _ => {
                            return Err(BridgeError::new(
                                "INVALID_PAYLOAD",
                                "Unsupported commit stage.",
                            ))
                        }
                    };
                    coordinator.commit_remote_guarded(
                        conn,
                        actor,
                        scope,
                        id,
                        revision,
                        key,
                        stage,
                        || authority.stop_changed(stamp),
                    )?
                }
                "deposit" => {
                    let result_ref = text(&fields, "result_ref", 256)?;
                    let result_sha256 = text(&fields, "result_sha256", 64)?;
                    coordinator.deposit_remote(
                        conn,
                        actor,
                        scope,
                        id,
                        revision,
                        key,
                        result_ref,
                        result_sha256,
                    )?
                }
                "reconcile" => {
                    let decision = match text(&fields, "decision", 32)? {
                        "effect_confirmed" => ReconcileDecision::EffectConfirmed,
                        "no_effect_confirmed" => ReconcileDecision::NoEffectConfirmed,
                        _ => {
                            return Err(BridgeError::new(
                                "INVALID_PAYLOAD",
                                "Unknown reconciliation decision.",
                            ))
                        }
                    };
                    let evidence_ref = text(&fields, "evidence_ref", 256)?;
                    coordinator.reconcile_remote(
                        conn,
                        actor,
                        scope,
                        id,
                        revision,
                        key,
                        decision,
                        evidence_ref,
                    )?
                }
                "review" => {
                    let decision = match text(&fields, "decision", 32)? {
                        "pass" => ReviewDecision::Pass,
                        "failed" => ReviewDecision::Failed,
                        _ => {
                            return Err(BridgeError::new(
                                "INVALID_PAYLOAD",
                                "Unknown review decision.",
                            ))
                        }
                    };
                    let receipt_id = text(&fields, "receipt_id", 64)?;
                    coordinator.review_remote(
                        conn,
                        actor,
                        scope,
                        id,
                        revision,
                        key,
                        receipt_id,
                        decision,
                    )?
                }
                _ => unreachable!(),
            }
        };
        serde_json::to_value(result)
            .map_err(|_| BridgeError::new("INTERNAL_ERROR", "Attempt receipt encoding failed."))?
    };
    identity.observe_attached_mission_success(
        conn.connection(),
        &scope.mission_id,
        crate::client_sessions::link_activity,
    );
    Ok(answer)
}

pub(crate) fn attach(
    selection: &RemoteAttemptSelection,
    database: SharedCoreDatabase,
    profile: ProfileControl,
    catalogue: &mut Vec<ToolDefinition>,
    handlers: &mut ToolMapHandler,
) -> Result<(), RuntimeError> {
    attach_inner(selection, database, profile, catalogue, handlers, || {}, || {})
}

fn attach_inner(
    selection: &RemoteAttemptSelection,
    database: SharedCoreDatabase,
    profile: ProfileControl,
    catalogue: &mut Vec<ToolDefinition>,
    handlers: &mut ToolMapHandler,
    on_before_db_lock: impl Fn() + Send + Sync + 'static,
    on_after_dispatch: impl Fn() + Send + Sync + 'static,
) -> Result<(), RuntimeError> {
    selection
        .validate()
        .map_err(|_| "REMOTE_ATTEMPT_MANDATE_INVALID")?;
    let scope = selection.clone();
    catalogue.push(ToolDefinition::new(
        TOOL_NAME,
        Some(
            "Coordinate operator-approved remote worker conversation attempts (worker_conversation_v1). \
             Supports get, prepare, claim, heartbeat, block, commit, recover, deposit, reconcile, and review \
             using approved binding_id selectors only."
                .into(),
        ),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["get", "prepare", "claim", "heartbeat", "block", "commit", "recover", "deposit", "reconcile", "review"]
                },
                "actor_context_handle": {"type": "string", "minLength": 36, "maxLength": 36},
                "subtask_id": {"type": "string", "pattern": "^sub_[0-9a-f]{32}$"},
                "attempt_id": {"type": "string", "pattern": "^att_[0-9a-f]{32}$"},
                "binding_id": {"type": "string", "pattern": "^[a-z0-9-]{1,64}$"},
                "if_revision": {"type": "integer", "minimum": 1, "maximum": 9007199254740991_i64},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 256},
                "reason": {"type": "string", "enum": ["quota", "approval", "unknown"]},
                "stage": {"type": "string", "enum": ["single"]},
                "result_ref": {"type": "string", "minLength": 1, "maxLength": 256},
                "result_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "evidence_ref": {"type": "string", "minLength": 1, "maxLength": 256},
                "receipt_id": {"type": "string", "pattern": "^rcpt_[0-9a-f]{32}$"},
                "decision": {"type": "string", "enum": ["pass", "failed", "effect_confirmed", "no_effect_confirmed"]}
            },
            "required": ["action", "actor_context_handle"]
        }),
    ));
    handlers.register(TOOL_NAME, move |fields| {
        let authority = profile.review_authority();
        let stamp = authority.stamp();
        let action = fields.get("action").and_then(Value::as_str);
        let is_get = action == Some("get");
        let is_claim_or_commit = matches!(action, Some("claim" | "commit"));
        let is_commit = action == Some("commit");
        if !is_get {
            let active = profile
                .read()
                .map_err(|_| ToolDispatchError::internal("PROFILE_STATE_UNAVAILABLE"))?;
            if *active == DesktopProfile::ReadOnly {
                return Ok(ToolCallResult::tool_error("WRITE_ACCESS_REQUIRED"));
            }
        }
        if is_claim_or_commit && authority.stop_changed(stamp) {
            return Ok(ToolCallResult::tool_error("EMERGENCY_STOP_ACTIVE"));
        }
        on_before_db_lock();
        let result = {
            let mut db = database
                .lock()
                .map_err(|_| ToolDispatchError::internal("CORE_UNAVAILABLE"))?;
            if !is_get {
                let read_only = profile
                    .is_read_only_nonblocking()
                    .map_err(|_| ToolDispatchError::internal("PROFILE_STATE_UNAVAILABLE"))?;
                if read_only || (is_claim_or_commit && authority.profile_changed(stamp)) {
                    return Ok(ToolCallResult::tool_error("WRITE_ACCESS_REQUIRED"));
                }
            }
            dispatch(&mut db, &scope, fields, &authority, stamp)
        };
        on_after_dispatch();
        let mut answer = match result {
            Ok(answer) => answer,
            Err(error) => return Ok(ToolCallResult::tool_error(error.code)),
        };
        if is_commit && answer.get("send_authorized") == Some(&Value::Bool(true)) {
            let db_stopped = match database.lock() {
                Ok(db) => agent_bridge_missions::automation::read_emergency_stop(db.connection())
                    .unwrap_or(true),
                Err(_) => true,
            };
            let read_only = match profile.read() {
                Ok(active) => *active == DesktopProfile::ReadOnly,
                Err(_) => true,
            };
            if db_stopped
                || read_only
                || authority.stop_changed(stamp)
                || authority.profile_changed(stamp)
            {
                answer["send_authorized"] = Value::Bool(false);
            }
        }
        Ok(ToolCallResult::text(answer.to_string()))
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridge_core::CoreDatabase;
    use agent_bridge_gateway::ToolHandler;
    use agent_bridge_missions::{
        attempts::remote::{RemoteBinding, RemoteProvider},
        create_context, mission, subtask,
    };
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    fn call_tool(handlers: &ToolMapHandler, args: Value) -> Result<Value, String> {
        let map = args.as_object().cloned().unwrap();
        let res = handlers.call(TOOL_NAME, map).unwrap();
        let encoded = serde_json::to_value(res).unwrap();
        let text = encoded["content"][0]["text"].as_str().unwrap().to_owned();
        if encoded["isError"] == true {
            Err(text)
        } else {
            Ok(serde_json::from_str(&text).unwrap())
        }
    }

    #[test]
    fn remote_attempts_route_is_portable_closed_and_honors_profile_emergency_shutdown() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .map(PathBuf::from)
            .unwrap_or(base);
        let root = base.join(format!("ab-remote-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let mut db = CoreDatabase::initialize_new(root.join("core.sqlite")).unwrap();
        let owner = create_context(db.connection_mut()).unwrap();
        let worker = create_context(db.connection_mut()).unwrap();
        let created = agent_bridge_missions::dispatch_tool(
            db.connection_mut(),
            "agent_bridge_mission_create",
            &json!({"actor_context_handle": owner.context_handle, "goal": "Route test", "idempotency_key": "rt-mis"}),
        )
        .unwrap();
        let mission_id = created["mission_id"].as_str().unwrap().to_owned();
        let invited = mission::grant_mission(
            db.connection_mut(),
            &owner.context_handle,
            mission::HandoffRequest {
                mission_id: mission_id.clone(),
                if_revision: 1,
                target_context_id: Some(worker.context_id.clone()),
                target_context_handle: None,
            },
        )
        .unwrap();
        mission::attach_mission(db.connection_mut(), &worker.context_handle, &mission_id, invited.revision).unwrap();
        let sub = subtask::create_subtask(
            db.connection_mut(),
            &owner.context_handle,
            subtask::CreateSubtaskRequest {
                mission_id: mission_id.clone(),
                goal: "Dispatch turn".into(),
                idempotency_key: "rt-sub".into(),
                assignee_context_id: Some(worker.context_id.clone()),
            },
        )
        .unwrap()
        .subtask;
        subtask::update_subtask(
            db.connection_mut(),
            &worker.context_handle,
            subtask::UpdateSubtaskRequest {
                mission_id: mission_id.clone(),
                subtask_id: sub.subtask_id.clone(),
                if_revision: sub.revision,
                status: "in_progress".into(),
                idempotency_key: "rt-start".into(),
                summary: None,
            },
        )
        .unwrap();

        let sub_second = subtask::create_subtask(
            db.connection_mut(),
            &owner.context_handle,
            subtask::CreateSubtaskRequest {
                mission_id: mission_id.clone(),
                goal: "Second dispatch turn".into(),
                idempotency_key: "rt-sub-2".into(),
                assignee_context_id: Some(worker.context_id.clone()),
            },
        )
        .unwrap()
        .subtask;
        let sub_third = subtask::create_subtask(
            db.connection_mut(),
            &owner.context_handle,
            subtask::CreateSubtaskRequest {
                mission_id: mission_id.clone(),
                goal: "Third dispatch turn".into(),
                idempotency_key: "rt-sub-3".into(),
                assignee_context_id: Some(worker.context_id.clone()),
            },
        )
        .unwrap()
        .subtask;
        subtask::update_subtask(
            db.connection_mut(),
            &worker.context_handle,
            subtask::UpdateSubtaskRequest {
                mission_id: mission_id.clone(),
                subtask_id: sub_third.subtask_id.clone(),
                if_revision: sub_third.revision,
                status: "in_progress".into(),
                idempotency_key: "rt-start-3".into(),
                summary: None,
            },
        )
        .unwrap();

        let shared_db: SharedCoreDatabase = Arc::new(Mutex::new(db));
        let profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let scope = RemoteScope {
            mission_id: mission_id.clone(),
            bindings: vec![
                RemoteBinding {
                    binding_id: "chatgpt-main".into(),
                    provider: RemoteProvider::Chatgpt,
                    account_ref: "acct-secret-ref".into(),
                    conversation_id: "conv-secret-id".into(),
                },
                RemoteBinding {
                    binding_id: "gemini-aux".into(),
                    provider: RemoteProvider::Gemini,
                    account_ref: "acct-secret-ref".into(),
                    conversation_id: "notebook-secret-id".into(),
                },
                RemoteBinding {
                    binding_id: "mcp-aux".into(),
                    provider: RemoteProvider::Mcp,
                    account_ref: "acct-secret-ref".into(),
                    conversation_id: "mcp-secret-id".into(),
                },
                RemoteBinding {
                    binding_id: "mcp-wait-stop".into(),
                    provider: RemoteProvider::Mcp,
                    account_ref: "acct-secret-ref".into(),
                    conversation_id: "mcp-wait-stop-id".into(),
                },
                RemoteBinding {
                    binding_id: "mcp-wait-profile".into(),
                    provider: RemoteProvider::Mcp,
                    account_ref: "acct-secret-ref".into(),
                    conversation_id: "mcp-wait-profile-id".into(),
                },
            ],
        };

        let mut catalogue = Vec::new();
        let mut handlers = ToolMapHandler::new();
        attach(
            &scope,
            Arc::clone(&shared_db),
            profile.clone(),
            &mut catalogue,
            &mut handlers,
        )
        .unwrap();
        assert_eq!(catalogue.len(), 1);
        assert_eq!(catalogue[0].name, TOOL_NAME);
        assert_eq!(catalogue[0].input_schema["additionalProperties"], json!(false));

        // Closed field/shape validation on get.
        assert_eq!(
            call_tool(&handlers, json!({"action": "get", "actor_context_handle": owner.context_handle})).unwrap_err(),
            "INVALID_PAYLOAD"
        );
        assert_eq!(
            call_tool(
                &handlers,
                json!({"action": "get", "actor_context_handle": owner.context_handle, "subtask_id": sub.subtask_id, "extra": 1})
            )
            .unwrap_err(),
            "INVALID_PAYLOAD"
        );

        let mrev = {
            let guard = shared_db.lock().unwrap();
            mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision
        };
        let prepared = call_tool(
            &handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": sub.subtask_id,
                "binding_id": "chatgpt-main",
                "if_revision": mrev,
                "idempotency_key": "rt-prep"
            }),
        )
        .unwrap();
        let att_id = prepared["attempt"]["attempt_id"].as_str().unwrap().to_owned();

        let mrev2 = {
            let guard = shared_db.lock().unwrap();
            mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision
        };
        let prepared2 = call_tool(
            &handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": sub_second.subtask_id,
                "binding_id": "gemini-aux",
                "if_revision": mrev2,
                "idempotency_key": "rt-prep-2"
            }),
        )
        .unwrap();
        let att2_id = prepared2["attempt"]["attempt_id"].as_str().unwrap().to_owned();

        let mrev3 = {
            let guard = shared_db.lock().unwrap();
            mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision
        };
        let prepared3 = call_tool(
            &handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": sub_third.subtask_id,
                "binding_id": "gemini-aux",
                "if_revision": mrev3,
                "idempotency_key": "rt-prep-3"
            }),
        )
        .unwrap();
        let att3_id = prepared3["attempt"]["attempt_id"].as_str().unwrap().to_owned();
        let cl3 = call_tool(
            &handlers,
            json!({
                "action": "claim",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att3_id,
                "if_revision": 1,
                "idempotency_key": "rt-cl-3"
            }),
        )
        .unwrap();
        let cm3 = call_tool(
            &handlers,
            json!({
                "action": "commit",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att3_id,
                "if_revision": cl3["attempt"]["revision"].as_i64().unwrap(),
                "idempotency_key": "rt-cm-3",
                "stage": "single"
            }),
        )
        .unwrap();
        assert_eq!(cm3["send_authorized"], json!(true));

        let claimed = call_tool(
            &handlers,
            json!({
                "action": "claim",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_id,
                "if_revision": 1,
                "idempotency_key": "rt-cl"
            }),
        )
        .unwrap();
        let rev_after_claim = claimed["attempt"]["revision"].as_i64().unwrap();

        // Latching ProfileControl emergency shutdown blocks claim and commit, while keeping get/deposit/review/block/reconcile open.
        profile.review_authority().latch_emergency_shutdown();
        assert_eq!(
            call_tool(
                &handlers,
                json!({
                    "action": "commit",
                    "actor_context_handle": worker.context_handle,
                    "attempt_id": att_id,
                    "if_revision": rev_after_claim,
                    "idempotency_key": "rt-cm",
                    "stage": "single"
                })
            )
            .unwrap_err(),
            "EMERGENCY_STOP_ACTIVE"
        );
        assert_eq!(
            call_tool(
                &handlers,
                json!({
                    "action": "claim",
                    "actor_context_handle": worker.context_handle,
                    "attempt_id": att2_id,
                    "if_revision": 1,
                    "idempotency_key": "rt-cl-2"
                })
            )
            .unwrap_err(),
            "EMERGENCY_STOP_ACTIVE"
        );

        let dep3 = call_tool(
            &handlers,
            json!({
                "action": "deposit",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att3_id,
                "if_revision": cm3["attempt"]["revision"].as_i64().unwrap(),
                "idempotency_key": "rt-dep-3",
                "result_ref": "conv://turn/1",
                "result_sha256": "a".repeat(64)
            }),
        )
        .unwrap();
        let rcpt3 = dep3["attempt"]["deposit"]["receipt_id"].as_str().unwrap().to_owned();
        let rev3 = call_tool(
            &handlers,
            json!({
                "action": "review",
                "actor_context_handle": owner.context_handle,
                "attempt_id": att3_id,
                "if_revision": dep3["attempt"]["revision"].as_i64().unwrap(),
                "idempotency_key": "rt-rev-3",
                "receipt_id": rcpt3,
                "decision": "pass"
            }),
        )
        .unwrap();
        assert_eq!(rev3["attempt"]["state"], json!("reviewed_pass"));

        // DB emergency stop also allows block(unknown) + reconcile(no_effect_confirmed) and get via the route.
        {
            let guard = shared_db.lock().unwrap();
            agent_bridge_missions::automation::write_emergency_stop(guard.connection(), true, 100).unwrap();
        }
        let blocked = call_tool(
            &handlers,
            json!({
                "action": "block",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_id,
                "if_revision": rev_after_claim,
                "idempotency_key": "rt-blk",
                "reason": "unknown"
            }),
        )
        .unwrap();
        let reconciled = call_tool(
            &handlers,
            json!({
                "action": "reconcile",
                "actor_context_handle": owner.context_handle,
                "attempt_id": att_id,
                "if_revision": blocked["attempt"]["revision"].as_i64().unwrap(),
                "idempotency_key": "rt-rec",
                "decision": "no_effect_confirmed",
                "evidence_ref": "ev://stopped"
            }),
        )
        .unwrap();
        assert_eq!(reconciled["attempt"]["state"], json!("reconciled_no_effect"));

        let obs = call_tool(
            &handlers,
            json!({
                "action": "get",
                "actor_context_handle": owner.context_handle,
                "attempt_id": att_id
            }),
        )
        .unwrap();
        let raw = obs.to_string();
        assert!(!raw.contains(&owner.context_handle) && !raw.contains(&worker.context_handle));
        assert!(!raw.contains("acct-secret-ref") && !raw.contains("conv-secret-id"));

        // B2 deterministic race: emergency shutdown or ReadOnly latched while waiting on database mutex.
        let race_sub = subtask::create_subtask(
            shared_db.lock().unwrap().connection_mut(),
            &owner.context_handle,
            subtask::CreateSubtaskRequest {
                mission_id: mission_id.clone(),
                goal: "Race test".into(),
                idempotency_key: "rt-race-sub".into(),
                assignee_context_id: Some(worker.context_id.clone()),
            },
        )
        .unwrap()
        .subtask;
        let race_mrev = {
            let guard = shared_db.lock().unwrap();
            mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision
        };
        let race_prep = call_tool(
            &handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": race_sub.subtask_id,
                "binding_id": "gemini-aux",
                "if_revision": race_mrev,
                "idempotency_key": "rt-race-prep"
            }),
        )
        .unwrap();
        let race_att_id = race_prep["attempt"]["attempt_id"].as_str().unwrap().to_owned();

        let race_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let barrier_before = Arc::new(std::sync::Barrier::new(2));
        let mut race_cat = Vec::new();
        let mut race_handlers = ToolMapHandler::new();
        let b_clone = Arc::clone(&barrier_before);
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            race_profile.clone(),
            &mut race_cat,
            &mut race_handlers,
            move || {
                b_clone.wait();
            },
            || {},
        )
        .unwrap();

        let race_claim = {
            let db_guard = shared_db.lock().unwrap();
            let race_handlers_ref = &race_handlers;
            let worker_handle = worker.context_handle.clone();
            let att = race_att_id.clone();
            std::thread::scope(|s| {
                let h = s.spawn(move || {
                    call_tool(
                        race_handlers_ref,
                        json!({
                            "action": "claim",
                            "actor_context_handle": worker_handle,
                            "attempt_id": att,
                            "if_revision": 1,
                            "idempotency_key": "rt-race-cl"
                        }),
                    )
                });
                barrier_before.wait();
                race_profile.review_authority().latch_emergency_shutdown();
                drop(db_guard);
                h.join().unwrap()
            })
        };
        assert_eq!(race_claim.unwrap_err(), "EMERGENCY_STOP_ACTIVE");

        // Fresh profile for ReadOnly race and commit races.
        let ro_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let ro_barrier = Arc::new(std::sync::Barrier::new(2));
        let mut ro_cat = Vec::new();
        let mut ro_handlers = ToolMapHandler::new();
        let clean_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let mut clean_cat = Vec::new();
        let mut clean_handlers = ToolMapHandler::new();
        attach(&scope, Arc::clone(&shared_db), clean_profile, &mut clean_cat, &mut clean_handlers).unwrap();
        {
            let guard = shared_db.lock().unwrap();
            agent_bridge_missions::automation::write_emergency_stop(guard.connection(), false, 101).unwrap();
        }
        let cl_ok = call_tool(
            &clean_handlers,
            json!({
                "action": "claim",
                "actor_context_handle": worker.context_handle,
                "attempt_id": race_att_id,
                "if_revision": 1,
                "idempotency_key": "rt-clean-cl"
            }),
        )
        .unwrap();
        let cl_rev = cl_ok["attempt"]["revision"].as_i64().unwrap();

        let ro_b_clone = Arc::clone(&ro_barrier);
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            ro_profile.clone(),
            &mut ro_cat,
            &mut ro_handlers,
            move || {
                ro_b_clone.wait();
            },
            || {},
        )
        .unwrap();
        let ro_commit = {
            let db_guard = shared_db.lock().unwrap();
            let ro_ref = &ro_handlers;
            let worker_handle = worker.context_handle.clone();
            let att = race_att_id.clone();
            std::thread::scope(|s| {
                let h = s.spawn(move || {
                    call_tool(
                        ro_ref,
                        json!({
                            "action": "commit",
                            "actor_context_handle": worker_handle,
                            "attempt_id": att,
                            "if_revision": cl_rev,
                            "idempotency_key": "rt-ro-cm",
                            "stage": "single"
                        }),
                    )
                });
                ro_barrier.wait();
                ro_profile.set(DesktopProfile::ReadOnly).unwrap();
                drop(db_guard);
                h.join().unwrap()
            })
        };
        assert_eq!(ro_commit.unwrap_err(), "WRITE_ACCESS_REQUIRED");

        // Commit blocked by emergency shutdown latched while holding DB mutex.
        let stop_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let stop_barrier = Arc::new(std::sync::Barrier::new(2));
        let stop_b_clone = Arc::clone(&stop_barrier);
        let mut stop_cat = Vec::new();
        let mut stop_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            stop_profile.clone(),
            &mut stop_cat,
            &mut stop_handlers,
            move || {
                stop_b_clone.wait();
            },
            || {},
        )
        .unwrap();
        let stop_commit = {
            let db_guard = shared_db.lock().unwrap();
            let stop_ref = &stop_handlers;
            let worker_handle = worker.context_handle.clone();
            let att = race_att_id.clone();
            std::thread::scope(|s| {
                let h = s.spawn(move || {
                    call_tool(
                        stop_ref,
                        json!({
                            "action": "commit",
                            "actor_context_handle": worker_handle,
                            "attempt_id": att,
                            "if_revision": cl_rev,
                            "idempotency_key": "rt-stop-cm",
                            "stage": "single"
                        }),
                    )
                });
                stop_barrier.wait();
                stop_profile.review_authority().latch_emergency_shutdown();
                drop(db_guard);
                h.join().unwrap()
            })
        };
        assert_eq!(stop_commit.unwrap_err(), "EMERGENCY_STOP_ACTIVE");
        let after_stop = call_tool(
            &clean_handlers,
            json!({"action": "get", "actor_context_handle": owner.context_handle, "attempt_id": race_att_id}),
        )
        .unwrap();
        assert_eq!(after_stop["observation"]["attempt"]["state"], json!("claimed"));

        // (a) request_stop() without latch during mutex wait refuses commit and leaves attempt claimed.
        let req_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let req_auth = req_profile.review_authority();
        let req_barrier = Arc::new(std::sync::Barrier::new(2));
        let req_b_clone = Arc::clone(&req_barrier);
        let mut req_cat = Vec::new();
        let mut req_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            req_profile,
            &mut req_cat,
            &mut req_handlers,
            move || {
                req_b_clone.wait();
            },
            || {},
        )
        .unwrap();
        let req_commit = {
            let db_guard = shared_db.lock().unwrap();
            let req_ref = &req_handlers;
            let worker_handle = worker.context_handle.clone();
            let att = race_att_id.clone();
            std::thread::scope(|s| {
                let h = s.spawn(move || {
                    call_tool(
                        req_ref,
                        json!({
                            "action": "commit",
                            "actor_context_handle": worker_handle,
                            "attempt_id": att,
                            "if_revision": cl_rev,
                            "idempotency_key": "rt-req-stop-cm",
                            "stage": "single"
                        }),
                    )
                });
                req_barrier.wait();
                let _stop_req = req_auth.request_stop();
                assert!(!req_auth.emergency_shutdown_requested());
                drop(db_guard);
                h.join().unwrap()
            })
        };
        assert_eq!(req_commit.unwrap_err(), "EMERGENCY_STOP_ACTIVE");
        let after_req_stop = call_tool(
            &clean_handlers,
            json!({"action": "get", "actor_context_handle": owner.context_handle, "attempt_id": race_att_id}),
        )
        .unwrap();
        assert_eq!(after_req_stop["observation"]["attempt"]["state"], json!("claimed"));

        // (d) WorkspaceWrite -> ReadOnly -> WorkspaceWrite during mutex wait invalidates commit.
        let rt_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let rt_barrier = Arc::new(std::sync::Barrier::new(2));
        let rt_b_clone = Arc::clone(&rt_barrier);
        let mut rt_cat = Vec::new();
        let mut rt_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            rt_profile.clone(),
            &mut rt_cat,
            &mut rt_handlers,
            move || {
                rt_b_clone.wait();
            },
            || {},
        )
        .unwrap();
        let rt_commit = {
            let db_guard = shared_db.lock().unwrap();
            let rt_ref = &rt_handlers;
            let worker_handle = worker.context_handle.clone();
            let att = race_att_id.clone();
            std::thread::scope(|s| {
                let h = s.spawn(move || {
                    call_tool(
                        rt_ref,
                        json!({
                            "action": "commit",
                            "actor_context_handle": worker_handle,
                            "attempt_id": att,
                            "if_revision": cl_rev,
                            "idempotency_key": "rt-roundtrip-cm",
                            "stage": "single"
                        }),
                    )
                });
                rt_barrier.wait();
                rt_profile.set(DesktopProfile::ReadOnly).unwrap();
                rt_profile.set(DesktopProfile::WorkspaceWrite).unwrap();
                drop(db_guard);
                h.join().unwrap()
            })
        };
        assert_eq!(rt_commit.unwrap_err(), "WRITE_ACCESS_REQUIRED");
        let after_rt = call_tool(
            &clean_handlers,
            json!({"action": "get", "actor_context_handle": owner.context_handle, "attempt_id": race_att_id}),
        )
        .unwrap();
        assert_eq!(after_rt["observation"]["attempt"]["state"], json!("claimed"));

        // Emergency shutdown latched after SQLite commit but before reply downgrades send_authorized to false.
        let post_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let post_hook_profile = post_profile.clone();
        let mut post_cat = Vec::new();
        let mut post_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            post_profile,
            &mut post_cat,
            &mut post_handlers,
            || {},
            move || {
                post_hook_profile.review_authority().latch_emergency_shutdown();
            },
        )
        .unwrap();
        let post_commit = call_tool(
            &post_handlers,
            json!({
                "action": "commit",
                "actor_context_handle": worker.context_handle,
                "attempt_id": race_att_id,
                "if_revision": cl_rev,
                "idempotency_key": "rt-post-cm",
                "stage": "single"
            }),
        )
        .unwrap();
        assert_eq!(post_commit["send_authorized"], json!(false));
        assert_eq!(post_commit["replayed"], json!(false));
        assert_eq!(post_commit["attempt"]["state"], json!("running"));

        // (b) request_stop() without latch after SQLite commit downgrades send_authorized to false.
        let (sub_b, mrev_b) = {
            let mut guard = shared_db.lock().unwrap();
            let sub_b = subtask::create_subtask(
                guard.connection_mut(),
                &owner.context_handle,
                subtask::CreateSubtaskRequest {
                    mission_id: mission_id.clone(),
                    goal: "Post-dispatch request_stop".into(),
                    idempotency_key: "rt-b-sub".into(),
                    assignee_context_id: Some(worker.context_id.clone()),
                },
            )
            .unwrap()
            .subtask;
            let mrev_b = mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision;
            (sub_b, mrev_b)
        };
        let prep_b = call_tool(
            &clean_handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": sub_b.subtask_id,
                "binding_id": "chatgpt-main",
                "if_revision": mrev_b,
                "idempotency_key": "rt-b-prep"
            }),
        )
        .unwrap();
        let att_b = prep_b["attempt"]["attempt_id"].as_str().unwrap().to_owned();
        let cl_b = call_tool(
            &clean_handlers,
            json!({
                "action": "claim",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_b,
                "if_revision": 1,
                "idempotency_key": "rt-b-cl"
            }),
        )
        .unwrap();
        let post_req_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let post_req_auth = post_req_profile.review_authority();
        let hook_auth = post_req_auth.clone();
        let mut post_req_cat = Vec::new();
        let mut post_req_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            post_req_profile,
            &mut post_req_cat,
            &mut post_req_handlers,
            || {},
            move || {
                let _stop_req = hook_auth.request_stop();
            },
        )
        .unwrap();
        let post_req_commit = call_tool(
            &post_req_handlers,
            json!({
                "action": "commit",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_b,
                "if_revision": cl_b["attempt"]["revision"].as_i64().unwrap(),
                "idempotency_key": "rt-b-cm",
                "stage": "single"
            }),
        )
        .unwrap();
        assert!(!post_req_auth.emergency_shutdown_requested());
        assert_eq!(post_req_commit["send_authorized"], json!(false));
        assert_eq!(post_req_commit["replayed"], json!(false));
        assert_eq!(post_req_commit["attempt"]["state"], json!("running"));

        // (c) SQLite emergency stop written after SQLite commit downgrades send_authorized to false.
        let (sub_c, mrev_c) = {
            let mut guard = shared_db.lock().unwrap();
            let sub_c = subtask::create_subtask(
                guard.connection_mut(),
                &owner.context_handle,
                subtask::CreateSubtaskRequest {
                    mission_id: mission_id.clone(),
                    goal: "Post-dispatch SQLite stop".into(),
                    idempotency_key: "rt-c-sub".into(),
                    assignee_context_id: Some(worker.context_id.clone()),
                },
            )
            .unwrap()
            .subtask;
            let mrev_c = mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision;
            (sub_c, mrev_c)
        };
        let prep_c = call_tool(
            &clean_handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": sub_c.subtask_id,
                "binding_id": "mcp-aux",
                "if_revision": mrev_c,
                "idempotency_key": "rt-c-prep"
            }),
        )
        .unwrap();
        let att_c = prep_c["attempt"]["attempt_id"].as_str().unwrap().to_owned();
        let cl_c = call_tool(
            &clean_handlers,
            json!({
                "action": "claim",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_c,
                "if_revision": 1,
                "idempotency_key": "rt-c-cl"
            }),
        )
        .unwrap();
        let post_db_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let db_for_hook = Arc::clone(&shared_db);
        let mut post_db_cat = Vec::new();
        let mut post_db_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            post_db_profile,
            &mut post_db_cat,
            &mut post_db_handlers,
            || {},
            move || {
                let guard = db_for_hook.lock().unwrap();
                agent_bridge_missions::automation::write_emergency_stop(guard.connection(), true, 102)
                    .unwrap();
            },
        )
        .unwrap();
        let post_db_commit = call_tool(
            &post_db_handlers,
            json!({
                "action": "commit",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_c,
                "if_revision": cl_c["attempt"]["revision"].as_i64().unwrap(),
                "idempotency_key": "rt-c-cm",
                "stage": "single"
            }),
        )
        .unwrap();
        assert_eq!(post_db_commit["send_authorized"], json!(false));
        assert_eq!(post_db_commit["replayed"], json!(false));
        assert_eq!(post_db_commit["attempt"]["state"], json!("running"));
        {
            let guard = shared_db.lock().unwrap();
            agent_bridge_missions::automation::write_emergency_stop(guard.connection(), false, 103).unwrap();
        }

        let (sub_e, mrev_e) = {
            let mut guard = shared_db.lock().unwrap();
            let sub_e = subtask::create_subtask(
                guard.connection_mut(),
                &owner.context_handle,
                subtask::CreateSubtaskRequest {
                    mission_id: mission_id.clone(),
                    goal: "Second lock request_stop race".into(),
                    idempotency_key: "rt-e-sub".into(),
                    assignee_context_id: Some(worker.context_id.clone()),
                },
            )
            .unwrap()
            .subtask;
            let mrev_e = mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision;
            (sub_e, mrev_e)
        };
        let prep_e = call_tool(
            &clean_handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": sub_e.subtask_id,
                "binding_id": "mcp-wait-stop",
                "if_revision": mrev_e,
                "idempotency_key": "rt-e-prep"
            }),
        )
        .unwrap();
        let att_e = prep_e["attempt"]["attempt_id"].as_str().unwrap().to_owned();
        let cl_e = call_tool(
            &clean_handlers,
            json!({
                "action": "claim",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_e,
                "if_revision": 1,
                "idempotency_key": "rt-e-cl"
            }),
        )
        .unwrap();
        let wait_stop_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let wait_stop_auth = wait_stop_profile.review_authority();
        let b_ready = Arc::new(std::sync::Barrier::new(2));
        let b_locked = Arc::new(std::sync::Barrier::new(2));
        let b_ready_hook = Arc::clone(&b_ready);
        let b_locked_hook = Arc::clone(&b_locked);
        let mut wait_stop_cat = Vec::new();
        let mut wait_stop_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            wait_stop_profile,
            &mut wait_stop_cat,
            &mut wait_stop_handlers,
            || {},
            move || {
                b_ready_hook.wait();
                b_locked_hook.wait();
            },
        )
        .unwrap();
        let wait_stop_commit = std::thread::scope(|s| {
            let handlers_ref = &wait_stop_handlers;
            let worker_handle = worker.context_handle.clone();
            let att = att_e.clone();
            let cl_rev_e = cl_e["attempt"]["revision"].as_i64().unwrap();
            let h = s.spawn(move || {
                call_tool(
                    handlers_ref,
                    json!({
                        "action": "commit",
                        "actor_context_handle": worker_handle,
                        "attempt_id": att,
                        "if_revision": cl_rev_e,
                        "idempotency_key": "rt-e-cm",
                        "stage": "single"
                    }),
                )
            });
            b_ready.wait();
            let db_guard = shared_db.lock().unwrap();
            b_locked.wait();
            let _stop_req = wait_stop_auth.request_stop();
            assert!(!wait_stop_auth.emergency_shutdown_requested());
            drop(db_guard);
            h.join().unwrap()
        })
        .unwrap();
        assert_eq!(wait_stop_commit["send_authorized"], json!(false));
        assert_eq!(wait_stop_commit["replayed"], json!(false));
        assert_eq!(wait_stop_commit["attempt"]["state"], json!("running"));

        let (sub_f, mrev_f) = {
            let mut guard = shared_db.lock().unwrap();
            let sub_f = subtask::create_subtask(
                guard.connection_mut(),
                &owner.context_handle,
                subtask::CreateSubtaskRequest {
                    mission_id: mission_id.clone(),
                    goal: "Second lock profile roundtrip race".into(),
                    idempotency_key: "rt-f-sub".into(),
                    assignee_context_id: Some(worker.context_id.clone()),
                },
            )
            .unwrap()
            .subtask;
            let mrev_f = mission::get_mission(guard.connection(), &owner.context_handle, &mission_id)
                .unwrap()
                .revision;
            (sub_f, mrev_f)
        };
        let prep_f = call_tool(
            &clean_handlers,
            json!({
                "action": "prepare",
                "actor_context_handle": owner.context_handle,
                "subtask_id": sub_f.subtask_id,
                "binding_id": "mcp-wait-profile",
                "if_revision": mrev_f,
                "idempotency_key": "rt-f-prep"
            }),
        )
        .unwrap();
        let att_f = prep_f["attempt"]["attempt_id"].as_str().unwrap().to_owned();
        let cl_f = call_tool(
            &clean_handlers,
            json!({
                "action": "claim",
                "actor_context_handle": worker.context_handle,
                "attempt_id": att_f,
                "if_revision": 1,
                "idempotency_key": "rt-f-cl"
            }),
        )
        .unwrap();
        let wait_prof_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let p_ready = Arc::new(std::sync::Barrier::new(2));
        let p_locked = Arc::new(std::sync::Barrier::new(2));
        let p_ready_hook = Arc::clone(&p_ready);
        let p_locked_hook = Arc::clone(&p_locked);
        let mut wait_prof_cat = Vec::new();
        let mut wait_prof_handlers = ToolMapHandler::new();
        attach_inner(
            &scope,
            Arc::clone(&shared_db),
            wait_prof_profile.clone(),
            &mut wait_prof_cat,
            &mut wait_prof_handlers,
            || {},
            move || {
                p_ready_hook.wait();
                p_locked_hook.wait();
            },
        )
        .unwrap();
        let wait_prof_commit = std::thread::scope(|s| {
            let handlers_ref = &wait_prof_handlers;
            let worker_handle = worker.context_handle.clone();
            let att = att_f.clone();
            let cl_rev_f = cl_f["attempt"]["revision"].as_i64().unwrap();
            let h = s.spawn(move || {
                call_tool(
                    handlers_ref,
                    json!({
                        "action": "commit",
                        "actor_context_handle": worker_handle,
                        "attempt_id": att,
                        "if_revision": cl_rev_f,
                        "idempotency_key": "rt-f-cm",
                        "stage": "single"
                    }),
                )
            });
            p_ready.wait();
            let db_guard = shared_db.lock().unwrap();
            p_locked.wait();
            wait_prof_profile.set(DesktopProfile::ReadOnly).unwrap();
            wait_prof_profile.set(DesktopProfile::WorkspaceWrite).unwrap();
            drop(db_guard);
            h.join().unwrap()
        })
        .unwrap();
        assert_eq!(wait_prof_commit["send_authorized"], json!(false));
        assert_eq!(wait_prof_commit["replayed"], json!(false));
        assert_eq!(wait_prof_commit["attempt"]["state"], json!("running"));

        drop(shared_db);
        let _ = std::fs::remove_dir_all(&root);
    }
}
