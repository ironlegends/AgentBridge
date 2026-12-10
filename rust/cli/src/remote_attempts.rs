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
    attempts::{remote::{CommitStage, ReconcileDecision, RemoteScope}, BlockReason, Coordinator, ReviewDecision},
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

fn bad_payload(msg: &'static str) -> BridgeError { BridgeError::new("INVALID_PAYLOAD", msg) }

fn dispatch(
    conn: &mut agent_bridge_core::CoreDatabase, scope: &RemoteScope, fields: Map<String, Value>,
    authority: &ReviewAuthority, stamp: ReviewStamp,
) -> Result<Value, BridgeError> {
    let action = text(&fields, "action", 64)?;
    let expected: &[&str] = match action {
        "get" => match (fields.contains_key("subtask_id"), fields.contains_key("attempt_id")) {
            (true, false) => &["action", "actor_context_handle", "subtask_id"],
            (false, true) => &["action", "actor_context_handle", "attempt_id"],
            _ => return Err(bad_payload("Remote attempt get requires exactly one of subtask_id or attempt_id.")),
        },
        "prepare" => &["action", "actor_context_handle", "subtask_id", "binding_id", "if_revision", "idempotency_key"],
        "claim" | "heartbeat" | "recover" => &["action", "actor_context_handle", "attempt_id", "if_revision", "idempotency_key"],
        "block" => &["action", "actor_context_handle", "attempt_id", "if_revision", "idempotency_key", "reason"],
        "commit" => &["action", "actor_context_handle", "attempt_id", "if_revision", "idempotency_key", "stage"],
        "deposit" => &["action", "actor_context_handle", "attempt_id", "if_revision", "idempotency_key", "result_ref", "result_sha256"],
        "reconcile" => &["action", "actor_context_handle", "attempt_id", "if_revision", "idempotency_key", "decision", "evidence_ref"],
        "review" => &["action", "actor_context_handle", "attempt_id", "if_revision", "idempotency_key", "receipt_id", "decision"],
        _ => return Err(bad_payload("Unsupported attempt action.")),
    };
    if fields.len() != expected.len() || fields.keys().any(|key| !expected.contains(&key.as_str())) {
        return Err(bad_payload("Unexpected attempt argument."));
    }
    let actor = text(&fields, "actor_context_handle", 64)?;
    let identity = AuthenticatedContext::authenticate(conn.connection(), actor)?;
    let coord = Coordinator::default();
    let answer = if action == "get" {
        let observation = if fields.contains_key("subtask_id") {
            coord.get_remote_by_subtask(conn.connection(), actor, scope, text(&fields, "subtask_id", 64)?)?
                .map(serde_json::to_value)
                .transpose()
        } else {
            Some(serde_json::to_value(coord.get_remote_by_id(conn.connection(), actor, scope, text(&fields, "attempt_id", 64)?)?))
                .transpose()
        }
        .map_err(|_| BridgeError::new("INTERNAL_ERROR", "Observation encoding failed."))?;
        json!({"mandate": "worker_conversation_v1", "mission_id": scope.mission_id, "observation": observation})
    } else {
        let rev = fields
            .get("if_revision")
            .and_then(Value::as_i64)
            .filter(|r| (1..=9_007_199_254_740_991).contains(r))
            .ok_or_else(|| bad_payload("Observed safe revision required."))?;
        let key = text(&fields, "idempotency_key", 256)?;
        let db = conn.connection_mut();
        let res = if action == "prepare" {
            coord.prepare_remote(db, actor, scope, text(&fields, "subtask_id", 64)?, text(&fields, "binding_id", 64)?, rev, key)?
        } else {
            let id = text(&fields, "attempt_id", 64)?;
            match action {
                "claim" => coord.claim_remote_guarded(db, actor, scope, id, rev, key, || authority.stop_changed(stamp))?,
                "heartbeat" => coord.heartbeat_remote(db, actor, scope, id, rev, key)?,
                "recover" => coord.recover_remote(db, actor, scope, id, rev, key)?,
                "block" => {
                    let reason = match text(&fields, "reason", 32)? {
                        "quota" => BlockReason::Quota,
                        "approval" => BlockReason::Approval,
                        "unknown" => BlockReason::Unknown,
                        _ => return Err(bad_payload("Unknown blocker category.")),
                    };
                    coord.block_remote(db, actor, scope, id, rev, key, reason)?
                }
                "commit" => {
                    let stage = match text(&fields, "stage", 32)? {
                        "single" => CommitStage::Single,
                        _ => return Err(bad_payload("Unsupported commit stage.")),
                    };
                    coord.commit_remote_guarded(db, actor, scope, id, rev, key, stage, || authority.stop_changed(stamp))?
                }
                "deposit" => coord.deposit_remote(db, actor, scope, id, rev, key, text(&fields, "result_ref", 256)?, text(&fields, "result_sha256", 64)?)?,
                "reconcile" => {
                    let decision = match text(&fields, "decision", 32)? {
                        "effect_confirmed" => ReconcileDecision::EffectConfirmed,
                        "no_effect_confirmed" => ReconcileDecision::NoEffectConfirmed,
                        _ => return Err(bad_payload("Unknown reconciliation decision.")),
                    };
                    coord.reconcile_remote(db, actor, scope, id, rev, key, decision, text(&fields, "evidence_ref", 256)?)?
                }
                "review" => {
                    let decision = match text(&fields, "decision", 32)? {
                        "pass" => ReviewDecision::Pass,
                        "failed" => ReviewDecision::Failed,
                        _ => return Err(bad_payload("Unknown review decision.")),
                    };
                    coord.review_remote(db, actor, scope, id, rev, key, text(&fields, "receipt_id", 64)?, decision)?
                }
                _ => unreachable!(),
            }
        };
        serde_json::to_value(res).map_err(|_| BridgeError::new("INTERNAL_ERROR", "Attempt receipt encoding failed."))?
    };
    identity.observe_attached_mission_success(conn.connection(), &scope.mission_id, crate::client_sessions::link_activity);
    Ok(answer)
}

pub(crate) fn attach(
    selection: &RemoteAttemptSelection, database: SharedCoreDatabase, profile: ProfileControl,
    catalogue: &mut Vec<ToolDefinition>, handlers: &mut ToolMapHandler,
) -> Result<(), RuntimeError> {
    attach_inner(selection, database, profile, catalogue, handlers, || {}, || {})
}

fn attach_inner(
    selection: &RemoteAttemptSelection, database: SharedCoreDatabase, profile: ProfileControl,
    catalogue: &mut Vec<ToolDefinition>, handlers: &mut ToolMapHandler,
    on_before_db_lock: impl Fn() + Send + Sync + 'static, on_after_dispatch: impl Fn() + Send + Sync + 'static,
) -> Result<(), RuntimeError> {
    selection.validate().map_err(|_| "REMOTE_ATTEMPT_MANDATE_INVALID")?;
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
                "action": {"type": "string", "enum": ["get", "prepare", "claim", "heartbeat", "block", "commit", "recover", "deposit", "reconcile", "review"]},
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
            let active = profile.read().map_err(|_| ToolDispatchError::internal("PROFILE_STATE_UNAVAILABLE"))?;
            if *active == DesktopProfile::ReadOnly {
                return Ok(ToolCallResult::tool_error("WRITE_ACCESS_REQUIRED"));
            }
        }
        if is_claim_or_commit && authority.stop_changed(stamp) {
            return Ok(ToolCallResult::tool_error("EMERGENCY_STOP_ACTIVE"));
        }
        on_before_db_lock();
        let result = {
            let mut db = database.lock().map_err(|_| ToolDispatchError::internal("CORE_UNAVAILABLE"))?;
            if !is_get {
                let read_only = profile.is_read_only_nonblocking().map_err(|_| ToolDispatchError::internal("PROFILE_STATE_UNAVAILABLE"))?;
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
                Ok(db) => agent_bridge_missions::automation::read_emergency_stop(db.connection()).unwrap_or(true),
                Err(_) => true,
            };
            let read_only = match profile.read() {
                Ok(active) => *active == DesktopProfile::ReadOnly,
                Err(_) => true,
            };
            if db_stopped || read_only || authority.stop_changed(stamp) || authority.profile_changed(stamp) {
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
    use std::sync::{Arc, Barrier, Mutex};

    fn call_tool(handlers: &ToolMapHandler, args: Value) -> Result<Value, String> {
        let res = handlers.call(TOOL_NAME, args.as_object().cloned().unwrap()).unwrap();
        let encoded = serde_json::to_value(res).unwrap();
        let text = encoded["content"][0]["text"].as_str().unwrap().to_owned();
        if encoded["isError"] == true { Err(text) } else { Ok(serde_json::from_str(&text).unwrap()) }
    }

    fn binding(id: &str, provider: RemoteProvider, conv: &str) -> RemoteBinding {
        RemoteBinding { binding_id: id.into(), provider, account_ref: "acct-secret-ref".into(), conversation_id: conv.into() }
    }

    struct Env {
        root: PathBuf,
        db: SharedCoreDatabase,
        owner: String,
        worker: String,
        worker_id: String,
        mission_id: String,
        scope: RemoteScope,
    }

    enum RaceOp { LatchStop, RequestStop, ReadOnly, Roundtrip }

    impl RaceOp {
        fn apply<'a>(&self, profile: &ProfileControl, auth: &'a ReviewAuthority) -> Option<crate::session_profile::ReviewStopRequest<'a>> {
            match self {
                Self::LatchStop => { auth.latch_emergency_shutdown(); None }
                Self::RequestStop => {
                    let guard = auth.request_stop();
                    assert!(!auth.emergency_shutdown_requested());
                    Some(guard)
                }
                Self::ReadOnly => { profile.set(DesktopProfile::ReadOnly).unwrap(); None }
                Self::Roundtrip => {
                    profile.set(DesktopProfile::ReadOnly).unwrap();
                    profile.set(DesktopProfile::WorkspaceWrite).unwrap();
                    None
                }
            }
        }
    }

    impl Env {
        fn new() -> Self {
            let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
            let base = base.to_str().and_then(|s| s.strip_prefix(r"\\?\")).map(PathBuf::from).unwrap_or(base);
            let root = base.join(format!("ab-remote-route-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            let mut db = CoreDatabase::initialize_new(root.join("core.sqlite")).unwrap();
            let owner = create_context(db.connection_mut()).unwrap();
            let worker = create_context(db.connection_mut()).unwrap();
            let created = agent_bridge_missions::dispatch_tool(
                db.connection_mut(), "agent_bridge_mission_create",
                &json!({"actor_context_handle": owner.context_handle, "goal": "Route test", "idempotency_key": "rt-mis"}),
            ).unwrap();
            let mission_id = created["mission_id"].as_str().unwrap().to_owned();
            let invited = mission::grant_mission(db.connection_mut(), &owner.context_handle, mission::HandoffRequest {
                mission_id: mission_id.clone(), if_revision: 1, target_context_id: Some(worker.context_id.clone()), target_context_handle: None,
            }).unwrap();
            mission::attach_mission(db.connection_mut(), &worker.context_handle, &mission_id, invited.revision).unwrap();
            let scope = RemoteScope {
                mission_id: mission_id.clone(),
                bindings: vec![
                    binding("chatgpt-main", RemoteProvider::Chatgpt, "conv-secret-id"),
                    binding("gemini-aux", RemoteProvider::Gemini, "notebook-secret-id"),
                    binding("mcp-aux", RemoteProvider::Mcp, "mcp-secret-id"),
                    binding("mcp-wait-stop", RemoteProvider::Mcp, "mcp-wait-stop-id"),
                    binding("mcp-wait-profile", RemoteProvider::Mcp, "mcp-wait-profile-id"),
                ],
            };
            Self {
                root, db: Arc::new(Mutex::new(db)), owner: owner.context_handle,
                worker: worker.context_handle, worker_id: worker.context_id, mission_id, scope,
            }
        }

        fn add_sub(&self, goal: &str, key: &str, start_key: Option<&str>) -> String {
            let mut guard = self.db.lock().unwrap();
            let sub = subtask::create_subtask(guard.connection_mut(), &self.owner, subtask::CreateSubtaskRequest {
                mission_id: self.mission_id.clone(), goal: goal.into(), idempotency_key: key.into(), assignee_context_id: Some(self.worker_id.clone()),
            }).unwrap().subtask;
            if let Some(sk) = start_key {
                subtask::update_subtask(guard.connection_mut(), &self.worker, subtask::UpdateSubtaskRequest {
                    mission_id: self.mission_id.clone(), subtask_id: sub.subtask_id.clone(), if_revision: sub.revision,
                    status: "in_progress".into(), idempotency_key: sk.into(), summary: None,
                }).unwrap();
            }
            sub.subtask_id
        }

        fn mrev(&self) -> i64 {
            mission::get_mission(self.db.lock().unwrap().connection(), &self.owner, &self.mission_id).unwrap().revision
        }

        fn prepare(&self, h: &ToolMapHandler, sub: &str, bind: &str, key: &str) -> String {
            let r = call_tool(h, json!({
                "action": "prepare", "actor_context_handle": self.owner, "subtask_id": sub,
                "binding_id": bind, "if_revision": self.mrev(), "idempotency_key": key
            })).unwrap();
            r["attempt"]["attempt_id"].as_str().unwrap().to_owned()
        }

        fn claim(&self, h: &ToolMapHandler, att: &str, key: &str) -> i64 {
            let r = call_tool(h, json!({
                "action": "claim", "actor_context_handle": self.worker, "attempt_id": att, "if_revision": 1, "idempotency_key": key
            })).unwrap();
            r["attempt"]["revision"].as_i64().unwrap()
        }

        fn prep_claim(&self, h: &ToolMapHandler, bind: &str, tag: &str) -> (String, i64) {
            let sub = self.add_sub(tag, &format!("{tag}-sub"), None);
            let att = self.prepare(h, &sub, bind, &format!("{tag}-prep"));
            let rev = self.claim(h, &att, &format!("{tag}-cl"));
            (att, rev)
        }

        fn state(&self, h: &ToolMapHandler, att: &str) -> Value {
            call_tool(h, json!({"action": "get", "actor_context_handle": self.owner, "attempt_id": att}))
                .unwrap()["observation"]["attempt"]["state"].clone()
        }

        fn set_stop(&self, stopped: bool, seq: u64) {
            let guard = self.db.lock().unwrap();
            agent_bridge_missions::automation::write_emergency_stop(guard.connection(), stopped, seq).unwrap();
        }

        fn attach_with(
            &self, profile: ProfileControl, before: impl Fn() + Send + Sync + 'static, after: impl Fn() + Send + Sync + 'static,
        ) -> ToolMapHandler {
            let mut cat = Vec::new();
            let mut handlers = ToolMapHandler::new();
            attach_inner(&self.scope, Arc::clone(&self.db), profile, &mut cat, &mut handlers, before, after).unwrap();
            handlers
        }

        fn race_before_lock(&self, req: Value, op: RaceOp) -> Result<Value, String> {
            let profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
            let auth = profile.review_authority();
            let barrier = Arc::new(Barrier::new(2));
            let b_hook = Arc::clone(&barrier);
            let handlers = self.attach_with(profile.clone(), move || { b_hook.wait(); }, || {});
            let db_guard = self.db.lock().unwrap();
            std::thread::scope(|s| {
                let h = s.spawn(|| call_tool(&handlers, req));
                barrier.wait();
                let _keep = op.apply(&profile, &auth);
                drop(db_guard);
                h.join().unwrap()
            })
        }

        fn race_after_lock(&self, att: &str, rev: i64, key: &str, op: RaceOp) -> Value {
            let profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
            let auth = profile.review_authority();
            let ready = Arc::new(Barrier::new(2));
            let locked = Arc::new(Barrier::new(2));
            let (r_hook, l_hook) = (Arc::clone(&ready), Arc::clone(&locked));
            let handlers = self.attach_with(profile.clone(), || {}, move || { r_hook.wait(); l_hook.wait(); });
            let req = json!({
                "action": "commit", "actor_context_handle": self.worker, "attempt_id": att,
                "if_revision": rev, "idempotency_key": key, "stage": "single"
            });
            std::thread::scope(|s| {
                let h = s.spawn(|| call_tool(&handlers, req));
                ready.wait();
                let db_guard = self.db.lock().unwrap();
                locked.wait();
                let _keep = op.apply(&profile, &auth);
                drop(db_guard);
                h.join().unwrap()
            }).unwrap()
        }
    }

    fn assert_downgraded(res: &Value) {
        assert_eq!(res["send_authorized"], json!(false));
        assert_eq!(res["replayed"], json!(false));
        assert_eq!(res["attempt"]["state"], json!("running"));
    }

    #[test]
    fn remote_attempts_route_is_portable_closed_and_honors_profile_emergency_shutdown() {
        let env = Env::new();
        let sub = env.add_sub("Dispatch turn", "rt-sub", Some("rt-start"));
        let sub2 = env.add_sub("Second dispatch turn", "rt-sub-2", None);
        let sub3 = env.add_sub("Third dispatch turn", "rt-sub-3", Some("rt-start-3"));

        let profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let mut catalogue = Vec::new();
        let mut handlers = ToolMapHandler::new();
        attach(&env.scope, Arc::clone(&env.db), profile.clone(), &mut catalogue, &mut handlers).unwrap();
        assert_eq!(catalogue.len(), 1);
        assert_eq!(catalogue[0].name, TOOL_NAME);
        assert_eq!(catalogue[0].input_schema["additionalProperties"], json!(false));

        assert_eq!(call_tool(&handlers, json!({"action": "get", "actor_context_handle": env.owner})).unwrap_err(), "INVALID_PAYLOAD");
        assert_eq!(call_tool(&handlers, json!({"action": "get", "actor_context_handle": env.owner, "subtask_id": sub, "extra": 1})).unwrap_err(), "INVALID_PAYLOAD");

        let att_id = env.prepare(&handlers, &sub, "chatgpt-main", "rt-prep");
        let att2_id = env.prepare(&handlers, &sub2, "gemini-aux", "rt-prep-2");
        let att3_id = env.prepare(&handlers, &sub3, "gemini-aux", "rt-prep-3");
        let rev3_cl = env.claim(&handlers, &att3_id, "rt-cl-3");
        let cm3 = call_tool(&handlers, json!({"action": "commit", "actor_context_handle": env.worker, "attempt_id": att3_id, "if_revision": rev3_cl, "idempotency_key": "rt-cm-3", "stage": "single"})).unwrap();
        assert_eq!(cm3["send_authorized"], json!(true));
        let rev_after_claim = env.claim(&handlers, &att_id, "rt-cl");

        profile.review_authority().latch_emergency_shutdown();
        assert_eq!(call_tool(&handlers, json!({"action": "commit", "actor_context_handle": env.worker, "attempt_id": att_id, "if_revision": rev_after_claim, "idempotency_key": "rt-cm", "stage": "single"})).unwrap_err(), "EMERGENCY_STOP_ACTIVE");
        assert_eq!(call_tool(&handlers, json!({"action": "claim", "actor_context_handle": env.worker, "attempt_id": att2_id, "if_revision": 1, "idempotency_key": "rt-cl-2"})).unwrap_err(), "EMERGENCY_STOP_ACTIVE");

        let dep3 = call_tool(&handlers, json!({"action": "deposit", "actor_context_handle": env.worker, "attempt_id": att3_id, "if_revision": cm3["attempt"]["revision"], "idempotency_key": "rt-dep-3", "result_ref": "conv://turn/1", "result_sha256": "a".repeat(64)})).unwrap();
        let rcpt3 = dep3["attempt"]["deposit"]["receipt_id"].as_str().unwrap();
        let rev3 = call_tool(&handlers, json!({"action": "review", "actor_context_handle": env.owner, "attempt_id": att3_id, "if_revision": dep3["attempt"]["revision"], "idempotency_key": "rt-rev-3", "receipt_id": rcpt3, "decision": "pass"})).unwrap();
        assert_eq!(rev3["attempt"]["state"], json!("reviewed_pass"));

        env.set_stop(true, 100);
        let blocked = call_tool(&handlers, json!({"action": "block", "actor_context_handle": env.worker, "attempt_id": att_id, "if_revision": rev_after_claim, "idempotency_key": "rt-blk", "reason": "unknown"})).unwrap();
        let reconciled = call_tool(&handlers, json!({"action": "reconcile", "actor_context_handle": env.owner, "attempt_id": att_id, "if_revision": blocked["attempt"]["revision"], "idempotency_key": "rt-rec", "decision": "no_effect_confirmed", "evidence_ref": "ev://stopped"})).unwrap();
        assert_eq!(reconciled["attempt"]["state"], json!("reconciled_no_effect"));

        let raw = call_tool(&handlers, json!({"action": "get", "actor_context_handle": env.owner, "attempt_id": att_id})).unwrap().to_string();
        assert!(!raw.contains(&env.owner) && !raw.contains(&env.worker));
        assert!(!raw.contains("acct-secret-ref") && !raw.contains("conv-secret-id"));

        let race_sub = env.add_sub("Race test", "rt-race-sub", None);
        let race_att = env.prepare(&handlers, &race_sub, "gemini-aux", "rt-race-prep");
        let race_claim = env.race_before_lock(
            json!({"action": "claim", "actor_context_handle": env.worker, "attempt_id": race_att, "if_revision": 1, "idempotency_key": "rt-race-cl"}),
            RaceOp::LatchStop,
        );
        assert_eq!(race_claim.unwrap_err(), "EMERGENCY_STOP_ACTIVE");

        let clean = env.attach_with(ProfileControl::new(DesktopProfile::WorkspaceWrite), || {}, || {});
        env.set_stop(false, 101);
        let cl_rev = env.claim(&clean, &race_att, "rt-clean-cl");

        let commit_req = |key: &str| json!({"action": "commit", "actor_context_handle": env.worker, "attempt_id": race_att, "if_revision": cl_rev, "idempotency_key": key, "stage": "single"});
        assert_eq!(env.race_before_lock(commit_req("rt-ro-cm"), RaceOp::ReadOnly).unwrap_err(), "WRITE_ACCESS_REQUIRED");
        assert_eq!(env.race_before_lock(commit_req("rt-stop-cm"), RaceOp::LatchStop).unwrap_err(), "EMERGENCY_STOP_ACTIVE");
        assert_eq!(env.state(&clean, &race_att), json!("claimed"));

        assert_eq!(env.race_before_lock(commit_req("rt-req-stop-cm"), RaceOp::RequestStop).unwrap_err(), "EMERGENCY_STOP_ACTIVE");
        assert_eq!(env.state(&clean, &race_att), json!("claimed"));

        assert_eq!(env.race_before_lock(commit_req("rt-roundtrip-cm"), RaceOp::Roundtrip).unwrap_err(), "WRITE_ACCESS_REQUIRED");
        assert_eq!(env.state(&clean, &race_att), json!("claimed"));

        let post_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let post_hook = post_profile.clone();
        let post_h = env.attach_with(post_profile, || {}, move || post_hook.review_authority().latch_emergency_shutdown());
        assert_downgraded(&call_tool(&post_h, commit_req("rt-post-cm")).unwrap());

        let (att_b, cl_b_rev) = env.prep_claim(&clean, "chatgpt-main", "rt-b");
        let post_req_profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let post_req_auth = post_req_profile.review_authority();
        let hook_auth = post_req_auth.clone();
        let post_req_h = env.attach_with(post_req_profile, || {}, move || { let _ = hook_auth.request_stop(); });
        let post_req_cm = call_tool(&post_req_h, json!({"action": "commit", "actor_context_handle": env.worker, "attempt_id": att_b, "if_revision": cl_b_rev, "idempotency_key": "rt-b-cm", "stage": "single"})).unwrap();
        assert!(!post_req_auth.emergency_shutdown_requested());
        assert_downgraded(&post_req_cm);

        let (att_c, cl_c_rev) = env.prep_claim(&clean, "mcp-aux", "rt-c");
        let db_hook = Arc::clone(&env.db);
        let post_db_h = env.attach_with(ProfileControl::new(DesktopProfile::WorkspaceWrite), || {}, move || {
            let guard = db_hook.lock().unwrap();
            agent_bridge_missions::automation::write_emergency_stop(guard.connection(), true, 102).unwrap();
        });
        assert_downgraded(&call_tool(&post_db_h, json!({"action": "commit", "actor_context_handle": env.worker, "attempt_id": att_c, "if_revision": cl_c_rev, "idempotency_key": "rt-c-cm", "stage": "single"})).unwrap());
        env.set_stop(false, 103);

        let (att_e, cl_e_rev) = env.prep_claim(&clean, "mcp-wait-stop", "rt-e");
        assert_downgraded(&env.race_after_lock(&att_e, cl_e_rev, "rt-e-cm", RaceOp::RequestStop));

        let (att_f, cl_f_rev) = env.prep_claim(&clean, "mcp-wait-profile", "rt-f");
        assert_downgraded(&env.race_after_lock(&att_f, cl_f_rev, "rt-f-cm", RaceOp::Roundtrip));

        drop(env.db);
        let _ = std::fs::remove_dir_all(&env.root);
    }
}
