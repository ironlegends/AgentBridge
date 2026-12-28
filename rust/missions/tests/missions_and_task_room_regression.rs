use agent_bridge_core::CoreDatabase;
use agent_bridge_missions::{dispatch_tool, task_room};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    dir: PathBuf,
    db: CoreDatabase,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = { let t = std::env::temp_dir(); if cfg!(unix) { std::fs::canonicalize(&t).unwrap_or(t) } else { t } }.join(format!(
            "ab-missions-test-{}-{}-{}",
            label,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("missions.sqlite");
        let mut db = CoreDatabase::initialize_new(&db_path).expect("init sqlite v7");
        task_room::init_schema(db.connection_mut()).expect("init task room schema");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

use agent_bridge_missions::tasks::{dispatch, Access};

fn owner() -> Access<'static> { Access { subject: "owner", tasks: true, form: true, cancel: true, signer: None } }

fn task(db: &mut rusqlite::Connection, subject: &str, method: &str, params: &Value)
    -> agent_bridge_missions::Result<Value> {
    dispatch(db, Access { subject, ..owner() }, method, params.as_object().unwrap(), &params["arguments"], |_| {})
}

fn accept(seed: &Value) -> Value {
    json!({"taskId":seed["taskId"], "inputResponses":{"confirm":{"action":"accept","content":{"confirm":true}}}})
}

fn task_args(db: &mut CoreDatabase) -> Value {
    let conn = db.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":owner.context_handle,"goal":"Verify","idempotency_key":"mission"})).unwrap();
    json!({"actor_context_handle":owner.context_handle, "mission_id":mission["mission_id"],
        "assignee_context_id":owner.context_id, "goal":"Inspect", "idempotency_key":"step"})
}

#[test]
fn durable_task_reopens_consumes_once_and_follows_the_real_step() {
    let f = TempDb::new("resume");
    let path = f.dir.join("reopen.sqlite");
    let mut db = CoreDatabase::initialize_new(&path).unwrap();
    let args = task_args(&mut db);
    let seed = task(db.connection_mut(), "owner", "tools/call", &json!({"arguments":args})).unwrap();
    let id = &seed["taskId"];
    assert_eq!(seed["status"], "input_required");
    assert!(seed.get("inputRequests").is_none());
    let update = accept(&seed);
    let get = json!({"taskId":id});
    assert!(task(db.connection_mut(), "other", "tasks/update", &update).is_err());
    assert!(task(db.connection_mut(), "other", "tasks/cancel", &get).is_err());
    let mut wrong = update.clone();
    wrong["inputResponses"] = json!({"unknown":{"action":"accept"}});
    assert_eq!(task(db.connection_mut(), "owner", "tasks/update", &wrong).unwrap(), json!({}));
    drop(db);
    let mut db = CoreDatabase::open_existing(&path).unwrap();
    assert_eq!(task(db.connection_mut(), "owner", "tasks/get", &get).unwrap()["status"], "input_required");
    let mut other = rusqlite::Connection::open(&path).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let submit = |conn: &mut rusqlite::Connection| {
        barrier.wait();
        task(conn, "owner", "tasks/update", &update).unwrap()
    };
    std::thread::scope(|s| {
        let competing = s.spawn(move || submit(&mut other));
        assert_eq!(submit(db.connection_mut()), json!({}));
        assert_eq!(competing.join().unwrap(), json!({}));
    });
    let working = task(db.connection_mut(), "owner", "tasks/get", &get).unwrap();
    assert_eq!(working["status"], "working");
    assert_eq!(task(db.connection_mut(), "owner", "tools/call", &json!({"arguments":args})).unwrap()["taskId"], *id);
    let conn = db.connection_mut();
    assert_eq!(conn.query_row("SELECT count(*) FROM events WHERE event_type='mission.subtask'", [], |r| r.get::<_,i64>(0)).unwrap(), 1);
    for (revision, status) in [(1, "in_progress"), (2, "completed")] {
        dispatch_tool(conn, "agent_bridge_mission_subtask_update", &json!({
            "actor_context_handle":args["actor_context_handle"], "mission_id":args["mission_id"],
            "subtask_id":working["statusMessage"], "if_revision":revision, "status":status,
            "summary":"verified", "idempotency_key":status})).unwrap();
    }
    drop(db);
    let mut db = CoreDatabase::open_existing(path).unwrap();
    task(db.connection_mut(), "owner", "tasks/cancel", &get).unwrap();
    let final_state = task(db.connection_mut(), "owner", "tasks/get", &get).unwrap();
    assert_eq!(final_state["status"], "completed");
    assert_eq!(final_state["result"]["structuredContent"]["subtask"]["summary"], "verified");
}

#[test]
fn mrtr_binds_original_call_and_rejects_replay_expiry_or_lost_ownership() {
    let mut f = TempDb::new("mrtr");
    let mut args = task_args(&mut f.db);
    let db = f.db.connection_mut();
    let direct = |db: &mut rusqlite::Connection, subject: &str, params: Value, args: &Value|
        dispatch(db, Access { subject, tasks:false, ..owner() }, "tools/call", params.as_object().unwrap(), args, |_| {});
    let prompt = direct(db, "owner", json!({}), &args).unwrap();
    assert_eq!(prompt["resultType"], "input_required");
    let retry = json!({"requestState":prompt["requestState"],
        "inputResponses":{"confirm":{"action":"accept","content":{"confirm":true}}}});
    let mut bad = retry.clone();
    bad["requestState"] = json!("mrtr_00000000000000000000000000000000");
    assert!(direct(db, "owner", bad, &args).is_err());
    assert!(direct(db, "other", retry.clone(), &args).is_err());
    let mut changed = args.clone();
    changed["goal"] = json!("replace");
    assert!(direct(db, "owner", retry.clone(), &changed).is_err());
    let ok = direct(db, "owner", retry.clone(), &args).unwrap();
    assert_eq!(ok["structuredContent"]["subtask"]["goal"], "Inspect");
    assert!(direct(db, "owner", retry, &args).is_err());
    dispatch_tool(db, "agent_bridge_mission_subtask_update", &json!({
        "actor_context_handle":args["actor_context_handle"], "mission_id":args["mission_id"],
        "subtask_id":ok["structuredContent"]["subtask"]["subtask_id"], "if_revision":1,
        "status":"in_progress", "idempotency_key":"start"})).unwrap();
    let receipt = direct(db, "owner", json!({}), &args).unwrap();
    assert_eq!(receipt["structuredContent"]["subtask"], ok["structuredContent"]["subtask"]);
    assert_eq!(receipt["structuredContent"]["replayed"], true);
    args["idempotency_key"] = json!("lease");
    let seed = task(db, "owner", "tools/call", &json!({"arguments":args})).unwrap();
    let get = json!({"taskId":seed["taskId"]});
    db.execute("UPDATE resource_leases SET expires_at='2000-01-01T00:00:00Z'", []).unwrap();
    assert!(task(db, "owner", "tasks/get", &get).is_err());
    args["idempotency_key"] = json!("decline");
    let seed = task(db, "owner", "tools/call", &json!({"arguments":args})).unwrap();
    let mut refusal = accept(&seed);
    refusal["inputResponses"]["confirm"] = json!({"action":"decline"});
    task(db, "owner", "tasks/update", &refusal).unwrap();
    task(db, "owner", "tasks/update", &accept(&seed)).unwrap();
    let get = json!({"taskId":seed["taskId"]});
    assert_eq!(task(db, "owner", "tasks/get", &get).unwrap()["status"], "cancelled");
    args["idempotency_key"] = json!("owner");
    let seed = task(db, "owner", "tools/call", &json!({"arguments":args})).unwrap();
    db.execute("UPDATE mission_memberships SET role='member'", []).unwrap();
    assert!(task(db, "owner", "tasks/update", &accept(&seed)).is_err());
}

#[test]
fn task_creation_cancellation_and_expiration_respect_the_original_scope() {
    let mut f = TempDb::new("scope");
    let mut args = task_args(&mut f.db);
    let db = f.db.connection_mut();
    let mut call = |access, method, params: Value, args: &Value|
        dispatch(db, access, method, params.as_object().unwrap(), args, |_| {}).unwrap();
    let limits = Access { form:false, ..owner() };
    let seed = call(limits, "tools/call", json!({}), &args);
    assert_eq!(seed["status"], "working");
    assert!(seed["createdAt"].as_str().unwrap() <= seed["lastUpdatedAt"].as_str().unwrap());
    let get = json!({"taskId":seed["taskId"]});
    call(Access { cancel:false, ..owner() }, "tasks/cancel", get.clone(), &Value::Null);
    assert_eq!(call(owner(), "tasks/get", get.clone(), &Value::Null)["status"], "working");
    call(owner(), "tasks/cancel", get.clone(), &Value::Null);
    assert_eq!(call(owner(), "tasks/get", get.clone(), &Value::Null)["status"], "cancelled");
    args["idempotency_key"] = json!("late");
    let late = call(owner(), "tools/call", json!({}), &args);
    dispatch_tool(db, "agent_bridge_mission_complete", &json!({"actor_context_handle":args["actor_context_handle"],
        "mission_id":args["mission_id"],"if_revision":3,"idempotency_key":"close","outcome":"cancelled"})).unwrap();
    task(db, "owner", "tasks/update", &accept(&late)).unwrap();
    let failed = task(db, "owner", "tasks/get", &json!({"taskId":late["taskId"]})).unwrap();
    assert_eq!(failed["status"], "failed");
    assert!(failed["error"]["code"].is_number());
    for date in ["2000-01-01T00:00:00Z", "2999-01-01T00:00:00Z"] {
        db.execute("UPDATE executions SET created_utc=?1", [date]).unwrap();
        assert!(task(db, "owner", "tasks/get", &get).is_err());
    }
}

#[test]
fn owner_can_cancel_subtasks_then_mission_and_replay_after_restart() {
    let fixture = TempDb::new("mission-cancel");
    let path = fixture.dir.join("reopen.sqlite");
    let mut database = CoreDatabase::initialize_new(&path).unwrap();
    let conn = database.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    let worker = agent_bridge_missions::create_context(conn).unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":owner.context_handle, "goal":"Abandoned", "idempotency_key":"create"
    })).unwrap();
    let id = &mission["mission_id"];
    let grant = dispatch_tool(conn, "agent_bridge_mission_grant", &json!({
        "actor_context_handle":owner.context_handle, "mission_id":id,
        "target_context_id":worker.context_id, "if_revision":mission["revision"]
    })).unwrap();
    dispatch_tool(conn, "agent_bridge_mission_attach", &json!({
        "actor_context_handle":worker.context_handle, "mission_id":id, "if_revision":grant["revision"]
    })).unwrap();
    let task = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
        "actor_context_handle":owner.context_handle, "mission_id":id, "goal":"Pending",
        "idempotency_key":"new-task", "assignee_context_id":worker.context_id
    })).unwrap();
    let task = &task["subtask"];
    let mut cancel = json!({
        "actor_context_handle":owner.context_handle, "mission_id":id,
        "if_revision":task["mission_revision"], "idempotency_key":"cancel-mission", "outcome":"cancelled"
    });
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_complete", &cancel).unwrap_err().code,
        "INVALID_TRANSITION");
    let mut stop_task = json!({
        "actor_context_handle":worker.context_handle, "mission_id":id, "subtask_id":task["subtask_id"],
        "if_revision":task["revision"], "idempotency_key":"cancel-task", "status":"cancelled",
        "summary":"Work abandoned by owner"
    });
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &stop_task).unwrap_err().code,
        "SECURITY_DENIED");
    stop_task["actor_context_handle"] = json!(owner.context_handle);
    let stopped = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &stop_task).unwrap();
    assert_eq!(stopped["subtask"]["status"], "cancelled");
    assert_eq!(stopped["subtask"]["assignee_context_id"], worker.context_id);
    assert_eq!(stopped["subtask"]["release_reason"], stop_task["summary"]);
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_complete", &cancel).unwrap_err().code,
        "CONFLICT_REVISION");
    cancel["if_revision"] = stopped["subtask"]["mission_revision"].clone();
    let cancelled = dispatch_tool(conn, "agent_bridge_mission_complete", &cancel).unwrap();
    assert_eq!(cancelled["status"], "cancelled");
    // Close every SQLite handle before exercising the normal startup path.
    drop(database);
    let mut reopened = CoreDatabase::open_existing(&path).unwrap();
    let conn = reopened.connection_mut();
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_complete", &cancel).unwrap(), cancelled);
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &stop_task).unwrap()["replayed"], true);
    let checkpoint = json!({
        "actor_context_handle":owner.context_handle, "mission_id":id,
        "if_revision":cancelled["revision"], "summary":"Cannot add after cancellation"
    });
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_checkpoint", &checkpoint).unwrap_err().code,
        "INVALID_TRANSITION");
}

#[test]
fn competing_mission_completion_and_cancellation_commit_one_receipt() {
    use std::sync::{Arc, Barrier};

    let mut fixture = TempDb::new("terminal-race");
    let conn = fixture.db.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":owner.context_handle, "goal":"Race", "idempotency_key":"create"
    })).unwrap();
    let path = fixture.dir.join("missions.sqlite");
    let ready = Arc::new(Barrier::new(2));
    let workers = ["completed", "cancelled"].map(|outcome| {
        let (ready, path, mission, handle) =
            (ready.clone(), path.clone(), mission.clone(), owner.context_handle.clone());
        std::thread::spawn(move || {
            let mut conn = rusqlite::Connection::open(path).unwrap();
            conn.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
            ready.wait();
            dispatch_tool(&mut conn, "agent_bridge_mission_complete", &json!({
                "actor_context_handle":handle, "mission_id":mission["mission_id"],
                "if_revision":mission["revision"], "idempotency_key":outcome, "outcome":outcome
            }))
        })
    });
    let results = workers.map(|worker| worker.join().unwrap());
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    let failure = results.into_iter().find_map(Result::err).unwrap();
    assert_eq!(failure.code, "CONFLICT_REVISION");
    let events: i64 = conn.query_row(
        "SELECT count(*) FROM events WHERE mission_id=?1 AND event_type='mission.transition'",
        [mission["mission_id"].as_str().unwrap()], |row| row.get(0),
    ).unwrap();
    assert_eq!(events, 1);
}

#[test]
fn observed_mission_context_use_touches_stale_last_seen_and_throttles_writes() {
    let mut fixture = TempDb::new("context-last-seen");
    let conn = fixture.db.connection_mut();
    let context = agent_bridge_missions::create_context(conn).unwrap();
    let old = "2000-01-01T00:00:00Z";
    conn.execute("UPDATE agent_contexts SET last_seen=?1 WHERE context_id=?2",
        [old, &context.context_id]).unwrap();
    let read_seen = |conn: &rusqlite::Connection| -> String {
        conn.query_row("SELECT last_seen FROM agent_contexts WHERE context_id=?1",
            [&context.context_id], |row| row.get(0)).unwrap()
    };
    let args = json!({"actor_context_handle":context.context_handle});
    let mut observed = None;
    agent_bridge_missions::dispatch_tool_observed(conn, "agent_bridge_mission_list", &args, |id| {
        observed = Some(id.to_owned());
    }).unwrap();
    assert_eq!(observed.as_deref(), Some(context.context_id.as_str()));
    let recent = read_seen(conn);
    assert_ne!(recent, old);
    let before = conn.total_changes();
    dispatch_tool(conn, "agent_bridge_mission_list", &args).unwrap();
    assert_eq!(conn.total_changes(), before);
    assert_eq!(read_seen(conn), recent);
}

#[test]
fn refused_mission_operations_leave_context_unobserved_and_timestamp_unchanged() {
    let mut fixture = TempDb::new("refused-context-last-seen");
    let conn = fixture.db.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    let other = agent_bridge_missions::create_context(conn).unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":owner.context_handle,"goal":"Example mission","idempotency_key":"create"
    })).unwrap();
    let old = "2000-01-01T00:00:00Z";
    for (tool, context, args, code) in [
        ("agent_bridge_mission_get", &other, json!({
            "actor_context_handle":other.context_handle,"mission_id":mission["mission_id"]
        }), "SECURITY_DENIED"),
        ("agent_bridge_mission_checkpoint", &owner, json!({
            "actor_context_handle":owner.context_handle,"mission_id":mission["mission_id"],
            "summary":"Example checkpoint","if_revision":999
        }), "CONFLICT_REVISION"),
    ] {
        conn.execute("UPDATE agent_contexts SET last_seen=?1 WHERE context_id=?2",
            [old, &context.context_id]).unwrap();
        let mut observed = false;
        let error = agent_bridge_missions::dispatch_tool_observed(conn, tool, &args, |_| {
            observed = true;
        }).unwrap_err();
        assert_eq!(error.code, code);
        let seen: String = conn.query_row("SELECT last_seen FROM agent_contexts WHERE context_id=?1",
            [&context.context_id], |row| row.get(0)).unwrap();
        assert_eq!(seen, old);
        assert!(!observed);
    }
}

#[test]
fn operator_overview_counts_match_the_full_view_without_returning_mission_details() {
    use agent_bridge_missions::operator::{inspect_operator_counts, inspect_operator_snapshot};
    let mut fixture = TempDb::new("operator-counts");
    let core = CoreDatabase::initialize_new(&fixture.dir.join("core-only.sqlite")).unwrap();
    let empty = inspect_operator_counts(core.connection()).unwrap();
    assert_eq!(empty["task_room_schema_present"], false);
    assert_eq!(empty["total_task_rooms"], 0);
    assert_eq!(empty["mission_counts"]["total"], 0);
    let conn = fixture.db.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    for status in ["active", "completed", "blocked", "cancelled"] {
        let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
            "actor_context_handle":owner.context_handle, "goal":"Private goal", "idempotency_key":status
        })).unwrap();
        conn.execute("UPDATE missions SET status = ?1 WHERE mission_id = ?2",
            [status, mission["mission_id"].as_str().unwrap()]).unwrap();
    }
    conn.execute_batch("INSERT INTO task_room_contexts(context_id,created_at,updated_at)
        VALUES ('ctx','2026','2026');
        INSERT INTO task_room_tasks(task_id,context_id,title,status,created_at,updated_at)
        VALUES ('one','ctx','Private task','active','2026','2026');").unwrap();
    let full = inspect_operator_snapshot(conn, 1).unwrap();
    let counts = inspect_operator_counts(conn).unwrap();
    assert_eq!(counts, json!({
        "schema_version": full["schema_version"],
        "mission_counts": {"total":4, "active":1, "completed":1, "other":2},
        "task_room_schema_present": true,
        "total_task_rooms": 1,
    }));
    for (key, value) in counts.as_object().unwrap() {
        assert_eq!(value, &full[key]);
    }
    conn.execute("UPDATE schema_migrations SET checksum='invalid' WHERE version=1", []).unwrap();
    assert_eq!(inspect_operator_counts(conn).unwrap_err().code, "UPGRADE_INCOMPATIBLE");
}

#[test]
fn session_mission_display_keeps_only_bounded_goal_and_subtask_title() {
    let mut fixture = TempDb::new("session-mission-display");
    let conn = fixture.db.connection_mut();
    let context = agent_bridge_missions::create_context(conn).unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":context.context_handle,
        "goal":"a".repeat(250),"idempotency_key":"create"
    })).unwrap();
    let subtask = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
        "actor_context_handle":context.context_handle, "mission_id":mission["mission_id"],
        "assignee_context_id":context.context_id, "goal":"b".repeat(250),"idempotency_key":"subtask"
    })).unwrap();
    let subtask_id = &subtask["subtask"]["subtask_id"];
    dispatch_tool(conn, "agent_bridge_mission_subtask_update", &json!({
        "actor_context_handle":context.context_handle, "mission_id":mission["mission_id"],
        "subtask_id":subtask_id, "if_revision":subtask["subtask"]["revision"],
        "status":"in_progress","summary":"Example summary","idempotency_key":"start"
    })).unwrap();
    let tasks = agent_bridge_missions::operator::inspect_operator_snapshot(conn, 20).unwrap();
    let (views, _) = agent_bridge_missions::operator::inspect_session_contexts(
        conn, &[context.context_id], None, 4_096,
    ).unwrap();
    let mission = &views[0].as_ref().unwrap()["missions"][0];
    let task_page_goal = tasks["missions"][0]["goal"].as_str().unwrap();
    assert_eq!(mission["goal"], &task_page_goal[..200]);
    assert_eq!(mission["subtasks"], json!([{
        "id":subtask_id, "title":"b".repeat(200), "status":"in_progress", "assigned_to_context":true
    }]));
}

fn rev_of(v: &Value) -> i64 {
    v.get("revision")
        .or_else(|| v.get("current_revision"))
        .and_then(Value::as_i64)
        .expect("revision")
}

#[test]
fn ordinary_subtask_update_replay_requires_the_current_assignee() {
    let mut t = TempDb::new("subtask-update-replay");
    let conn = t.db.connection_mut();
    let owner = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let next = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let owner_handle = &owner["context_handle"];
    let next_id = &next["context_id"];
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle": owner_handle, "goal": "Check update replay",
        "idempotency_key": "k-owner-mission-create"
    })).unwrap();
    let mid = &mission["mission_id"];
    let granted = dispatch_tool(conn, "agent_bridge_mission_grant", &json!({
        "actor_context_handle": owner_handle, "mission_id": mid, "target_context_id": next_id,
        "if_revision": rev_of(&mission)
    })).unwrap();
    dispatch_tool(conn, "agent_bridge_mission_attach", &json!({
        "actor_context_handle": next["context_handle"], "mission_id": mid,
        "if_revision": rev_of(&granted)
    })).unwrap();

    let owned = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
        "actor_context_handle": owner_handle, "mission_id": mid, "goal": "Owner's assigned work",
        "assignee_context_id": owner["context_id"], "idempotency_key": "k-owner-work-create"
    })).unwrap();
    let owned_id = &owned["subtask"]["subtask_id"];
    let started = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &json!({
        "actor_context_handle": owner_handle, "mission_id": mid, "subtask_id": owned_id,
        "if_revision": rev_of(&owned["subtask"]), "status": "in_progress",
        "idempotency_key": "k-owner-work-start"
    })).unwrap();
    let owner_update = json!({
        "actor_context_handle": owner_handle, "mission_id": mid, "subtask_id": owned_id,
        "if_revision": rev_of(&started["subtask"]), "status": "blocked",
        "summary": "Waiting for input", "idempotency_key": "k-owner-work-block"
    });
    let blocked = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &owner_update).unwrap();
    assert_eq!(blocked["subtask"]["assignee_context_id"], owner["context_id"]);
    let prior = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &owner_update).unwrap();
    assert_eq!(prior["replayed"], true);
    assert_eq!(prior["subtask"], blocked["subtask"]);
    let reassigned = dispatch_tool(conn, "agent_bridge_mission_subtask_assign", &json!({
        "actor_context_handle": owner_handle, "mission_id": mid, "subtask_id": owned_id,
        "if_revision": rev_of(&blocked["subtask"]), "assignee_context_id": next_id,
        "idempotency_key": "k-owner-work-reassign"
    })).unwrap();
    assert_eq!(reassigned["subtask"]["assignee_context_id"], *next_id);
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &owner_update)
        .unwrap_err().code, "SECURITY_DENIED");
}

#[test]
fn missions_all_16_tools_concurrency_idempotency_and_ownership_regressions() {
    let mut t = TempDb::new("missions16");
    let conn = t.db.connection_mut();

    let st = dispatch_tool(conn, "agent_bridge_status", &json!({})).expect("status");
    assert!(st.is_object() && st.get("schema_version").is_some() || st.get("status").is_some(), "{st}");

    let c1 = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).expect("c1");
    let c2 = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).expect("c2");
    let c3 = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).expect("c3");
    let h1 = c1["context_handle"].as_str().unwrap().to_owned();
    let id1 = c1["context_id"].as_str().unwrap().to_owned();
    let h2 = c2["context_handle"].as_str().unwrap().to_owned();
    let id2 = c2["context_id"].as_str().unwrap().to_owned();
    let h3 = c3["context_handle"].as_str().unwrap().to_owned();

    // Create + idempotent replay + conflict on different payload
    let m = dispatch_tool(
        conn,
        "agent_bridge_mission_create",
        &json!({"actor_context_handle": h1, "goal": "Validate 16 tools", "idempotency_key": "k-create-1"}),
    )
    .expect("create");
    let mid = m["mission_id"].as_str().unwrap().to_owned();
    let mut rev;

    let replay = dispatch_tool(
        conn,
        "agent_bridge_mission_create",
        &json!({"actor_context_handle": h1, "goal": "Validate 16 tools", "idempotency_key": "k-create-1"}),
    )
    .expect("idempotent replay");
    assert_eq!(replay["mission_id"], mid);

    let conflict = dispatch_tool(
        conn,
        "agent_bridge_mission_create",
        &json!({"actor_context_handle": h1, "goal": "Different goal", "idempotency_key": "k-create-1"}),
    );
    assert!(conflict.is_err(), "idempotency key with different payload must fail");

    // Get, list, observe
    let got = dispatch_tool(
        conn,
        "agent_bridge_mission_get",
        &json!({"actor_context_handle": h1, "mission_id": mid}),
    )
    .expect("get");
    assert_eq!(got["mission_id"], mid);

    let list = dispatch_tool(
        conn,
        "agent_bridge_mission_list",
        &json!({"actor_context_handle": h1, "limit": 10}),
    )
    .expect("list");
    assert!(list.as_array().unwrap().iter().any(|x| x["mission_id"] == mid));

    let obs = dispatch_tool(
        conn,
        "agent_bridge_mission_observe",
        &json!({"actor_context_handle": h1, "mission_id": mid}),
    )
    .expect("observe");
    assert_eq!(obs["owner_context_id"], id1);
    rev = rev_of(&obs);

    // Regression: outsider cannot read or grant
    assert!(dispatch_tool(
        conn,
        "agent_bridge_mission_get",
        &json!({"actor_context_handle": h3, "mission_id": mid}),
    )
    .is_err());

    // Grant -> attach -> stale revision regression
    let gr = dispatch_tool(
        conn,
        "agent_bridge_mission_grant",
        &json!({"actor_context_handle": h1, "mission_id": mid, "if_revision": rev, "target_context_id": id2}),
    )
    .expect("grant");
    let old_rev = rev;
    rev = rev_of(&gr);

    let stale_cp = dispatch_tool(
        conn,
        "agent_bridge_mission_checkpoint",
        &json!({"actor_context_handle": h1, "mission_id": mid, "if_revision": old_rev, "summary": "stale"}),
    );
    assert!(stale_cp.is_err(), "stale if_revision must fail");

    let att = dispatch_tool(
        conn,
        "agent_bridge_mission_attach",
        &json!({"actor_context_handle": h2, "mission_id": mid, "if_revision": rev}),
    )
    .expect("attach");
    rev = rev_of(&att);

    // Non-owner cannot transfer or complete
    assert!(dispatch_tool(
        conn,
        "agent_bridge_mission_complete",
        &json!({"actor_context_handle": h2, "mission_id": mid, "if_revision": rev, "idempotency_key": "k-bad-comp"}),
    )
    .is_err());

    // Checkpoint & checkpoints
    let cp = dispatch_tool(
        conn,
        "agent_bridge_mission_checkpoint",
        &json!({"actor_context_handle": h1, "mission_id": mid, "if_revision": rev, "summary": "cp1"}),
    )
    .expect("checkpoint");
    let _ = rev_of(&cp);

    let cps = dispatch_tool(
        conn,
        "agent_bridge_mission_checkpoints",
        &json!({"actor_context_handle": h2, "mission_id": mid, "limit": 10}),
    )
    .expect("checkpoints");
    assert_eq!(cps.as_array().unwrap().len(), 1);

    // Subtasks (create, assign, update, list)
    let stc = dispatch_tool(
        conn,
        "agent_bridge_mission_subtask_create",
        &json!({"actor_context_handle": h1, "mission_id": mid, "goal": "Subtask A", "idempotency_key": "k-sub-1"}),
    )
    .expect("subtask_create");
    let sub = stc.get("subtask").unwrap_or(&stc);
    let sub_id = sub["subtask_id"].as_str().unwrap().to_owned();
    let mut sub_rev = rev_of(sub);

    let sta = dispatch_tool(
        conn,
        "agent_bridge_mission_subtask_assign",
        &json!({
            "actor_context_handle": h1, "mission_id": mid, "subtask_id": sub_id,
            "if_revision": sub_rev, "idempotency_key": "k-sub-assign", "assignee_context_id": id2
        }),
    )
    .expect("subtask_assign");
    sub_rev = rev_of(sta.get("subtask").unwrap_or(&sta));

    let stu1 = dispatch_tool(
        conn,
        "agent_bridge_mission_subtask_update",
        &json!({
            "actor_context_handle": h2, "mission_id": mid, "subtask_id": sub_id,
            "if_revision": sub_rev, "idempotency_key": "k-sub-upd-1", "status": "in_progress"
        }),
    )
    .expect("subtask_update in_progress");
    sub_rev = rev_of(stu1.get("subtask").unwrap_or(&stu1));

    let stu2 = dispatch_tool(
        conn,
        "agent_bridge_mission_subtask_update",
        &json!({
            "actor_context_handle": h2, "mission_id": mid, "subtask_id": sub_id,
            "if_revision": sub_rev, "idempotency_key": "k-sub-upd-2", "status": "completed", "summary": "done"
        }),
    )
    .expect("subtask_update completed");
    assert_eq!(stu2.get("subtask").unwrap_or(&stu2)["status"], "completed");

    let stl = dispatch_tool(
        conn,
        "agent_bridge_mission_subtask_list",
        &json!({"actor_context_handle": h1, "mission_id": mid, "limit": 10}),
    )
    .expect("subtask_list");
    let st_arr = stl.as_array().or_else(|| stl.get("subtasks").and_then(Value::as_array)).expect("subtasks array");
    assert_eq!(st_arr.len(), 1);

    let stuck = dispatch_tool(
        conn,
        "agent_bridge_mission_subtask_create",
        &json!({"actor_context_handle": h1, "mission_id": mid, "goal": "Recover stuck work",
            "assignee_context_id": id2, "idempotency_key": "k-recover-create"}),
    ).unwrap();
    let stuck_id = &stuck["subtask"]["subtask_id"];
    let update_as_assignee = |revision, status, key| json!({
        "actor_context_handle": h2, "mission_id": mid, "subtask_id": stuck_id,
        "if_revision": revision, "status": status, "summary": "Assignee update",
        "idempotency_key": key
    });
    let progress = dispatch_tool(conn, "agent_bridge_mission_subtask_update",
        &update_as_assignee(rev_of(&stuck["subtask"]), "in_progress", "k-recover-first-start")).unwrap();
    let blocked = dispatch_tool(conn, "agent_bridge_mission_subtask_update",
        &update_as_assignee(rev_of(&progress["subtask"]), "blocked", "k-recover-assignee-block")).unwrap();
    assert_eq!(blocked["subtask"]["assignee_context_id"], id2);
    let progress = dispatch_tool(conn, "agent_bridge_mission_subtask_update",
        &update_as_assignee(rev_of(&blocked["subtask"]), "in_progress", "k-recover-second-start")).unwrap();
    let stuck_rev = rev_of(&progress["subtask"]);
    let assign = |revision| json!({"actor_context_handle": h1, "mission_id": mid,
        "subtask_id": stuck_id, "if_revision": revision, "assignee_context_id": id1,
        "idempotency_key": "k-recover-assign"});
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_assign", &assign(stuck_rev))
        .unwrap_err().code, "INVALID_TRANSITION");

    let mut release = json!({"actor_context_handle": h3, "mission_id": mid, "subtask_id": stuck_id,
        "if_revision": stuck_rev, "status": "blocked", "summary": "Provider quota exhausted",
        "idempotency_key": "k-recover-release"});
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &release)
        .unwrap_err().code, "SECURITY_DENIED");
    let observed = dispatch_tool(conn, "agent_bridge_mission_observe",
        &json!({"actor_context_handle": h1, "mission_id": mid})).unwrap();
    let invited = dispatch_tool(conn, "agent_bridge_mission_grant",
        &json!({"actor_context_handle": h1, "mission_id": mid, "if_revision": rev_of(&observed),
            "target_context_id": c3["context_id"]})).unwrap();
    dispatch_tool(conn, "agent_bridge_mission_attach",
        &json!({"actor_context_handle": h3, "mission_id": mid, "if_revision": rev_of(&invited)})).unwrap();
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &release)
        .unwrap_err().code, "SECURITY_DENIED");
    release["actor_context_handle"] = json!(h1);
    release["if_revision"] = json!(stuck_rev - 1);
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &release)
        .unwrap_err().code, "CONFLICT_REVISION");
    release["if_revision"] = json!(stuck_rev);
    let mut no_reason = release.clone();
    no_reason.as_object_mut().unwrap().remove("summary");
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &no_reason)
        .unwrap_err().code, "INVALID_PAYLOAD");
    no_reason["summary"] = json!("  ");
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &no_reason)
        .unwrap_err().code, "INVALID_PAYLOAD");
    let mut too_long = release.clone();
    let reason = format!("Provider quota exhausted{}", "\u{1f9ea}".repeat(2036));
    assert_eq!(reason.encode_utf16().count(), 4096);
    too_long["summary"] = json!(format!("{reason}!"));
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &too_long)
        .unwrap_err().code, "INVALID_PAYLOAD");
    release["summary"] = json!(reason);
    let released = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &release).unwrap();
    assert_eq!(released["subtask"]["status"], "blocked");
    assert_eq!(released["subtask"]["summary"], progress["subtask"]["summary"]);
    assert_eq!(released["subtask"]["summary"], "Assignee update");
    assert_eq!(released["subtask"]["release_reason"], release["summary"]);
    assert!(released["subtask"].get("assignee_context_id").is_none());
    assert_eq!(rev_of(&released["subtask"]), stuck_rev + 1);
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update",
        &update_as_assignee(stuck_rev + 1, "in_progress", "k-recover-former-assignee"))
        .unwrap_err().code, "SECURITY_DENIED");
    let reassigned = dispatch_tool(conn, "agent_bridge_mission_subtask_assign", &assign(stuck_rev + 1)).unwrap();
    assert_eq!(reassigned["subtask"]["assignee_context_id"], id1);
    assert_eq!(reassigned["subtask"]["status"], "pending");
    assert_eq!(reassigned["subtask"]["summary"], "Assignee update");
    assert_eq!(reassigned["subtask"]["release_reason"], release["summary"]);
    let prior = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &release).unwrap();
    assert_eq!(prior["replayed"], true);
    assert_eq!(prior["subtask"], released["subtask"]);
    let current = dispatch_tool(conn, "agent_bridge_mission_subtask_list",
        &json!({"actor_context_handle": h1, "mission_id": mid, "subtask_id": stuck_id})).unwrap();
    assert_eq!(current["subtasks"][0], reassigned["subtask"]);
    let resumed = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &json!({
        "actor_context_handle": h1, "mission_id": mid, "subtask_id": stuck_id,
        "if_revision": rev_of(&reassigned["subtask"]), "status": "in_progress",
        "idempotency_key": "k-recover-resume"
    })).unwrap();
    let completed = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &json!({
        "actor_context_handle": h1, "mission_id": mid, "subtask_id": stuck_id,
        "if_revision": rev_of(&resumed["subtask"]), "status": "completed",
        "summary": "Completed after handoff", "idempotency_key": "k-recover-complete"
    })).unwrap();
    assert_eq!(completed["subtask"]["summary"], "Completed after handoff");
    assert_eq!(completed["subtask"]["release_reason"], release["summary"]);

    // Transfer ownership to h2, then h2 completes
    let obs_tr = dispatch_tool(
        conn,
        "agent_bridge_mission_observe",
        &json!({"actor_context_handle": h1, "mission_id": mid}),
    )
    .expect("observe before transfer");
    rev = rev_of(&obs_tr);

    let tr = dispatch_tool(
        conn,
        "agent_bridge_mission_transfer",
        &json!({"actor_context_handle": h1, "mission_id": mid, "if_revision": rev, "target_context_id": id2}),
    )
    .expect("transfer");
    rev = rev_of(&tr);

    // The former owner is now only the assignee and cannot replay the release.
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_subtask_update", &release)
        .unwrap_err().code, "SECURITY_DENIED");

    let comp = dispatch_tool(
        conn,
        "agent_bridge_mission_complete",
        &json!({"actor_context_handle": h2, "mission_id": mid, "if_revision": rev, "idempotency_key": "k-comp-1"}),
    )
    .expect("complete");
    assert_eq!(comp["status"], "completed");
}

#[test]
fn task_room_all_11_actions_isolation_rotation_and_state_guard_regressions() {
    let mut t = TempDb::new("taskroom11");
    let conn = t.db.connection_mut();
    let ws_a = "vol:1|id:100|path:C:\\workspace-a";
    let ws_b = "vol:1|id:200|path:C:\\workspace-b";

    // Unbound dispatch is always refused
    assert!(task_room::dispatch(conn, &json!({"action": "context_discover"})).is_err());
    assert!(task_room::dispatch_scoped(conn, &json!({"action": "context_discover"}), "").is_err());

    // 1. context_create & context_discover
    let ctx = task_room::dispatch_scoped(
        conn,
        &json!({"action": "context_create", "context_label": "Alpha Room", "project": "p1", "device": "dev-workstation"}),
        ws_a,
    )
    .expect("context_create");
    let h1 = ctx["context_handle"].as_str().unwrap().to_owned();
    let cid = ctx["context_id"].as_str().unwrap().to_owned();

    let disc_a = task_room::dispatch_scoped(conn, &json!({"action": "context_discover", "limit": 10}), ws_a)
        .expect("discover A");
    assert!(disc_a["contexts"].as_array().unwrap().iter().any(|c| c["context_id"] == cid));

    // Cross-workspace isolation: ws_b cannot see or use ws_a context
    let disc_b = task_room::dispatch_scoped(conn, &json!({"action": "context_discover", "limit": 10}), ws_b)
        .expect("discover B");
    assert!(!disc_b["contexts"].as_array().unwrap().iter().any(|c| c["context_id"] == cid));
    assert!(task_room::dispatch_scoped(
        conn,
        &json!({"action": "list", "context_handle": h1}),
        ws_b,
    )
    .is_err());

    // 2. create, list, get
    let created = task_room::dispatch_scoped(
        conn,
        &json!({
            "action": "create", "context_handle": h1,
            "title": "Regression Task", "goal": "Verify all 11 Task Room actions",
            "steps": [{"id": "s1", "title": "Execute step", "phase": "execute"}],
            "completion_conditions": ["all checks verified"]
        }),
        ws_a,
    )
    .expect("create");
    let tid = created["task"]["task_id"].as_str().unwrap().to_owned();

    let listed = task_room::dispatch_scoped(
        conn,
        &json!({"action": "list", "context_handle": h1, "limit": 10}),
        ws_a,
    )
    .expect("list");
    assert_eq!(listed["tasks"][0]["task_id"], tid);
    assert_eq!(listed["tasks"][0]["goal"], "Verify all 11 Task Room actions");

    // 3. checkpoint -> block -> cannot complete while blocked -> resume
    let _ = task_room::dispatch_scoped(
        conn,
        &json!({
            "action": "checkpoint", "context_handle": h1, "task_id": tid,
            "completed_step_ids": ["s1"], "summary": "step done", "verified_facts": ["f1"]
        }),
        ws_a,
    )
    .expect("checkpoint");

    let blocked = task_room::dispatch_scoped(
        conn,
        &json!({"action": "block", "context_handle": h1, "task_id": tid, "summary": "waiting check"}),
        ws_a,
    )
    .expect("block");
    assert_eq!(blocked["task"]["status"], "blocked");

    // Regression: cannot complete while blocked or without passing final_review
    assert!(task_room::dispatch_scoped(
        conn,
        &json!({"action": "complete", "context_handle": h1, "task_id": tid}),
        ws_a,
    )
    .is_err());

    let resumed = task_room::dispatch_scoped(
        conn,
        &json!({"action": "resume", "context_handle": h1, "task_id": tid, "summary": "unblocked"}),
        ws_a,
    )
    .expect("resume");
    assert_eq!(resumed["task"]["status"], "active");

    // 4. final_review (failed then pass) -> complete
    let fr_fail = task_room::dispatch_scoped(
        conn,
        &json!({"action": "final_review", "context_handle": h1, "task_id": tid, "review_status": "failed", "missing_checks": ["check X"]}),
        ws_a,
    )
    .expect("final_review failed");
    assert_eq!(fr_fail["ok"], true);

    assert!(task_room::dispatch_scoped(
        conn,
        &json!({"action": "complete", "context_handle": h1, "task_id": tid}),
        ws_a,
    )
    .is_err());

    let fr_pass = task_room::dispatch_scoped(
        conn,
        &json!({"action": "final_review", "context_handle": h1, "task_id": tid, "review_status": "pass", "missing_checks": [], "summary": "all green"}),
        ws_a,
    )
    .expect("final_review pass");
    assert_eq!(fr_pass["ok"], true);

    let completed = task_room::dispatch_scoped(
        conn,
        &json!({"action": "complete", "context_handle": h1, "task_id": tid, "summary": "closed"}),
        ws_a,
    )
    .expect("complete");
    assert_eq!(completed["task"]["status"], "completed");

    // Verify get includes ordered event types
    let got = task_room::dispatch_scoped(
        conn,
        &json!({"action": "get", "context_handle": h1, "task_id": tid}),
        ws_a,
    )
    .expect("get");
    let events = got["events"].as_array().expect("events array");
    assert!(events.len() >= 6, "expected full lifecycle events, got {events:?}");
    assert!(events.iter().all(|e| e.get("event_type").or_else(|| e.get("type")).and_then(Value::as_str).is_some()), "missing event type: {events:?}");

    // 5. context_reattach: wrong confirm_label refused; valid label rotates & invalidates h1
    assert!(task_room::dispatch_scoped(
        conn,
        &json!({"action": "context_reattach", "context_handle": h1, "context_id": cid, "confirm_label": "Wrong Label"}),
        ws_a,
    )
    .is_err());

    let re = task_room::dispatch_scoped(
        conn,
        &json!({"action": "context_reattach", "context_handle": h1, "context_id": cid, "confirm_label": "Alpha Room"}),
        ws_a,
    )
    .expect("context_reattach");
    let h2 = re["context_handle"].as_str().unwrap().to_owned();
    assert_ne!(h1, h2);
    assert!(task_room::dispatch_scoped(conn, &json!({"action": "list", "context_handle": h1}), ws_a).is_err());
    assert!(task_room::dispatch_scoped(conn, &json!({"action": "list", "context_handle": h2}), ws_a).is_ok());
}

#[test]
fn mission_handoff_requires_attached_member_and_resumes_without_replay() {
    let mut fixture = TempDb::new("handoff-resume");
    let conn = fixture.db.connection_mut();
    let owner = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let next = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let stranger = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let h1 = owner["context_handle"].as_str().unwrap();
    let h2 = next["context_handle"].as_str().unwrap();
    let h3 = stranger["context_handle"].as_str().unwrap();
    let secret = format!("Bearer synthetic-secret | {h1} | powershell.exe -Command fake-output");
    let m = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle": h1, "goal": secret, "idempotency_key": "handoff-mission"
    })).unwrap();
    let mid = m["mission_id"].as_str().unwrap();
    let handoff_args = |handle: &str| json!({"actor_context_handle": handle, "mission_id": mid});

    for handle in [h2, h3, next["context_id"].as_str().unwrap()] {
        let refused = dispatch_tool(conn, "agent_bridge_mission_handoff", &handoff_args(handle));
        assert_eq!(refused.err().unwrap().code, "SECURITY_DENIED");
    }
    let mut extra = handoff_args(h1);
    extra["max_bytes"] = json!(100000);
    assert!(dispatch_tool(conn, "agent_bridge_mission_handoff", &extra).is_err());
    let invited = dispatch_tool(conn, "agent_bridge_mission_grant", &json!({
        "actor_context_handle": h1, "mission_id": mid, "if_revision": rev_of(&m),
        "target_context_id": next["context_id"]
    })).unwrap();
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_handoff", &handoff_args(h2))
        .err().unwrap().code, "SECURITY_DENIED");
    let attached = dispatch_tool(conn, "agent_bridge_mission_attach", &json!({
        "actor_context_handle": h2, "mission_id": mid, "if_revision": rev_of(&invited)
    })).unwrap();
    let first = dispatch_tool(conn, "agent_bridge_mission_checkpoint", &json!({
        "actor_context_handle": h1, "mission_id": mid,
        "if_revision": rev_of(&attached), "summary": secret
    })).unwrap();
    let checkpoint = dispatch_tool(conn, "agent_bridge_mission_checkpoint", &json!({
        "actor_context_handle": h1, "mission_id": mid,
        "if_revision": rev_of(&first), "summary": "handoff: verify"
    })).unwrap();
    let created = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
        "actor_context_handle": h1, "mission_id": mid, "goal": secret,
        "assignee_context_id": next["context_id"], "idempotency_key": "handoff-task"
    })).unwrap();
    let sid = created["subtask"]["subtask_id"].as_str().unwrap();
    let update = json!({
        "actor_context_handle": h2, "mission_id": mid, "subtask_id": sid,
        "if_revision": created["subtask"]["revision"], "status": "in_progress",
        "summary": secret, "idempotency_key": "handoff-progress"
    });
    let progress = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &update).unwrap();
    let before = dispatch_tool(conn, "agent_bridge_mission_observe", &handoff_args(h2)).unwrap();
    let handoff = dispatch_tool(conn, "agent_bridge_mission_handoff", &handoff_args(h2)).unwrap();
    let text = handoff["handoff"].as_str().unwrap();
    assert!(text.contains(mid));
    assert!(text.contains(owner["context_id"].as_str().unwrap()));
    assert!(text.contains(next["context_id"].as_str().unwrap()));
    assert!(text.contains(sid));
    assert!(text.contains("in_progress"));
    assert!(text.contains(&format!("Latest checkpoint at revision {}: Run the agreed verification.", rev_of(&checkpoint))));
    assert!(text.contains("free-form text omitted"));
    for forbidden in [h1, h2, h3, m["actor_context_handle"].as_str().unwrap(),
        "synthetic-secret", "powershell.exe", "fake-output", "handoff-progress"] {
        assert!(!handoff.to_string().contains(forbidden), "private or raw data escaped the projection");
    }
    assert_eq!(dispatch_tool(conn, "agent_bridge_mission_handoff", &handoff_args(h2)).unwrap(), handoff);
    let after = dispatch_tool(conn, "agent_bridge_mission_observe", &handoff_args(h2)).unwrap();
    assert_eq!(before, after, "handoff must not alter ownership or mission revision");

    // Resume after an uncertain update by reading, then reconcile the exact
    // idempotent receipt. A stale ownership decision must still conflict.
    let replay = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &update).unwrap();
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["subtask"], progress["subtask"]);
    let stale = dispatch_tool(conn, "agent_bridge_mission_transfer", &json!({
        "actor_context_handle": h1, "mission_id": mid, "if_revision": rev_of(&attached),
        "target_context_id": next["context_id"]
    }));
    assert_eq!(stale.err().unwrap().code, "CONFLICT_REVISION");
    let transferred = dispatch_tool(conn, "agent_bridge_mission_transfer", &json!({
        "actor_context_handle": h1, "mission_id": mid, "if_revision": rev_of(&after),
        "target_context_id": next["context_id"]
    })).unwrap();
    let resumed = dispatch_tool(conn, "agent_bridge_mission_handoff", &handoff_args(h2)).unwrap();
    assert!(resumed["handoff"].as_str().unwrap().contains(&format!("Owner: {}", next["context_id"].as_str().unwrap())));
    assert!(resumed["handoff"].as_str().unwrap().contains(&format!("revision {}", rev_of(&transferred))));
}

#[test]
fn mission_handoff_caps_the_serialized_utf8_projection_and_omits_unknown_text() {
    let mut fixture = TempDb::new("handoff-cap");
    let conn = fixture.db.connection_mut();
    let owner = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let handle = owner["context_handle"].as_str().unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle": handle, "goal": "handoff: implement", "idempotency_key": "cap-mission"
    })).unwrap();
    let mid = mission["mission_id"].as_str().unwrap();
    let mut first_id = String::new();
    for n in 0..24 {
        let task = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
            "actor_context_handle": handle, "mission_id": mid,
            "goal": format!("handoff: review\nsecret-{}-{}", n, "é😀".repeat(400)),
            "assignee_context_id": owner["context_id"], "idempotency_key": format!("cap-{n}")
        })).unwrap();
        if n == 0 { first_id = task["subtask"]["subtask_id"].as_str().unwrap().to_owned(); }
    }
    let view = dispatch_tool(conn, "agent_bridge_mission_handoff", &json!({
        "actor_context_handle": handle, "mission_id": mid
    })).unwrap();
    assert_eq!(view["truncated"], true);
    assert_eq!(view["max_bytes"], agent_bridge_missions::handoff::MAX_HANDOFF_BYTES);
    let bytes = serde_json::to_vec(&view).unwrap();
    assert!(bytes.len() <= agent_bridge_missions::handoff::MAX_HANDOFF_BYTES);
    let serialized = std::str::from_utf8(&bytes).unwrap();
    assert!(!serialized.contains("secret-"));
    assert!(!serialized.contains("Request independent review."));
    assert!(!serialized.contains(handle));
    let text = view["handoff"].as_str().unwrap();
    assert!(text.contains("Goal: Continue implementation."));
    assert!(text.contains(&first_id));
    assert!(text.ends_with('\n'));
}

#[test]
fn handoff_desktop_grant_is_member_bound_current_and_expiring() {
    use agent_bridge_missions::{handoff, operator};
    let mut fixture = TempDb::new("handoff-copy");
    let conn = fixture.db.connection_mut();
    let owner = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let member = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let h1 = owner["context_handle"].as_str().unwrap();
    let h2 = member["context_handle"].as_str().unwrap();
    let m = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":h1,"goal":"Finish #170 and qualify #123; synthetic confidential prose",
        "idempotency_key":"copy-mission"
    })).unwrap();
    let mid = m["mission_id"].as_str().unwrap();
    assert!(handoff::desktop_copy_handoff(conn, mid, rev_of(&m)).is_err());
    let invited = dispatch_tool(conn, "agent_bridge_mission_grant", &json!({
        "actor_context_handle":h1,"mission_id":mid,"if_revision":rev_of(&m),
        "target_context_id":member["context_id"]
    })).unwrap();
    let checkpoint = |actor: &str, revision: i64, summary: &str| json!({
        "actor_context_handle":actor,"mission_id":mid,"if_revision":revision,"summary":summary
    });
    assert!(dispatch_tool(conn, "agent_bridge_mission_checkpoint",
        &checkpoint(h2,rev_of(&invited),"handoff: desktop-copy")).is_err());
    let attached = dispatch_tool(conn, "agent_bridge_mission_attach", &json!({
        "actor_context_handle":h2,"mission_id":mid,"if_revision":rev_of(&invited)
    })).unwrap();
    let bad_note = dispatch_tool(conn, "agent_bridge_mission_checkpoint",
        &checkpoint(h2,rev_of(&attached),"handoff: verify #999999")).unwrap();
    let note = dispatch_tool(conn, "agent_bridge_mission_checkpoint",
        &checkpoint(h2,rev_of(&bad_note),"handoff: verify #170 #123")).unwrap();
    let grant = dispatch_tool(conn, "agent_bridge_mission_checkpoint",
        &checkpoint(h2,rev_of(&note),"handoff: desktop-copy")).unwrap();
    let rev = rev_of(&grant);
    let copied = handoff::desktop_copy_handoff(conn, mid, rev).unwrap();
    let text = copied["handoff"].as_str().unwrap();
    assert!(text.contains("Goal: Work on #170, #123."));
    assert!(text.contains("Run the agreed verification. Tickets: #170, #123."));
    assert!(!text.contains("#999999"));
    assert!(!text.contains("synthetic confidential prose"));
    assert!(!copied.to_string().contains(h2));
    assert!(copied.to_string().len()<=handoff::MAX_HANDOFF_BYTES);
    let snapshot = operator::inspect_operator_snapshot(conn, 20).unwrap();
    assert_eq!(snapshot["missions"][0]["copy_handoff"], true);
    let ids = vec![owner["context_id"].as_str().unwrap().to_owned(),member["context_id"].as_str().unwrap().to_owned()];
    let (contexts, _) = operator::inspect_session_contexts(conn, &ids, None, 64_000).unwrap();
    assert_eq!(contexts[0].as_ref().unwrap()["missions"][0]["copy_handoff"], false);
    assert_eq!(contexts[1].as_ref().unwrap()["missions"][0]["copy_handoff"], true);
    assert!(handoff::desktop_copy_handoff(conn, mid, rev-1).is_err());
    let denied = dispatch_tool(conn, "agent_bridge_mission_checkpoint",
        &checkpoint(h2,rev,"handoff: revoke-copy")).unwrap();
    assert!(handoff::desktop_copy_handoff(conn, mid, rev).is_err());
    assert!(handoff::desktop_copy_handoff(conn, mid, rev_of(&denied)).is_err());

    let fresh = dispatch_tool(conn, "agent_bridge_mission_checkpoint",
        &checkpoint(h2,rev_of(&denied),"handoff: desktop-copy")).unwrap();
    let fresh_rev=rev_of(&fresh);
    conn.execute("UPDATE mission_memberships SET state='invited' WHERE mission_id=?1 AND context_hash=(SELECT handle_hash FROM agent_contexts WHERE context_id=?2)",
        rusqlite::params![mid,ids[1]]).unwrap();
    assert!(handoff::desktop_copy_handoff(conn,mid,fresh_rev).is_err());
    conn.execute("UPDATE mission_memberships SET state='attached' WHERE mission_id=?1 AND context_hash=(SELECT handle_hash FROM agent_contexts WHERE context_id=?2)",
        rusqlite::params![mid,ids[1]]).unwrap();
    conn.execute("UPDATE mission_checkpoints SET created_at='2999-01-01T00:00:00Z' WHERE mission_id=?1 AND revision=?2",
        rusqlite::params![mid,fresh_rev]).unwrap();
    assert!(handoff::desktop_copy_handoff(conn,mid,fresh_rev).is_err());
    conn.execute("UPDATE mission_checkpoints SET created_at='2000-01-01T00:00:00Z' WHERE mission_id=?1 AND revision=?2",
        rusqlite::params![mid,fresh_rev]).unwrap();
    assert!(handoff::desktop_copy_handoff(conn,mid,fresh_rev).is_err());
    assert_eq!(operator::inspect_operator_snapshot(conn,20).unwrap()["missions"][0]["copy_handoff"], false);
}

#[test]
fn handoff_uses_the_member_published_goal_and_blocker_without_copying_raw_prose() {
    let mut fixture = TempDb::new("handoff-brief");
    let conn = fixture.db.connection_mut();
    let owner = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
    let actor = owner["context_handle"].as_str().unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":actor, "idempotency_key":"brief-mission",
        "goal":"Restore session history after restart for #160. Private support transcript."
    })).unwrap();
    let mid = mission["mission_id"].as_str().unwrap();
    let task = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
        "actor_context_handle":actor, "mission_id":mid, "idempotency_key":"brief-task",
        "assignee_context_id":owner["context_id"], "goal":"Check session history for #160."
    })).unwrap();
    let sub = task["subtask"]["subtask_id"].as_str().unwrap();
    let mut revision = rev_of(&task["subtask"]);
    for (state, key, summary) in [("in_progress","brief-start",""),("blocked","brief-block","handoff: blocked session-history needs approval #160")] {
        let mut args = json!({"actor_context_handle":actor,"mission_id":mid,"subtask_id":sub,
            "if_revision":revision,"status":state,"idempotency_key":key});
        if !summary.is_empty() { args["summary"] = json!(summary); }
        let update = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &args).unwrap();
        revision = rev_of(&update["subtask"]);
    }
    let observe = json!({"actor_context_handle":actor,"mission_id":mid});
    for note in ["handoff: goal restore session-history #160","Private support transcript.",
        "Unrelated result.","Another private result.","handoff: desktop-copy"] {
        let revision = rev_of(&dispatch_tool(conn, "agent_bridge_mission_observe", &observe).unwrap());
        dispatch_tool(conn, "agent_bridge_mission_checkpoint", &json!({
            "actor_context_handle":actor,"mission_id":mid,"if_revision":revision,"summary":note
        })).unwrap();
    }
    let revision = rev_of(&dispatch_tool(conn, "agent_bridge_mission_observe", &observe).unwrap());
    let view = agent_bridge_missions::handoff::desktop_copy_handoff(conn, mid, revision).unwrap();
    let text = view["handoff"].as_str().unwrap();
    assert!(text.contains("Goal: Restore session history. Tickets: #160."), "{text}");
    assert!(text.contains("Blocked on session history. Needs operator approval. Tickets: #160."), "{text}");
    assert!(!text.contains("transcript") && !text.contains("private result") && !text.contains(actor));
}

#[test]
fn handoff_lease_projection_requires_exact_mission_operation_and_reopen_preserves_receipts() {
    use agent_bridge_missions::handoff;
    let mut fixture = TempDb::new("handoff-reopen");
    let database_path = fixture.db.path().to_owned();
    let conn = fixture.db.connection_mut();
    let actor = dispatch_tool(conn,"agent_bridge_context_create",&json!({})).unwrap();
    let h = actor["context_handle"].as_str().unwrap();
    let m = dispatch_tool(conn,"agent_bridge_mission_create",&json!({
        "actor_context_handle":h,"goal":"Complete #170","idempotency_key":"lease-mission"
    })).unwrap();
    let mid = m["mission_id"].as_str().unwrap();
    let other = dispatch_tool(conn,"agent_bridge_mission_create",&json!({
        "actor_context_handle":h,"goal":"Other mission","idempotency_key":"other-lease-mission"
    })).unwrap();
    let other_mid=other["mission_id"].as_str().unwrap();
    let op: String=conn.query_row("SELECT operation_id FROM operations WHERE mission_id=?1 LIMIT 1",[mid],|r|r.get(0)).unwrap();
    let other_op: String=conn.query_row("SELECT operation_id FROM operations WHERE mission_id=?1 LIMIT 1",[other_mid],|r|r.get(0)).unwrap();
    let lease_rows=[
        ("private-resource-valid",format!("mission:{mid}:op:{op}"),"2099-01-01T00:00:00Z"),
        ("private-resource-foreign",format!("mission:{other_mid}:op:{other_op}"),"2099-01-01T00:00:00Z"),
        ("private-resource-mismatched",format!("mission:{mid}:op:{other_op}"),"2099-01-01T00:00:00Z"),
        ("private-resource-expired",format!("mission:{mid}:op:{op}"),"2000-01-01T00:00:00Z"),
        ("private-resource-unbound",op.clone(),"2099-01-01T00:00:00Z"),
    ];
    for (key,owner,expiry) in lease_rows {
        conn.execute("INSERT INTO resource_leases(resource_key,owner_operation,generation,token,expires_at,conflict_scope) VALUES(?1,?2,1,1,?3,'exact')",
            rusqlite::params![key,owner,expiry]).unwrap();
    }
    let create = json!({"actor_context_handle":h,"mission_id":mid,"goal":"handoff: implement #170","assignee_context_id":actor["context_id"],"idempotency_key":"reopen-task"});
    let task = dispatch_tool(conn,"agent_bridge_mission_subtask_create",&create).unwrap();
    let update = json!({"actor_context_handle":h,"mission_id":mid,"subtask_id":task["subtask"]["subtask_id"],
        "if_revision":task["subtask"]["revision"],"status":"in_progress","idempotency_key":"reopen-start"});
    let receipt=dispatch_tool(conn,"agent_bridge_mission_subtask_update",&update).unwrap();
    let before=handoff::mission_handoff(conn,h,mid).unwrap();
    assert!(before["handoff"].as_str().unwrap().contains("Mission-bound active lease rows: 1."));
    assert!(!before.to_string().contains("private-resource"));
    assert!(!before.to_string().contains(&op));
    assert!(!before.to_string().contains(other_mid));
    let spare=CoreDatabase::initialize_new(fixture.dir.join("spare.sqlite")).unwrap();
    drop(std::mem::replace(&mut fixture.db,spare));
    let mut reopened=CoreDatabase::open_existing(&database_path).unwrap();
    let conn=reopened.connection_mut();
    assert_eq!(handoff::mission_handoff(conn,h,mid).unwrap(),before);
    let reconciled=dispatch_tool(conn,"agent_bridge_mission_subtask_update",&update).unwrap();
    assert_eq!(reconciled["replayed"],true);
    assert_eq!(reconciled["subtask"],receipt["subtask"]);
    assert_eq!(handoff::mission_handoff(conn,h,mid).unwrap(),before);
}

#[test]
fn mission_events_poll_from_a_cursor_for_attached_members_only() {
    let mut fixture = TempDb::new("mission-events");
    let conn = fixture.db.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    let stranger = agent_bridge_missions::create_context(conn).unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":owner.context_handle, "goal":"Watch", "idempotency_key":"watch"
    })).unwrap();
    let id = mission["mission_id"].clone();
    let poll = |conn: &mut rusqlite::Connection, handle: &str, extra: Value| {
        let mut args = json!({"actor_context_handle":handle, "mission_id":id, "max_events":1});
        args.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        dispatch_tool(conn, "agent_bridge_mission_events", &args)
    };
    let start = poll(conn, &owner.context_handle, json!({})).unwrap();
    assert_eq!((start["events"].as_array().unwrap().len(), start["hasMore"].as_bool()), (0, Some(false)));
    let mut revision = mission["revision"].as_i64().unwrap();
    for summary in ["one", "two"] {
        revision = dispatch_tool(conn, "agent_bridge_mission_checkpoint", &json!({
            "actor_context_handle":owner.context_handle, "mission_id":id, "summary":summary, "if_revision":revision
        })).unwrap()["revision"].as_i64().unwrap_or(revision + 1);
    }
    let first = poll(conn, &owner.context_handle, json!({"cursor":start["cursor"]})).unwrap();
    assert_eq!((first["events"].as_array().unwrap().len(), first["hasMore"].as_bool()), (1, Some(true)));
    assert_eq!(first["events"][0]["data"], json!({"mission_id":id,"event_type":"mission.checkpoint"}));
    // The ordinal is mission-local, not the global journal sequence.
    assert_eq!(first["events"][0]["eventId"], format!("{}:{}", id.as_str().unwrap(), first["cursor"].as_str().unwrap()));
    let second = poll(conn, &owner.context_handle, json!({"cursor":first["cursor"], "max_events":10})).unwrap();
    assert_eq!((second["events"].as_array().unwrap().len(), second["hasMore"].as_bool()), (1, Some(false)));
    // A checkpoint and the next poll may share a clock tick.
    conn.execute("UPDATE events SET created_at='2000-01-01T00:00:00.0000000+00:00' WHERE mission_id=?1",
        [id.as_str().unwrap()]).unwrap();
    let aged = poll(conn, &owner.context_handle, json!({"cursor":start["cursor"], "max_age_ms":0})).unwrap();
    assert_eq!((aged["truncated"].as_bool(), aged["cursor"].clone()), (Some(true), second["cursor"].clone()));
    let huge = poll(conn, &owner.context_handle, json!({"cursor":start["cursor"], "max_age_ms":i64::MAX, "max_events":10})).unwrap();
    assert_eq!((huge["events"].as_array().unwrap().len(), huge["truncated"].as_bool()), (2, Some(false)));
    for (handle, extra, code) in [
        (stranger.context_handle.as_str(), json!({}), "SECURITY_DENIED"),
        (owner.context_handle.as_str(), json!({"cursor":"999"}), "INVALID_PAYLOAD"),
        (owner.context_handle.as_str(), json!({"cursor":"x"}), "INVALID_PAYLOAD"),
        (owner.context_handle.as_str(), json!({"max_events":0}), "INVALID_PAYLOAD"),
    ] {
        assert_eq!(poll(conn, handle, extra.clone()).unwrap_err().code, code, "{extra}");
    }
}

#[test]
fn task_room_context_create_reports_write_contention_without_writing() {
    use rusqlite::{Connection, OpenFlags, TransactionBehavior};
    let tmp = std::env::temp_dir();
    let tmp = if cfg!(unix) { tmp.canonicalize().unwrap() } else { tmp };
    let dir = tmp.join(format!("ab-taskroom-busy-{:016x}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("state.sqlite");
    let mut fixture = CoreDatabase::initialize_new(&path).unwrap();
    task_room::init_schema(fixture.connection_mut()).unwrap();
    let mut caller = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    caller.busy_timeout(std::time::Duration::ZERO).unwrap();
    let held = fixture.connection_mut().transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
    let sqlite = caller.transaction_with_behavior(TransactionBehavior::Immediate).err().expect("writer holds the lock");
    assert_eq!(sqlite.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy));
    let expected = agent_bridge_missions::BridgeError::from(sqlite);
    let scope = "task-room-test-project";
    let busy = task_room::dispatch_scoped(&mut caller, &json!({"action":"context_create"}), scope).unwrap_err();
    held.rollback().unwrap();
    let bad = task_room::dispatch_scoped(&mut caller, &json!({"action":"context_create","context_label":7}), scope).unwrap_err();
    let count: i64 = caller.query_row("SELECT (SELECT count(*) FROM task_room_contexts) + (SELECT count(*) FROM task_room_context_access)", [], |r| r.get(0)).unwrap();
    drop(caller);
    drop(fixture);
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
    assert_eq!(count, 0);
    assert_eq!((bad.code, bad.retryable), ("INVALID_PAYLOAD", false));
    assert_eq!((busy.code, busy.retryable), ("DATABASE_BUSY", true), "write admission must preserve SQLite contention");
    assert_eq!(busy.message, expected.message);
}

#[test]
fn relay_handoff_is_revision_bound_and_clean_on_the_same_mission() {
    use agent_bridge_missions::{automation::HandoffProjector, dispatch_rpc, handoff::RelayProjector};
    let mut fixture = TempDb::new("relay");
    let conn = fixture.db.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    let actor = &owner.context_handle;
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle": actor, "goal": "Fix #237 without scratch.ps1", "idempotency_key": "relay"
    })).unwrap();
    let mid = mission["mission_id"].as_str().unwrap();
    let mut revision = rev_of(&mission);
    for summary in ["handoff: complete tests", "scratch.ps1", "handoff: goal complete storage", "handoff: verify provider"] {
        revision = rev_of(&dispatch_tool(conn, "agent_bridge_mission_checkpoint", &json!({
            "actor_context_handle": actor, "mission_id": mid, "if_revision": revision, "summary": summary
        })).unwrap());
    }
    let task = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
        "actor_context_handle": actor, "mission_id": mid, "goal": "handoff: review release",
        "assignee_context_id": owner.context_id, "idempotency_key": "create-task"
    })).unwrap();
    let sid = &task["subtask"]["subtask_id"];
    let mut update = json!({
        "actor_context_handle": actor, "mission_id": mid, "subtask_id": sid,
        "if_revision": 1, "status": "in_progress", "summary": "handoff: verify provider",
        "idempotency_key": "progress"
    });
    let active = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &update).unwrap();
    revision = active["subtask"]["mission_revision"].as_i64().unwrap();
    let tool = "agent_bridge_mission_handoff";
    let mut args = json!({"actor_context_handle": actor, "mission_id": mid});
    let legacy = dispatch_tool(conn, tool, &args).unwrap();
    let text = legacy["handoff"].as_str().unwrap();
    assert!(text.contains("Goal: Completed storage."));
    assert!(text.contains("Next: Verify the provider integration."));
    assert!(text.contains("note: Verify the provider integration."));

    let clean = json!({"mode":"clean", "if_revision":revision, "assignment":{"subtask_id":sid,"if_revision":2}});
    let selected = json!({"mode":"selected", "if_revision":revision, "checkpoint_revisions":[rev_of(&mission)+1]});
    for relay in [&clean, &selected] {
        args["relay"] = relay.clone();
        let output = dispatch_tool(conn, tool, &args).unwrap();
        let text = output["handoff"].as_str().unwrap();
        assert!(text.contains("#237") && text.contains(&format!("revision {revision}")));
        assert!(text.contains("Budget") && text.contains("project rules"));
        assert_eq!(text.contains("Completed tests."), relay == &selected);
        assert_eq!(text.contains(sid.as_str().unwrap()), relay == &clean);
        for forbidden in ["provider integration", "release", "storage", "scratch.ps1", actor] {
            assert!(!text.contains(forbidden), "{text}");
        }
        assert!(serde_json::to_vec(&output).unwrap().len() <= 4096);
        let rpc = dispatch_rpc(conn, "Mission.Handoff", &json!({
            "api_version":"1", "request_id":"relay", "actor_context_handle":actor,
            "payload":{"mission_id":mid, "relay":relay}
        }));
        assert_eq!(rpc.result.as_ref(), Some(&output));
        let projector = RelayProjector::new(actor.clone(), mid.into(), serde_json::from_value(relay.clone()).unwrap());
        assert_eq!(json!(projector.project(conn, mid).unwrap()), output);
        assert!(projector.project(conn, "mis_00000000000000000000000000000000").is_err());
    }

    for bad in [
        json!(null), json!({"mode":"clean"}), json!({"mode":"clean", "if_revision":revision-1}),
        json!({"mode":"clean","if_revision":revision,"checkpoint_revisions":[2]}),
        json!({"mode":"clean","if_revision":revision,"budget":999}),
        json!({"mode":{"clean":null},"if_revision":revision}),
        json!({"mode":{"selected":null},"if_revision":revision,"checkpoint_revisions":[2]}),
        json!(["clean",revision]),
        json!({"mode":"clean","if_revision":revision,"assignment":[sid,2]}),
        json!({"mode":"clean","if_revision":revision,"assignment":null}),
        json!({"mode":"clean","if_revision":revision,"assignment":{"subtask_id":sid,"if_revision":1}}),
    ] {
        args["relay"] = bad;
        assert!(dispatch_tool(conn, tool, &args).is_err());
    }
    for bad in [json!([]), json!([2,2]), json!([2,3,4,5]), json!([3]), json!([4]), json!([5]), json!([999])] {
        args["relay"] = selected.clone();
        args["relay"]["checkpoint_revisions"] = bad;
        assert!(dispatch_tool(conn, tool, &args).is_err());
    }
    update["status"] = json!("cancelled");
    update["idempotency_key"] = json!("cancel");
    update["if_revision"] = json!(2);
    let cancelled = dispatch_tool(conn, "agent_bridge_mission_subtask_update", &update).unwrap();
    args["relay"] = clean;
    args["relay"]["assignment"]["if_revision"] = cancelled["subtask"]["revision"].clone();
    args["relay"]["if_revision"] = cancelled["subtask"]["mission_revision"].clone();
    assert!(dispatch_tool(conn, tool, &args).is_err());
    let stopped = dispatch_tool(conn, "agent_bridge_mission_complete", &json!({
        "actor_context_handle":actor, "mission_id":mid, "if_revision":cancelled["subtask"]["mission_revision"],
        "idempotency_key":"cancel-mission", "outcome":"cancelled"
    })).unwrap();
    args["relay"] = json!({"mode":"clean","if_revision":rev_of(&stopped)});
    assert!(dispatch_tool(conn, tool, &args).is_err());
}

#[test]
fn recurring_relay_handoff_rechecks_live_membership_and_assignment() {
    use agent_bridge_missions::{automation::HandoffProjector, handoff::RelayProjector};
    let mut fixture = TempDb::new("relay-member");
    let conn = fixture.db.connection_mut();
    let owner = agent_bridge_missions::create_context(conn).unwrap();
    let worker = agent_bridge_missions::create_context(conn).unwrap();
    let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
        "actor_context_handle":owner.context_handle, "goal":"handoff: implement tests", "idempotency_key":"new"
    })).unwrap();
    let mid = mission["mission_id"].as_str().unwrap();
    let invitation = dispatch_tool(conn, "agent_bridge_mission_grant", &json!({
        "actor_context_handle":owner.context_handle, "mission_id":mid,
        "target_context_id":worker.context_id, "if_revision":rev_of(&mission)
    })).unwrap();
    let projector = |revision| RelayProjector::new(worker.context_handle.clone(), mid.into(),
        serde_json::from_value(json!({"mode":"clean","if_revision":revision})).unwrap());
    let invited = projector(rev_of(&invitation));
    assert_eq!(invited.project(conn, mid).unwrap_err().code, "SECURITY_DENIED");
    dispatch_tool(conn, "agent_bridge_mission_attach", &json!({
        "actor_context_handle":worker.context_handle, "mission_id":mid, "if_revision":rev_of(&invitation)
    })).unwrap();
    assert_eq!(invited.project(conn, mid).unwrap_err().code, "CONFLICT_REVISION");
    let task = dispatch_tool(conn, "agent_bridge_mission_subtask_create", &json!({
        "actor_context_handle":owner.context_handle, "mission_id":mid, "goal":"Internal",
        "assignee_context_id":owner.context_id, "idempotency_key":"assignment"
    })).unwrap();
    let task = &task["subtask"];
    let rev = task["mission_revision"].as_i64().unwrap();
    let bound = RelayProjector::new(worker.context_handle.clone(), mid.into(),
        serde_json::from_value(json!({"mode":"clean","if_revision":rev,
            "assignment":{"subtask_id":task["subtask_id"],"if_revision":task["revision"]}
        })).unwrap());
    assert_eq!(bound.project(conn, mid).unwrap_err().code, "SECURITY_DENIED");
    let attached = projector(rev);
    let output = attached.project(conn, mid).unwrap();
    assert!(output.handoff.contains("Implement tests."));
    assert!(!output.handoff.contains(task["subtask_id"].as_str().unwrap()));
    // Simulate membership loss without a revision change to isolate the recheck.
    conn.execute("UPDATE mission_memberships SET state='invited' WHERE mission_id=?1 AND role='member'", [mid]).unwrap();
    assert_eq!(attached.project(conn, mid).unwrap_err().code, "SECURITY_DENIED");
}
