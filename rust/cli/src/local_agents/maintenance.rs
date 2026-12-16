//! Native-only supervision for operator-approved Codex Rust source review.
//! The child process receives no capability, path, credentials or environment
//! from the mission; only the pinned source snapshot crosses private stdio.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunReduction {
    StopRequested,
    Refused,
    Unconfirmed,
}

#[cfg(windows)]
mod platform {
    use super::super::{codex_review, windows::{PreparedReview, Running}, Catalogue, Definition, MaintenanceSelection};
    use super::RunReduction;
    use crate::request_audit::RequestAudit;
    use crate::session_profile::{ReviewAdmission, ReviewAuthority};
    use crate::automation::storage::{ReceiptStatus, ReviewReceipt, ReviewReceipts};
    use agent_bridge_missions::automation::{read_emergency_stop, write_emergency_stop, AutomationClock, SystemClock};
    use crate::runtime::{RuntimeError, SharedCoreDatabase};
    use agent_bridge_missions::{handoff, mission, subtask};
    use serde_json::{json, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::path::{Path, PathBuf};
    #[cfg(test)]
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, TryLockError};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    const IDLE: Duration = Duration::from_secs(2);
    const STOP_LIMIT: Duration = Duration::from_secs(5);
    const PROVIDER_RUN_LIMIT: Duration = Duration::from_secs(120);
    const PROVIDER_STUCK: Duration = Duration::from_secs(45);
    const PROVIDER_AUTHORITY_INTERVAL: Duration = Duration::from_secs(1);

    #[derive(Clone)]
    struct Actor {
        id: String,
        handle: String,
    }

    struct Run {
        id: String,
        name: String,
        actor: Actor,
        selection: MaintenanceSelection,
        revision: i64,
        admission: ReviewAdmission,
        process: Running,
        input: Vec<u8>,
        output: Vec<u8>,
        written: usize,
        started: Instant,
        forced: Option<&'static str>,
        provider: codex_review::Protocol,
        provider_activity: Instant,
        provider_authority_check: Instant,
        provider_turn_pending: bool,
    }

    #[derive(Default)]
    struct State {
        closed: bool,
        cleanup_pending: bool,
        actors: BTreeMap<String, Actor>,
        preparation_uncertain: BTreeSet<String>,
        runs: BTreeMap<String, Run>,
        receipts: ReviewReceipts,
        receipts_available: bool,
        receipts_dirty: bool,
        reviews: BTreeMap<String, Value>,
    }

    pub(in crate::local_agents) struct Engine {
        settings: PathBuf,
        workspace: PathBuf,
        digest: String,
        maximum: usize,
        database: SharedCoreDatabase,
        audit: Arc<RequestAudit>,
        effects: crate::operation_admission::OperationAdmission,
        authority: ReviewAuthority,
        state: Mutex<State>,
        worker: Mutex<Option<JoinHandle<()>>>,
        #[cfg(test)]
        pub(in crate::local_agents) pause: AtomicBool,
        #[cfg(test)]
        pub(in crate::local_agents) pause_source_after_chunk: AtomicBool,
        #[cfg(test)]
        pub(in crate::local_agents) source_bytes: std::sync::atomic::AtomicUsize,
    }

    fn read_task(
        db: &agent_bridge_core::CoreDatabase,
        actor: &Actor,
        selection: &MaintenanceSelection,
    ) -> Result<subtask::MissionSubtask, RuntimeError> {
        let conn = db.connection();
        let observed = mission::observe_mission(conn, &actor.handle, &selection.mission_id)
            .map_err(|_| "AGENT_MISSION_REFUSED")?;
        if observed.caller_state != "attached" || observed.caller_role != "member" {
            return Err("AGENT_MEMBERSHIP_REFUSED".into());
        }
        let mission = mission::get_mission(conn, &actor.handle, &selection.mission_id)
            .map_err(|_| "AGENT_MISSION_REFUSED")?;
        if mission.status != "active" {
            return Err("AGENT_MISSION_NOT_ACTIVE".into());
        }
        let page = subtask::list_subtasks(
            conn,
            &actor.handle,
            subtask::ListSubtasksRequest {
                mission_id: selection.mission_id.clone(),
                limit: 1,
                after_created_revision: 0,
                subtask_id: Some(selection.subtask_id.clone()),
            },
        )
        .map_err(|_| "AGENT_ASSIGNMENT_REFUSED")?;
        let task = page
            .subtasks
            .into_iter()
            .next()
            .ok_or("AGENT_ASSIGNMENT_REQUIRED")?;
        if task.assignee_context_id.as_deref() != Some(actor.id.as_str()) {
            return Err("AGENT_ASSIGNMENT_REQUIRED".into());
        }
        Ok(task)
    }

    // The pre-ledger implementation used this exact durable operation key.
    // Never invent a historic run ID or claim its Job cleanup after restart.
    fn legacy_intent(db: &agent_bridge_core::CoreDatabase, selection: &MaintenanceSelection)
        -> Result<bool, RuntimeError> {
        let key = format!("local-maintenance-codex-review-{}-in_progress", selection.subtask_id);
        let exists: i64 = db.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE idempotency_key=?1)", [&key],
            |row| row.get(0))?;
        Ok(exists != 0)
    }

    fn update(
        db: &mut agent_bridge_core::CoreDatabase,
        actor: &Actor,
        selection: &MaintenanceSelection,
        revision: i64,
        run_id: &str,
        status: &str,
        summary: Option<&str>,
    ) -> Result<i64, RuntimeError> {
        let receipt = subtask::update_subtask(
            db.connection_mut(),
            &actor.handle,
            subtask::UpdateSubtaskRequest {
                mission_id: selection.mission_id.clone(),
                subtask_id: selection.subtask_id.clone(),
                if_revision: revision,
                status: status.into(),
                summary: summary.map(str::to_owned),
                idempotency_key: format!("local-maintenance-{run_id}-{status}"),
            },
        )
        .map_err(|_| "AGENT_MISSION_RECONCILIATION_REQUIRED")?;
        if receipt.replayed {
            return Err("AGENT_MISSION_RECONCILIATION_REQUIRED".into());
        }
        Ok(receipt.subtask.revision)
    }

    fn receipt_status(run: &Run) -> (&'static str, &'static str) {
        if let Some(reason) = run.forced {
            return (
                reason,
                "Approved Codex source review stopped or refused; reconcile before resuming.",
            );
        }
        if run.provider.result().is_some() {
            (
                "completed",
                "Approved Codex source review returned a bounded receipt; owned process cleanup confirmed.",
            )
        } else {
            (
                "failed",
                "Codex review ended without a verified receipt; never repeat this subtask automatically.",
            )
        }
    }

    impl Engine {
        pub(in crate::local_agents) fn new(
            settings: &Path,
            workspace: &Path,
            digest: &str,
            maximum: usize,
            database: SharedCoreDatabase,
            audit: Arc<RequestAudit>,
            effects: crate::operation_admission::OperationAdmission,
            authority: ReviewAuthority,
        ) -> Result<Arc<Self>, RuntimeError> {
            // Missing state is the old format. An invalid existing ledger
            // disables this optional adapter, not the ordinary gateway.
            let receipts = ReviewReceipts::load(settings);
            let receipts_available = receipts.is_ok();
            let engine = Arc::new(Self {
                settings: settings.into(),
                workspace: workspace.into(),
                digest: digest.into(),
                maximum,
                database,
                audit,
                effects,
                authority,
                state: Mutex::new(State { receipts: receipts.unwrap_or_default(),
                    receipts_available, ..State::default() }),
                worker: Mutex::new(None),
                #[cfg(test)]
                pause: AtomicBool::new(false),
                #[cfg(test)]
                pause_source_after_chunk: AtomicBool::new(false),
                #[cfg(test)]
                source_bytes: std::sync::atomic::AtomicUsize::new(0),
            });
            let weak = Arc::downgrade(&engine);
            let worker = thread::Builder::new()
                .name("ab-local-maintenance-supervisor".into())
                .spawn(move || loop {
                    let Some(engine) = weak.upgrade() else {
                        break;
                    };
                    if engine.tick() {
                        break;
                    }
                    drop(engine);
                    thread::sleep(Duration::from_millis(20));
                })
                .map_err(|_| "AGENT_SUPERVISOR_UNAVAILABLE")?;
            *engine.worker.lock().map_err(|_| "AGENT_SUPERVISOR_UNAVAILABLE")? = Some(worker);
            Ok(engine)
        }

        fn current(&self) -> Result<(), RuntimeError> {
            let catalogue = Catalogue::load(&self.settings)?.ok_or("AGENT_CATALOGUE_CHANGED")?;
            if catalogue.digest != self.digest {
                return Err("AGENT_CATALOGUE_CHANGED".into());
            }
            Ok(())
        }

        pub(in crate::local_agents) fn command(
            &self,
            action: &str,
            name: &str,
            definition: &Definition,
            if_revision: Option<i64>,
            run_id: Option<&str>,
        ) -> Result<Value, RuntimeError> {
            let selection = definition
                .maintenance
                .as_ref()
                .ok_or("AGENT_ADAPTER_UNQUALIFIED")?;
            if action == "stop" {
                let mut state = self.state.lock().map_err(|_| "AGENT_MANAGER_UNAVAILABLE")?;
                let id = run_id.ok_or("AGENT_RUN_REQUIRED")?;
                let run = state
                    .runs
                    .get_mut(id)
                    .filter(|r| {
                        r.name == name
                            && r.selection.mission_id == selection.mission_id
                            && r.selection.subtask_id == selection.subtask_id
                    })
                    .ok_or("AGENT_RUN_UNKNOWN")?;
                run.forced = Some("stopped");
                let _ = run.process.request_stop();
                self.wait_stopped(&mut state, Some(id))?;
                return Ok(json!({ "status": "stopped", "run_id": id }));
            }

            if action == "prepare" {
                let needs_pin = !self.state.lock().map_err(|_| "AGENT_MANAGER_UNAVAILABLE")?
                    .actors.contains_key(name);
                if needs_pin { Running::approved_codex_review(definition, &self.workspace, &self.settings)?; }
            }
            // Observe the supervisor before taking the manager state lock.
            // Shutdown may join that thread while owning its worker slot.
            let supervisor_running = self.supervisor_running();
            let mut state = self.state.lock().map_err(|_| "AGENT_MANAGER_UNAVAILABLE")?;
            let mut db = self.database.try_lock().map_err(|_| "AGENT_MISSION_UNAVAILABLE")?;
            let _effect = self.effects.begin().map_err(|_| "AGENT_ADMISSION_CLOSED")?;
            self.current()?;
            if !supervisor_running {
                return Err("AGENT_SUPERVISOR_UNAVAILABLE".into());
            }
            if state.closed || state.cleanup_pending {
                return Err("AGENT_MANAGER_CLOSED".into());
            }
            if state.runs.values().any(|r| r.name == name) {
                return Err("AGENT_CONCURRENCY_LIMIT".into());
            }

            match action {
                "prepare" => {
                    if state.preparation_uncertain.contains(name) {
                        return Err("AGENT_CONTEXT_CREATE_UNCERTAIN".into());
                    }
                    if let Some(actor) = state.actors.get(name) {
                        return Ok(json!({ "status": "prepared", "context_id": actor.id }));
                    }
                    let revision = if_revision.ok_or("AGENT_HANDOFF_REVISION_REQUIRED")?;
                    handoff::desktop_copy_handoff(db.connection(), &selection.mission_id, revision)
                        .map_err(|_| "AGENT_HANDOFF_APPROVAL_REQUIRED")?;
                    // Registration does not grant any mission access. The
                    // actual owner must invite and assign this public ID.
                    let created = match agent_bridge_missions::create_context(db.connection_mut()) {
                        Ok(created) => created,
                        Err(_) => {
                            state.preparation_uncertain.insert(name.into());
                            return Err("AGENT_CONTEXT_CREATE_UNCERTAIN".into());
                        }
                    };
                    let actor = Actor {
                        id: created.context_id,
                        handle: created.context_handle,
                    };
                    let answer = json!({ "status": "prepared", "context_id": actor.id });
                    state.actors.insert(name.into(), actor);
                    Ok(answer)
                }
                "attach" => {
                    let actor = state.actors.get(name).ok_or("AGENT_PREPARATION_REQUIRED")?;
                    let observed =
                        mission::observe_mission(db.connection(), &actor.handle, &selection.mission_id)
                            .map_err(|_| "AGENT_INVITATION_REQUIRED")?;
                    if observed.caller_role != "member" {
                        return Err("AGENT_MEMBERSHIP_REFUSED".into());
                    }
                    if observed.caller_state == "invited" {
                        mission::attach_mission(
                            db.connection_mut(),
                            &actor.handle,
                            &selection.mission_id,
                            observed.revision,
                        )
                        .map_err(|_| "AGENT_MISSION_REOBSERVE_REQUIRED")?;
                    } else if observed.caller_state != "attached" {
                        return Err("AGENT_INVITATION_REQUIRED".into());
                    }
                    Ok(json!({ "status": "attached", "context_id": actor.id }))
                }
                _ => Err("AGENT_ACTION_INVALID".into()),
            }
        }

        fn flush_receipts(&self, state: &mut State) -> Result<(), RuntimeError> {
            if state.receipts_dirty {
                state.receipts.save(&self.settings)?;
                state.receipts_dirty = false;
            }
            Ok(())
        }

        pub(in crate::local_agents) fn emergency_stop(&self) -> Result<(), RuntimeError> {
            let _effect = self.effects.begin().map_err(|_| "AGENT_ADMISSION_CLOSED")?;
            let _pending = self.authority.request_stop();
            let gate = self.authority.stop_gate()?;
            gate.stop();
            let durable = (|| -> Result<(), RuntimeError> {
                let db = crate::automation::storage::lock_stop_database(&self.database)?;
                self.effects.with_open(|| {
                    write_emergency_stop(db.connection(), true, SystemClock.now_unix_secs())?;
                    Ok(())
                })
            })();
            // Do not require a live profile, or hold Core during Job cleanup.
            let cleanup = self.stop_all(false);
            durable?;
            cleanup
        }

        pub(in crate::local_agents) fn start(&self, name: &str, definition: &Definition,
            admission: ReviewAdmission) -> Result<Value, RuntimeError> {
            if !admission.belongs_to(&self.authority) { return Err("AGENT_ADMISSION_CLOSED".into()); }
            let selection = definition.maintenance.as_ref().ok_or("AGENT_ADAPTER_UNQUALIFIED")?;
            if !admission.matches_selection(name, &selection.mission_id, &selection.subtask_id) {
                return Err("AGENT_MAINTENANCE_MISSION_MISMATCH".into());
            }
            // Fast refusal before signature verification; final checks are
            // repeated after all potentially slow preparation has completed.
            {
                let _guard = admission.try_guard()?.ok_or("AGENT_REVIEW_ADMISSION_BUSY")?;
                let db = self.database.try_lock().map_err(|_| "AGENT_REVIEW_ADMISSION_BUSY")?;
                if read_emergency_stop(db.connection())? { return Err("AGENT_EMERGENCY_STOPPED".into()); }
            }
            let supervisor_running = self.supervisor_running();
            {
                let state = self.state.lock().map_err(|_| "AGENT_MANAGER_UNAVAILABLE")?;
                if !state.receipts_available || state.receipts_dirty { return Err("AGENT_RECEIPTS_UNAVAILABLE".into()); }
                if state.receipts.records.contains_key(&selection.subtask_id) {
                    return Err("AGENT_MISSION_RECONCILIATION_REQUIRED".into());
                }
                if state.closed || state.cleanup_pending { return Err("AGENT_MANAGER_CLOSED".into()); }
                if !state.actors.contains_key(name) { return Err("AGENT_PREPARATION_REQUIRED".into()); }
                if state.runs.len() >= self.maximum || state.runs.values().any(|r| r.name == name) {
                    return Err("AGENT_CONCURRENCY_LIMIT".into());
                }
            }
            let _effect = self.effects.begin().map_err(|_| "AGENT_ADMISSION_CLOSED")?;
            let prepared = PreparedReview::prepare(definition, &self.workspace, &self.settings)?;
            let sources = codex_review::windows::sources(&self.workspace, &selection.source_review)?;

            // Lock order: manager state -> nonblocking profile/stop gates ->
            // Core -> generation effect gate. Revocation holds the profile
            // write gate, so never wait for it from inside manager state.
            let mut state = self.state.lock().map_err(|_| "AGENT_MANAGER_UNAVAILABLE")?;
            let guard = admission.try_guard()?.ok_or("AGENT_REVIEW_ADMISSION_BUSY")?;
            let mut db = self.database.try_lock().map_err(|_| "AGENT_REVIEW_ADMISSION_BUSY")?;
            if read_emergency_stop(db.connection())? { return Err("AGENT_EMERGENCY_STOPPED".into()); }
            if !supervisor_running || state.closed || state.cleanup_pending {
                return Err("AGENT_MANAGER_CLOSED".into());
            }
            if !state.receipts_available || state.receipts_dirty { return Err("AGENT_RECEIPTS_UNAVAILABLE".into()); }
            if state.runs.len() >= self.maximum || state.runs.values().any(|r| r.name == name) {
                return Err("AGENT_CONCURRENCY_LIMIT".into());
            }
            self.current()?;
            prepared.verify(&self.settings)?;
            let actor = state.actors.get(name).ok_or("AGENT_PREPARATION_REQUIRED")?.clone();
            let task = read_task(&db, &actor, selection)?;
            if task.status != "pending" { return Err("AGENT_CODEX_FRESH_ASSIGNMENT_REQUIRED".into()); }
            let intent = format!("codex-review-{}", selection.subtask_id);
            if legacy_intent(&db, selection)? {
                return Err("AGENT_MISSION_RECONCILIATION_REQUIRED".into());
            }
            let id = agent_bridge_missions::operator::random_token_hex(16);
            if state.runs.contains_key(&id) { return Err("AGENT_RUN_ID_COLLISION".into()); }
            let expected_revision = task.revision.checked_add(1).ok_or("AGENT_MISSION_RECONCILIATION_REQUIRED")?;
            guard.check()?;
            if !self.effects.is_open() { return Err("AGENT_ADMISSION_CLOSED".into()); }
            // Publish the minimal unresolved receipt BEFORE the durable
            // mission intent. A crash or uncertain write cannot authorize
            // another launch, even after reassignment or catalogue renaming.
            state.receipts.reserve(&selection.subtask_id, ReviewReceipt {
                mission_id: selection.mission_id.clone(), run_id: id.clone(),
                task_revision: expected_revision, status: ReceiptStatus::ReconciliationRequired,
                cleanup_confirmed: false, exit_code: None,
            })?;
            state.receipts_dirty = true;
            self.flush_receipts(&mut state)?;
            let revision = match self.effects.with_open(|| {
                guard.check()?;
                update(&mut db, &actor, selection, task.revision, &intent,
                    "in_progress", Some("Provider review intent committed; reconcile any uncertain outcome."))
            }) {
                Ok(revision) => revision,
                Err(error) => {
                    // No process was created. The mission outcome may still
                    // be uncertain; preserve the reconciliation record.
                    self.record_unlaunched(&mut state, selection, expected_revision, false)?;
                    return Err(error);
                }
            };
            let process = (|| -> Result<Running, RuntimeError> {
                handoff::mission_handoff(db.connection(), &actor.handle, &selection.mission_id)
                    .map_err(|_| "AGENT_HANDOFF_UNAVAILABLE")?;
                let current = read_task(&db, &actor, selection)?;
                if current.revision != revision || current.status != "in_progress" {
                    return Err("AGENT_ASSIGNMENT_CHANGED".into());
                }
                if read_emergency_stop(db.connection())? { return Err("AGENT_EMERGENCY_STOPPED".into()); }
                self.current()?;
                prepared.verify(&self.settings)?;
                // Generation closure and final deadline cannot overtake spawn.
                self.effects.with_open(|| { guard.check()?; prepared.spawn() })
            })();
            let process = match process {
                Ok(process) => process,
                Err(error) => {
                    let result = update(&mut db, &actor, selection, revision, &id, "blocked",
                        Some("Codex review was not launched; reconcile before further work."));
                    let confirmed = result.is_ok();
                    self.record_unlaunched(&mut state, selection, result.unwrap_or(revision), confirmed)?;
                    return Err(error);
                }
            };
            let provider = process.review_protocol(definition, sources);
            let mut output = provider.initialize().to_string().into_bytes();
            output.push(b'\n');
            let now = Instant::now();
            // No fallible work may abandon a successfully created Job.
            drop(guard);
            state.runs.insert(id.clone(), Run {
                id: id.clone(), name: name.into(), actor, selection: selection.clone(), revision,
                admission, process, input: Vec::new(), output, written: 0, started: now,
                forced: None, provider, provider_activity: now, provider_authority_check: now,
                provider_turn_pending: false,
            });
            Ok(json!({ "status": "starting", "run_id": id }))
        }

        fn record_unlaunched(&self, state: &mut State, selection: &MaintenanceSelection,
            revision: i64, reconciled: bool) -> Result<(), RuntimeError> {
            let receipt = state.receipts.records.get_mut(&selection.subtask_id)
                .ok_or("AGENT_RECEIPTS_UNAVAILABLE")?;
            receipt.task_revision = revision;
            receipt.cleanup_confirmed = true; // spawn never succeeded
            receipt.status = if reconciled { ReceiptStatus::Failed } else { ReceiptStatus::ReconciliationRequired };
            state.receipts_dirty = true;
            self.flush_receipts(state)
        }

        fn finish(&self, state: &mut State, id: &str, exit: Option<i32>) {
            let mut db = match self.database.try_lock() {
                Ok(db) => Some(db),
                Err(TryLockError::WouldBlock) => return,
                Err(_) => None,
            };
            let Some(mut run) = state.runs.remove(id) else { return; };
            if self.authority.stopped() || db.as_ref().is_some_and(|db| read_emergency_stop(db.connection()).unwrap_or(true)) {
                run.forced.get_or_insert("stopped");
            }
            self.audit.sessions.close_managed(id);
            let (outcome, summary) = receipt_status(&run);
            let review = if outcome == "completed" {
                run.provider.result()
            } else {
                None
            };
            let durable_summary =
                review.as_ref().map(|value| format!("Approved source review receipt: {value}"));
            let summary = durable_summary.as_deref().unwrap_or(summary);
            let result = db.as_deref_mut().ok_or_else(|| -> RuntimeError { "AGENT_MISSION_UNAVAILABLE".into() })
                .and_then(|db| {
                    let task = read_task(db, &run.actor, &run.selection)?;
                    if task.revision != run.revision || task.status != "in_progress" {
                        return Err("AGENT_ASSIGNMENT_CHANGED".into());
                    }
                    update(
                        db,
                        &run.actor,
                        &run.selection,
                        run.revision,
                        id,
                        if outcome == "completed" {
                            "completed"
                        } else {
                            "blocked"
                        },
                        Some(summary),
                    )
                });
            let (status, revision) = match result {
                Ok(revision) => (outcome, revision),
                Err(_) => ("reconciliation_required", run.revision),
            };
            drop(db);
            state.receipts.records.insert(run.selection.subtask_id.clone(), ReviewReceipt {
                mission_id: run.selection.mission_id, run_id: id.to_owned(), task_revision: revision,
                status: ReceiptStatus::terminal(status), cleanup_confirmed: true, exit_code: exit,
            });
            if let Some(mut review) = review {
                review["provider_tokens"] = json!(run.provider.reported_tokens);
                state.reviews.insert(run.selection.subtask_id, review);
            }
            state.receipts_dirty = true;
            let _ = self.flush_receipts(state);
            // The Job is gone. Persist the receipt and release the run's
            // directory pins before the slower reset.
            drop(run.process);
            let _ = codex_review::windows::reset(&self.settings, &run.name);
        }

        // Each actual write (including every partial continuation) occurs
        // while holding the same Core mutex used for assignment/revocation,
        // the profile/stop guards and the generation's final effect gate.
        // The Windows writer is PIPE_NOWAIT; never retry under these locks.
        fn authorize_and_write(&self, run: &mut Run) -> Result<bool, RuntimeError> {
            let admission = run.admission.clone();
            let Some(guard) = admission.try_guard()? else { return Ok(false); };
            if !run.provider.done() { run.check_provider_time()?; }
            let pending = run.written < run.output.len();
            if pending || run.provider_authority_check.elapsed() >= PROVIDER_AUTHORITY_INTERVAL {
                let db = match self.database.try_lock() {
                    Ok(db) => db,
                    Err(TryLockError::WouldBlock) => return Ok(false),
                    Err(_) => return Err("AGENT_MISSION_UNAVAILABLE".into()),
                };
                if read_emergency_stop(db.connection())? { return Err("AGENT_EMERGENCY_STOPPED".into()); }
                let task = read_task(&db, &run.actor, &run.selection)?;
                if task.revision != run.revision || task.status != "in_progress" {
                    return Err("AGENT_ASSIGNMENT_CHANGED".into());
                }
                run.provider_authority_check = Instant::now();
                if pending {
                    self.current()?;
                    #[cfg(test)]
                    let max_bytes = if run.provider_turn_pending && self.pause_source_after_chunk.load(Ordering::Acquire) {
                        if run.written > 0 { return Ok(false); }
                        16
                    } else { usize::MAX };
                    #[cfg(not(test))]
                    let max_bytes = usize::MAX;
                    #[cfg(test)]
                    let source = run.provider_turn_pending;
                    let _written = self.effects.with_open(|| {
                        guard.check()?;
                        run.check_provider_time()?;
                        run.write_pending(max_bytes)
                    })?;
                    #[cfg(test)]
                    if source { self.source_bytes.fetch_add(_written, Ordering::AcqRel); }
                }
            }
            Ok(true)
        }

        fn poll(&self, state: &mut State) {
            let _ = self.flush_receipts(state);
            if state.runs.is_empty() { return; }
            // The same generation admission used by HTTP/IPC fences private
            // stdio effects, even after the initiating request has returned.
            let permit = self.effects.begin();
            let current = permit.is_ok() && self.current().is_ok();
            if permit.is_err() {
                state.closed = true;
            }
            let mut finished = Vec::new();
            for (id, run) in &mut state.runs {
                if !current {
                    run.forced.get_or_insert(if state.closed {
                        "stopped"
                    } else {
                        "catalogue_changed"
                    });
                }
                if run.forced.is_none() {
                    match self.authorize_and_write(run) {
                        Ok(true) => {},
                        Ok(false) => continue, // busy gates: no bytes written
                        Err(error) => {
                            run.forced = Some(match error.to_string().as_str() {
                                "AGENT_EMERGENCY_STOPPED" | "AGENT_PROFILE_REFUSED" | "AGENT_ADMISSION_CLOSED" => "stopped",
                                "AGENT_REVIEW_GUARD_EXPIRED" => "stopped",
                                "AGENT_PROVIDER_TIME_LIMIT" => "stuck",
                                "AGENT_PRIVATE_PIPE" => "protocol_refused",
                                _ => "assignment_changed",
                            });
                        }
                    }
                }
                match run.poll(&self.audit) {
                    Ok(Some(exit)) => finished.push((id.clone(), exit)),
                    Ok(None) => {}
                    Err(_) => {
                        run.forced.get_or_insert("cleanup_pending");
                        let _ = run.process.request_stop();
                        state.cleanup_pending = true;
                    }
                }
            }
            for (id, exit) in finished {
                self.finish(state, &id, exit);
            }
            if state.runs.is_empty() {
                state.cleanup_pending = false;
            }
        }

        fn tick(&self) -> bool {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            #[cfg(test)]
            if self.pause.load(Ordering::Acquire) {
                return false;
            }
            self.poll(&mut state);
            state.closed && state.runs.is_empty() && !state.receipts_dirty
        }

        fn wait_stopped(&self, state: &mut State, only: Option<&str>) -> Result<(), RuntimeError> {
            let deadline = Instant::now() + STOP_LIMIT;
            loop {
                // Do not pump any other run while a stop operation owns the lock.
                let mut finished = Vec::new();
                for (id, run) in &mut state.runs {
                    if only.is_some_and(|target| target != id) {
                        continue;
                    }
                    let _ = run.process.request_stop();
                    if let Ok(Some(exit)) = run.process.child.finish() {
                        finished.push((id.clone(), exit.code));
                    }
                }
                for (id, exit) in finished {
                    self.finish(state, &id, exit);
                }
                if !state.runs.keys().any(|id| only.is_none_or(|target| target == id)) {
                    if state.runs.is_empty() {
                        state.cleanup_pending = false;
                    }
                    // A dead Job is not an acknowledged terminal receipt
                    // until the exact redacted state is durably recorded.
                    return self.flush_receipts(state);
                }
                if Instant::now() >= deadline {
                    state.cleanup_pending = true;
                    return Err("AGENT_STOP_UNCONFIRMED".into());
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        pub(in crate::local_agents) fn reduction_targets(&self) -> Vec<(String, String)> {
            let Ok(state) = self.state.try_lock() else {
                return Vec::new();
            };
            if state.closed {
                return Vec::new();
            }
            state
                .runs
                .iter()
                .filter(|(_, run)| run.forced.is_none())
                .take(64)
                .map(|(id, run)| (id.clone(), format!("Owned agent {}", run.name)))
                .collect()
        }

        /// Only an existing run under this engine's own lock can be
        /// signalled. Never wait for the supervisor on the reduction path.
        /// The existing supervisor owns join and persistence.
        pub(in crate::local_agents) fn stop_selected_run(&self, id: &str) -> RunReduction {
            let Ok(mut state) = self.state.try_lock() else {
                return RunReduction::Unconfirmed;
            };
            if state.closed {
                return RunReduction::Refused;
            }
            let Some(run) = state.runs.get_mut(id) else {
                return RunReduction::Refused;
            };
            // Do not overwrite a more specific concurrent failure reason.
            run.forced.get_or_insert("stopped");
            if run.process.request_stop().is_err() {
                RunReduction::Unconfirmed
            } else {
                RunReduction::StopRequested
            }
        }

        #[cfg(test)]
        pub(in crate::local_agents) fn assert_contended_stop(&self, id: &str) {
            let mut state = self.state.lock().unwrap();
            let receipts_before = serde_json::to_vec(&state.receipts).unwrap();
            let dirty_before = state.receipts_dirty;
            let (result, unchanged) = thread::scope(|scope| {
                let (tx, rx) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    let _ = tx.send(self.stop_selected_run(id));
                });
                // The result must arrive before releasing the real mutex.
                let result = rx.recv_timeout(Duration::from_secs(5));
                let unchanged = !state.closed
                    && !state.cleanup_pending
                    && state.receipts_dirty == dirty_before
                    && serde_json::to_vec(&state.receipts).unwrap() == receipts_before
                    && state.runs.get_mut(id).is_some_and(|run| {
                        run.forced.is_none()
                            && run.process.child.try_exit().is_ok_and(|exit| exit.is_none())
                    });
                // Release even on timeout so a blocking regression fails rather than hangs.
                drop(state);
                (result, unchanged)
            });
            assert_eq!(result, Ok(RunReduction::Unconfirmed));
            assert!(unchanged, "contended reduction changed the active run");
        }

        pub(in crate::local_agents) fn stop_all(&self, final_shutdown: bool) -> Result<(), RuntimeError> {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.closed |= final_shutdown;
            for run in state.runs.values_mut() {
                run.forced.get_or_insert("stopped");
                let _ = run.process.request_stop();
            }
            self.wait_stopped(&mut state, None)?;
            drop(state);
            if final_shutdown {
                #[cfg(test)]
                self.pause.store(false, Ordering::Release);
                if let Some(worker) = self
                    .worker
                    .lock()
                    .map_err(|_| "AGENT_SUPERVISOR_UNAVAILABLE")?
                    .take()
                {
                    worker.join().map_err(|_| "AGENT_SUPERVISOR_FAILED")?;
                }
            }
            Ok(())
        }

        fn definition_view(
            &self,
            state: &State,
            db: Option<&agent_bridge_core::CoreDatabase>,
            supervisor_running: bool,
            name: &str,
            definition: &Definition,
        ) -> Option<Value> {
            let selection = definition.maintenance.as_ref()?;
            let actor = state.actors.get(name);
            let prepare_revision = if actor.is_none() && !state.preparation_uncertain.contains(name) {
                db.and_then(|db| {
                    handoff::desktop_copy_revision(db.connection(), &selection.mission_id)
                        .ok()
                        .flatten()
                })
            } else {
                None
            };
            let observed = actor.and_then(|actor| {
                db.and_then(|db| {
                    mission::observe_mission(db.connection(), &actor.handle, &selection.mission_id)
                        .ok()
                })
            });
            let task = actor.and_then(|actor| db.and_then(|db| read_task(db, actor, selection).ok()));
            let active = state.runs.values().find(|run| run.name.as_str() == name);
            let prior = state.receipts.records.get(&selection.subtask_id);
            let legacy = prior.is_none() && db.is_some_and(|db| legacy_intent(db, selection).unwrap_or(true));
            let mut row = json!({
                "name": definition.name,
                "mission_id": selection.mission_id,
                "subtask_id": selection.subtask_id,
                "context_id": actor.map(|actor| &actor.id),
                "prepare_revision": prepare_revision,
                "preparation_uncertain": state.preparation_uncertain.contains(name),
                "membership": observed.as_ref().map(|o| o.caller_state.as_str()),
                "task_status": task.as_ref().map(|t| t.status.as_str()),
                // Assignment/supervisor eligibility only; the selected
                // binary, review home and handshake are checked on use.
                "launch_validation": "on_use",
                "can_start": supervisor_running
                    && !state.closed
                    && !state.cleanup_pending
                    && state.receipts_available && !state.receipts_dirty
                    && !self.authority.stopped()
                    && db.is_some_and(|db| !read_emergency_stop(db.connection()).unwrap_or(true))
                    && active.is_none()
                    && state.runs.len() < self.maximum
                    && task.as_ref().is_some_and(|t| {
                        t.status == "pending"
                            && prior.is_none() && !legacy
                    }),
                "adapter": definition.adapter(),
                "receipt": prior.filter(|r| active.is_none() && r.mission_id == selection.mission_id)
            });
            if row["receipt"].is_object() {
                if state.receipts_dirty {
                    row["receipt"]["status"] = json!("reconciliation_required");
                    row["receipt"]["receipt_persisted"] = json!(false);
                } else {
                    row["receipt"]["receipt_persisted"] = json!(true);
                    row["receipt"]["review"] = state.reviews.get(&selection.subtask_id).cloned().unwrap_or(Value::Null);
                }
            } else if active.is_none() && legacy && !task.as_ref().is_some_and(|t| t.status == "completed") {
                row["receipt"] = json!({ "status": "reconciliation_required", "cleanup_confirmed": false,
                    "run_id": null, "task_revision": null, "receipt_persisted": false });
            }
            if let Some(run) = active {
                row["run"] = run.view(&self.audit);
            }
            Some(row)
        }

        pub(in crate::local_agents) fn supervisor_running(&self) -> bool {
            self.worker
                .lock()
                .ok()
                .is_some_and(|worker| worker.as_ref().is_some_and(|worker| !worker.is_finished()))
        }

        pub(in crate::local_agents) fn view(&self, definitions: &BTreeMap<String, Definition>) -> Value {
            let supervisor_running = self.supervisor_running();
            let Ok(state) = self.state.lock() else {
                return json!({ "available": false });
            };
            let db = self.database.try_lock().ok();
            let durable_stop = db.as_ref().and_then(|db| read_emergency_stop(db.connection()).ok());
            let rows: Vec<_> = definitions
                .iter()
                .filter_map(|(name, definition)| {
                    self.definition_view(&state, db.as_deref(), supervisor_running, name, definition)
                })
                .collect();
            json!({
                "available": supervisor_running && !state.closed && state.receipts_available,
                "emergency_stop": self.authority.stopped() || durable_stop == Some(true),
                "stop_state_available": durable_stop.is_some(),
                "cleanup_pending": state.cleanup_pending || state.receipts_dirty,
                "definitions": rows,
                "running": state.runs.values().map(|r| r.view(&self.audit)).collect::<Vec<_>>()
            })
        }
    }

    impl Run {
        fn view(&self, audit: &RequestAudit) -> Value {
            let activity = audit.sessions.managed_activity(&self.id);
            let age = self.provider_activity.elapsed();
            let status = if let Some(reason) = self.forced {
                reason
            } else if self.provider.done() {
                "finishing"
            } else if activity.is_none() {
                "starting"
            } else if activity.as_ref().is_some_and(|(_, count, _)| *count > 0) || age < IDLE {
                "live"
            } else {
                "idle"
            };
            json!({
                "run_id": self.id,
                "definition": self.name,
                "state": status,
                "session_id": activity.as_ref().map(|(id, _, _)| id),
                "in_flight": activity.as_ref().map(|(_, count, _)| *count),
                "activity_age_ms": age.as_millis() as u64,
                "provider_identity": self.provider.identity()
            })
        }

        fn poll(&mut self, audit: &RequestAudit) -> Result<Option<Option<i32>>, RuntimeError> {
            let terminal = self.forced.is_some()
                || self.provider.done()
                || self.process.child.try_exit()?.is_some();
            if !terminal {
                let age = self.provider_activity.elapsed();
                if self.started.elapsed() >= PROVIDER_RUN_LIMIT || age >= PROVIDER_STUCK {
                    self.forced = Some("stuck");
                }
            }
            if terminal || self.forced.is_some() {
                self.process.request_stop()?;
                return Ok(self.process.child.finish()?.map(|exit| exit.code));
            }
            if self.pump(audit).is_err() {
                self.forced = Some("protocol_refused");
                self.process.request_stop()?;
            }
            Ok(None)
        }

        fn check_provider_time(&self) -> Result<(), RuntimeError> {
            if self.started.elapsed() >= PROVIDER_RUN_LIMIT || self.provider_activity.elapsed() >= PROVIDER_STUCK {
                return Err("AGENT_PROVIDER_TIME_LIMIT".into());
            }
            Ok(())
        }

        fn write_pending(&mut self, max_bytes: usize) -> Result<usize, RuntimeError> {
            if self.written >= self.output.len() { return Ok(0); }
            let end = self.output.len().min(self.written.saturating_add(max_bytes));
            let count = match self.process.child.write_stdin(&self.output[self.written..end]) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(0),
                Err(_) => return Err("AGENT_PRIVATE_PIPE".into()),
            };
            self.written += count;
            if self.written == self.output.len() {
                self.output.clear();
                self.written = 0;
                self.provider_turn_pending = false;
            }
            Ok(count)
        }

        fn pump(&mut self, audit: &RequestAudit) -> Result<(), RuntimeError> {
            let mut buf = [0u8; 4096];
            for _ in 0..16 {
                match self.process.child.read_stderr(&mut buf) {
                    Ok(0) => break,
                    Ok(_) => (),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return Err("AGENT_PRIVATE_PIPE".into()),
                }
            }
            if self.written < self.output.len() { return Ok(()); }
            let frame_limit = codex_review::MAX_FRAME_BYTES;
            match self.process.child.read_stdout(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(count) => {
                    if self.input.len() + count > frame_limit {
                        return Err("AGENT_PRIVATE_FRAME_LIMIT".into());
                    }
                    self.input.extend_from_slice(&buf[..count]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(_) => return Err("AGENT_PRIVATE_PIPE".into()),
            }
            while let Some(end) = self.input.iter().position(|byte| *byte == b'\n') {
                let bytes: Vec<_> = self.input.drain(..=end).collect();
                let raw = std::str::from_utf8(&bytes).map_err(|_| "AGENT_PRIVATE_PROTOCOL")?;
                let message = agent_bridge_gateway::modern::parse_unique(raw)
                    .map_err(|_| "AGENT_CODEX_PROTOCOL_REFUSED")?;
                let reply = message.get("id").is_some() || message["method"] == "turn/completed";
                let outbound = self.provider.accept(message)?;
                self.provider_activity = Instant::now();
                if reply {
                    audit
                        .sessions
                        .note_managed_provider_reply(&self.id, &self.actor.id);
                }
                for value in outbound {
                    self.provider_turn_pending |= value["method"] == "turn/start";
                    let bytes = value.to_string().into_bytes();
                    if self.output.len() + bytes.len() + 1 > frame_limit {
                        return Err("AGENT_PRIVATE_FRAME_LIMIT".into());
                    }
                    self.output.extend_from_slice(&bytes);
                    self.output.push(b'\n');
                }
                if self.provider.done() || !self.output.is_empty() {
                    break;
                }
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
pub(in crate::local_agents) use platform::Engine;
