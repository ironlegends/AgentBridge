//! Workstation runtime integration for Goal & Loop and recurring
//! local mission schedules.
//!
//! Security boundaries:
//! - Runs strictly inside the existing Bridge process (no new service, no Task Scheduler).
//! - Reads only operator-private `schedules.json`, `agents.json`, and `schedules.state.json`.
//! - Binds qualified `existing_mission` schedules exclusively to approved Codex Rust source
//!   review (`MaintenanceReviewExecutor`) and refuses unapproved templates or non-pending effects.

mod maintenance_binding;
pub(crate) mod storage;

use crate::provider_owner::ProviderOwner;
use crate::runtime::{RuntimeError, SharedCoreDatabase};
use crate::session_profile::{ProfileControl, ReviewAdmission, ReviewAuthority, ReviewScheduleGuard, ReviewStamp};
use agent_bridge_desktop::DesktopProfile;
use agent_bridge_missions::automation::{
    run_goal_loop, AutomationClock, AutomationError, AutomationProfile, AutomationScheduler,
    GoalLoopConfig, GoalLoopTarget, LoopExecutor, LoopRunSummary, LoopStopReason,
    MinimalRedactedHandoff, NoopNotifier, ScheduleRefusal,
    ScheduleRunLease, SystemClock, ValidatedAgentsCatalogue,
};
#[cfg(test)]
use agent_bridge_missions::automation::{IterationControl, IterationOutcome, IterationRequest};
use maintenance_binding::MaintenanceReviewExecutor;
use serde::Deserialize;
use serde_json::{json, Value};
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const TICK_INTERVAL: Duration = Duration::from_secs(15);
const SHUTDOWN_WAIT: Duration = Duration::from_secs(30);

pub(crate) fn to_automation_profile(profile: DesktopProfile) -> AutomationProfile {
    match profile {
        DesktopProfile::ReadOnly => AutomationProfile::ReadOnly,
        DesktopProfile::WorkspaceWrite => AutomationProfile::WorkspaceWrite,
        DesktopProfile::FullControl => AutomationProfile::FullControl,
        DesktopProfile::FullyUnlocked => AutomationProfile::FullyUnlocked,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AutomationActionRequest {
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) schedule_id: Option<String>,
}

pub(crate) struct RuntimeAutomation {
    settings_dir: PathBuf,
    database: SharedCoreDatabase,
    profile: ProfileControl,
    scheduler: Arc<Mutex<AutomationScheduler>>,
    // Per-execution identity, never a reusable schedule name. The map is
    // owned by this runtime generation and never restored from disk.
    active_loops: Mutex<std::collections::BTreeMap<String, (String, Arc<AtomicBool>)>>,
    review_authority: ReviewAuthority,
    profile_generation: Arc<AtomicU64>,
    shutdown_flag: Arc<AtomicBool>,
    activities: Mutex<usize>,
    // Admitted under the same shutdown gate, but released without taking it.
    reductions: AtomicUsize,
    drained: Condvar,
    ticker_stop: Mutex<Option<mpsc::Sender<()>>>,
    ticker_panicked: AtomicBool,
    terminal_write_pending: AtomicBool,
    clock: Arc<dyn AutomationClock>,
    executor: Arc<dyn LoopExecutor>,
    bind_review: bool,
    configured: bool,
}

// An actual synchronous worker owns this permit through its final private
// state write. Dropping an HTTP future or ticker wait cannot release it.
struct SchedulerActivity<'a>(&'a RuntimeAutomation);
impl Drop for SchedulerActivity<'_> {
    fn drop(&mut self) {
        let mut count = self.0.activities.lock().unwrap_or_else(|p| p.into_inner());
        *count -= 1;
        self.0.drained.notify_all();
    }
}

// A synchronous Telegram reduction must not block on the activity mutex,
// including when its permit is dropped after a durable pause or a refusal.
struct ReductionActivity<'a>(&'a RuntimeAutomation);
impl Drop for ReductionActivity<'_> {
    fn drop(&mut self) {
        self.0.reductions.fetch_sub(1, Ordering::AcqRel);
        self.0.drained.notify_all();
    }
}

impl RuntimeAutomation {
    pub(crate) fn start(
        settings_dir: &Path,
        database: SharedCoreDatabase,
        profile: ProfileControl,
    ) -> Result<(Arc<Self>, ProviderOwner, Option<mpsc::Sender<()>>), RuntimeError> {
        let executor: Arc<dyn LoopExecutor> =
            Arc::new(MaintenanceReviewExecutor::new(profile.clone()));
        Self::with_clock_and_executor_at(
            settings_dir, database, profile, Arc::new(SystemClock), executor,
            true, TICK_INTERVAL, true,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_clock_and_executor(
        settings_dir: &Path,
        database: SharedCoreDatabase,
        profile: ProfileControl,
        clock: Arc<dyn AutomationClock>,
        executor: Arc<dyn LoopExecutor>,
        spawn_ticker: bool,
    ) -> Result<(Arc<Self>, ProviderOwner, Option<mpsc::Sender<()>>), RuntimeError> {
        Self::with_clock_and_executor_at(
            settings_dir,
            database,
            profile,
            clock,
            executor,
            spawn_ticker,
            TICK_INTERVAL,
            false,
        )
    }

    fn with_clock_and_executor_at(
        settings_dir: &Path,
        database: SharedCoreDatabase,
        profile: ProfileControl,
        clock: Arc<dyn AutomationClock>,
        executor: Arc<dyn LoopExecutor>,
        spawn_ticker: bool,
        interval: Duration,
        bind_review: bool,
    ) -> Result<(Arc<Self>, ProviderOwner, Option<mpsc::Sender<()>>), RuntimeError> {
        let (configured, catalogue) = storage::load_schedule_catalogue(settings_dir)?;
        let agents = if configured { crate::local_agents::schedule_catalogue(settings_dir)? }
            else { ValidatedAgentsCatalogue::empty_unconfigured() };
        // A removed catalogue does not erase a previously recorded stop.
        let persisted = storage::load_persisted_state(settings_dir)?;
        let startup_ceiling = to_automation_profile(profile.startup_profile());

        let mut scheduler = AutomationScheduler::new(
            configured,
            catalogue,
            agents,
            startup_ceiling,
            persisted,
        );
        let now = clock.now_unix_secs();
        let review_authority = profile.review_authority();
        {
            let gate = review_authority.stop_gate()?;
            let guard = database.lock().map_err(|_| "AUTOMATION_DATABASE_LOCK_UNAVAILABLE")?;
            let prior_stop = review_authority.stopped() || scheduler.is_emergency_stopped()
                || agent_bridge_missions::automation::read_emergency_stop(guard.connection())?;
            if prior_stop {
                gate.stop();
                agent_bridge_missions::automation::write_emergency_stop(guard.connection(), true, now)?;
                scheduler.stage_emergency_stop(true);
            }
            if configured {
                scheduler.recover_on_start(guard.connection(), now)?;
            }
            if prior_stop || scheduler.is_emergency_stopped()
                || agent_bridge_missions::automation::read_emergency_stop(guard.connection())? {
                gate.stop();
                agent_bridge_missions::automation::write_emergency_stop(guard.connection(), true, now)?;
                scheduler.stage_emergency_stop(true);
            }
            if configured {
                storage::save_persisted_state(settings_dir, scheduler.persistable_state())?;
            }
        }

        let profile_generation = Arc::new(AtomicU64::new(0));
        let shutdown_flag = Arc::new(AtomicBool::new(false));

        for minimum in [
            DesktopProfile::WorkspaceWrite,
            DesktopProfile::FullControl,
            DesktopProfile::FullyUnlocked,
        ] {
            let generation = Arc::clone(&profile_generation);
            profile.register_revoker(
                minimum,
                Arc::new(move || {
                    generation.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                }),
            )?;
        }

        let instance = Arc::new(Self {
            settings_dir: settings_dir.to_owned(),
            database,
            profile,
            scheduler: Arc::new(Mutex::new(scheduler)),
            active_loops: Mutex::new(std::collections::BTreeMap::new()),
            review_authority,
            profile_generation,
            shutdown_flag,
            activities: Mutex::new(0),
            reductions: AtomicUsize::new(0),
            drained: Condvar::new(),
            ticker_stop: Mutex::new(None),
            ticker_panicked: AtomicBool::new(false),
            terminal_write_pending: AtomicBool::new(false),
            clock,
            executor,
            bind_review,
            configured,
        });

        let (shutdown_tx, task) = if spawn_ticker && configured {
            instance.spawn_ticker(interval)?
        } else {
            (None, None)
        };

        let revoke_generation = Arc::clone(&instance.profile_generation);
        let shutdown_target = Arc::clone(&instance);
        let task_slot = Arc::new(Mutex::new(task));

        let owner = ProviderOwner::new(
            Arc::new(move || {
                revoke_generation.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }),
            Arc::new(move || {
                shutdown_target.begin_shutdown();
                // Never hold the scheduler, Core or live profile lock while
                // waiting for a blocking operation and its terminal receipt.
                shutdown_target.wait_for_activities()?;
                let mut slot = task_slot.lock().map_err(|_| "AUTOMATION_CLEANUP_PENDING")?;
                if let Some(handle) = slot.take() {
                    if handle.join().is_err() {
                        shutdown_target.ticker_panicked.store(true, Ordering::Release);
                    }
                }
                if shutdown_target.ticker_panicked.load(Ordering::Acquire) {
                    return Err("AUTOMATION_TICKER_FAILED".into());
                }
                shutdown_target.confirm_terminal_state()
            }),
        );

        Ok((instance, owner, shutdown_tx))
    }

    fn spawn_ticker(
        self: &Arc<Self>,
        interval: Duration,
    ) -> Result<(Option<mpsc::Sender<()>>, Option<std::thread::JoinHandle<()>>), RuntimeError> {
        // Preserve the existing explicit runtime-attached ticker mode. A
        // native, owned thread is necessary because ProviderOwner cleanup is
        // synchronous, including on a single-thread Tokio runtime. Aborting
        // a Tokio task that awaits spawn_blocking cannot join that worker.
        if tokio::runtime::Handle::try_current().is_err() {
            return Ok((None, None));
        }
        let (tx, rx) = mpsc::channel();
        let worker = Arc::clone(self);
        let join = std::thread::Builder::new()
            .name("agent-bridge-scheduler".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(interval) {
                    if worker.shutdown_flag.load(Ordering::Acquire) {
                        break;
                    }
                    worker.tick_due();
                }
            })?;
        *self
            .ticker_stop
            .lock()
            .map_err(|_| "AUTOMATION_CLEANUP_PENDING")? = Some(tx.clone());
        Ok((Some(tx), Some(join)))
    }

    fn admit_activity(&self) -> Option<SchedulerActivity<'_>> {
        let mut count = self.activities.lock().ok()?;
        if self.shutdown_flag.load(Ordering::Acquire) {
            return None;
        }
        *count = count.checked_add(1)?;
        Some(SchedulerActivity(self))
    }

    fn try_admit_reduction(&self) -> Result<ReductionActivity<'_>, crate::telegram::Reduced> {
        use crate::telegram::Reduced;
        let _gate = self.activities.try_lock().map_err(|_| Reduced::Unconfirmed)?;
        if self.shutdown_flag.load(Ordering::Acquire) {
            return Err(Reduced::Refused);
        }
        let mut current = self.reductions.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(1).ok_or(Reduced::Unconfirmed)?;
            match self.reductions.compare_exchange_weak(
                current, next, Ordering::AcqRel, Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        Ok(ReductionActivity(self))
    }

    /// The generation's synchronous shutdown request only signals here.
    /// Its effect gate fences final native effects separately; never wait
    /// on review qualification, the manager, or Core on this path.
    pub(crate) fn signal_shutdown(&self) {
        {
            let _gate = self.activities.lock().unwrap_or_else(|p| p.into_inner());
            self.shutdown_flag.store(true, Ordering::Release);
        }
        if let Some(tx) = self
            .ticker_stop
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
    }

    /// Owned cleanup waits for admitted scheduler activities separately.
    pub(crate) fn begin_shutdown(&self) {
        self.signal_shutdown();
    }

    /// Telegram's emergency command still requests full generation shutdown.
    /// Additionally latch review admission immediately. Contention is not
    /// a durable receipt: the same generation's cleanup must persist it.
    pub(crate) fn request_emergency_shutdown(&self) {
        self.review_authority.latch_emergency_shutdown();
        self.signal_shutdown();
    }

    /// Compatibility hook for the generation shutdown caller. Even a
    /// successful Core try_lock cannot make SQLite I/O nonblocking. Leave
    /// persistence to confirm_terminal_state, which retains the cleanup owner.
    pub(crate) fn try_persist_emergency_shutdown(&self) {
        if self.review_authority.emergency_shutdown_requested() {
            self.signal_shutdown();
        }
    }

    fn wait_for_activities(&self) -> Result<(), RuntimeError> {
        let deadline = Instant::now() + SHUTDOWN_WAIT;
        let mut count = self.activities.lock().map_err(|_| "AUTOMATION_CLEANUP_PENDING")?;
        loop {
            let reductions = self.reductions.load(Ordering::Acquire);
            if *count == 0 && reductions == 0 {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("AUTOMATION_CLEANUP_PENDING".into());
            }
            // ReductionActivity notifies without the mutex. Recheck within a
            // short bounded interval only while such a permit is outstanding,
            // so a notification racing the wait cannot delay cleanup by 30s.
            let wait = if reductions != 0 {
                remaining.min(Duration::from_millis(20))
            } else {
                remaining
            };
            let (next, _) = self.drained.wait_timeout(count, wait)
                .map_err(|_| "AUTOMATION_CLEANUP_PENDING")?;
            count = next;
        }
    }

    fn confirm_terminal_state(&self) -> Result<(), RuntimeError> {
        let mut scheduler = self
            .scheduler
            .lock()
            .map_err(|_| "AUTOMATION_CLEANUP_PENDING")?;
        if scheduler.active_count() != 0 {
            return Err("AUTOMATION_CLEANUP_PENDING".into());
        }
        if self.review_authority.emergency_shutdown_requested() {
            // This owner is retained on failure. No clean shutdown or new
            // generation may be reported before the durable stop succeeds.
            let gate = self.review_authority.stop_gate()?;
            gate.stop();
            let db = storage::lock_stop_database(&self.database)?;
            scheduler.set_emergency_stop(db.connection(), true, self.clock.now_unix_secs())?;
            drop(db);
            self.persist_state_locked(&scheduler)?;
        }
        if self.terminal_write_pending.load(Ordering::Acquire) {
            // A failed terminal write is not a clean stop. The owner retains
            // this exact in-memory receipt and retries, never reruns work.
            self.persist_state_locked(&scheduler)?;
            self.terminal_write_pending.store(false, Ordering::Release);
        }
        Ok(())
    }

    /// Only native operator code sees these bounded selectors, not mission
    /// data. A busy manager offers no choices rather than a stale snapshot.
    pub(crate) fn reduction_targets(&self) -> Vec<(agent_bridge_extensions::telegram::Target, String)> {
        use agent_bridge_extensions::telegram::Target;
        if !self.configured || self.shutdown_flag.load(Ordering::Acquire) {
            return Vec::new();
        }
        let Ok(sched) = self.scheduler.try_lock() else {
            return Vec::new();
        };
        let Ok(loops) = self.active_loops.try_lock() else {
            return Vec::new();
        };
        let mut targets = Vec::new();
        for (id, (schedule, _)) in loops
            .iter()
            .filter(|(_, (_, cancel))| !cancel.load(Ordering::Acquire))
            .take(64)
        {
            targets.push((
                Target::Loop(id.clone()),
                format!("Schedule {schedule}: active loop"),
            ));
        }
        for id in sched
            .registered_schedule_ids()
            .take(64usize.saturating_sub(targets.len()))
        {
            targets.push((Target::Schedule(id.into()), "Registered schedule".into()));
        }
        targets
    }

    pub(crate) fn pause_selected_schedule(&self, id: &str) -> crate::telegram::Reduced {
        use crate::telegram::Reduced;
        let _activity = match self.try_admit_reduction() {
            Ok(activity) => activity,
            Err(reduced) => return reduced,
        };
        if !self.configured {
            return Reduced::Refused;
        }
        let Ok(mut guard) = self.scheduler.try_lock() else {
            return Reduced::Unconfirmed;
        };
        match self.set_schedule_enabled_locked(&mut guard, id, false) {
            Ok(()) => Reduced::Paused,
            Err((404, _)) => Reduced::Refused,
            Err(_) => Reduced::Unconfirmed,
        }
    }

    pub(crate) fn stop_selected_loop(&self, id: &str) -> crate::telegram::Reduced {
        use crate::telegram::Reduced;
        let _activity = match self.try_admit_reduction() {
            Ok(activity) => activity,
            Err(reduced) => return reduced,
        };
        let Ok(loops) = self.active_loops.try_lock() else {
            return Reduced::Unconfirmed;
        };
        let Some((_, cancel)) = loops.get(id) else {
            return Reduced::Refused;
        };
        cancel.store(true, Ordering::Release);
        // Cooperative cancellation only. The actual owned executor still
        // joins and persists its terminal receipt under its existing guard.
        Reduced::StopRequested
    }

    fn set_schedule_enabled(&self, id: &str, enabled: bool) -> Result<(), (u16, Value)> {
        let mut guard = self
            .scheduler
            .lock()
            .map_err(|_| (503, json!({"error":"AUTOMATION_UNAVAILABLE"})))?;
        self.set_schedule_enabled_locked(&mut guard, id, enabled)
    }

    fn set_schedule_enabled_locked(
        &self, guard: &mut AutomationScheduler, id: &str, enabled: bool,
    ) -> Result<(), (u16, Value)> {
        let mut candidate = guard.clone();
        candidate
            .set_enabled(id, enabled)
            .map_err(|e| (404, json!({"error":e.code,"message":e.message})))?;
        self.persist_state_locked(&candidate)
            .map_err(|_| state_unavailable())?;
        *guard = candidate;
        Ok(())
    }

    pub(crate) fn snapshot_json(&self) -> Value {
        let now = self.clock.now_unix_secs();
        let Ok(guard) = self.scheduler.lock() else {
            return json!({
                "configured": false,
                "emergency_stop": true,
                "error": "AUTOMATION_STATE_UNAVAILABLE",
                "schedules": [],
                "recent_loops": [],
            });
        };
        let mut snapshot = guard.snapshot(now);
        let durable_stop = self.database.try_lock().ok().and_then(|db|
            agent_bridge_missions::automation::read_emergency_stop(db.connection()).ok());
        snapshot.emergency_stop |= self.review_authority.stopped() || durable_stop == Some(true);
        let mut value = serde_json::to_value(snapshot).unwrap_or_else(|_| {
            json!({
                "configured": false,
                "emergency_stop": true,
                "schedules": [],
                "recent_loops": [],
            })
        });
        if durable_stop.is_none() { value["stop_state_available"] = json!(false); }
        value
    }

    pub(crate) fn recent_loops_json(&self) -> Value {
        let snap = self.snapshot_json();
        snap.get("recent_loops").cloned().unwrap_or_else(|| json!([]))
    }

    pub(crate) fn tick_due(&self) -> usize {
        let Some(_activity) = self.admit_activity() else {
            return 0;
        };
        let now = self.clock.now_unix_secs();
        let due = {
            let Ok(guard) = self.scheduler.lock() else {
                return 0;
            };
            guard.due_schedule_ids(now)
        };
        let mut started = 0usize;
        for (schedule_id, slot) in due {
            if self.shutdown_flag.load(Ordering::Acquire) {
                break;
            }
            if self.try_execute_schedule(&schedule_id, slot, false).is_ok() {
                started += 1;
            }
        }
        started
    }

    pub(crate) fn handle_action(&self, req: AutomationActionRequest) -> Result<Value, (u16, Value)> {
        let _activity = self
            .admit_activity()
            .ok_or_else(|| (409, json!({"error":"AUTOMATION_SHUTDOWN"})))?;
        let now = self.clock.now_unix_secs();
        match req.action.as_str() {
            "enable" | "disable" => {
                let id = req.schedule_id.as_deref().ok_or_else(|| {
                    (
                        400,
                        json!({"error": "MISSING_SCHEDULE_ID", "message": "Schedule identifier is required."}),
                    )
                })?;
                let enabled = req.action == "enable";
                self.set_schedule_enabled(id, enabled)?;
                Ok(self.snapshot_json())
            }
            "emergency_stop" | "resume_schedules" => {
                let stopped = req.action == "emergency_stop";
                let pending_stop = stopped.then(|| self.review_authority.request_stop());
                let mut sched = self.scheduler.lock().map_err(|_| state_unavailable())?;
                let gate = self.review_authority.stop_gate().map_err(|_| state_unavailable())?;
                if stopped { gate.stop(); }
                // Resume may not overtake an unresolved owned-process stop.
                if !stopped && self.review_authority.stopped() {
                    self.profile.drain_local_agents().map_err(|_| state_unavailable())?;
                }
                let result = (|| -> Result<(), (u16, Value)> {
                    let db = storage::lock_stop_database(&self.database).map_err(|_| state_unavailable())?;
                    if stopped {
                        // Write the authoritative SQLite bit even without a catalogue.
                        agent_bridge_missions::automation::write_emergency_stop(db.connection(), true, now)
                            .map_err(|_| state_unavailable())?;
                        if self.configured {
                            sched.set_emergency_stop(db.connection(), true, now).map_err(|_| state_unavailable())?;
                        } else { sched.stage_emergency_stop(true); }
                        self.persist_state_locked(&sched).map_err(|_| state_unavailable())?;
                    } else {
                        if self.shutdown_flag.load(Ordering::Acquire) || self.terminal_write_pending.load(Ordering::Acquire) {
                            return Err(state_unavailable());
                        }
                        let mut candidate = sched.clone();
                        candidate.stage_emergency_stop(false);
                        self.persist_state_locked(&candidate).map_err(|_| state_unavailable())?;
                        if self.configured {
                            candidate.set_emergency_stop(db.connection(), false, now).map_err(|_| state_unavailable())?;
                        }
                        agent_bridge_missions::automation::write_emergency_stop(db.connection(), false, now)
                            .map_err(|_| state_unavailable())?;
                        if agent_bridge_missions::automation::read_emergency_stop(db.connection())
                            .map_err(|_| state_unavailable())? {
                            return Err(state_unavailable());
                        }
                        *sched = candidate;
                        gate.resume();
                    }
                    Ok(())
                })();
                // Signal and drain even if a durable stop write failed. Keep
                // the gate through cleanup, but never keep the DB lock here.
                let cleanup = if stopped { self.profile.drain_local_agents() } else { Ok(()) };
                drop(gate);
                drop(sched);
                drop(pending_stop);
                result?;
                if cleanup.is_err() {
                    return Err((503, json!({"error":"AGENT_CLEANUP_PENDING", "snapshot":self.snapshot_json()})));
                }
                Ok(self.snapshot_json())
            }
            "run_now" => {
                let id = req.schedule_id.as_deref().ok_or_else(|| {
                    (
                        400,
                        json!({"error": "MISSING_SCHEDULE_ID", "message": "Schedule identifier is required."}),
                    )
                })?;
                match self.try_execute_schedule(id, None, true) {
                    Ok(_summary) => Ok(self.snapshot_json()),
                    Err(refusal) => Err((
                        match refusal {
                            ScheduleRefusal::NotFound => 404,
                            ScheduleRefusal::StateUnavailable => 503,
                            _ => 409,
                        },
                        json!({"error": refusal.as_code(), "snapshot": self.snapshot_json()}),
                    )),
                }
            }
            _ => Err((
                400,
                json!({"error": "UNSUPPORTED_AUTOMATION_ACTION", "message": "Unsupported automation action."}),
            )),
        }
    }

    pub(crate) fn try_execute_schedule(
        &self,
        schedule_id: &str,
        scheduled_slot: Option<u64>,
        manual: bool,
    ) -> Result<LoopRunSummary, ScheduleRefusal> {
        let _activity = self
            .admit_activity()
            .ok_or(ScheduleRefusal::EmergencyStopped)?;
        let now = self.clock.now_unix_secs();
        let admitted_at = Instant::now();
        let (active_profile, profile_generation, review_stamp) = {
            let active = self
                .profile
                .read()
                .map_err(|_| ScheduleRefusal::StateUnavailable)?;
            (
                to_automation_profile(*active),
                self.profile_generation.load(Ordering::Acquire),
                self.review_authority.stamp(),
            )
        };
        let loop_id = agent_bridge_missions::operator::random_token_hex(16);
        let loop_cancel = Arc::new(AtomicBool::new(false));
        let lease = {
            let mut guard = self
                .scheduler
                .lock()
                .map_err(|_| ScheduleRefusal::StateUnavailable)?;
            let _stop = self.review_authority.stop_gate().map_err(|_| ScheduleRefusal::StateUnavailable)?;
            if self.shutdown_flag.load(Ordering::Acquire) || self.review_authority.stop_changed(review_stamp) {
                return Err(ScheduleRefusal::EmergencyStopped);
            }
            {
                let db = self.database.lock().map_err(|_| ScheduleRefusal::StateUnavailable)?;
                if agent_bridge_missions::automation::read_emergency_stop(db.connection())
                    .map_err(|_| ScheduleRefusal::StateUnavailable)? {
                    return Err(ScheduleRefusal::EmergencyStopped);
                }
            }
            let mut candidate = guard.clone();
            match candidate.try_begin_run(schedule_id, scheduled_slot, manual, now) {
                Ok(lease) => {
                    if lease.schedule.mission_template.is_some() {
                        // The candidate is private until every template gate
                        // accepts. Refusal does not consume a slot or replace
                        // execution history, including after missed-run recovery.
                        self.executor
                            .admit_template(&lease.schedule.definition)
                            .map_err(ScheduleRefusal::TemplateAdmissionRefused)?;
                        if lease.schedule.profile.exceeds(active_profile)
                            || self.profile_generation.load(Ordering::Acquire) != profile_generation
                        {
                            return Err(ScheduleRefusal::TemplateAdmissionRefused("PROFILE_REVOKED"));
                        }
                        let database = self
                            .database
                            .lock()
                            .map_err(|_| ScheduleRefusal::StateUnavailable)?;
                        if self.shutdown_flag.load(Ordering::Acquire)
                            || self.review_authority.stop_changed(review_stamp)
                            || agent_bridge_missions::automation::read_emergency_stop(
                                database.connection(),
                            )
                            .map_err(|_| ScheduleRefusal::StateUnavailable)?
                        {
                            return Err(ScheduleRefusal::EmergencyStopped);
                        }
                    } else if lease.schedule.profile.exceeds(active_profile)
                        || self.profile_generation.load(Ordering::Acquire) != profile_generation
                    {
                        return Err(ScheduleRefusal::ProfileCeilingExceeded);
                    }
                    let mut loops = self
                        .active_loops
                        .lock()
                        .map_err(|_| ScheduleRefusal::StateUnavailable)?;
                    if loops.contains_key(&loop_id) {
                        return Err(ScheduleRefusal::StateUnavailable);
                    }
                    self.persist_state_locked(&candidate)
                        .map_err(|_| ScheduleRefusal::StateUnavailable)?;
                    *guard = candidate;
                    loops.insert(loop_id.clone(), (schedule_id.to_owned(), loop_cancel.clone()));
                    lease
                }
                Err(refusal) => {
                    if refusal != ScheduleRefusal::SlotAlreadyClaimed
                        && !guard.is_template_schedule(schedule_id)
                    {
                        candidate.record_refusal(schedule_id, refusal, now);
                        self.persist_state_locked(&candidate)
                            .map_err(|_| ScheduleRefusal::StateUnavailable)?;
                        *guard = candidate;
                    }
                    return Err(refusal);
                }
            }
        };

        let (summary, uncreated_template) =
            self.execute_lease(&lease, profile_generation, review_stamp, &loop_cancel, admitted_at, now);
        let done_now = self.clock.now_unix_secs();

        let mut guard = self
            .scheduler
            .lock()
            .map_err(|_| ScheduleRefusal::StateUnavailable)?;
        // Retire exactly this execution, never the next run of its schedule.
        self.active_loops
            .lock()
            .map_err(|_| ScheduleRefusal::StateUnavailable)?
            .remove(&loop_id);
        if uncreated_template {
            // A guard changed after the slot claim but before creation. The
            // durable claim remains consumed; no execution receipt is added.
            guard.abandon_uncreated_run(lease);
            return Err(match summary.stop_reason {
                LoopStopReason::EmergencyStop => ScheduleRefusal::EmergencyStopped,
                LoopStopReason::ProfileCeilingExceeded => ScheduleRefusal::ProfileCeilingExceeded,
                LoopStopReason::ProfileDowngraded => {
                    ScheduleRefusal::TemplateAdmissionRefused("PROFILE_REVOKED")
                }
                _ => ScheduleRefusal::TemplateAdmissionRefused(
                    "SCHEDULE_TEMPLATE_ADMISSION_CHANGED",
                ),
            });
        }
        guard.finish_run(lease, &summary, done_now);
        if self.persist_state_locked(&guard).is_err() {
            self.terminal_write_pending.store(true, Ordering::Release);
            if let Ok(gate) = self.review_authority.stop_gate() {
                gate.stop();
                if let Ok(database) = self.database.lock() {
                    let _ = agent_bridge_missions::automation::write_emergency_stop(database.connection(), true, done_now);
                    let _ = guard.set_emergency_stop(database.connection(), true, done_now);
                }
            }
            return Err(ScheduleRefusal::StateUnavailable);
        }
        Ok(summary)
    }

    fn execute_lease(
        &self,
        lease: &ScheduleRunLease,
        profile_generation: u64,
        review_stamp: ReviewStamp,
        loop_cancel: &Arc<AtomicBool>,
        admitted_at: Instant,
        admitted_unix: u64,
    ) -> (LoopRunSummary, bool) {
        let startup_ceiling = to_automation_profile(self.profile.startup_profile());
        let handoff = MinimalRedactedHandoff;
        let notifier = NoopNotifier;

        let stopped = || {
            self.review_authority.stop_changed(review_stamp)
                || self.shutdown_flag.load(Ordering::Acquire)
                || loop_cancel.load(Ordering::Acquire)
        };
        let check_profile = || -> Result<AutomationProfile, AutomationError> {
            if self.profile_generation.load(Ordering::Acquire) != profile_generation
                || (self.bind_review && self.review_authority.profile_changed(review_stamp)) {
                return Err(AutomationError::new("PROFILE_REVOKED", "Profile downgraded."));
            }
            let cur = self
                .profile
                .read()
                .map_err(|_| AutomationError::new("PROFILE_UNAVAILABLE", "Profile lock unavailable."))?;
            Ok(to_automation_profile(*cur))
        };

        let target = if let Some(template) = &lease.schedule.mission_template {
            GoalLoopTarget::Template(template.clone())
        } else if let Some(existing) = &lease.schedule.existing_mission {
            GoalLoopTarget::QualifiedExistingSubtask {
                mission_id: existing.mission_id.clone(),
                subtask_id: existing.subtask_id.clone(),
            }
        } else {
            unreachable!("validated schedule always has one target");
        };

        let bound = lease.schedule.existing_mission.as_ref().filter(|_| self.bind_review).map(|existing| {
            let minimum = match lease.schedule.profile {
                AutomationProfile::ReadOnly => DesktopProfile::ReadOnly,
                AutomationProfile::WorkspaceWrite => DesktopProfile::WorkspaceWrite,
                AutomationProfile::FullControl => DesktopProfile::FullControl,
                AutomationProfile::FullyUnlocked => DesktopProfile::FullyUnlocked,
            };
            let seconds = lease.schedule.loop_limits.max_duration_secs;
            let deadline = admitted_at.checked_add(Duration::from_secs(seconds)).unwrap_or(admitted_at);
            MaintenanceReviewExecutor::bound(self.profile.clone(), self.settings_dir.clone(), ReviewAdmission::new(
                self.review_authority.clone(), review_stamp, minimum, deadline,
                Some(ReviewScheduleGuard { definition: lease.schedule.definition.clone(),
                    mission_id: existing.mission_id.clone(), subtask_id: existing.subtask_id.clone(),
                    clock: Arc::clone(&self.clock),
                    deadline_unix: admitted_unix.saturating_add(seconds), shutdown: Arc::clone(&self.shutdown_flag),
                    cancelled: Arc::clone(loop_cancel) }),
            ))
        });
        let executor: &dyn LoopExecutor = bound.as_ref().map(|e| e as &dyn LoopExecutor)
            .unwrap_or(self.executor.as_ref());
        match run_goal_loop(
            &self.database,
            GoalLoopConfig {
                schedule_id: Some(lease.schedule.id.clone()),
                definition_name: lease.schedule.definition.clone(),
                target,
                locked_profile: lease.schedule.profile,
                startup_ceiling,
                limits: lease.schedule.loop_limits.clone(),
                clock: self.clock.as_ref(),
                executor,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &stopped,
                active_profile: &check_profile,
            },
        ) {
            Ok(summary) => {
                let uncreated = lease.schedule.mission_template.is_some()
                    && summary.mission_id.is_empty()
                    && summary.iterations == 0;
                (summary, uncreated)
            }
            Err(err) => {
                let ts = agent_bridge_missions::automation::format_utc_rfc3339(
                    self.clock.now_unix_secs(),
                );
                (
                    LoopRunSummary {
                        mission_id: String::new(),
                        schedule_id: Some(lease.schedule.id.clone()),
                        definition_name: lease.schedule.definition.clone(),
                        locked_profile: lease.schedule.profile,
                        started_at_utc: ts.clone(),
                        finished_at_utc: ts,
                        iterations: 0,
                        stop_reason: LoopStopReason::ExecutorUnavailable,
                        detail_code: Some(err.code.to_owned()),
                        events: Vec::new(),
                        events_truncated: false,
                    },
                    false,
                )
            }
        }
    }

    fn persist_state_locked(&self, scheduler: &AutomationScheduler) -> Result<(), RuntimeError> {
        // An absent catalogue is not permission to leave a legacy stop bit
        // behind. Keep its existing history, but do not create a state file
        // for a workstation that has never configured schedules.
        if self.configured || storage::persisted_state_exists(&self.settings_dir)? {
            storage::save_persisted_state(&self.settings_dir, scheduler.persistable_state())?;
        }
        Ok(())
    }
}

fn state_unavailable() -> (u16, Value) {
    (503, json!({"error": "SCHEDULE_STATE_UNAVAILABLE"}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridge_core::CoreDatabase;
    use agent_bridge_missions::automation::ManualClock;
    use std::sync::atomic::AtomicU64;

    struct Fixture {
        root: PathBuf,
        settings: PathBuf,
        db: SharedCoreDatabase,
    }

    impl Fixture {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let root = crate::test_state_base().join(format!(
                "ab-cli-auto-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            let settings = root.join("settings");
            agent_bridge_lifecycle::initialize_operator_settings(&settings).unwrap();
            let core = CoreDatabase::initialize_new(&root.join("core.db")).unwrap();
            Self {
                root,
                settings,
                db: Arc::new(Mutex::new(core)),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    struct Scripted(Arc<dyn Fn(&IterationRequest) -> IterationOutcome + Send + Sync>);
    impl LoopExecutor for Scripted {
        fn admit_template(&self, _: &str) -> Result<(), &'static str> {
            Ok(())
        }
        fn run_iteration(&self, request: &IterationRequest) -> IterationOutcome {
            (self.0)(request)
        }
    }

    fn write_valid_configs(settings: &Path) {
        crate::write_private(
            settings.join("agents.json"),
            serde_json::json!({
                "version": 1,
                "max_concurrent": 2,
                "definitions": [{
                    "name": "maint",
                    "approved": true,
                    "executable": "C:\\Program Files\\Agent\\worker.exe",
                    "sha256": "b".repeat(64),
                    "arguments": ["--check"],
                    "model": "gpt-5",
                    "effort": "low",
                    "max_concurrent": 1
                }]
            })
            .to_string(),
        );
        crate::write_private(
            settings.join("schedules.json"),
            serde_json::json!({
                "version": 1,
                "max_concurrent": 2,
                "schedules": [{
                    "id": "repo-hygiene",
                    "label": "Repository Hygiene",
                    "enabled": true,
                    "definition": "maint",
                    "profile": "workspace-write",
                    "rule": { "kind": "every_minutes", "minutes": 30 },
                    "missed_policy": "skip",
                    "mission_template": {
                        "goal": "Check local workspace hygiene",
                        "subtasks": ["Run check"]
                    },
                    "loop_limits": {
                        "max_iterations": 4,
                        "max_duration_secs": 300,
                        "no_progress_limit": 2,
                        "repeated_error_limit": 2
                    }
                }]
            })
            .to_string(),
        );
    }

    fn core_counts(db: &SharedCoreDatabase) -> Vec<i64> {
        let db = db.lock().unwrap();
        [
            "agent_contexts",
            "missions",
            "operations",
            "executions",
            "events",
            "mission_checkpoints",
            "mission_memberships",
            "mission_steps",
        ]
        .iter()
        .map(|table| {
            db.connection()
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
                .unwrap()
        })
        .collect()
    }

    #[test]
    fn runtime_automation_fails_closed_with_unqualified_production_executor() {
        let env = Fixture::new("prod-fail-closed");
        write_valid_configs(&env.settings);
        let profile = ProfileControl::new(DesktopProfile::FullControl);
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let (runtime, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings,
            Arc::clone(&env.db),
            profile.clone(),
            clock.clone(),
            Arc::new(MaintenanceReviewExecutor::new(profile.clone())),
            false,
        )
        .unwrap();
        let before = core_counts(&env.db);
        let path = env.settings.join("schedules.state.json");
        let state = fs::read(&path).unwrap();
        let refusal = runtime
            .handle_action(AutomationActionRequest {
                action: "run_now".into(),
                schedule_id: Some("repo-hygiene".into()),
            })
            .unwrap_err();
        assert_eq!(refusal.0, 409);
        assert_eq!(refusal.1["error"], "AGENT_MISSION_STDIO_ADAPTER_UNQUALIFIED");
        assert_eq!(refusal.1["snapshot"]["configured"], true);
        assert_eq!(refusal.1["snapshot"]["active_count"], 0);
        assert_eq!(refusal.1["snapshot"]["recent_loops"], json!([]));
        assert_eq!(fs::read(&path).unwrap(), state);
        assert_eq!(core_counts(&env.db), before);

        // Periodic admission and stop/resume use the same refusal boundary.
        clock.advance(1800);
        assert_eq!(runtime.tick_due(), 0);
        assert_eq!(fs::read(&path).unwrap(), state);
        for action in ["emergency_stop", "resume_schedules"] {
            runtime
                .handle_action(AutomationActionRequest {
                    action: action.into(),
                    schedule_id: None,
                })
                .unwrap();
        }
        let resumed_state = fs::read(&path).unwrap();
        assert_eq!(runtime.tick_due(), 0);
        assert_eq!(fs::read(&path).unwrap(), resumed_state);
        assert_eq!(core_counts(&env.db), before);
        owner.shutdown().unwrap();
        drop(runtime);

        // A recovered missed slot cannot manufacture a new template grant.
        let config_path = env.settings.join("schedules.json");
        let mut config: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
        config["schedules"][0]["missed_policy"] = json!("run_once_on_start");
        crate::write_private(&config_path, serde_json::to_vec(&config).unwrap());
        clock.advance(1800);
        let (recovered, mut recovered_owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings,
            Arc::clone(&env.db),
            profile.clone(),
            clock,
            Arc::new(MaintenanceReviewExecutor::new(profile)),
            false,
        )
        .unwrap();
        let recovered_state = fs::read(&path).unwrap();
        assert_eq!(
            recovered.snapshot_json()["schedules"][0]["pending_catchup"],
            true
        );
        assert_eq!(recovered.tick_due(), 0);
        assert_eq!(fs::read(&path).unwrap(), recovered_state);
        assert_eq!(core_counts(&env.db), before);
        recovered_owner.shutdown().unwrap();
    }

    #[test]
    fn runtime_automation_stops_loop_on_profile_downgrade_and_persists_actions() {
        let env = Fixture::new("downgrade");
        write_valid_configs(&env.settings);
        let profile = ProfileControl::new(DesktopProfile::FullControl);
        let downgrade_target = profile.clone();
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let exec = Arc::new(Scripted(Arc::new(move |_req: &IterationRequest| {
            downgrade_target.set(DesktopProfile::ReadOnly).unwrap();
            IterationOutcome::NoChange {
                note_code: "after_downgrade",
            }
        })));

        let (runtime, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings,
            Arc::clone(&env.db),
            profile,
            clock,
            exec,
            false,
        )
        .unwrap();

        let summary = runtime
            .try_execute_schedule("repo-hygiene", None, true)
            .unwrap();
        assert_eq!(summary.stop_reason, LoopStopReason::ProfileDowngraded);

        // Disable & emergency stop state persists cleanly to schedules.state.json
        let snap = runtime
            .handle_action(AutomationActionRequest {
                action: "emergency_stop".into(),
                schedule_id: None,
            })
            .unwrap();
        assert_eq!(snap["emergency_stop"], true);
        assert!(env.settings.join("schedules.state.json").exists());
        owner.shutdown().unwrap();
    }

    #[tokio::test]
    async fn unconfigured_start_preserves_private_settings_and_has_no_periodic_task() {
        let env = Fixture::new("absent");
        let (runtime, mut owner, ticker) = RuntimeAutomation::start(
            &env.settings,
            Arc::clone(&env.db),
            ProfileControl::new(DesktopProfile::ReadOnly),
        )
        .unwrap();
        assert_eq!(runtime.snapshot_json()["configured"], false);
        assert!(ticker.is_none());
        assert!(!env.settings.join("schedules.state.json").exists());
        owner.shutdown().unwrap();
    }

    #[test]
    fn emergency_stop_is_durable_without_a_schedule_catalogue_and_resume_is_explicit() {
        let env = Fixture::new("unconfigured-durable-stop");
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let (first, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings, Arc::clone(&env.db), ProfileControl::new(DesktopProfile::ReadOnly),
            clock.clone(), Arc::new(Scripted(Arc::new(|_| panic!("no launch")))), false,
        ).unwrap();
        first.handle_action(AutomationActionRequest { action: "emergency_stop".into(), schedule_id: None }).unwrap();
        assert!(agent_bridge_missions::automation::read_emergency_stop(env.db.lock().unwrap().connection()).unwrap());
        assert_eq!(first.snapshot_json()["emergency_stop"], true);
        owner.shutdown().unwrap();
        drop(first);
        let (second, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings, Arc::clone(&env.db), ProfileControl::new(DesktopProfile::ReadOnly),
            clock, Arc::new(Scripted(Arc::new(|_| panic!("no launch")))), false,
        ).unwrap();
        assert_eq!(second.snapshot_json()["emergency_stop"], true);
        second.handle_action(AutomationActionRequest { action: "resume_schedules".into(), schedule_id: None }).unwrap();
        assert!(!agent_bridge_missions::automation::read_emergency_stop(env.db.lock().unwrap().connection()).unwrap());
        assert_eq!(second.snapshot_json()["emergency_stop"], false);
        assert!(!env.settings.join("schedules.state.json").exists());
        owner.shutdown().unwrap();
    }

    #[test]
    fn resume_without_catalogue_clears_existing_state_and_survives_restart() {
        let env = Fixture::new("legacy-stop-resume");
        let mut state = agent_bridge_missions::automation::PersistedSchedulerState::default();
        state.emergency_stop = true;
        state.last_seen_unix = Some(1_699_999_999);
        state.schedules.entry("old-schedule".into()).or_default().enabled_override = Some(false);
        storage::save_persisted_state(&env.settings, &state).unwrap();
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let open = || RuntimeAutomation::with_clock_and_executor(
            &env.settings, env.db.clone(), ProfileControl::new(DesktopProfile::ReadOnly),
            clock.clone(), Arc::new(Scripted(Arc::new(|_| panic!("no launch")))), false,
        ).unwrap();
        let (runtime, mut owner, _) = open();
        assert_eq!(runtime.snapshot_json()["emergency_stop"], true);
        assert!(agent_bridge_missions::automation::read_emergency_stop(env.db.lock().unwrap().connection()).unwrap());

        let path = env.settings.join("schedules.state.json");
        let old_bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let resume = || AutomationActionRequest { action: "resume_schedules".into(), schedule_id: None };
        assert!(runtime.handle_action(resume()).is_err());
        assert!(agent_bridge_missions::automation::read_emergency_stop(env.db.lock().unwrap().connection()).unwrap());
        fs::remove_dir(&path).unwrap();
        crate::write_private(&path, old_bytes);

        assert_eq!(runtime.handle_action(resume()).unwrap()["emergency_stop"], false);
        state.emergency_stop = false;
        assert_eq!(storage::load_persisted_state(&env.settings).unwrap().encode().unwrap(),
            state.encode().unwrap());
        assert!(!agent_bridge_missions::automation::read_emergency_stop(env.db.lock().unwrap().connection()).unwrap());
        owner.shutdown().unwrap();
        drop(runtime);
        let (reopened, mut reopened_owner, _) = open();
        assert_eq!(reopened.snapshot_json()["emergency_stop"], false);
        reopened_owner.shutdown().unwrap();
    }

    #[test]
    fn generation_emergency_defers_contended_core_stop_until_owned_cleanup() {
        let env = Fixture::new("generation-emergency");
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let (runtime, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings, Arc::clone(&env.db), ProfileControl::new(DesktopProfile::FullControl),
            clock.clone(), Arc::new(Scripted(Arc::new(|_| panic!("no launch")))), false,
        ).unwrap();
        {
            let db = env.db.lock().unwrap();
            let gate = runtime.review_authority.try_stop_gate().unwrap().unwrap();
            // Both real locks remain held until the signalling path returns.
            // Use a channel rather than a sleep to expose a blocking regression.
            let signalled = std::thread::scope(|scope| {
                let (tx, rx) = mpsc::channel();
                let worker = runtime.clone();
                scope.spawn(move || {
                    worker.request_emergency_shutdown();
                    worker.begin_shutdown();
                    worker.try_persist_emergency_shutdown();
                    let _ = tx.send(());
                });
                let signalled = rx.recv_timeout(Duration::from_secs(5));
                drop(gate);
                drop(db);
                signalled
            });
            assert_eq!(signalled, Ok(()));
            assert!(runtime.shutdown_flag.load(Ordering::Acquire));
            assert!(runtime.review_authority.stopped());
            assert!(!agent_bridge_missions::automation::read_emergency_stop(env.db.lock().unwrap().connection()).unwrap());
        }
        assert!(runtime.handle_action(AutomationActionRequest {
            action: "resume_schedules".into(), schedule_id: None,
        }).is_err());
        owner.shutdown().unwrap();
        assert!(agent_bridge_missions::automation::read_emergency_stop(env.db.lock().unwrap().connection()).unwrap());
        drop(runtime);
        let (reopened, mut reopened_owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings, Arc::clone(&env.db), ProfileControl::new(DesktopProfile::FullControl),
            clock, Arc::new(Scripted(Arc::new(|_| panic!("no launch")))), false,
        ).unwrap();
        assert_eq!(reopened.snapshot_json()["emergency_stop"], true);
        reopened_owner.shutdown().unwrap();
    }

    #[test]
    fn failed_private_state_write_never_starts_a_schedule_or_changes_its_enablement() {
        use std::sync::atomic::AtomicUsize;
        let env = Fixture::new("state-failure");
        write_valid_configs(&env.settings);
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let executor = Arc::new(Scripted(Arc::new(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
            IterationOutcome::NoChange {
                note_code: "unexpected",
            }
        })));
        let (runtime, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings,
            Arc::clone(&env.db),
            ProfileControl::new(DesktopProfile::FullControl),
            Arc::new(ManualClock::new(1_700_000_000)),
            executor,
            false,
        )
        .unwrap();
        let path = env.settings.join("schedules.state.json");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(
            runtime
                .try_execute_schedule("repo-hygiene", None, true)
                .unwrap_err(),
            ScheduleRefusal::StateUnavailable
        );
        assert_eq!(count.load(Ordering::Acquire), 0);
        assert_eq!(
            runtime
                .handle_action(AutomationActionRequest {
                    action: "disable".into(),
                    schedule_id: Some("repo-hygiene".into()),
                })
                .unwrap_err()
                .0,
            503
        );
        assert_eq!(runtime.pause_selected_schedule("repo-hygiene"), crate::telegram::Reduced::Unconfirmed);
        assert_eq!(runtime.snapshot_json()["schedules"][0]["enabled"], true);
        assert_eq!(runtime.snapshot_json()["active_count"], 0);
        owner.shutdown().unwrap();
    }

    #[test]
    fn a_resumed_emergency_stop_still_cancels_the_preceding_run() {
        use std::sync::mpsc;
        let env = Fixture::new("stop-resume");
        write_valid_configs(&env.settings);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let executor = Arc::new(Scripted(Arc::new(move |_| {
            started_tx.send(()).unwrap();
            release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            IterationOutcome::NoChange {
                note_code: "finished",
            }
        })));
        let (runtime, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings,
            Arc::clone(&env.db),
            ProfileControl::new(DesktopProfile::FullControl),
            Arc::new(ManualClock::new(1_700_000_000)),
            executor,
            false,
        )
        .unwrap();
        let runner = Arc::clone(&runtime);
        let join =
            std::thread::spawn(move || runner.try_execute_schedule("repo-hygiene", None, true));
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        for action in ["emergency_stop", "resume_schedules"] {
            runtime
                .handle_action(AutomationActionRequest {
                    action: action.into(),
                    schedule_id: None,
                })
                .unwrap();
        }
        release_tx.send(()).unwrap();
        assert_eq!(
            join.join().unwrap().unwrap().stop_reason,
            LoopStopReason::EmergencyStop
        );
        assert_eq!(runtime.snapshot_json()["emergency_stop"], false);
        owner.shutdown().unwrap();
    }

    #[tokio::test]
    async fn runtime_automation_ticker_shuts_down_on_provider_owner_cleanup() {
        let env = Fixture::new("ticker-stop");
        write_valid_configs(&env.settings);
        let profile = ProfileControl::new(DesktopProfile::WorkspaceWrite);
        let (runtime, mut owner, tx) =
            RuntimeAutomation::start(&env.settings, Arc::clone(&env.db), profile).unwrap();
        assert!(tx.is_some());
        assert_eq!(runtime.snapshot_json()["configured"], true);
        owner.shutdown().unwrap();
        assert!(runtime.shutdown_flag.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn scheduler_shutdown_joins_blocked_periodic_work_and_persists_before_releasing_owner() {
        use std::sync::atomic::AtomicUsize;

        struct Blocking {
            entered: mpsc::Sender<()>,
            cancelled: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
            calls: Arc<AtomicUsize>,
        }
        impl LoopExecutor for Blocking {
            fn admit_template(&self, _: &str) -> Result<(), &'static str> {
                Ok(())
            }
            fn run_iteration(&self, _: &IterationRequest) -> IterationOutcome {
                panic!("supervised path required")
            }
            fn run_iteration_supervised(
                &self,
                _: &IterationRequest,
                control: &IterationControl<'_>,
            ) -> IterationOutcome {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.entered.send(()).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while !control.is_emergency_stopped() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "shutdown cancellation not delivered"
                    );
                    std::thread::yield_now();
                }
                self.cancelled.send(()).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
                IterationOutcome::NoChange {
                    note_code: "interrupted_stop_confirmed",
                }
            }
        }

        let env = Fixture::new("ticker-drain");
        write_valid_configs(&env.settings);
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (cancel_tx, cancel_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let calls = Arc::new(AtomicUsize::new(0));
        let executor = Arc::new(Blocking {
            entered: entered_tx,
            cancelled: cancel_tx,
            release: Mutex::new(release_rx),
            calls: calls.clone(),
        });
        let (runtime, mut owner, ticker) = RuntimeAutomation::with_clock_and_executor_at(
            &env.settings,
            Arc::clone(&env.db),
            ProfileControl::new(DesktopProfile::FullControl),
            clock.clone(),
            executor,
            true,
            Duration::from_millis(5),
            false,
        )
        .unwrap();
        assert!(ticker.is_some());
        clock.advance(1800);
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let stopping = std::thread::spawn(move || {
            let result = owner.shutdown();
            done_tx.send(result).unwrap();
        });
        cancel_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(runtime.shutdown_flag.load(Ordering::Acquire));
        assert_eq!(runtime.snapshot_json()["active_count"], 1);
        assert_eq!(runtime.snapshot_json()["recent_loops"], json!([]));
        assert!(
            matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
            "cleanup acknowledged while the admitted iteration was blocked"
        );
        assert_eq!(
            runtime
                .try_execute_schedule("repo-hygiene", None, true)
                .unwrap_err(),
            ScheduleRefusal::EmergencyStopped
        );
        assert_eq!(
            runtime
                .handle_action(AutomationActionRequest {
                    action: "resume_schedules".into(),
                    schedule_id: None,
                })
                .unwrap_err()
                .0,
            409
        );
        release_tx.send(()).unwrap();
        done_rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        stopping.join().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.snapshot_json()["active_count"], 0);
        let persisted = storage::load_persisted_state(&env.settings).unwrap();
        assert_eq!(persisted.recent_loops.len(), 1);
        assert_eq!(
            persisted.recent_loops[0].stop_reason,
            LoopStopReason::EmergencyStop
        );
        assert_eq!(persisted.recent_loops[0].iterations, 1);
        assert_eq!(runtime.tick_due(), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn telegram_reduction_pauses_only_selected_schedule_and_stops_exact_loop() {
        use agent_bridge_extensions::telegram::Target;
        use crate::telegram::Reduced;
        let env = Fixture::new("telegram-exact-loops");
        write_valid_configs(&env.settings);
        let mut agents: Value =
            serde_json::from_slice(&fs::read(env.settings.join("agents.json")).unwrap()).unwrap();
        let mut other = agents["definitions"][0].clone();
        other["name"] = json!("other");
        agents["definitions"].as_array_mut().unwrap().push(other);
        crate::write_private(env.settings.join("agents.json"), agents.to_string());
        let mut config: Value =
            serde_json::from_slice(&fs::read(env.settings.join("schedules.json")).unwrap())
                .unwrap();
        config["schedules"][0]["loop_limits"]["max_iterations"] = json!(1);
        let mut second = config["schedules"][0].clone();
        second["id"] = json!("neighbor");
        second["definition"] = json!("other");
        config["schedules"].as_array_mut().unwrap().push(second);
        crate::write_private(env.settings.join("schedules.json"), config.to_string());

        let (entered_tx, entered_rx) = mpsc::channel();
        let (a_tx, a_rx) = mpsc::channel();
        let (b_tx, b_rx) = mpsc::channel();
        let a_rx = Mutex::new(a_rx);
        let b_rx = Mutex::new(b_rx);
        let executor = Arc::new(Scripted(Arc::new(move |request| {
            entered_tx.send(request.definition_name.clone()).unwrap();
            let receiver = if request.definition_name == "maint" {
                &a_rx
            } else {
                &b_rx
            };
            receiver
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            IterationOutcome::NoChange {
                note_code: "fixture_documentary_iteration",
            }
        })));
        let (runtime, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings,
            env.db.clone(),
            ProfileControl::new(DesktopProfile::FullControl),
            Arc::new(ManualClock::new(1_700_000_000)),
            executor,
            false,
        )
        .unwrap();
        let first = runtime.clone();
        let second = runtime.clone();
        let a = std::thread::spawn(move || first.try_execute_schedule("repo-hygiene", None, true));
        let b = std::thread::spawn(move || second.try_execute_schedule("neighbor", None, true));
        let entered = [
            entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            entered_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        ];
        assert!(entered.contains(&"maint".into()) && entered.contains(&"other".into()));
        let targets = runtime.reduction_targets();
        let id_for = |label: &str| {
            targets
                .iter()
                .find_map(|(target, name)| match target {
                    Target::Loop(id) if name == label => Some(id.clone()),
                    _ => None,
                })
                .unwrap()
        };
        let a_id = id_for("Schedule repo-hygiene: active loop");
        let b_id = id_for("Schedule neighbor: active loop");
        assert_ne!(a_id, b_id);
        let state_path = env.settings.join("schedules.state.json");
        let before = fs::read(&state_path).unwrap();

        // Keep each real mutex held until the result arrives. Release it on
        // timeout too, so a blocking regression fails without deadlocking the test.
        fn while_held<T, R: Send>(
            guard: std::sync::MutexGuard<'_, T>, action: impl FnOnce() -> R + Send,
        ) -> R {
            std::thread::scope(|scope| {
                let (tx, rx) = mpsc::channel();
                scope.spawn(move || { let _ = tx.send(action()); });
                let result = rx.recv_timeout(Duration::from_secs(5));
                drop(guard);
                result
            }).expect("reduction waited for a held mutex")
        }

        assert_eq!(while_held(runtime.scheduler.lock().unwrap(), ||
            runtime.pause_selected_schedule("repo-hygiene")), Reduced::Unconfirmed);
        assert_eq!(while_held(runtime.active_loops.lock().unwrap(), ||
            runtime.stop_selected_loop(&a_id)), Reduced::Unconfirmed);
        assert_eq!(while_held(runtime.activities.lock().unwrap(), || (
            runtime.pause_selected_schedule("repo-hygiene"),
            runtime.stop_selected_loop(&a_id),
        )), (Reduced::Unconfirmed, Reduced::Unconfirmed));
        // Even a permit admitted earlier can finish while the activity gate
        // is now contended; no delayed acknowledgement or leaked activity.
        let permit = runtime.try_admit_reduction().unwrap();
        while_held(runtime.activities.lock().unwrap(), move || drop(permit));
        assert_eq!(runtime.reductions.load(Ordering::Acquire), 0);
        assert_eq!(fs::read(&state_path).unwrap(), before);
        assert_eq!(runtime.snapshot_json()["schedules"].as_array().unwrap().iter()
            .find(|schedule| schedule["id"] == "repo-hygiene").unwrap()["enabled"], true);
        {
            let loops = runtime.active_loops.lock().unwrap();
            assert!(!loops[&a_id].1.load(Ordering::Acquire));
            assert!(!loops[&b_id].1.load(Ordering::Acquire));
        }

        assert_eq!(runtime.pause_selected_schedule("absent"), Reduced::Refused);
        assert_eq!(
            runtime.stop_selected_loop(&"0".repeat(32)),
            Reduced::Refused
        );
        assert_eq!(fs::read(&state_path).unwrap(), before);
        assert_eq!(
            runtime.pause_selected_schedule("repo-hygiene"),
            Reduced::Paused
        );
        let persisted = storage::load_persisted_state(&env.settings).unwrap();
        assert_eq!(
            persisted.schedules["repo-hygiene"].enabled_override,
            Some(false)
        );
        assert_ne!(
            persisted
                .schedules
                .get("neighbor")
                .and_then(|s| s.enabled_override),
            Some(false)
        );
        assert_eq!(runtime.stop_selected_loop(&a_id), Reduced::StopRequested);
        {
            let loops = runtime.active_loops.lock().unwrap();
            assert!(loops[&a_id].1.load(Ordering::Acquire));
            assert!(!loops[&b_id].1.load(Ordering::Acquire));
        }
        assert!(!runtime.review_authority.stopped());
        a_tx.send(()).unwrap();
        b_tx.send(()).unwrap();
        assert_eq!(
            a.join().unwrap().unwrap().stop_reason,
            LoopStopReason::EmergencyStop
        );
        assert_eq!(
            b.join().unwrap().unwrap().stop_reason,
            LoopStopReason::MaxIterations
        );
        assert_eq!(runtime.stop_selected_loop(&a_id), Reduced::Refused);
        assert_eq!(runtime.stop_selected_loop(&b_id), Reduced::Refused);
        assert!(runtime.active_loops.lock().unwrap().is_empty());
        assert!(!runtime.shutdown_flag.load(Ordering::Acquire));
        owner.shutdown().unwrap();
        assert_eq!(
            runtime.pause_selected_schedule("neighbor"),
            Reduced::Refused
        );
        assert_eq!(runtime.stop_selected_loop(&b_id), Reduced::Refused);
    }

    #[test]
    fn scheduler_shutdown_retries_failed_terminal_write_without_replaying_work() {
        use std::sync::atomic::AtomicUsize;
        let env = Fixture::new("terminal-write-retry");
        write_valid_configs(&env.settings);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release = Mutex::new(release_rx);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let executor = Arc::new(Scripted(Arc::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            entered_tx.send(()).unwrap();
            release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            IterationOutcome::NoChange {
                note_code: "interrupted_stop_confirmed",
            }
        })));
        let (runtime, mut owner, _) = RuntimeAutomation::with_clock_and_executor(
            &env.settings,
            Arc::clone(&env.db),
            ProfileControl::new(DesktopProfile::FullControl),
            Arc::new(ManualClock::new(1_700_000_000)),
            executor,
            false,
        )
        .unwrap();
        let runner = runtime.clone();
        let work =
            std::thread::spawn(move || runner.try_execute_schedule("repo-hygiene", None, true));
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let path = env.settings.join("schedules.state.json");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        runtime.begin_shutdown();
        release_tx.send(()).unwrap();
        assert_eq!(
            work.join().unwrap().unwrap_err(),
            ScheduleRefusal::StateUnavailable
        );
        assert!(runtime.terminal_write_pending.load(Ordering::Acquire));
        assert!(
            owner.shutdown().is_err(),
            "missing terminal persistence cannot confirm cleanup"
        );
        fs::remove_dir(&path).unwrap();
        owner.shutdown().unwrap();
        assert!(!runtime.terminal_write_pending.load(Ordering::Acquire));
        let persisted = storage::load_persisted_state(&env.settings).unwrap();
        assert_eq!(persisted.recent_loops.len(), 1);
        assert_eq!(persisted.recent_loops[0].stop_reason, LoopStopReason::EmergencyStop);
        assert_eq!(runtime.snapshot_json()["active_count"], 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.tick_due(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn completed_qualified_target_requires_no_unresolved_durable_review_receipt() {
        use agent_bridge_missions::{dispatch_tool, subtask};
        let env = Fixture::new("completed-review-receipt");
        write_valid_configs(&env.settings);
        let (mission_id, subtask_id, revision) = {
            let mut db = env.db.lock().unwrap();
            let conn = db.connection_mut();
            let owner = agent_bridge_missions::create_context(conn).unwrap();
            let created = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
                "actor_context_handle": owner.context_handle,
                "goal": "Synthetic manual completion",
                "idempotency_key": "receipt-fixture-mission",
            })).unwrap();
            let mission_id = created["mission_id"].as_str().unwrap().to_owned();
            let task = subtask::create_subtask(conn, &owner.context_handle, subtask::CreateSubtaskRequest {
                mission_id: mission_id.clone(), goal: "Synthetic task".into(),
                idempotency_key: "receipt-fixture-task".into(),
                assignee_context_id: Some(owner.context_id.clone()),
            }).unwrap().subtask;
            let task = subtask::update_subtask(conn, &owner.context_handle, subtask::UpdateSubtaskRequest {
                mission_id: mission_id.clone(), subtask_id: task.subtask_id.clone(), if_revision: task.revision,
                status: "in_progress".into(), summary: None, idempotency_key: "receipt-fixture-start".into(),
            }).unwrap().subtask;
            let task = subtask::update_subtask(conn, &owner.context_handle, subtask::UpdateSubtaskRequest {
                mission_id: mission_id.clone(), subtask_id: task.subtask_id.clone(), if_revision: task.revision,
                status: "completed".into(), summary: Some("Manual completion".into()),
                idempotency_key: "receipt-fixture-done".into(),
            }).unwrap().subtask;
            (mission_id, task.subtask_id, task.revision)
        };
        let path = env.settings.join("schedules.json");
        let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let entry = config["schedules"][0].as_object_mut().unwrap();
        entry.remove("mission_template");
        entry.insert("existing_mission".into(), json!({"mission_id": mission_id, "subtask_id": subtask_id}));
        entry.insert("profile".into(), json!("full-control"));
        crate::write_private(&path, serde_json::to_vec(&config).unwrap());

        // Reopen the runtime with a fresh profile each time, without starting
        // an optional process adapter. The private receipt must still apply.
        let observe = || {
            let (runtime, mut owner, _) = RuntimeAutomation::start(
                &env.settings, env.db.clone(), ProfileControl::new(DesktopProfile::FullControl),
            ).unwrap();
            let result = runtime.try_execute_schedule("repo-hygiene", None, true).unwrap();
            assert_eq!(result.iterations, 0);
            owner.shutdown().unwrap();
            result
        };
        assert_eq!(observe().stop_reason, LoopStopReason::Completed);
        let ledger_path = env.settings.join("agent-reviews.state.json");
        crate::write_private(&ledger_path, b"{invalid");
        let unavailable = observe();
        assert_eq!(unavailable.stop_reason, LoopStopReason::AmbiguousEffect);
        assert_eq!(unavailable.detail_code.as_deref(), Some("AGENT_RECEIPTS_UNAVAILABLE"));
        fs::remove_file(&ledger_path).unwrap();

        let mut ledger = storage::ReviewReceipts::default();
        let other_subtask = format!("sub_{}", "a".repeat(32));
        let mut receipt = storage::ReviewReceipt {
            mission_id: mission_id.clone(), run_id: "b".repeat(32), task_revision: revision,
            status: storage::ReceiptStatus::ReconciliationRequired,
            cleanup_confirmed: false, exit_code: None,
        };
        ledger.reserve(&other_subtask, receipt.clone()).unwrap();
        ledger.save(&env.settings).unwrap();
        assert_eq!(observe().stop_reason, LoopStopReason::Completed);

        ledger.reserve(&subtask_id, receipt.clone()).unwrap();
        ledger.save(&env.settings).unwrap();
        let unresolved = observe();
        assert_eq!(unresolved.stop_reason, LoopStopReason::AmbiguousEffect);
        assert_eq!(unresolved.detail_code.as_deref(), Some("AGENT_MISSION_RECONCILIATION_REQUIRED"));

        receipt.cleanup_confirmed = true;
        ledger.records.insert(subtask_id.clone(), receipt.clone());
        ledger.save(&env.settings).unwrap();
        assert_eq!(observe().stop_reason, LoopStopReason::AmbiguousEffect,
            "confirmed process exit alone does not reconcile the effect");
        receipt.status = storage::ReceiptStatus::Stopped;
        ledger.records.insert(subtask_id.clone(), receipt.clone());
        ledger.save(&env.settings).unwrap();
        assert_eq!(observe().stop_reason, LoopStopReason::Completed,
            "a resolved stop does not erase legitimate manual completion");
        receipt.status = storage::ReceiptStatus::Completed;
        ledger.records.insert(subtask_id, receipt);
        ledger.save(&env.settings).unwrap();
        assert_eq!(observe().stop_reason, LoopStopReason::Completed);
    }

    #[cfg(windows)]
    mod maintenance_subprocess_tests {
        use super::*;
        use crate::local_agents::{LocalAgentManager, RunReduction};
        use crate::operation_admission::OperationAdmission;
        use crate::request_audit::RequestAudit;
        use crate::windows_tools::bundle;
        use agent_bridge_missions::{dispatch_tool, mission, subtask};
        use sha2::{Digest, Sha256};

        struct MaintHarness {
            _fixture: Fixture,
            settings: PathBuf,
            db: SharedCoreDatabase,
            profile: ProfileControl,
            manager: Arc<LocalAgentManager>,
            manager_owner: ProviderOwner,
            owner_handle: String,
            mission_id: String,
            tasks: Vec<subtask::MissionSubtask>,
            approve_revision: i64,
        }

        impl MaintHarness {
            fn new(label: &str) -> Self {
                let fixture = Fixture::new(label);
                let workspace = fixture.root.join("project");
                fs::create_dir(&workspace).unwrap();
                fs::create_dir(workspace.join("src")).unwrap();
                fs::create_dir(workspace.join(".git")).unwrap();
                let source_bytes = b"fn demo() {\n    // fixture-source-secret\n}\n";
                fs::write(workspace.join("src/lib.rs"), source_bytes).unwrap();

                let db = Arc::clone(&fixture.db);
                let (owner, mission_id, tasks, approve_revision) = {
                    let mut guard = db.lock().unwrap();
                    let conn = guard.connection_mut();
                    let owner = agent_bridge_missions::create_context(conn).unwrap();
                    let created = dispatch_tool(
                        conn,
                        "agent_bridge_mission_create",
                        &json!({
                            "actor_context_handle": owner.context_handle,
                            "goal": "Review approved synthetic Rust sources",
                            "idempotency_key": format!("maint-mis-{label}"),
                        }),
                    )
                    .unwrap();
                    let mission_id = created["mission_id"].as_str().unwrap().to_owned();
                    let mut tasks = Vec::new();
                    for name in ["review", "second", "third", "missing"] {
                        let sub = subtask::create_subtask(
                            conn,
                            &owner.context_handle,
                            subtask::CreateSubtaskRequest {
                                mission_id: mission_id.clone(),
                                goal: format!("Subtask {name}"),
                                idempotency_key: format!("maint-sub-{label}-{name}"),
                                assignee_context_id: None,
                            },
                        )
                        .unwrap()
                        .subtask;
                        tasks.push(sub);
                    }
                    let current = mission::get_mission(conn, &owner.context_handle, &mission_id).unwrap();
                    let cp = mission::checkpoint_mission(
                        conn,
                        &owner.context_handle,
                        &mission_id,
                        "handoff: desktop-copy",
                        current.revision,
                    )
                    .unwrap();
                    (owner, mission_id, tasks, cp.revision)
                };

                let program = bundle::ordinary(&crate::test_process_fixture::program()).unwrap();
                let missing_program = bundle::ordinary(&fixture.root).unwrap()
                    .join("missing-codex").join("codex.exe");
                assert!(!missing_program.exists());
                let bin_sha = hex::encode(Sha256::digest(fs::read(&program).unwrap()));
                let src_sha = hex::encode(Sha256::digest(source_bytes));

                let defs: Vec<_> = ["review", "second", "third", "missing"]
                    .into_iter()
                    .enumerate()
                    .map(|(idx, name)| {
                        json!({
                            "name": name,
                            "approved": true,
                            "executable": if name == "missing" { &missing_program } else { &program },
                            "sha256": bin_sha,
                            "arguments": ["app-server", "--stdio"],
                            "model": "gpt-fixture",
                            "effort": "high",
                            "max_concurrent": 1,
                            "maintenance": {
                                "mission_id": mission_id,
                                "subtask_id": tasks[idx].subtask_id,
                                "source_review": {
                                    "files": [{ "path": "src/lib.rs", "sha256": src_sha }]
                                }
                            }
                        })
                    })
                    .collect();

                let settings = fixture.settings.clone();
                crate::write_private(
                    settings.join("agents.json"),
                    json!({
                        "version": 1,
                        "max_concurrent": 1,
                        "definitions": defs
                    })
                    .to_string(),
                );
                for name in ["review", "second", "third", "missing"] {
                    crate::local_agents::initialize_review_home(&settings, name).unwrap();
                }

                let manager = LocalAgentManager::load(&settings, &workspace).unwrap().unwrap();
                let profile = ProfileControl::new(DesktopProfile::FullyUnlocked);
                let manager_owner = profile.attach_local_agents(manager.clone()).unwrap();
                let audit = Arc::new(RequestAudit::new().unwrap());
                let effects = OperationAdmission::default();
                let seal = LocalAgentManager::catalogue_seal(&settings).unwrap();
                profile
                    .enable_local_maintenance(&seal, Arc::clone(&db), audit, effects)
                    .unwrap();

                Self {
                    _fixture: fixture,
                    settings,
                    db,
                    profile,
                    manager,
                    manager_owner,
                    owner_handle: owner.context_handle,
                    mission_id,
                    tasks,
                    approve_revision,
                }
            }

            fn write_schedule(
                &self,
                id: &str,
                definition: &str,
                profile: &str,
                existing_mission: Option<(&str, &str)>,
                max_duration_secs: u64,
            ) {
                let mut entry = json!({
                    "id": id,
                    "label": format!("Schedule {id}"),
                    "enabled": true,
                    "definition": definition,
                    "profile": profile,
                    "rule": { "kind": "every_minutes", "minutes": 30 },
                    "missed_policy": "skip",
                    "loop_limits": {
                        "max_iterations": 2,
                        "max_duration_secs": max_duration_secs,
                        "no_progress_limit": 2,
                        "repeated_error_limit": 2
                    }
                });
                if let Some((mis, sub)) = existing_mission {
                    entry["existing_mission"] = json!({
                        "mission_id": mis,
                        "subtask_id": sub,
                    });
                } else {
                    entry["mission_template"] = json!({
                        "goal": "Fresh template should refuse for maintenance",
                        "subtasks": ["Run check"]
                    });
                }
                crate::write_private(
                    self.settings.join("schedules.json"),
                    json!({
                        "version": 1,
                        "max_concurrent": 1,
                        "schedules": [entry]
                    })
                    .to_string(),
                );
            }

            fn prepare_attach_and_assign(&self, definition: &str, task_idx: usize) {
                let prepare_rev = {
                    let mut db = self.db.lock().unwrap();
                    let conn = db.connection_mut();
                    let current =
                        mission::get_mission(conn, &self.owner_handle, &self.mission_id).unwrap();
                    if current.revision == self.approve_revision {
                        self.approve_revision
                    } else {
                        mission::checkpoint_mission(
                            conn,
                            &self.owner_handle,
                            &self.mission_id,
                            "handoff: desktop-copy",
                            current.revision,
                        )
                        .unwrap()
                        .revision
                    }
                };
                let prepared = self
                    .profile
                    .local_agent_command(json!({
                        "action": "prepare",
                        "definition": definition,
                        "if_revision": prepare_rev,
                    }))
                    .unwrap();
                let context_id = prepared["context_id"].as_str().unwrap().to_owned();
                {
                    let mut db = self.db.lock().unwrap();
                    let conn = db.connection_mut();
                    let current =
                        mission::get_mission(conn, &self.owner_handle, &self.mission_id).unwrap();
                    mission::grant_mission(
                        conn,
                        &self.owner_handle,
                        mission::HandoffRequest {
                            mission_id: self.mission_id.clone(),
                            if_revision: current.revision,
                            target_context_id: Some(context_id.clone()),
                            target_context_handle: None,
                        },
                    )
                    .unwrap();
                }
                self.profile
                    .local_agent_command(json!({
                        "action": "attach",
                        "definition": definition,
                    }))
                    .unwrap();
                let mut db = self.db.lock().unwrap();
                subtask::assign_subtask(
                    db.connection_mut(),
                    &self.owner_handle,
                    subtask::AssignSubtaskRequest {
                        mission_id: self.mission_id.clone(),
                        subtask_id: self.tasks[task_idx].subtask_id.clone(),
                        if_revision: self.tasks[task_idx].revision,
                        assignee_context_id: context_id,
                        idempotency_key: format!("assign-{definition}-{task_idx}"),
                    },
                )
                .unwrap();
            }

            fn subtask_status(&self, task_idx: usize) -> subtask::MissionSubtask {
                let guard = self.db.lock().unwrap();
                subtask::list_subtasks(
                    guard.connection(),
                    &self.owner_handle,
                    subtask::ListSubtasksRequest {
                        mission_id: self.mission_id.clone(),
                        limit: 1,
                        after_created_revision: 0,
                        subtask_id: Some(self.tasks[task_idx].subtask_id.clone()),
                    },
                )
                .unwrap()
                .subtasks
                .into_iter()
                .next()
                .unwrap()
            }
        }

        #[test]
        fn selected_run_stop_returns_unconfirmed_under_engine_contention() {
            let h = MaintHarness::new("stop-contention");
            h.prepare_attach_and_assign("review", 0);
            h.manager.set_maintenance_paused(true);
            let started = h
                .profile
                .local_agent_command(json!({"action": "start", "definition": "review"}))
                .unwrap();
            let id = started["run_id"].as_str().unwrap();
            let before = h.subtask_status(0);
            assert_eq!(before.status, "in_progress");
            h.manager.assert_contended_maintenance_stop(id);
            let after = h.subtask_status(0);
            assert_eq!(after.status, before.status);
            assert_eq!(after.revision, before.revision);
            let mut owner = h.manager_owner;
            owner.shutdown().unwrap();
        }

        #[test]
        fn native_stop_and_receipt_survive_manager_replacement() {
            let mut h = MaintHarness::new("native-durable-stop");
            h.prepare_attach_and_assign("review", 0);
            h.manager.set_maintenance_paused(true);
            let started = h.profile.local_agent_command(json!({ "action": "start", "definition": "review" })).unwrap();
            let run_id = started["run_id"].as_str().unwrap();
            let stored = storage::ReviewReceipts::load(&h.settings).unwrap();
            let intent = &stored.records[&h.tasks[0].subtask_id];
            assert_eq!(intent.run_id, run_id);
            assert!(!intent.cleanup_confirmed);
            assert!(intent.status == storage::ReceiptStatus::ReconciliationRequired);
            h.profile.local_agent_command(json!({ "action": "stop_all" })).unwrap();
            assert!(agent_bridge_missions::automation::read_emergency_stop(h.db.lock().unwrap().connection()).unwrap());
            let stopped = storage::ReviewReceipts::load(&h.settings).unwrap();
            let receipt = &stopped.records[&h.tasks[0].subtask_id];
            assert_eq!(receipt.run_id, run_id);
            assert!(receipt.cleanup_confirmed);
            assert!(receipt.status == storage::ReceiptStatus::Stopped);
            assert!(!fs::read_to_string(h.settings.join("agent-reviews.state.json")).unwrap().contains("fixture-source-secret"));
            h.manager_owner.shutdown().unwrap();

            // Fresh manager/profile: do not restore private actor handles or
            // infer cleanup from a missing child. The exact prior receipt and
            // SQLite stop survive independently of the in-memory generation.
            let workspace = h._fixture.root.join("project");
            let manager = LocalAgentManager::load(&h.settings, &workspace).unwrap().unwrap();
            let profile = ProfileControl::new(DesktopProfile::FullyUnlocked);
            let mut manager_owner = profile.attach_local_agents(manager.clone()).unwrap();
            let seal = LocalAgentManager::catalogue_seal(&h.settings).unwrap();
            profile.enable_local_maintenance(&seal, Arc::clone(&h.db),
                Arc::new(RequestAudit::new().unwrap()), OperationAdmission::default()).unwrap();
            let status = profile.local_agent_command(json!({ "action": "status" })).unwrap();
            assert_eq!(status["launch_available"], false);
            assert_eq!(status["maintenance"]["emergency_stop"], true);
            let row = status["maintenance"]["definitions"].as_array().unwrap().iter()
                .find(|row| row["name"] == "review").unwrap();
            assert_eq!(row["receipt"]["run_id"], run_id);
            assert_eq!(row["receipt"]["cleanup_confirmed"], true);
            assert_eq!(row["receipt"]["receipt_persisted"], true);
            assert_eq!(profile.local_agent_command(json!({ "action": "start", "definition": "second" }))
                .unwrap_err().to_string(), "AGENT_EMERGENCY_STOPPED");
            let (runtime, mut owner, _) = RuntimeAutomation::start(&h.settings, Arc::clone(&h.db), profile.clone()).unwrap();
            assert_eq!(runtime.snapshot_json()["emergency_stop"], true);
            runtime.handle_action(AutomationActionRequest { action: "resume_schedules".into(), schedule_id: None }).unwrap();
            assert_eq!(runtime.snapshot_json()["emergency_stop"], false);
            assert_eq!(profile.local_agent_command(json!({ "action": "start", "definition": "review" }))
                .unwrap_err().to_string(), "AGENT_MISSION_RECONCILIATION_REQUIRED");
            owner.shutdown().unwrap();
            manager_owner.shutdown().unwrap();
        }

        #[test]
        fn assignment_release_fences_the_rest_of_a_partial_source_frame() {
            let h = MaintHarness::new("partial-source-release");
            h.prepare_attach_and_assign("review", 0);
            h.manager.pause_after_source_chunk(true);
            let started = h.profile.local_agent_command(json!({ "action": "start", "definition": "review" })).unwrap();
            let id = started["run_id"].as_str().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while h.manager.source_bytes_written() == 0 {
                assert!(Instant::now() < deadline, "first source-frame chunk not observed");
                std::thread::sleep(Duration::from_millis(5));
            }
            let first_chunk = h.manager.source_bytes_written();
            assert!(first_chunk <= 16);
            // This uses the same shared Core mutex as real assignment callers.
            // No further byte may be submitted once the assignment is released.
            {
                let task = h.subtask_status(0);
                let mut db = h.db.lock().unwrap();
                subtask::update_subtask(db.connection_mut(), &h.owner_handle, subtask::UpdateSubtaskRequest {
                    mission_id: h.mission_id.clone(), subtask_id: task.subtask_id,
                    if_revision: task.revision, status: "blocked".into(),
                    summary: Some("Operator released the fixture assignment".into()),
                    idempotency_key: "fixture-partial-release".into(),
                }).unwrap();
            }
            h.manager.pause_after_source_chunk(false);
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let status = h.profile.local_agent_command(json!({ "action": "status" })).unwrap();
                let row = status["maintenance"]["definitions"].as_array().unwrap().iter()
                    .find(|row| row["name"] == "review").unwrap();
                if row["receipt"]["run_id"] == id && row["receipt"]["receipt_persisted"] == true {
                    assert_eq!(row["receipt"]["status"], "reconciliation_required");
                    assert_eq!(row["receipt"]["cleanup_confirmed"], true);
                    break;
                }
                assert!(Instant::now() < deadline, "cleanup receipt not observed");
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(h.manager.source_bytes_written(), first_chunk);
            assert_eq!(h.subtask_status(0).status, "blocked");
        }

        #[test]
        fn runtime_automation_start_executes_qualified_codex_source_review_without_relaunch() {
            // Startup enables the same maintenance supervisor used by the
            // gateway, even with a missing optional definition.
            let h = MaintHarness::new("codex-happy");
            let before = core_counts(&h.db);
            assert_eq!(h.manager.snapshot(DesktopProfile::FullControl)["pin_validation"], "not_checked");
            assert!(h.profile.local_agent_command(json!({
                "action": "prepare", "definition": "missing", "if_revision": h.approve_revision
            })).is_err());
            assert_eq!(core_counts(&h.db), before);
            h.prepare_attach_and_assign("review", 0);
            h.write_schedule(
                "codex-review-job",
                "review",
                "full-control",
                Some((&h.mission_id, &h.tasks[0].subtask_id)),
                120,
            );
            h.profile.set(DesktopProfile::FullControl).unwrap();

            let (runtime, mut owner, _) =
                RuntimeAutomation::start(&h.settings, Arc::clone(&h.db), h.profile.clone()).unwrap();

            let snap = runtime
                .handle_action(AutomationActionRequest {
                    action: "run_now".into(),
                    schedule_id: Some("codex-review-job".into()),
                })
                .unwrap();
            assert_eq!(snap["schedules"][0]["last_result"]["status"], "completed");
            assert_eq!(snap["recent_loops"][0]["stop_reason"], "completed");
            assert_eq!(snap["recent_loops"][0]["iterations"], 1);
            assert!(!snap.to_string().contains("fixture-source-secret"));

            let sub = h.subtask_status(0);
            assert_eq!(sub.status, "completed");
            assert!(sub
                .summary
                .as_deref()
                .is_some_and(|s| s.contains("Approved source review receipt")));
            assert!(!sub
                .summary
                .as_deref()
                .is_some_and(|s| s.contains("fixture-source-secret")));

            // Re-running finished qualified subtask completes cleanly with 0 relaunches.
            let second = runtime.try_execute_schedule("codex-review-job", None, true).unwrap();
            assert_eq!(second.stop_reason, LoopStopReason::Completed);
            assert_eq!(second.iterations, 0);

            // Verify execution under FullyUnlocked on a second qualified subtask.
            h.prepare_attach_and_assign("second", 1);
            h.write_schedule(
                "codex-review-unlocked",
                "second",
                "fully-unlocked",
                Some((&h.mission_id, &h.tasks[1].subtask_id)),
                120,
            );
            h.profile.set(DesktopProfile::FullyUnlocked).unwrap();
            let (rt_u, mut ow_u, _) =
                RuntimeAutomation::start(&h.settings, Arc::clone(&h.db), h.profile.clone()).unwrap();
            let unlocked_res = rt_u
                .try_execute_schedule("codex-review-unlocked", None, true)
                .unwrap();
            assert_eq!(unlocked_res.stop_reason, LoopStopReason::Completed);
            assert_eq!(unlocked_res.iterations, 1);
            assert_eq!(h.subtask_status(1).status, "completed");

            // Fresh mission_template must be refused before any mission creation.
            h.write_schedule("fresh-tpl", "third", "full-control", None, 120);
            let (rt_t, mut ow_t, _) =
                RuntimeAutomation::start(&h.settings, Arc::clone(&h.db), h.profile.clone()).unwrap();
            let tpl_err = rt_t
                .handle_action(AutomationActionRequest {
                    action: "run_now".into(),
                    schedule_id: Some("fresh-tpl".into()),
                })
                .unwrap_err();
            assert_eq!(tpl_err.0, 409);
            assert_eq!(tpl_err.1["error"], "AGENT_MAINTENANCE_TEMPLATE_REFUSED");
            ow_t.shutdown().unwrap();

            // Lower profile must refuse start and weak reduction must target only active runs.
            h.prepare_attach_and_assign("third", 2);
            h.write_schedule(
                "codex-stop-job",
                "third",
                "full-control",
                Some((&h.mission_id, &h.tasks[2].subtask_id)),
                120,
            );
            h.profile.set(DesktopProfile::WorkspaceWrite).unwrap();
            let (rt_s, mut ow_s, _) =
                RuntimeAutomation::start(&h.settings, Arc::clone(&h.db), h.profile.clone()).unwrap();
            let low_err = rt_s
                .try_execute_schedule("codex-stop-job", None, true)
                .unwrap_err();
            assert_eq!(low_err, ScheduleRefusal::ProfileCeilingExceeded);

            h.profile.set(DesktopProfile::FullControl).unwrap();
            h.manager.set_maintenance_paused(true);
            let runner = Arc::clone(&rt_s);
            let join = std::thread::spawn(move || {
                runner.try_execute_schedule("codex-stop-job", None, true)
            });

            let weak_owner = h.profile.local_agent_reduction_owner().unwrap();
            let run_id = {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let targets = weak_owner.upgrade().unwrap().reduction_targets();
                    if let Some((id, _)) = targets.into_iter().next() {
                        break id;
                    }
                    assert!(std::time::Instant::now() < deadline, "subprocess did not start");
                    std::thread::sleep(Duration::from_millis(10));
                }
            };
            // The supervisor or scheduler may briefly own the engine mutex.
            let reduce = |id: &str| {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let result = weak_owner.upgrade().unwrap().stop_selected_run(id);
                    if result != RunReduction::Unconfirmed {
                        break result;
                    }
                    assert!(std::time::Instant::now() < deadline, "reduction remained unconfirmed");
                    std::thread::yield_now();
                }
            };
            assert_eq!(reduce(&"0".repeat(32)), RunReduction::Refused);
            assert_eq!(reduce(&run_id), RunReduction::StopRequested);
            h.manager.set_maintenance_paused(false);
            let stop_summary = join.join().unwrap().unwrap();
            assert_eq!(stop_summary.stop_reason, LoopStopReason::AmbiguousEffect);
            assert_eq!(h.subtask_status(2).status, "blocked");

            // Blocked subtask must never relaunch automatically.
            let relaunch = rt_s.try_execute_schedule("codex-stop-job", None, true).unwrap();
            assert_eq!(relaunch.stop_reason, LoopStopReason::AmbiguousEffect);
            assert_eq!(relaunch.iterations, 0);

            ow_s.shutdown().unwrap();
            ow_u.shutdown().unwrap();
            owner.shutdown().unwrap();
            let mut m_owner = h.manager_owner;
            m_owner.shutdown().unwrap();
        }
    }
}
