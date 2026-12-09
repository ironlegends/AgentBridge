use agent_bridge_desktop::DesktopProfile;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, TryLockError};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use agent_bridge_missions::automation::AutomationClock;
use crate::runtime::RuntimeError;

pub(crate) type Revoker = Arc<dyn Fn() -> Result<(), RuntimeError> + Send + Sync>;
type ChangeObserver=Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
pub(crate) struct ProfileControl {
    startup: DesktopProfile,
    active: Arc<RwLock<DesktopProfile>>,
    // Read and change only while holding the authoritative active profile gate.
    revision: Arc<AtomicU64>,
    revokers: Arc<Mutex<Vec<(DesktopProfile, Revoker)>>>,
    local_agents: Arc<OnceLock<Arc<crate::local_agents::LocalAgentManager>>>,
    observers: Arc<Mutex<Vec<ChangeObserver>>>,
    review: ReviewAuthority,
}

// A generation-local fence, with no manager/worker ownership cycle. The stop
// gate serializes durable stop/resume with final spawn and every pipe write.
#[derive(Clone)]
pub(crate) struct ReviewAuthority {
    active: Arc<RwLock<DesktopProfile>>,
    profile_generation: Arc<AtomicU64>,
    stop_generation: Arc<AtomicU64>,
    stopped: Arc<AtomicBool>,
    pending_stops: Arc<AtomicUsize>,
    emergency_shutdown: Arc<AtomicBool>,
    gate: Arc<Mutex<()>>,
}

#[derive(Clone, Copy)]
pub(crate) struct ReviewStamp {
    profile: u64,
    stop: u64,
    stopped: bool,
}

// Set before waiting for a scheduler/Core/manager lock. An in-flight
// bounded effect may finish before the stop gate linearizes; no new one is
// admitted while a stop request is waiting for that gate.
pub(crate) struct ReviewStopRequest<'a>(&'a ReviewAuthority);
impl Drop for ReviewStopRequest<'_> {
    fn drop(&mut self) { self.0.pending_stops.fetch_sub(1, Ordering::AcqRel); }
}

pub(crate) struct ReviewStopGuard<'a> {
    authority: &'a ReviewAuthority,
    _gate: MutexGuard<'a, ()>,
}
impl ReviewStopGuard<'_> {
    pub(crate) fn stop(&self) {
        self.authority.stopped.store(true, Ordering::Release);
        self.authority.stop_generation.fetch_add(1, Ordering::AcqRel);
    }
    pub(crate) fn resume(&self) {
        self.authority.stopped.store(false, Ordering::Release);
    }
}

impl ReviewAuthority {
    fn new(active: Arc<RwLock<DesktopProfile>>) -> Self {
        Self { active, profile_generation: Arc::default(), stop_generation: Arc::default(),
            stopped: Arc::default(), pending_stops: Arc::default(),
            emergency_shutdown: Arc::default(), gate: Arc::default() }
    }
    pub(crate) fn stamp(&self) -> ReviewStamp {
        ReviewStamp { profile: self.profile_generation.load(Ordering::Acquire),
            stop: self.stop_generation.load(Ordering::Acquire), stopped: self.stopped() }
    }
    pub(crate) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire) || self.pending_stops.load(Ordering::Acquire) != 0
            || self.emergency_shutdown_requested()
    }
    pub(crate) fn stop_changed(&self, stamp: ReviewStamp) -> bool {
        stamp.stopped || self.stopped() || self.stop_generation.load(Ordering::Acquire) != stamp.stop
    }
    pub(crate) fn profile_changed(&self, stamp: ReviewStamp) -> bool {
        self.profile_generation.load(Ordering::Acquire) != stamp.profile
    }
    pub(crate) fn request_stop(&self) -> ReviewStopRequest<'_> {
        self.pending_stops.fetch_add(1, Ordering::AcqRel);
        self.stopped.store(true, Ordering::Release);
        ReviewStopRequest(self)
    }
    // A consented generation-wide emergency shutdown is irreversible in
    // this generation, including if a local resume was already in flight.
    pub(crate) fn latch_emergency_shutdown(&self) {
        self.emergency_shutdown.store(true, Ordering::Release);
    }
    pub(crate) fn emergency_shutdown_requested(&self) -> bool {
        self.emergency_shutdown.load(Ordering::Acquire)
    }
    #[cfg(test)]
    pub(crate) fn try_stop_gate(&self) -> Result<Option<ReviewStopGuard<'_>>, RuntimeError> {
        match self.gate.try_lock() {
            Ok(gate) => Ok(Some(ReviewStopGuard { authority: self, _gate: gate })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(_) => Err("AGENT_ADMISSION_CLOSED".into()),
        }
    }
    pub(crate) fn stop_gate(&self) -> Result<ReviewStopGuard<'_>, RuntimeError> {
        let gate = self.gate.lock().map_err(|_| "AGENT_ADMISSION_CLOSED")?;
        Ok(ReviewStopGuard { authority: self, _gate: gate })
    }
}

// Internal only: no fields are deserialized from a native operator request.
#[derive(Clone)]
pub(crate) struct ReviewAdmission {
    authority: ReviewAuthority,
    stamp: ReviewStamp,
    minimum: DesktopProfile,
    deadline: Instant,
    schedule: Option<ReviewScheduleGuard>,
}
#[derive(Clone)]
pub(crate) struct ReviewScheduleGuard {
    pub(crate) definition: String,
    pub(crate) mission_id: String,
    pub(crate) subtask_id: String,
    pub(crate) clock: Arc<dyn AutomationClock>,
    pub(crate) deadline_unix: u64,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) cancelled: Arc<AtomicBool>,
}
pub(crate) struct ReviewEffectGuard<'a> {
    admission: &'a ReviewAdmission,
    _profile: RwLockReadGuard<'a, DesktopProfile>,
    _stop: MutexGuard<'a, ()>,
}
impl ReviewEffectGuard<'_> {
    pub(crate) fn check(&self) -> Result<(), RuntimeError> {
        // A request can announce itself while this guard is held. The final
        // bounded effect is serialized with the actual stop transition.
        if self.admission.authority.stop_changed(self.admission.stamp) {
            return Err("AGENT_EMERGENCY_STOPPED".into());
        }
        self.admission.check_time()
    }
}
impl ReviewAdmission {
    pub(crate) fn new(authority: ReviewAuthority, stamp: ReviewStamp, minimum: DesktopProfile,
        deadline: Instant, schedule: Option<ReviewScheduleGuard>) -> Self {
        Self { authority, stamp, minimum, deadline, schedule }
    }
    pub(crate) fn belongs_to(&self, authority: &ReviewAuthority) -> bool {
        Arc::ptr_eq(&self.authority.gate, &authority.gate)
    }
    pub(crate) fn matches_selection(&self, definition: &str, mission: &str, subtask: &str) -> bool {
        self.schedule.as_ref().is_none_or(|s| s.definition.eq_ignore_ascii_case(definition)
            && s.mission_id == mission && s.subtask_id == subtask)
    }
    pub(crate) fn check_time(&self) -> Result<(), RuntimeError> {
        if Instant::now() >= self.deadline || self.schedule.as_ref().is_some_and(|s|
            s.clock.now_unix_secs() >= s.deadline_unix || s.shutdown.load(Ordering::Acquire)
                || s.cancelled.load(Ordering::Acquire)) {
            return Err("AGENT_REVIEW_GUARD_EXPIRED".into());
        }
        Ok(())
    }
    // A revoker holds the profile write lock and can wait for manager state.
    // Never wait for that lock (or the stop gate) from inside manager state.
    pub(crate) fn try_guard(&self) -> Result<Option<ReviewEffectGuard<'_>>, RuntimeError> {
        // Cancellation is observable even when a stop transition owns the
        // gate or a revoker is waiting for manager cleanup.
        if self.authority.stop_changed(self.stamp) {
            return Err("AGENT_EMERGENCY_STOPPED".into());
        }
        self.check_time()?;
        let active = match self.authority.active.try_read() {
            Ok(active) => active,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(_) => return Err("PROFILE_STATE_UNAVAILABLE".into()),
        };
        let stop = match self.authority.gate.try_lock() {
            Ok(stop) => stop,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(_) => return Err("AGENT_ADMISSION_CLOSED".into()),
        };
        if self.authority.stop_changed(self.stamp) {
            return Err("AGENT_EMERGENCY_STOPPED".into());
        }
        if self.authority.profile_changed(self.stamp)
            || rank(self.minimum) < rank(DesktopProfile::FullControl)
            || rank(*active) < rank(self.minimum) {
            return Err("AGENT_PROFILE_REFUSED".into());
        }
        self.check_time()?;
        Ok(Some(ReviewEffectGuard { admission: self, _profile: active, _stop: stop }))
    }
}

pub(crate) fn rank(profile: DesktopProfile) -> u8 {
    match profile {
        DesktopProfile::ReadOnly => 0,
        DesktopProfile::WorkspaceWrite => 1,
        DesktopProfile::FullControl => 2,
        DesktopProfile::FullyUnlocked => 3,
    }
}

impl ProfileControl {
    pub(crate) fn new(startup: DesktopProfile) -> Self {
        let active = Arc::new(RwLock::new(startup));
        let review = ReviewAuthority::new(Arc::clone(&active));
        Self {
            startup,
            active,
            revision: Arc::new(AtomicU64::new(0)),
            revokers: Arc::new(Mutex::new(Vec::new())),
            local_agents: Arc::new(OnceLock::new()),
            observers: Arc::default(),
            review,
        }
    }

    pub(crate) fn review_authority(&self) -> ReviewAuthority { self.review.clone() }
    pub(crate) fn emergency_shutdown_requested(&self) -> bool { self.review.emergency_shutdown_requested() }

    pub(crate) fn startup_profile(&self) -> DesktopProfile { self.startup }
    pub(crate) fn shared(&self) -> Arc<RwLock<DesktopProfile>> { Arc::clone(&self.active) }
    pub(crate) fn allows(&self, profile: DesktopProfile) -> bool {
        rank(profile) <= rank(self.startup)
    }
    pub(crate) fn read(&self) -> Result<RwLockReadGuard<'_, DesktopProfile>, RuntimeError> {
        self.active.read().map_err(|_| "PROFILE_STATE_UNAVAILABLE".into())
    }
    pub(crate) fn is_read_only_nonblocking(&self) -> Result<bool, RuntimeError> {
        match self.active.try_read() {
            Ok(active) => Ok(*active == DesktopProfile::ReadOnly),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(_) => Err("PROFILE_STATE_UNAVAILABLE".into()),
        }
    }
    pub(crate) fn read_revision(&self) -> Result<(RwLockReadGuard<'_, DesktopProfile>, u64), RuntimeError> {
        let active = self.read()?;
        let revision = self.revision.load(Ordering::Relaxed);
        Ok((active, revision))
    }
    fn snapshot_at(&self, active: DesktopProfile, revision: u64) -> Value {
        let available: Vec<_> = [
            DesktopProfile::ReadOnly, DesktopProfile::WorkspaceWrite,
            DesktopProfile::FullControl, DesktopProfile::FullyUnlocked,
        ].into_iter().filter(|profile| self.allows(*profile)).collect();
        json!({"active_profile":active, "max_profile":self.startup,
            "available_profiles":available, "profile_revision":revision.to_string()})
    }
    pub(crate) fn snapshot(&self) -> Result<Value, RuntimeError> {
        let (active, revision) = self.read_revision()?;
        Ok(self.snapshot_at(*active, revision))
    }

    pub(crate) fn attach_local_agents(
        &self,
        manager: Arc<crate::local_agents::LocalAgentManager>,
    ) -> Result<crate::provider_owner::ProviderOwner, RuntimeError> {
        let owner = manager.owner();
        self.local_agents
            .set(manager)
            .map_err(|_| "AGENT_MANAGER_ALREADY_ATTACHED")?;
        self.register_revoker(DesktopProfile::FullControl, owner.revoker())?;
        self.register_revoker(DesktopProfile::FullyUnlocked, owner.revoker())?;
        Ok(owner)
    }

    /// The native reduction channel borrows the same generation's manager
    /// without keeping it alive or acquiring any MCP context authority.
    pub(crate) fn local_agent_reduction_owner(
        &self,
    ) -> Option<std::sync::Weak<crate::local_agents::LocalAgentManager>> {
        self.local_agents.get().map(Arc::downgrade)
    }

    /// Full snapshot for the authenticated local Sessions panel only.
    pub(crate) fn local_agents_operator_snapshot(&self, active: DesktopProfile) -> Option<Value> {
        self.local_agents.get().map(|manager| manager.snapshot(active))
    }

    pub(crate) fn enable_local_maintenance(
        &self,
        seal: &str,
        database: crate::runtime::SharedCoreDatabase,
        audit: Arc<crate::request_audit::RequestAudit>,
        effects: crate::operation_admission::OperationAdmission,
    ) -> Result<(), RuntimeError> {
        if rank(self.startup) < rank(DesktopProfile::FullControl) {
            return Err("AGENT_PROFILE_REFUSED".into());
        }
        self.local_agents
            .get()
            .ok_or("AGENT_CATALOGUE_UNAVAILABLE")?
            .enable_maintenance(seal, database, audit, effects, self.review.clone())
    }

    pub(crate) fn local_agent_command(&self, payload: Value) -> Result<Value, RuntimeError> {
        self.local_agents
            .get()
            .ok_or("AGENT_MANAGER_UNAVAILABLE")?
            .command(self, payload)
    }

    pub(crate) fn start_scheduled_review(&self, definition: &str, admission: ReviewAdmission)
        -> Result<Value, RuntimeError> {
        self.local_agents.get().ok_or("AGENT_MANAGER_UNAVAILABLE")?
            .start_scheduled(definition, admission)
    }

    /// The scheduler already owns the shared stop gate and has persisted the
    /// stop. Do not reacquire it or turn a profile revocation into a global stop.
    pub(crate) fn drain_local_agents(&self) -> Result<(), RuntimeError> {
        if let Some(manager) = self.local_agents.get() { manager.stop_all(false)?; }
        Ok(())
    }

    pub(crate) fn register_revoker(&self, minimum: DesktopProfile, revoke: Revoker)
        -> Result<(), RuntimeError>
    {
        self.revokers.lock().map_err(|_| "PROFILE_REVOCATION_UNAVAILABLE")?
            .push((minimum, revoke));
        Ok(())
    }
    /// Called under the profile write gate for *every* real transition,
    /// including elevation and return to a previous value.
    pub(crate) fn register_change_observer(&self,observe:ChangeObserver)->Result<(),RuntimeError>{
        self.observers.lock().map_err(|_|"PROFILE_OBSERVERS_UNAVAILABLE")?.push(observe);
        Ok(())
    }
    pub(crate) fn set(&self, requested: DesktopProfile) -> Result<Value, RuntimeError> {
        if !self.allows(requested) {
            return Err("PROFILE_CEILING_EXCEEDED: restart locally with the required maximum profile".into());
        }
        let mut active = self.active.write().map_err(|_| "PROFILE_STATE_UNAVAILABLE")?;
        let revision = self.revision.load(Ordering::Relaxed);
        if requested == *active {
            return Ok(self.snapshot_at(*active, revision));
        }
        let next_revision = revision.checked_add(1).ok_or("PROFILE_REVISION_EXHAUSTED")?;
        // Fence old tickets before revokers run; even a failed downgrade
        // must not resurrect an earlier admitted review.
        self.review.profile_generation.fetch_add(1, Ordering::AcqRel);
        if rank(requested) < rank(*active) {
            // Exclude all admitted effects until owned processes have stopped.
            // Revokers must not acquire this profile lock themselves.
            let revokers = self.revokers.lock().map_err(|_| "PROFILE_REVOCATION_UNAVAILABLE")?;
            for (minimum, revoke) in revokers.iter() {
                if rank(*active) >= rank(*minimum) && rank(requested) < rank(*minimum) {
                    revoke().map_err(|_| "PROFILE_REVOCATION_FAILED: the previous mode remains active")?;
                }
            }
        }
        let observers=self.observers.lock().map_err(|_|"PROFILE_OBSERVERS_UNAVAILABLE")?;
        for observe in observers.iter(){observe();}
        *active = requested;
        self.revision.store(next_revision, Ordering::Relaxed);
        Ok(self.snapshot_at(requested, next_revision))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PROFILES: [DesktopProfile; 4] = [
        DesktopProfile::ReadOnly,
        DesktopProfile::WorkspaceWrite,
        DesktopProfile::FullControl,
        DesktopProfile::FullyUnlocked,
    ];

    #[test]
    fn review_admission_is_not_resurrected_by_resume_or_profile_round_trip() {
        use std::time::Duration;
        let control = ProfileControl::new(DesktopProfile::FullyUnlocked);
        let authority = control.review_authority();
        let ticket = || ReviewAdmission::new(authority.clone(), authority.stamp(),
            DesktopProfile::FullyUnlocked, Instant::now() + Duration::from_secs(5), None);
        let before_stop = ticket();
        assert!(before_stop.try_guard().unwrap().is_some());
        {
            let pending = authority.request_stop();
            assert!(before_stop.try_guard().is_err());
            let during_stop = ticket();
            { let gate = authority.stop_gate().unwrap(); gate.stop(); gate.resume(); }
            drop(pending);
            assert!(during_stop.try_guard().is_err());
        }
        assert!(before_stop.try_guard().is_err());
        let before_downgrade = ticket();
        control.set(DesktopProfile::FullControl).unwrap();
        control.set(DesktopProfile::FullyUnlocked).unwrap();
        assert!(before_downgrade.try_guard().is_err());
        let expired = ReviewAdmission::new(authority.clone(), authority.stamp(),
            DesktopProfile::FullControl, Instant::now(), None);
        assert!(expired.try_guard().is_err());
    }

    #[test]
    fn every_startup_ceiling_bounds_all_live_transitions() {
        for (ceiling_index, ceiling) in PROFILES.into_iter().enumerate() {
            let control = ProfileControl::new(ceiling);
            for (requested_index, requested) in PROFILES.into_iter().enumerate() {
                let before = control.snapshot().unwrap();
                let result = control.set(requested);
                if requested_index > ceiling_index {
                    assert!(result.is_err(), "{ceiling:?} must not admit {requested:?}");
                    assert_eq!(control.snapshot().unwrap(), before);
                } else {
                    assert_eq!(result.unwrap()["active_profile"], json!(requested));
                    assert_eq!(*control.shared().read().unwrap(), requested);
                }
                assert_eq!(control.startup_profile(), ceiling);
            }
        }
    }

    #[test]
    fn revoke_on_downgrade_then_allow_a_new_unlocked_session() {
        let control = ProfileControl::new(DesktopProfile::FullyUnlocked);
        let revoked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&revoked);
        control.register_revoker(DesktopProfile::FullyUnlocked, Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })).unwrap();
        control.set(DesktopProfile::FullControl).unwrap();
        assert_eq!(revoked.load(Ordering::SeqCst), 1);
        control.set(DesktopProfile::ReadOnly).unwrap();
        assert_eq!(revoked.load(Ordering::SeqCst), 1);
        control.set(DesktopProfile::FullyUnlocked).unwrap();
        control.set(DesktopProfile::WorkspaceWrite).unwrap();
        assert_eq!(revoked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn change_observers_fence_every_real_transition_even_return_to_same_profile(){
        let control=ProfileControl::new(DesktopProfile::FullyUnlocked);
        let observed=Arc::new(AtomicUsize::new(0));
        let count=Arc::clone(&observed);
        control.register_change_observer(Arc::new(move||{
            count.fetch_add(1,Ordering::SeqCst);
        })).unwrap();
        let clone = control.clone();
        assert_eq!(control.snapshot().unwrap()["profile_revision"], "0");
        assert_eq!(control.set(DesktopProfile::FullControl).unwrap()["profile_revision"], "1");
        assert_eq!(clone.set(DesktopProfile::FullyUnlocked).unwrap()["profile_revision"], "2");
        assert_eq!(control.set(DesktopProfile::FullyUnlocked).unwrap()["profile_revision"], "2");
        let (active, revision) = clone.read_revision().unwrap();
        assert_eq!((*active, revision), (DesktopProfile::FullyUnlocked, 2));
        drop(active);
        assert_eq!(observed.load(Ordering::SeqCst),2);
        control.set(DesktopProfile::WorkspaceWrite).unwrap();
        control.set(DesktopProfile::FullControl).unwrap();
        assert_eq!(observed.load(Ordering::SeqCst),4);
    }

    #[test]
    fn failed_process_cleanup_never_reports_a_successful_downgrade() {
        let control = ProfileControl::new(DesktopProfile::FullyUnlocked);
        control.register_revoker(DesktopProfile::FullyUnlocked, Arc::new(|| {
            Err("owned child is still running".into())
        })).unwrap();
        assert!(control.set(DesktopProfile::ReadOnly).is_err());
        assert_eq!(control.snapshot().unwrap()["active_profile"], "fully-unlocked");
        assert_eq!(control.snapshot().unwrap()["profile_revision"], "0");
    }

    #[test]
    fn poisoned_profile_state_fails_closed() {
        let control = ProfileControl::new(DesktopProfile::FullyUnlocked);
        let shared = control.shared();
        let _ = std::thread::spawn(move || {
            let _guard = shared.write().unwrap();
            panic!("synthetic poisoned profile lock");
        }).join();
        assert!(control.snapshot().is_err());
        assert!(control.set(DesktopProfile::ReadOnly).is_err());
        assert!(control.read().is_err());
    }
}