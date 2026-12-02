//! Close admission before draining; the actual worker owns its effect permit.
use crate::runtime::RuntimeError;
use std::sync::{Arc, Mutex};

struct Counts { open: bool, active: usize }
struct Inner {
    counts: Mutex<Counts>,
    final_effect: Mutex<()>,
    changed: tokio::sync::Notify,
}

#[derive(Clone)]
pub(crate) struct OperationAdmission { inner: Arc<Inner> }
impl Default for OperationAdmission {
    fn default() -> Self {
        Self { inner: Arc::new(Inner {
            counts: Mutex::new(Counts { open: true, active: 0 }),
            final_effect: Mutex::new(()),
            changed: tokio::sync::Notify::new(),
        }) }
    }
}
impl OperationAdmission {
    pub(crate) fn begin(&self) -> Result<OperationPermit, RuntimeError> {
        let mut counts=self.inner.counts.lock().unwrap_or_else(|error|error.into_inner());
        if !counts.open {return Err("WORKSTATION_EFFECT_ADMISSION_CLOSED".into());}
        counts.active=counts.active.checked_add(1).ok_or("WORKSTATION_EFFECT_CAPACITY")?;
        Ok(OperationPermit { inner: Arc::clone(&self.inner) })
    }
    /// Serialize each final effect and register its own drain permit.
    /// Admission under the counts mutex is the linearization point: close
    /// rejects later effects without waiting for an already admitted one.
    /// The caller must keep its existing Core/profile/stop guards through
    /// the actual spawn or nonblocking pipe write.
    pub(crate) fn with_open<T>(&self, effect: impl FnOnce() -> Result<T, RuntimeError>)
        -> Result<T, RuntimeError> {
        if !self.is_open() { return Err("AGENT_ADMISSION_CLOSED".into()); }
        let _effect = self.inner.final_effect.lock().map_err(|_| "AGENT_ADMISSION_CLOSED")?;
        let _permit = self.begin().map_err(|_| "AGENT_ADMISSION_CLOSED")?;
        effect()
    }
    pub(crate) fn close(&self) {
        self.inner.counts.lock().unwrap_or_else(|error|error.into_inner()).open=false;
        self.inner.changed.notify_waiters();
        // Signal only. An admitted effect may still be in a durable write or
        // spawn; drain/is_drained, not close, attest that workers have left.
    }
    pub(crate) fn is_open(&self) -> bool {
        self.inner.counts.lock().map(|counts|counts.open).unwrap_or(false)
    }
    pub(crate) fn is_drained(&self) -> bool {
        self.inner.counts.lock().unwrap_or_else(|error|error.into_inner()).active==0
    }
    pub(crate) async fn drain(&self) {
        loop {
            let changed=self.inner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.is_drained() {return;}
            changed.await;
        }
    }
}

#[cfg(test)]
#[test]
fn close_signals_while_final_effect_is_held_and_drain_retains_it() {
    use std::{sync::mpsc, thread, time::Duration};
    let effects = OperationAdmission::default();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    thread::scope(|scope| {
        let running = effects.clone();
        let worker = scope.spawn(move || running.with_open(|| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            Ok(())
        }));
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let closing = effects.clone();
        let (closed_tx, closed_rx) = mpsc::channel();
        let closer = scope.spawn(move || {
            closing.close();
            closed_tx.send(()).unwrap();
        });
        let signalled = closed_rx.recv_timeout(Duration::from_secs(5));
        let closed = !effects.is_open();
        let drained = effects.is_drained();
        // Always release before asserting, so a regression cannot deadlock.
        release_tx.send(()).unwrap();
        worker.join().unwrap().unwrap();
        closer.join().unwrap();
        assert_eq!(signalled, Ok(()));
        assert!(closed);
        assert!(!drained);
        assert!(effects.is_drained());
        assert!(effects.with_open::<()>(|| panic!("closed generation effect")).is_err());
    });
}

pub(crate) struct OperationPermit { inner: Arc<Inner> }
impl Drop for OperationPermit {
    fn drop(&mut self) {
        let mut counts=self.inner.counts.lock().unwrap_or_else(|error|error.into_inner());
        counts.active-=1;
        drop(counts);
        self.inner.changed.notify_waiters();
    }
}
