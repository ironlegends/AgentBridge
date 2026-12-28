//! Owner-only reservations. No executor or provider fallback.
use super::*;
use crate::attempts::{lease_error, workspace_digest};
use crate::automation::{RedactedHandoff, MAX_CONCURRENT_LIMIT};
use agent_bridge_leases::{bind_operation_id, LeaseCoordinator, ResourceLeaseGrant, MAX_TTL};
use rusqlite::Transaction;
use std::time::Duration;

#[derive(Serialize, Deserialize)]
struct Slot {
    id: Reference,
    worker: String,
    seed: Reference,
    workspace: ResourceLeaseGrant,
    pending: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Pool {
    width: usize,
    slots: Vec<Slot>,
    used: Vec<String>,
    evaluation: Option<(Reference, ResourceLeaseGrant)>,
    pub(super) seq: usize,
    // Confirmations and evaluation starts advance the private sequence without a new event.
    #[serde(default)]
    pub(super) has_event: bool,
    pub(super) updated: u64,
}

/// Issued once, after commit. A snapshot never reissues a dispatch.
pub struct Dispatch {
    pub id: Reference,
    pub brief: RedactedHandoff,
}

fn acquire(
    tx: &Transaction<'_>,
    id: &str,
    key: String,
    seconds: u64,
) -> Result<ResourceLeaseGrant> {
    let op = bind_operation_id(id, &new_id("op")).map_err(lease_error)?;
    LeaseCoordinator::new()
        .acquire_in_transaction(tx, &[key], &op, Duration::from_secs(seconds).min(MAX_TTL))
        .map_err(lease_error)
}

fn current(tx: &Connection, grant: &ResourceLeaseGrant) -> Result<()> {
    if !LeaseCoordinator::new()
        .is_current(tx, grant)
        .map_err(lease_error)?
    {
        return Err(denied(
            "Lease expired or fenced. Reconcile the original attempt.",
        ));
    }
    Ok(())
}

fn release(tx: &Transaction<'_>, grant: &ResourceLeaseGrant) -> Result<()> {
    LeaseCoordinator::new()
        .release_in_transaction(tx, grant)
        .map_err(lease_error)
}

impl Pool {
    pub(super) fn attempts(&self, pending: bool) -> impl Iterator<Item = Reference> + '_ {
        self.slots
            .iter()
            .filter(move |s| !pending || s.pending)
            .map(|s| s.id.clone())
    }

    pub(super) fn workers(&self) -> impl Iterator<Item = &String> {
        self.slots.iter().map(|s| &s.worker)
    }

    fn slot(&mut self, id: &Reference) -> Result<&mut Slot> {
        self.slots
            .iter_mut()
            .find(|s| &s.id == id)
            .ok_or_else(|| denied("Unknown reservation."))
    }

    fn ready(&self, tx: &Connection) -> Result<()> {
        for s in &self.slots {
            if s.pending {
                return Err(denied("Resolve the pending effect first."));
            }
            current(tx, &s.workspace)?;
        }
        if let Some((_, lease)) = &self.evaluation {
            current(tx, lease)?;
        }
        Ok(())
    }

    fn remove(&mut self, tx: &Transaction<'_>, id: &Reference, evaluating: bool) -> Result<()> {
        release(tx, &self.slot(id)?.workspace)?;
        if evaluating {
            let (_, lease) = self
                .evaluation
                .take()
                .ok_or_else(|| denied("Missing evaluator."))?;
            release(tx, &lease)?;
        }
        self.slots.retain(|s| &s.id != id);
        Ok(())
    }

    pub(super) fn complete(
        &mut self,
        tx: &Transaction<'_>,
        id: &Reference,
        candidate: &Reference,
    ) -> Result<()> {
        self.ready(tx)?;
        if self.evaluation.as_ref().is_none_or(|(c, _)| c != candidate) {
            return Err(denied("Not the selected evaluation."));
        }
        self.remove(tx, id, true)
    }
}

impl Run {
    fn swarm(&mut self) -> Result<&mut Pool> {
        self.pool
            .as_mut()
            .ok_or_else(|| denied("No swarm configured."))
    }
}

impl Host<'_> {
    pub fn configure_swarm(
        &mut self,
        goal: Goal,
        targets: Vec<i64>,
        export: bool,
        width: usize,
    ) -> Result<Snapshot> {
        if !(1..=MAX_CONCURRENT_LIMIT).contains(&width) {
            return Err(invalid("Invalid swarm width."));
        }
        self.configure_inner(
            goal,
            Strategy::Swarm,
            targets,
            export,
            Some(Pool {
                width,
                slots: vec![],
                used: vec![],
                evaluation: None,
                seq: 1,
                has_event: true,
                updated: self.now,
            }),
        )
    }

    /// The supervisor supplies a physically qualified workspace and attests its exact revision.
    /// A stop returns no dispatch. Do not infer permission to run from an observation.
    pub fn admit(
        &mut self,
        seq: usize,
        worker: &str,
        qualified_binding: &str,
        seed: &Reference,
        units: u64,
    ) -> Result<(Snapshot, Option<Dispatch>)> {
        let mut dispatch = None;
        let revision = self.revision;
        let snapshot = self.update(seq, |tx, r, now, id, owner| {
            let hash = require_context(tx, worker)?;
            membership(tx, id, &hash, false)?;
            let fresh = r.since_gain >= 3;
            if hash == owner
                || units == 0
                || units > r.goal.resources - r.spent
                || r.iterations >= r.goal.attempts
                || seed != r.best.as_ref().map_or(&r.goal.base, |w| &w.candidate)
                || r.best
                    .as_ref()
                    .zip(r.goal.target)
                    .is_some_and(|(w, t)| r.goal.reached(w.value, t))
            {
                return Err(denied("Worker, baseline or budget unavailable."));
            }
            let key = format!(
                "git:worktree-sha256:{}",
                workspace_digest(qualified_binding)?
            );
            let remaining = r.started + r.goal.seconds - now;
            let events = r.events.len();
            let p = r.swarm()?;
            p.ready(tx)?;
            if p.slots.len() >= p.width
                || events + p.slots.len() + 3 > LIMIT
                || p.workers().any(|w| w == &hash)
                || (fresh && p.used.contains(&hash))
            {
                return Err(denied("No slot or fresh worker available."));
            }
            let workspace = acquire(tx, id, key, remaining)?;
            let attempt = reference(&new_id("trial"));
            p.used.push(hash.clone());
            p.slots.push(Slot {
                id: attempt.clone(),
                worker: hash,
                workspace,
                seed: seed.clone(),
                pending: true,
            });
            r.spent += units;
            r.iterations += 1;
            r.push(
                now,
                if fresh { Kind::Relay } else { Kind::Attempt },
                None,
                None,
            );
            r.events.last_mut().unwrap().attempt = Some(attempt.clone());
            let brief =
                crate::handoff::clean_snapshot(tx, worker, id, revision, render_brief(r, now))?;
            dispatch = Some(Dispatch { id: attempt, brief });
            Ok(())
        })?;
        Ok((snapshot, dispatch))
    }

    /// Record positive evidence of the original effect, including after restart. Never retry.
    pub fn confirm(&mut self, seq: usize, attempt: &Reference) -> Result<Snapshot> {
        self.update(seq, |tx, r, _, _, _| {
            let slot = r.swarm()?.slot(attempt)?;
            if !slot.pending {
                return Err(denied("Effect already confirmed."));
            }
            current(tx, &slot.workspace)?;
            slot.pending = false;
            Ok(())
        })
    }

    pub fn uncertain(&mut self, seq: usize, attempt: &Reference) -> Result<Snapshot> {
        self.update(seq, |_, r, now, _, _| {
            let slot = r.swarm()?.slot(attempt)?;
            if slot.pending {
                return Err(denied("Effect already pending."));
            }
            slot.pending = true;
            r.push(now, Kind::Wait, Some(Reason::UnknownEffect), None);
            r.events.last_mut().unwrap().attempt = Some(attempt.clone());
            Ok(())
        })
    }

    /// Only after the supervisor proves quiescence. Charge remains, even for no effect.
    pub fn retire(&mut self, seq: usize, attempt: &Reference) -> Result<Snapshot> {
        self.update(seq, |tx, r, now, _, _| {
            let evaluating = r.active.as_ref().is_some_and(|a| &a.id == attempt);
            r.swarm()?.remove(tx, attempt, evaluating)?;
            if evaluating {
                r.active = None;
            }
            r.push(now, Kind::Wait, Some(Reason::Missing), None);
            r.events.last_mut().unwrap().attempt = Some(attempt.clone());
            r.close_if_exhausted(now);
            Ok(())
        })
    }

    /// Acquire exclusive evaluator access before measuring the immutable artifact.
    pub fn evaluate(
        &mut self,
        seq: usize,
        attempt: &Reference,
        candidate: &Reference,
    ) -> Result<Snapshot> {
        self.update(seq, |tx, r, now, id, _| {
            if r.active.is_some() {
                return Err(denied("Evaluation already reserved."));
            }
            let key = format!("service:measured-hardware:{}", r.goal.hardware.0);
            let remaining = r.started + r.goal.seconds - now;
            let p = r.swarm()?;
            p.ready(tx)?;
            let worker = p.slot(attempt)?.worker.clone();
            p.evaluation = Some((candidate.clone(), acquire(tx, id, key, remaining)?));
            r.active = Some(Active {
                id: attempt.clone(),
                worker,
            });
            Ok(())
        })
    }
}
