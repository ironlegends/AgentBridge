//! Opt-in, host-owned measurement receipts. No RPC, process or filesystem authority.
use crate::automation::read_emergency_stop;
use crate::store::*;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

mod swarm;
pub use swarm::Dispatch;
use swarm::Pool;

const LIMIT: usize = 512;

macro_rules! codes {
    ($name:ident, $($item:ident),*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($item),* }
    };
}
codes!(Strategy, Solo, Relay, RelayNotes, Swarm);
codes!(Direction, Min, Max);
codes!(Metric, Memory, Latency, Throughput, Score);
codes!(Unit, Mib, Ms, PerSecond, Points);
codes!(Validation, Passed, Failed, Incomparable, Unverified);
codes!(
    Reason,
    Build,
    Ci,
    Approval,
    Missing,
    UnknownEffect,
    Plateau,
    Target,
    Duration,
    Attempts,
    Resources,
    Cancelled,
    Revoked,
    Emergency,
    Completed
);
codes!(Kind, Start, Attempt, Relay, Trial, Wait, Stop);

/// Domain-separated references. Never serialize a host label or a private capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Reference(String);

impl TryFrom<String> for Reference {
    type Error = &'static str;
    fn try_from(s: String) -> std::result::Result<Self, Self::Error> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("Invalid measurement reference");
        }
        Ok(Self(s))
    }
}

pub fn reference(identity: &str) -> Reference {
    Reference(sha256_hex(format!("bridge.measurement.v1\0{identity}")))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Goal {
    pub metric: Metric,
    pub unit: Unit,
    pub direction: Direction,
    pub baseline: Option<i64>,
    pub target: Option<i64>,
    pub noise: u64,
    pub base: Reference,
    pub workload: Reference,
    pub evaluator: Reference,
    pub hardware: Reference,
    pub model: Option<Reference>,
    pub effort: Option<Reference>,
    pub seconds: u64,
    pub attempts: u32,
    pub resources: u64,
}

impl Goal {
    fn better(&self, value: i64, old: i64) -> bool {
        match self.direction {
            Direction::Min => value < old,
            Direction::Max => value > old,
        }
    }

    fn reached(&self, value: i64, target: i64) -> bool {
        !self.better(target, value)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Assessment {
    pub candidate: Reference,
    pub value: i64,
    pub workload: Reference,
    pub evaluator: Reference,
    pub checks: Validation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Winner {
    pub candidate: Reference,
    pub value: i64,
    pub at: u64,
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub seq: usize,
    pub best: Option<Winner>,
    pub attempt: Option<Reference>,
    pub pending: Vec<Reference>,
    pub outstanding: Vec<Reference>,
    pub next_target: Option<i64>,
    pub since_gain: u32,
    pub elapsed_since_gain: u64,
    pub plateau: bool,
    pub remaining_seconds: u64,
    pub remaining_attempts: u32,
    pub remaining_resources: u64,
    pub stop: Option<Reason>,
}

#[derive(Serialize, Deserialize)]
struct Event {
    at: u64,
    kind: Kind,
    attempt: Option<Reference>,
    candidate: Option<Reference>,
    value: Option<i64>,
    validation: Option<Validation>,
    reason: Option<Reason>,
    spent: u64,
    iterations: u32,
}

#[derive(Serialize, Deserialize)]
struct Active {
    id: Reference,
    worker: String,
}

#[derive(Serialize, Deserialize)]
struct Run {
    goal: Goal,
    strategy: Strategy,
    targets: Vec<i64>,
    export: bool,
    started: u64,
    spent: u64,
    iterations: u32,
    best: Option<Winner>,
    since_gain: u32,
    previous_worker: Option<String>,
    active: Option<Active>,
    #[serde(default)]
    pool: Option<Pool>,
    events: Vec<Event>,
    measurements: Vec<Assessment>,
    stop: Option<Reason>,
}

fn read(conn: &Connection, id: &str) -> Result<Option<Run>> {
    if !conn.table_exists(None, "mission_measurements_v1")? {
        return Ok(None);
    }
    let data: Option<String> = conn
        .query_row(
            "SELECT state FROM mission_measurements_v1 WHERE mission_id=?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    data.map(|s| serde_json::from_str(&s).map_err(Into::into))
        .transpose()
}

fn required(conn: &Connection, id: &str) -> Result<Run> {
    read(conn, id)?.ok_or_else(|| invalid("No measured objective."))
}

impl Run {
    fn seq(&self) -> usize {
        self.pool.as_ref().map_or(self.events.len(), |p| p.seq)
    }

    fn snapshot(&self, now: u64) -> Snapshot {
        let value = self.best.as_ref().map(|w| w.value).or(self.goal.baseline);
        let next_target = self
            .targets
            .iter()
            .copied()
            .chain(self.goal.target)
            .find(|&t| value.is_none_or(|v| !self.goal.reached(v, t)));
        Snapshot {
            seq: self.seq(),
            pending: self.pool.iter().flat_map(|p| p.attempts(true)).collect(),
            outstanding: self.pool.iter().flat_map(|p| p.attempts(false)).collect(),
            best: self.best.clone(),
            attempt: self.active.as_ref().map(|a| a.id.clone()),
            next_target,
            since_gain: self.since_gain,
            elapsed_since_gain: now
                .saturating_sub(self.best.as_ref().map_or(self.started, |w| w.at)),
            plateau: self.since_gain >= 3
                && self.stop.is_none()
                && self
                    .events
                    .last()
                    .is_some_and(|e| e.validation == Some(Validation::Passed)),
            remaining_seconds: (self.started + self.goal.seconds).saturating_sub(now),
            remaining_attempts: self.goal.attempts - self.iterations,
            remaining_resources: self.goal.resources - self.spent,
            stop: self.stop,
        }
    }

    fn push(&mut self, now: u64, kind: Kind, reason: Option<Reason>, trial: Option<&Assessment>) {
        self.events.push(Event {
            at: now,
            kind,
            reason,
            attempt: self.active.as_ref().map(|a| a.id.clone()),
            candidate: trial.map(|a| a.candidate.clone()),
            value: trial.map(|a| a.value),
            validation: trial.map(|a| a.checks),
            spent: self.spent,
            iterations: self.iterations,
        });
    }

    fn finish(&mut self, now: u64, reason: Reason) {
        self.stop = Some(reason);
        self.push(now, Kind::Stop, Some(reason), None);
    }

    fn outstanding(&self) -> bool {
        self.active.is_some()
            || self
                .pool
                .as_ref()
                .is_some_and(|p| p.attempts(false).next().is_some())
    }

    fn close_if_exhausted(&mut self, now: u64) {
        if self.outstanding() {
            return;
        }
        if self
            .best
            .as_ref()
            .zip(self.goal.target)
            .is_some_and(|(w, t)| self.goal.reached(w.value, t))
        {
            self.finish(now, Reason::Target);
        } else if self.iterations >= self.goal.attempts {
            self.finish(now, Reason::Attempts);
        } else if self.spent == self.goal.resources {
            self.finish(now, Reason::Resources);
        }
    }

    fn save(&self, c: &Connection, id: &str, now: u64) -> Result<Snapshot> {
        c.execute(
            "INSERT INTO mission_measurements_v1(mission_id,state) VALUES(?1,?2)
            ON CONFLICT(mission_id) DO UPDATE SET state=excluded.state",
            params![id, json(self)?],
        )?;
        Ok(self.snapshot(now))
    }
}

/// Supplied only by the local supervisor. `now` is its trusted Unix clock,
/// `revision` is the observed mission revision. Each mutation also fences the ledger.
pub struct Host<'a> {
    pub conn: &'a mut Connection,
    pub owner: &'a str,
    pub mission: &'a str,
    pub revision: i64,
    pub now: u64,
}

fn owner(c: &Connection, id: &str, handle: &str) -> Result<String> {
    let hash = require_context(c, handle)?;
    membership(c, id, &hash, true)?;
    Ok(hash)
}

fn stopped(c: &Connection, mission: &MissionDto, revision: i64) -> Result<Option<Reason>> {
    if read_emergency_stop(c).map_err(|_| denied("Cannot verify emergency stop."))? {
        return Ok(Some(Reason::Emergency));
    }
    match mission.status.as_str() {
        "cancelled" => Ok(Some(Reason::Cancelled)),
        "completed" => Ok(Some(Reason::Completed)),
        "active" if mission.revision == revision => Ok(None),
        _ => Err(BridgeError::new(
            "CONFLICT_REVISION",
            "Refresh the mission observation.",
        )),
    }
}

impl Host<'_> {
    pub fn configure(
        &mut self,
        goal: Goal,
        strategy: Strategy,
        targets: Vec<i64>,
        export: bool,
    ) -> Result<Snapshot> {
        if strategy == Strategy::Swarm {
            return Err(invalid("Swarm requires an explicit concurrency limit."));
        }
        self.configure_inner(goal, strategy, targets, export, None)
    }

    fn configure_inner(
        &mut self,
        goal: Goal,
        strategy: Strategy,
        targets: Vec<i64>,
        export: bool,
        pool: Option<Pool>,
    ) -> Result<Snapshot> {
        if !(1..=100).contains(&goal.attempts)
            || !(1..=86400).contains(&goal.seconds)
            || goal.resources == 0
            || targets.len() > 16
            || self.now.checked_add(goal.seconds).is_none()
            || targets.windows(2).any(|t| !goal.better(t[1], t[0]))
            || targets
                .last()
                .zip(goal.target)
                .is_some_and(|(&last, t)| !goal.better(t, last))
        {
            return Err(invalid(
                "Invalid measurement limits or intermediate targets.",
            ));
        }
        write(self.conn, |tx| {
            owner(tx, self.mission, self.owner)?;
            if stopped(tx, &fetch_mission(tx, self.mission)?, self.revision)?.is_some()
                || read(tx, self.mission)?.is_some()
            {
                return Err(denied("Mission stopped or already configured."));
            }
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS mission_measurements_v1(
                mission_id TEXT PRIMARY KEY REFERENCES missions(mission_id),state TEXT NOT NULL)",
            )?;
            let mut run = Run {
                goal,
                strategy,
                targets,
                export,
                started: self.now,
                spent: 0,
                iterations: 0,
                best: None,
                since_gain: 0,
                previous_worker: None,
                active: None,
                pool,
                events: vec![],
                measurements: vec![],
                stop: None,
            };
            run.push(self.now, Kind::Start, None, None);
            if run
                .goal
                .baseline
                .zip(run.goal.target)
                .is_some_and(|(b, t)| run.goal.reached(b, t))
            {
                run.finish(self.now, Reason::Target);
            }
            run.save(tx, self.mission, self.now)
        })
    }

    fn update(
        &mut self,
        seq: usize,
        action: impl FnOnce(&rusqlite::Transaction<'_>, &mut Run, u64, &str, &str) -> Result<()>,
    ) -> Result<Snapshot> {
        write(self.conn, |tx| {
            let hash = owner(tx, self.mission, self.owner)?;
            let mut r = required(tx, self.mission)?;
            if seq != r.seq()
                || r.stop.is_some()
                || r.pool.as_ref().is_some_and(|p| self.now < p.updated)
                || r.events.last().is_none_or(|e| self.now < e.at)
            {
                return Err(BridgeError::new(
                    "CONFLICT_REVISION",
                    "Stale or closed measurement.",
                ));
            }
            let events_before = r.events.len();
            let mut stop = stopped(tx, &fetch_mission(tx, self.mission)?, self.revision)?;
            if stop.is_none() && self.now >= r.started + r.goal.seconds {
                stop = Some(Reason::Duration);
            }
            for worker in r
                .active
                .iter()
                .map(|a| &a.worker)
                .chain(r.pool.iter().flat_map(Pool::workers))
            {
                if let Err(e) = membership(tx, self.mission, worker, false) {
                    if e.code != "SECURITY_DENIED" {
                        return Err(e);
                    }
                    stop.get_or_insert(Reason::Revoked);
                }
            }
            if stop.is_none() && r.events.len() >= LIMIT - 1 {
                stop = Some(Reason::Resources);
            }
            if let Some(reason) = stop {
                r.finish(self.now, reason);
            } else {
                action(tx, &mut r, self.now, self.mission, &hash)?;
            }
            if let Some(p) = &mut r.pool {
                p.seq += 1;
                p.has_event = r.events.len() > events_before;
                p.updated = self.now;
            }
            r.save(tx, self.mission, self.now)
        })
    }

    /// Charge a bounded reservation before the host can act. No refund on failure or restart.
    pub fn begin(&mut self, seq: usize, worker: &str, units: u64) -> Result<Snapshot> {
        self.update(seq, |tx, r, now, id, owner| {
            let hash = require_context(tx, worker)?;
            membership(tx, id, &hash, false)?;
            if r.pool.is_some()
                || hash == owner
                || (r.strategy == Strategy::Solo
                    && r.previous_worker.as_ref().is_some_and(|prev| prev != &hash))
                || r.active.is_some()
                || units == 0
                || units > r.goal.resources - r.spent
                || r.iterations >= r.goal.attempts
                || r.events.len() >= LIMIT - 2
            {
                return Err(denied("Worker or reservation unavailable."));
            }
            let kind = if r.previous_worker.as_ref().is_some_and(|prev| prev != &hash)
                && r.strategy != Strategy::Solo
            {
                Kind::Relay
            } else {
                Kind::Attempt
            };
            r.active = Some(Active {
                id: reference(&new_id("trial")),
                worker: hash,
            });
            r.spent += units;
            r.iterations += 1;
            r.push(now, kind, None, None);
            Ok(())
        })
    }

    /// The owner supplies its independent evaluation of the exact immutable artifact.
    /// Never accept worker-authored verdicts via mission tools.
    pub fn assess(
        &mut self,
        seq: usize,
        attempt: &Reference,
        mut a: Assessment,
    ) -> Result<Snapshot> {
        self.update(seq, |tx, r, now, _, owner| {
            if r.active
                .as_ref()
                .is_none_or(|w| &w.id != attempt || w.worker == owner)
            {
                return Err(denied("No matching independent assessment."));
            }
            if let Some(p) = &mut r.pool {
                p.complete(tx, attempt, &a.candidate)?;
            }
            if a.workload != r.goal.workload || a.evaluator != r.goal.evaluator {
                a.checks = Validation::Incomparable;
            }
            if a.checks == Validation::Passed {
                let old = r.best.as_ref().map(|b| b.value).or(r.goal.baseline);
                if old
                    .is_none_or(|v| r.goal.better(a.value, v) && a.value.abs_diff(v) > r.goal.noise)
                {
                    r.best = Some(Winner {
                        candidate: a.candidate.clone(),
                        value: a.value,
                        at: now,
                    });
                    r.since_gain = 0;
                } else {
                    r.since_gain += 1;
                }
            }
            r.push(now, Kind::Trial, None, Some(&a));
            r.measurements.push(a);
            r.previous_worker = r.active.take().map(|a| a.worker);
            r.close_if_exhausted(now);
            Ok(())
        })
    }

    /// Explicit host termination preserves any earlier winner.
    pub fn finish(&mut self, seq: usize) -> Result<Snapshot> {
        self.update(seq, |_, r, now, _, _| {
            if r.outstanding() {
                return Err(denied("Resolve the active attempt first."));
            }
            r.finish(now, Reason::Completed);
            Ok(())
        })
    }

    pub fn wait(&mut self, seq: usize, reason: Reason) -> Result<Snapshot> {
        if !matches!(
            reason,
            Reason::Ci | Reason::Build | Reason::Approval | Reason::Missing
        ) {
            return Err(invalid("Not a wait."));
        }
        self.update(seq, |_, r, now, _, _| {
            r.push(now, Kind::Wait, Some(reason), None);
            Ok(())
        })
    }

    fn load(&self) -> Result<Run> {
        verify_schema(self.conn)?;
        let tx = self.conn.unchecked_transaction()?;
        owner(&tx, self.mission, self.owner)?;
        let r = required(&tx, self.mission)?;
        tx.commit()?;
        Ok(r)
    }

    pub fn observe(&self) -> Result<Snapshot> {
        Ok(self.load()?.snapshot(self.now))
    }

    /// Return a bounded local JSONL snapshot. The host owns the approved destination.
    pub fn export(&self) -> Result<String> {
        let r = self.load()?;
        if !r.export {
            return Err(denied("Local measurement export disabled."));
        }
        let mut out = String::new();
        for (i, e) in r.events.iter().enumerate() {
            let mut row = serde_json::json!({"v":1,"seq":i+1,"mission":reference(self.mission),
                "event":reference(&format!("{}:{i}",self.mission)),"strategy":r.strategy,"goal":r.goal});
            row.as_object_mut()
                .unwrap()
                .extend(serde_json::to_value(e)?.as_object().unwrap().clone());
            let line = json(&row)?;
            if line.len() >= 4096 {
                return Err(invalid("Measurement record too large."));
            }
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }
}

pub(crate) fn loop_progress(
    c: &mut Connection,
    actor: &str,
    id: &str,
    previous: usize,
    seq: usize,
    now: u64,
) -> Result<(u32, Option<crate::automation::LoopStopReason>)> {
    use crate::automation::LoopStopReason as Stop;
    let tx = c.transaction()?;
    owner(&tx, id, actor)?;
    let r = required(&tx, id)?;
    let e = r
        .events
        .last()
        .ok_or_else(|| invalid("Missing measurement."))?;
    if seq <= previous
        || seq != r.seq()
        || r.pool.as_ref().is_some_and(|p| !p.has_event)
        || now < e.at
        || !matches!(e.kind, Kind::Wait | Kind::Trial | Kind::Stop)
    {
        return Err(denied("Stale measurement receipt."));
    }
    if r.pool
        .as_ref()
        .is_some_and(|p| p.attempts(true).next().is_some())
        && r.stop.is_none()
    {
        return Ok((0, Some(Stop::AmbiguousEffect)));
    }
    let stop = match e.reason {
        Some(Reason::Emergency) => Some(Stop::EmergencyStop),
        Some(Reason::Revoked | Reason::Cancelled) => Some(Stop::Cancelled),
        Some(Reason::UnknownEffect) => Some(Stop::AmbiguousEffect),
        Some(Reason::Approval) => Some(Stop::ApprovalRequired),
        Some(Reason::Target | Reason::Completed) => Some(Stop::MeasurementStopped),
        Some(Reason::Duration) => Some(Stop::MaxDuration),
        Some(Reason::Attempts | Reason::Resources) => Some(Stop::MaxIterations),
        Some(Reason::Plateau) => Some(Stop::NoProgress),
        _ if now >= r.started + r.goal.seconds => Some(Stop::MaxDuration),
        _ => None,
    };
    let streak = if e.validation == Some(Validation::Passed) {
        r.since_gain
    } else {
        0
    };
    tx.commit()?;
    Ok((streak, stop))
}

pub(crate) fn brief(c: &Connection, id: &str, now: u64) -> Result<String> {
    let Some(r) = read(c, id)? else {
        return Ok("Budget and verified result: unavailable.".into());
    };
    Ok(render_brief(&r, now))
}

fn render_brief(r: &Run, now: u64) -> String {
    let s = r.snapshot(now);
    format!(
        "Budget: {} s, {} attempts, {} units remaining. Verified result: {}. Next target: {}.",
        s.remaining_seconds,
        s.remaining_attempts,
        s.remaining_resources,
        s.best.map_or_else(
            || "none".into(),
            |b| format!("{} {:?} ({})", b.value, r.goal.unit, b.candidate.0)
        ),
        s.next_target
            .map_or_else(|| "none".into(), |t| t.to_string())
    )
}

#[cfg(test)]
mod tests;
