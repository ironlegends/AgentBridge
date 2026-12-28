use super::*;
use crate::{automation::write_emergency_stop, create_context, dispatch_tool};
use agent_bridge_core::CoreDatabase;
use serde_json::{json, Value};

fn goal() -> Goal {
    Goal {
        metric: Metric::Memory,
        unit: Unit::Mib,
        direction: Direction::Min,
        baseline: Some(80),
        target: Some(35),
        noise: 1,
        base: reference("rev"),
        evaluator: reference("checks-v1"),
        workload: reference("work"),
        hardware: reference("cpu"),
        model: Some(reference("fixture")),
        effort: Some(reference("fixed")),
        seconds: 300,
        attempts: 8,
        resources: 80,
    }
}

struct Fixture {
    db: Option<CoreDatabase>,
    path: std::path::PathBuf,
    owner: String,
    workers: Vec<String>,
    id: String,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir();
        #[cfg(unix)]
        let root = root.canonicalize().unwrap();
        let path = root.join(new_id("measured"));
        std::fs::create_dir(&path).unwrap();
        let mut db = CoreDatabase::initialize_new(path.join("core.db")).unwrap();
        let c = db.connection_mut();
        let owner = create_context(c).unwrap().context_handle;
        let mut m = dispatch_tool(
            c,
            "agent_bridge_mission_create",
            &json!({
                "actor_context_handle":owner,"goal":"Optimize #238", "idempotency_key":"metric"
            }),
        )
        .unwrap();
        let id = m["mission_id"].as_str().unwrap().to_owned();
        let mut workers = vec![];
        for _ in 0..3 {
            let w = create_context(c).unwrap();
            m = dispatch_tool(
                c,
                "agent_bridge_mission_grant",
                &json!({"actor_context_handle":owner,
                "mission_id":id,"if_revision":m["revision"],"target_context_id":w.context_id}),
            )
            .unwrap();
            m = dispatch_tool(
                c,
                "agent_bridge_mission_attach",
                &json!({"actor_context_handle":w.context_handle,
                "mission_id":id,"if_revision":m["revision"]}),
            )
            .unwrap();
            workers.push(w.context_handle);
        }
        Self {
            db: Some(db),
            path,
            owner,
            workers,
            id,
        }
    }
    fn host(&mut self, now: u64) -> Host<'_> {
        Host {
            conn: self.db.as_mut().unwrap().connection_mut(),
            owner: &self.owner,
            mission: &self.id,
            revision: 7,
            now,
        }
    }
    fn reopen(&mut self) {
        drop(self.db.take());
        self.db = Some(CoreDatabase::open_existing(self.path.join("core.db")).unwrap());
    }
    fn finish(self) {
        drop(self.db);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

fn assessment(candidate: &str, value: i64, checks: Validation) -> Assessment {
    Assessment {
        candidate: reference(candidate),
        value,
        workload: goal().workload,
        evaluator: goal().evaluator,
        checks,
    }
}

#[test]
fn verified_relay_survives_restart_noise_and_failed_checks() {
    let mut f = Fixture::new();
    let w = f.workers.clone();
    let mut s = f
        .host(100)
        .configure(goal(), Strategy::Relay, vec![65, 50], true)
        .unwrap();
    assert!(f
        .host(100)
        .configure(goal(), Strategy::Relay, vec![], true)
        .is_err());
    for (i, (value, checks)) in [
        (52, Validation::Passed),
        (40, Validation::Failed),
        (51, Validation::Passed),
        (30, Validation::Passed),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 101 + i as u64 * 5;
        let seq = s.seq;
        s = f.host(at).begin(seq, &w[i % 2], 10).unwrap();
        assert!(f.host(at).begin(seq, &w[i % 2], 10).is_err());
        let mut a = assessment(&format!("candidate{i}"), value, checks);
        if i == 3 {
            a.workload = reference("incomparable");
        }
        s = f
            .host(at + 1)
            .assess(s.seq, s.attempt.as_ref().unwrap(), a)
            .unwrap();
        assert_eq!(s.best.as_ref().unwrap().value, 52);
        assert_eq!(s.next_target, Some(50));
        if i == 1 {
            f.reopen();
        }
    }
    let view = f.host(125).observe().unwrap();
    assert_eq!(
        (
            view.best.unwrap().value,
            view.since_gain,
            view.elapsed_since_gain,
            view.remaining_resources
        ),
        (52, 1, 23, 40)
    );
    let args = json!({"actor_context_handle":w[1],"mission_id":f.id,"relay":{"mode":"clean","if_revision":7}});
    let handoff = dispatch_tool(
        f.db.as_mut().unwrap().connection_mut(),
        "agent_bridge_mission_handoff",
        &args,
    )
    .unwrap();
    let text = handoff["handoff"].as_str().unwrap();
    assert!(
        text.contains("52")
            && text.contains("40 units remaining")
            && text.contains(&reference("candidate0").0)
    );
    let output = f.host(125).export().unwrap();
    let events: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 9);
    assert_eq!(events[3]["kind"], "relay");
    assert_eq!(events[8]["validation"], "incomparable");
    for private in [&f.id, &f.owner, &w[0], "Optimize", "candidate0"] {
        assert!(!output.contains(private));
    }
    assert!(output.lines().all(|line| line.len() < 4096));
    f.finish();
}

#[test]
fn waits_and_insufficient_data_are_not_trials_and_hard_stops_win() {
    let mut f = Fixture::new();
    let worker = f.workers[0].clone();
    let g = Goal {
        direction: Direction::Max,
        baseline: None,
        target: None,
        ..goal()
    };
    let mut s = f
        .host(100)
        .configure(g, Strategy::Solo, vec![], false)
        .unwrap();
    for wait in [
        Reason::Ci,
        Reason::Ci,
        Reason::Ci,
        Reason::Build,
        Reason::Approval,
        Reason::Missing,
    ] {
        s = f.host(101).wait(s.seq, wait).unwrap();
        assert_eq!(s.since_gain, 0);
    }
    for (i, v) in [20, 20, 19, 21, 23].into_iter().enumerate() {
        s = f.host(110 + i as u64).begin(s.seq, &worker, 10).unwrap();
        s = f
            .host(111 + i as u64)
            .assess(
                s.seq,
                s.attempt.as_ref().unwrap(),
                assessment(&i.to_string(), v, Validation::Passed),
            )
            .unwrap();
        assert_eq!(s.plateau, i == 3);
    }
    assert_eq!(s.best.unwrap().value, 23);
    assert!(f.host(120).export().is_err());
    write_emergency_stop(f.db.as_ref().unwrap().connection(), true, 120).unwrap();
    let stopped = f.host(120).begin(s.seq, &worker, 10).unwrap();
    assert_eq!(stopped.stop, Some(Reason::Emergency));
    write_emergency_stop(f.db.as_ref().unwrap().connection(), false, 121).unwrap();
    assert!(f.host(122).begin(stopped.seq, &worker, 10).is_err());
    f.finish();
}

#[test]
fn one_reservation_per_generation_and_no_unverified_promotion() {
    let mut f = Fixture::new();
    let worker = f.workers[0].clone();
    f.host(10)
        .configure(goal(), Strategy::Relay, vec![], true)
        .unwrap();
    let path = f.path.join("core.db");
    let guard = std::sync::Barrier::new(2);
    let count = std::thread::scope(|scope| {
        let jobs: Vec<_> = f.workers[0..2]
            .iter()
            .map(|w| {
                let id = &f.id;
                let owner = &f.owner;
                let gate = &guard;
                let db = &path;
                scope.spawn(move || {
                    let mut c = Connection::open(db).unwrap();
                    gate.wait();
                    Host {
                        conn: &mut c,
                        owner,
                        mission: id,
                        revision: 7,
                        now: 11,
                    }
                    .begin(1, w, 10)
                    .is_ok()
                })
            })
            .collect();
        jobs.into_iter()
            .map(|j| usize::from(j.join().unwrap()))
            .sum::<usize>()
    });
    assert_eq!(count, 1);
    let s = f.host(12).observe().unwrap();
    let result = f
        .host(12)
        .assess(
            s.seq,
            &s.attempt.unwrap(),
            assessment("poor", 10, Validation::Unverified),
        )
        .unwrap();
    assert!(result.best.is_none());
    assert_eq!(result.remaining_resources, 70);
    assert!(f.host(12).begin(result.seq, &worker, 71).is_err());
    assert_eq!(
        f.host(310).begin(result.seq, &worker, 1).unwrap().stop,
        Some(Reason::Duration)
    );
    f.finish();
}

#[test]
fn goal_loop_counts_verified_progress_before_a_subtask_finishes() {
    use crate::automation::*;
    use std::sync::Mutex;
    for mode in ["plateau", "finish", "target"] {
        let mut f = Fixture::new();
        dispatch_tool(f.db.as_mut().unwrap().connection_mut(),"agent_bridge_mission_subtask_create",&json!({
        "actor_context_handle":f.owner,"mission_id":f.id,"goal":"Optimize","idempotency_key":"opt"
    })).unwrap();
        let mut h = f.host(10);
        h.revision = 8;
        let mut g = goal();
        if mode == "target" {
            g.target = Some(70);
        }
        h.configure(g, Strategy::Solo, vec![], false).unwrap();
        let db = Mutex::new(f.db.take().unwrap());
        struct Executor<'a>(&'a Mutex<CoreDatabase>, &'a str, &'a str, bool);
        impl LoopExecutor for Executor<'_> {
            fn run_iteration(&self, request: &IterationRequest) -> IterationOutcome {
                let mut db = self.0.lock().unwrap();
                let c = db.connection_mut();
                let revision = fetch_mission(c, &request.mission_id).unwrap().revision;
                let mut host = Host {
                    conn: c,
                    owner: self.1,
                    mission: &request.mission_id,
                    revision,
                    now: 10,
                };
                let s = host.observe().unwrap();
                if self.3 {
                    return IterationOutcome::Measured {
                        seq: host.finish(s.seq).unwrap().seq,
                    };
                }
                let trial = host.begin(s.seq, self.2, 1).unwrap();
                let value = if request.iteration < 3 { 70 } else { 52 };
                let a = assessment(&request.iteration.to_string(), value, Validation::Passed);
                let result = host.assess(trial.seq, &trial.attempt.unwrap(), a).unwrap();
                IterationOutcome::Measured { seq: result.seq }
            }
        }
        let summary = run_goal_loop(
            &db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "fixture".into(),
                target: GoalLoopTarget::ExistingMission {
                    mission_id: f.id.clone(),
                    actor_handle: f.owner.clone(),
                },
                locked_profile: AutomationProfile::WorkspaceWrite,
                startup_ceiling: AutomationProfile::WorkspaceWrite,
                limits: LoopLimits {
                    max_iterations: 7,
                    no_progress_limit: 2,
                    ..Default::default()
                },
                clock: &ManualClock::new(10),
                executor: &Executor(&db, &f.owner, &f.workers[0], mode == "finish"),
                handoff: &MinimalRedactedHandoff,
                notifier: &NoopNotifier,
                emergency_flag: &|| false,
                active_profile: &|| Ok(AutomationProfile::WorkspaceWrite),
            },
        )
        .unwrap();
        if mode == "plateau" {
            assert_eq!(
                (summary.iterations, summary.stop_reason),
                (5, LoopStopReason::NoProgress)
            );
        } else {
            assert_eq!(summary.iterations, 1);
            assert_eq!(summary.stop_reason, LoopStopReason::MeasurementStopped);
            assert!(open_subtasks_exist(db.lock().unwrap().connection(), &f.id).unwrap());
        }
        assert!(summary.events.iter().all(|e| e.completed_delta == 0));
        f.db = Some(db.into_inner().unwrap());
        f.finish();
    }
}
#[test]
fn swarm_reservations_survive_restart_and_keep_the_late_alternative() {
    let mut f = Fixture::new();
    let w = f.workers.clone();
    let mut g = goal();
    g.target = Some(60);
    g.attempts = 2;
    let mut s = f.host(100).configure_swarm(g, vec![], true, 2).unwrap();
    let seed = goal().base;
    assert!(f.host(101).begin(s.seq, &w[0], 10).is_err());
    assert!(f
        .host(101)
        .admit(s.seq, &w[0], "one", &reference("wrong"), 10)
        .is_err());
    let (a, first) = f.host(101).admit(s.seq, &w[0], "one", &seed, 10).unwrap();
    let first = first.unwrap();
    assert!(first.brief.handoff.contains("Relay: clean."));
    assert!(!first.brief.handoff.contains(&w[0]));
    f.reopen();
    assert_eq!(
        f.host(102).observe().unwrap().pending,
        vec![first.id.clone()]
    );
    assert!(f.host(102).admit(a.seq, &w[1], "two", &seed, 10).is_err());
    s = f.host(102).confirm(a.seq, &first.id).unwrap();
    assert!(f.host(102).confirm(a.seq, &first.id).is_err());
    assert!(f.host(102).admit(s.seq, &w[1], "one", &seed, 10).is_err());
    assert!(f.host(102).admit(s.seq, &w[1], "two", &seed, 71).is_err());
    let (b, second) = f.host(102).admit(s.seq, &w[1], "two", &seed, 10).unwrap();
    let second = second.unwrap();
    s = f.host(103).confirm(b.seq, &second.id).unwrap();
    assert!(f.host(103).finish(s.seq).is_err());
    assert!(f.host(103).admit(s.seq, &w[2], "three", &seed, 10).is_err());
    for (attempt, name, value) in [(&first.id, "early", 59), (&second.id, "late", 52)] {
        let a = assessment(name, value, Validation::Passed);
        let eval = f.host(104).evaluate(s.seq, attempt, &a.candidate).unwrap();
        let h = f.host(104);
        assert!(loop_progress(h.conn, h.owner, h.mission, s.seq, eval.seq, 104).is_err());
        assert!(f
            .host(104)
            .evaluate(eval.seq, &second.id, &a.candidate)
            .is_err());
        assert!(f.host(104).assess(s.seq, attempt, a.clone()).is_err());
        assert!(f
            .host(104)
            .assess(
                eval.seq,
                attempt,
                assessment("wrong", 8, Validation::Passed)
            )
            .is_err());
        s = f.host(104).assess(eval.seq, attempt, a.clone()).unwrap();
        let h = f.host(104);
        assert!(loop_progress(h.conn, h.owner, h.mission, eval.seq, s.seq, 104).is_ok());
        assert!(f.host(104).assess(s.seq, attempt, a).is_err());
        assert_eq!(s.stop.is_some(), value == 52);
    }
    f.reopen();
    s = f.host(106).observe().unwrap();
    assert_eq!(
        (s.remaining_resources, s.remaining_attempts, s.stop),
        (60, 0, Some(Reason::Target))
    );
    assert_eq!(s.best.unwrap().candidate, reference("late"));
    assert_eq!(f.host(106).export().unwrap().lines().count(), 6);
    f.finish();
}
#[test]
fn single_slot_requires_fresh_context_and_reconciliation_without_refunds() {
    let mut f = Fixture::new();
    let w = f.workers.clone();
    let mut h = f.host(100);
    assert!(h.configure_swarm(goal(), vec![], true, 0).is_err());
    assert!(h.configure_swarm(goal(), vec![], true, 17).is_err());
    assert!(h.configure(goal(), Strategy::Swarm, vec![], true).is_err());
    let mut s = h.configure_swarm(goal(), vec![], true, 1).unwrap();
    for i in 0..4 {
        let seed = s
            .best
            .as_ref()
            .map_or_else(|| goal().base, |w| w.candidate.clone());
        let (pending, issue) = h.admit(s.seq, &w[0], "left", &seed, 10).unwrap();
        let id = issue.unwrap().id;
        let ack = h.confirm(pending.seq, &id).unwrap();
        assert!(h.admit(ack.seq, &w[1], "right", &seed, 10).is_err());
        let a = assessment(&i.to_string(), 52, Validation::Passed);
        let eval = h.evaluate(ack.seq, &id, &a.candidate).unwrap();
        s = h.assess(eval.seq, &id, a).unwrap();
    }
    let seed = reference("0");
    assert!(s.plateau);
    assert!(h.admit(s.seq, &w[1], "right", &goal().base, 10).is_err());
    assert!(h.admit(s.seq, &w[0], "left", &seed, 10).is_err());
    let (pending, issue) = h.admit(s.seq, &w[1], "right", &seed, 10).unwrap();
    let issue = issue.unwrap();
    assert!(issue
        .brief
        .handoff
        .contains("300 s, 3 attempts, 30 units remaining"));
    assert!(issue.brief.handoff.contains(&seed.0));
    let ack = h.confirm(pending.seq, &issue.id).unwrap();
    let uncertain = h.uncertain(ack.seq, &issue.id).unwrap();
    f.reopen();
    let mut h = f.host(130);
    assert!(h
        .evaluate(uncertain.seq, &issue.id, &reference("x"))
        .is_err());
    let confirmed = h.confirm(uncertain.seq, &issue.id).unwrap();
    assert!(loop_progress(
        h.conn,
        h.owner,
        h.mission,
        uncertain.seq,
        confirmed.seq,
        130
    )
    .is_err());
    let done = h.retire(confirmed.seq, &issue.id).unwrap();
    assert_eq!(
        (
            done.remaining_seconds,
            done.remaining_attempts,
            done.remaining_resources
        ),
        (270, 3, 30)
    );
    assert!(h.confirm(done.seq, &issue.id).is_err());
    let (s, _) = h.admit(done.seq, &w[2], "left", &seed, 30).unwrap();
    let done = h.retire(s.seq, &s.pending[0]).unwrap();
    assert_eq!(done.stop, Some(Reason::Resources));
    f.finish();
}

#[test]
fn stops_and_stale_leases_block_swarm_effects() {
    for reason in [
        Reason::Cancelled,
        Reason::Emergency,
        Reason::Revoked,
        Reason::Duration,
        Reason::Missing,
        Reason::Approval,
    ] {
        let mut f = Fixture::new();
        let w = f.workers[0].clone();
        let mut h = f.host(10);
        h.configure_swarm(goal(), vec![], true, 2).unwrap();
        let (s, d) = h.admit(1, &w, "left", &goal().base, 10).unwrap();
        let id = d.unwrap().id;
        let s = h.confirm(s.seq, &id).unwrap();
        let s = h.evaluate(s.seq, &id, &reference("x")).unwrap();
        match reason {
            Reason::Cancelled => {
                dispatch_tool(h.conn,"agent_bridge_mission_complete",&json!({"actor_context_handle":h.owner,"mission_id":h.mission,"if_revision":7,"idempotency_key":"stop","outcome":"cancelled"})).unwrap();
            }
            Reason::Emergency => write_emergency_stop(h.conn, true, 10).unwrap(),
            Reason::Revoked => {
                let hash = require_context(h.conn, &w).unwrap();
                h.conn
                    .execute(
                        "UPDATE mission_memberships SET state='invited' WHERE context_hash=?1",
                        [hash],
                    )
                    .unwrap();
            }
            Reason::Duration => h.now = 310,
            Reason::Approval => {
                // Ownership changes invalidate both the old authority and its snapshot.
                let context: String = h
                    .conn
                    .query_row(
                        "SELECT context_id FROM agent_contexts WHERE handle_hash=?1",
                        [require_context(h.conn, &w).unwrap()],
                        |r| r.get(0),
                    )
                    .unwrap();
                dispatch_tool(h.conn,"agent_bridge_mission_transfer",&json!({"actor_context_handle":h.owner,"mission_id":h.mission,"target_context_id":context,"if_revision":7})).unwrap();
                h.revision = 8;
                assert!(h
                    .assess(s.seq, &id, assessment("x", 1, Validation::Passed))
                    .is_err());
                h.owner = &w;
                assert!(h
                    .assess(s.seq, &id, assessment("x", 1, Validation::Passed))
                    .is_err());
                f.finish();
                continue;
            }
            _ => {
                h.conn.execute("UPDATE resource_leases SET owner_operation='' WHERE resource_key LIKE 'service:%'",[]).unwrap();
            }
        }
        let result = h.assess(s.seq, &id, assessment("x", 1, Validation::Passed));
        if reason == Reason::Missing {
            assert!(result.is_err());
            assert!(h.observe().unwrap().best.is_none());
        } else {
            let stopped = result.unwrap();
            assert_eq!(stopped.stop, Some(reason));
            assert!(stopped.best.is_none());
        }
        f.finish();
    }
}

#[test]
fn matched_strategies_share_workload_and_caps_across_three_replays() {
    let mut count = 0;
    for _ in 0..3 {
        for strategy in [
            Strategy::Solo,
            Strategy::Relay,
            Strategy::RelayNotes,
            Strategy::Swarm,
        ] {
            let mut f = Fixture::new();
            let w = f.workers.clone();
            let mut g = goal();
            g.attempts = 4;
            g.resources = 40;
            let mut h = f.host(100);
            crate::mission::checkpoint_mission(
                h.conn,
                h.owner,
                h.mission,
                "handoff: complete tests",
                7,
            )
            .unwrap();
            h.revision = 8;
            let swarm = strategy == Strategy::Swarm;
            let mut s = if swarm {
                h.configure_swarm(g, vec![], true, 2)
            } else {
                h.configure(g, strategy, vec![], true)
            }
            .unwrap();
            let cases = [
                ("slow", 74, Validation::Passed),
                ("winner", 52, Validation::Passed),
                ("failed", 40, Validation::Failed),
                ("tie", 53, Validation::Passed),
            ];
            for batch in cases.chunks(if swarm { 2 } else { 1 }) {
                let mut ids = vec![];
                for i in 0..batch.len() {
                    h.now += 1;
                    if swarm {
                        let base = s
                            .best
                            .as_ref()
                            .map_or_else(|| goal().base, |b| b.candidate.clone());
                        let (pending, d) = h
                            .admit(s.seq, &w[i], ["left", "right"][i], &base, 10)
                            .unwrap();
                        let id = d.unwrap().id;
                        s = h.confirm(pending.seq, &id).unwrap();
                        ids.push(id);
                    } else {
                        let i = if strategy == Strategy::Solo {
                            0
                        } else {
                            s.remaining_attempts as usize % 2
                        };
                        if strategy != Strategy::Solo {
                            let notes = strategy == Strategy::RelayNotes;
                            let options = if notes {
                                json!({"mode":"selected","if_revision":8,"checkpoint_revisions":[8]})
                            } else {
                                json!({"mode":"clean","if_revision":8})
                            };
                            let brief = crate::handoff::relay_handoff(
                                h.conn,
                                &w[i],
                                h.mission,
                                &serde_json::from_value(options).unwrap(),
                            )
                            .unwrap();
                            assert_eq!(brief.handoff.contains("unverified"), notes);
                        }
                        s = h.begin(s.seq, &w[i], 10).unwrap();
                        ids.push(s.attempt.clone().unwrap());
                    }
                }
                for (&(name, value, validation), id) in batch.iter().zip(ids) {
                    h.now += 1;
                    let a = assessment(name, value, validation);
                    if swarm {
                        s = h.evaluate(s.seq, &id, &a.candidate).unwrap();
                    }
                    s = h.assess(s.seq, &id, a).unwrap();
                }
            }
            assert_eq!(s.stop, Some(Reason::Attempts));
            assert_eq!(s.best.unwrap().value, 52);
            assert_eq!((s.remaining_attempts, s.remaining_resources), (0, 0));
            assert_eq!(
                h.conn
                    .query_row("SELECT COUNT(*) FROM mission_checkpoints", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                1
            );
            count += h.export().unwrap().lines().count();
            f.finish();
        }
    }
    assert_eq!(count, 120);
}
