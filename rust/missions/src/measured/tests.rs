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
