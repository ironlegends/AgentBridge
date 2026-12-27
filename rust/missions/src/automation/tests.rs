    use super::*;
    use crate::mission::{create_mission, CreateMissionRequest};
    use crate::store::{create_context, new_id};
    use crate::subtask::{create_subtask, update_subtask, CreateSubtaskRequest, UpdateSubtaskRequest};
    use agent_bridge_core::CoreDatabase;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    struct TempDb {
        dir: PathBuf,
        db: Arc<Mutex<CoreDatabase>>,
    }

    impl TempDb {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp = std::env::temp_dir();
            #[cfg(unix)]
            let temp = temp.canonicalize().expect("physical temporary directory");
            let dir = temp.join(format!(
                "ab-missions-auto-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let core = CoreDatabase::initialize_new(&dir.join("core.db")).unwrap();
            Self { dir, db: Arc::new(Mutex::new(core)) }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct ScriptedExecutor<F>(F);
    impl<F> LoopExecutor for ScriptedExecutor<F>
    where
        F: Fn(&IterationRequest) -> IterationOutcome + Send + Sync,
    {
        fn admit_template(&self, _: &str) -> Result<(), &'static str> { Ok(()) }
        fn run_iteration(&self, request: &IterationRequest) -> IterationOutcome {
            (self.0)(request)
        }
    }

    fn approved_agents(max_concurrent: usize) -> ValidatedAgentsCatalogue {
        let raw = serde_json::json!({
            "version": 1,
            "max_concurrent": max_concurrent,
            "definitions": [{
                "name": "maint-worker",
                "approved": true,
                "executable": "C:\\Program Files\\Agent\\worker.exe",
                "sha256": "a".repeat(64),
                "arguments": ["--safe"],
                "model": "gpt-5",
                "effort": "medium",
                "max_concurrent": max_concurrent
            }]
        });
        ValidatedAgentsCatalogue::decode(raw.to_string().as_bytes()).unwrap()
    }

    fn sample_schedule(id: &str, rule: ScheduleRule, missed: MissedRunPolicy) -> ScheduleConfig {
        ScheduleConfig {
            id: id.into(),
            label: format!("Schedule {id}"),
            enabled: true,
            definition: "maint-worker".into(),
            profile: AutomationProfile::WorkspaceWrite,
            rule,
            missed_policy: missed,
            mission_template: Some(MissionTemplate {
                goal: "Verify local repository hygiene".into(),
                subtasks: vec!["Step one".into(), "Step two".into()],
            }),
            existing_mission: None,
            loop_limits: LoopLimits {
                max_iterations: 8,
                max_duration_secs: 600,
                no_progress_limit: 2,
                repeated_error_limit: 2,
            },
        }
    }

    #[test]
    fn template_refusal_and_entry_guards_leave_core_unchanged() {
        fn counts(db: &Mutex<CoreDatabase>) -> Vec<i64> {
            let guard=db.lock().unwrap();
            ["agent_contexts","missions","operations","executions","events","mission_checkpoints",
                "mission_memberships","mission_steps"].iter().map(|table|
                guard.connection().query_row(&format!("SELECT COUNT(*) FROM {table}"),[],
                    |row|row.get(0)).unwrap()).collect()
        }
        struct Refusing;
        impl LoopExecutor for Refusing {
            fn run_iteration(&self, _: &IterationRequest) -> IterationOutcome {
                panic!("a refused template must not execute")
            }
        }
        let env=TempDb::new("entry-refusal");
        let before=counts(&env.db);
        let clock=ManualClock::new(1_700_000_000);
        let admitted=ScriptedExecutor(|_: &IterationRequest|panic!("entry guard must refuse"));
        let run=|executor: &dyn LoopExecutor, ceiling, active, stopped| {
            run_goal_loop(&env.db,GoalLoopConfig {
                schedule_id:Some("fixture".into()),definition_name:"maint-worker".into(),
                target:GoalLoopTarget::Template(MissionTemplate {
                    goal:"Fixture".into(),subtasks:vec!["One".into(),"Two".into()],
                }),
                locked_profile:AutomationProfile::FullControl,startup_ceiling:ceiling,
                limits:LoopLimits::default(),clock:&clock,executor,
                handoff:&MinimalRedactedHandoff,notifier:&NoopNotifier,
                emergency_flag:&||stopped,active_profile:&||Ok(active),
            }).unwrap()
        };
        let refused=run(&Refusing,AutomationProfile::FullControl,AutomationProfile::FullControl,false);
        assert_eq!(refused.stop_reason,LoopStopReason::ExecutorUnavailable);
        assert_eq!(refused.detail_code.as_deref(),Some("AGENT_MAINTENANCE_TEMPLATE_REFUSED"));
        assert!(refused.mission_id.is_empty() && refused.events.is_empty());
        assert_eq!(refused.iterations,0);
        assert_eq!(run(&admitted,AutomationProfile::WorkspaceWrite,AutomationProfile::FullControl,false)
            .stop_reason,LoopStopReason::ProfileCeilingExceeded);
        assert_eq!(run(&admitted,AutomationProfile::FullControl,AutomationProfile::WorkspaceWrite,false)
            .stop_reason,LoopStopReason::ProfileDowngraded);
        assert_eq!(run(&admitted,AutomationProfile::FullControl,AutomationProfile::FullControl,true)
            .stop_reason,LoopStopReason::EmergencyStop);
        write_emergency_stop(env.db.lock().unwrap().connection(),true,clock.now_unix_secs()).unwrap();
        assert_eq!(run(&admitted,AutomationProfile::FullControl,AutomationProfile::FullControl,false)
            .stop_reason,LoopStopReason::EmergencyStop);
        assert_eq!(counts(&env.db),before);
    }

    #[test]
    fn goal_loop_completes_unfinished_mission_and_records_checkpoints() {
        let env = TempDb::new("complete");
        let clock = ManualClock::new(1_700_000_000);
        let emergency = AtomicBool::new(false);
        let handoff = MinimalRedactedHandoff;
        let notifier = NoopNotifier;
        let executor = ScriptedExecutor(|req: &IterationRequest| {
            clock.advance(5);
            IterationOutcome::Progressed {
                completed_subtask_ids: vec![req.open_subtask_ids[0].clone()],
                note_code: "step_done",
            }
        });

        let summary = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "maint-worker".into(),
                target: GoalLoopTarget::Template(MissionTemplate {
                    goal: "Complete two maintenance steps".into(),
                    subtasks: vec!["First check".into(), "Second check".into()],
                }),
                locked_profile: AutomationProfile::WorkspaceWrite,
                startup_ceiling: AutomationProfile::FullControl,
                limits: LoopLimits::default(),
                clock: &clock,
                executor: &executor,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| emergency.load(Ordering::Acquire),
                active_profile: &|| Ok(AutomationProfile::WorkspaceWrite),
            },
        )
        .unwrap();

        assert_eq!(summary.stop_reason, LoopStopReason::Completed);
        assert_eq!(summary.iterations, 2);
        assert_eq!(summary.events.len(), 2);

        let guard = env.db.lock().unwrap();
        let status: String = guard
            .connection()
            .query_row(
                "SELECT status FROM missions WHERE mission_id=?1",
                [&summary.mission_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, "completed");
        let cp_count: i64 = guard
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM mission_checkpoints WHERE mission_id=?1",
                [&summary.mission_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(cp_count >= 3);
    }

    #[test]
    fn loop_enforces_all_mandatory_stop_conditions_deterministically() {
        let handoff = MinimalRedactedHandoff;
        let notifier = NoopNotifier;

        // 1. MaxIterations
        {
            let env = TempDb::new("max-iter");
            let clock = ManualClock::new(1_700_000_000);
            let emergency = AtomicBool::new(false);
            let exec = ScriptedExecutor(|_: &IterationRequest| IterationOutcome::NoChange { note_code: "idle" });
            let summary = run_goal_loop(
                &env.db,
                GoalLoopConfig {
                    schedule_id: None,
                    definition_name: "maint-worker".into(),
                    target: GoalLoopTarget::Template(MissionTemplate {
                        goal: "Test max iterations".into(),
                        subtasks: vec!["Task".into()],
                    }),
                    locked_profile: AutomationProfile::ReadOnly,
                    startup_ceiling: AutomationProfile::ReadOnly,
                    limits: LoopLimits {
                        max_iterations: 2,
                        max_duration_secs: 600,
                        no_progress_limit: 5,
                        repeated_error_limit: 5,
                    },
                    clock: &clock,
                    executor: &exec,
                    handoff: &handoff,
                    notifier: &notifier,
                    emergency_flag: &|| emergency.load(Ordering::Acquire),
                    active_profile: &|| Ok(AutomationProfile::ReadOnly),
                },
            )
            .unwrap();
            assert_eq!(summary.stop_reason, LoopStopReason::MaxIterations);
            assert_eq!(summary.iterations, 2);
        }

        // 2. MaxDuration
        {
            let env = TempDb::new("max-dur");
            let clock = ManualClock::new(1_700_000_000);
            let emergency = AtomicBool::new(false);
            let exec = ScriptedExecutor(|_: &IterationRequest| {
                clock.advance(61);
                IterationOutcome::NoChange { note_code: "slow" }
            });
            let summary = run_goal_loop(
                &env.db,
                GoalLoopConfig {
                    schedule_id: None,
                    definition_name: "maint-worker".into(),
                    target: GoalLoopTarget::Template(MissionTemplate {
                        goal: "Test max duration".into(),
                        subtasks: vec!["Task".into()],
                    }),
                    locked_profile: AutomationProfile::ReadOnly,
                    startup_ceiling: AutomationProfile::ReadOnly,
                    limits: LoopLimits {
                        max_iterations: 10,
                        max_duration_secs: 60,
                        no_progress_limit: 10,
                        repeated_error_limit: 5,
                    },
                    clock: &clock,
                    executor: &exec,
                    handoff: &handoff,
                    notifier: &notifier,
                    emergency_flag: &|| emergency.load(Ordering::Acquire),
                    active_profile: &|| Ok(AutomationProfile::ReadOnly),
                },
            )
            .unwrap();
            assert_eq!(summary.stop_reason, LoopStopReason::MaxDuration);
            assert_eq!(summary.iterations, 1);
        }

        // 3. NoProgress (even with bogus subtask IDs claimed progressed)
        {
            let env = TempDb::new("no-progress");
            let clock = ManualClock::new(1_700_000_000);
            let emergency = AtomicBool::new(false);
            let exec = ScriptedExecutor(|_: &IterationRequest| IterationOutcome::Progressed {
                completed_subtask_ids: vec!["sub_nonexistent_00000000000000000000".into()],
                note_code: "bogus",
            });
            let summary = run_goal_loop(
                &env.db,
                GoalLoopConfig {
                    schedule_id: None,
                    definition_name: "maint-worker".into(),
                    target: GoalLoopTarget::Template(MissionTemplate {
                        goal: "Test no progress".into(),
                        subtasks: vec!["Real task".into()],
                    }),
                    locked_profile: AutomationProfile::ReadOnly,
                    startup_ceiling: AutomationProfile::ReadOnly,
                    limits: LoopLimits {
                        max_iterations: 10,
                        max_duration_secs: 600,
                        no_progress_limit: 2,
                        repeated_error_limit: 5,
                    },
                    clock: &clock,
                    executor: &exec,
                    handoff: &handoff,
                    notifier: &notifier,
                    emergency_flag: &|| emergency.load(Ordering::Acquire),
                    active_profile: &|| Ok(AutomationProfile::ReadOnly),
                },
            )
            .unwrap();
            assert_eq!(summary.stop_reason, LoopStopReason::NoProgress);
            assert_eq!(summary.iterations, 2);
        }

        // 4. ApprovalRequired (stops immediately, never auto-granted)
        {
            let env = TempDb::new("approval");
            let clock = ManualClock::new(1_700_000_000);
            let emergency = AtomicBool::new(false);
            let exec = ScriptedExecutor(|_: &IterationRequest| IterationOutcome::ApprovalRequired {
                reason_code: "needs_operator_consent".into(),
            });
            let summary = run_goal_loop(
                &env.db,
                GoalLoopConfig {
                    schedule_id: None,
                    definition_name: "maint-worker".into(),
                    target: GoalLoopTarget::Template(MissionTemplate {
                        goal: "Test approval stop".into(),
                        subtasks: vec!["Task".into()],
                    }),
                    locked_profile: AutomationProfile::WorkspaceWrite,
                    startup_ceiling: AutomationProfile::FullControl,
                    limits: LoopLimits::default(),
                    clock: &clock,
                    executor: &exec,
                    handoff: &handoff,
                    notifier: &notifier,
                    emergency_flag: &|| emergency.load(Ordering::Acquire),
                    active_profile: &|| Ok(AutomationProfile::FullControl),
                },
            )
            .unwrap();
            assert_eq!(summary.stop_reason, LoopStopReason::ApprovalRequired);
            assert_eq!(summary.iterations, 1);
            assert_eq!(summary.detail_code.as_deref(), Some("needs_operator_consent"));
        }

        // 5. RepeatedError + redaction of unsafe error strings
        {
            let env = TempDb::new("rep-err");
            let clock = ManualClock::new(1_700_000_000);
            let emergency = AtomicBool::new(false);
            let exec = ScriptedExecutor(|_: &IterationRequest| IterationOutcome::Error {
                error_code: "https://secret.invalid/?token=abc".into(),
            });
            let summary = run_goal_loop(
                &env.db,
                GoalLoopConfig {
                    schedule_id: None,
                    definition_name: "maint-worker".into(),
                    target: GoalLoopTarget::Template(MissionTemplate {
                        goal: "Test repeated error".into(),
                        subtasks: vec!["Task".into()],
                    }),
                    locked_profile: AutomationProfile::ReadOnly,
                    startup_ceiling: AutomationProfile::ReadOnly,
                    limits: LoopLimits {
                        max_iterations: 10,
                        max_duration_secs: 600,
                        no_progress_limit: 10,
                        repeated_error_limit: 2,
                    },
                    clock: &clock,
                    executor: &exec,
                    handoff: &handoff,
                    notifier: &notifier,
                    emergency_flag: &|| emergency.load(Ordering::Acquire),
                    active_profile: &|| Ok(AutomationProfile::ReadOnly),
                },
            )
            .unwrap();
            assert_eq!(summary.stop_reason, LoopStopReason::RepeatedError);
            assert_eq!(summary.iterations, 2);
            assert_eq!(summary.detail_code.as_deref(), Some("unexpected-error"));
        }
    }

    #[test]
    fn emergency_stop_and_profile_downgrade_halt_loop_and_bound_events() {
        let env = TempDb::new("emergency-downgrade");
        let handoff = MinimalRedactedHandoff;
        let notifier = NoopNotifier;
        let clock = ManualClock::new(1_700_000_000);

        // SQLite emergency stop halts immediately before first iteration
        {
            let guard = env.db.lock().unwrap();
            write_emergency_stop(guard.connection(), true, 1_700_000_000).unwrap();
        }
        let emergency = AtomicBool::new(false);
        let calls = AtomicUsize::new(0);
        let exec = ScriptedExecutor(|_: &IterationRequest| {
            calls.fetch_add(1, Ordering::SeqCst);
            IterationOutcome::NoChange { note_code: "never" }
        });
        let halted = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "maint-worker".into(),
                target: GoalLoopTarget::Template(MissionTemplate {
                    goal: "Emergency stop check".into(),
                    subtasks: vec!["Task".into()],
                }),
                locked_profile: AutomationProfile::ReadOnly,
                startup_ceiling: AutomationProfile::ReadOnly,
                limits: LoopLimits::default(),
                clock: &clock,
                executor: &exec,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| emergency.load(Ordering::Acquire),
                active_profile: &|| Ok(AutomationProfile::ReadOnly),
            },
        )
        .unwrap();
        assert_eq!(halted.stop_reason, LoopStopReason::EmergencyStop);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Clear emergency stop and test profile downgrade mid-loop + bounded events (> 64)
        {
            let guard = env.db.lock().unwrap();
            write_emergency_stop(guard.connection(), false, 1_700_000_001).unwrap();
        }
        let active = Mutex::new(AutomationProfile::WorkspaceWrite);
        let iter_exec = ScriptedExecutor(|req: &IterationRequest| {
            if req.iteration == 70 {
                *active.lock().unwrap() = AutomationProfile::ReadOnly;
            }
            IterationOutcome::NoChange { note_code: "tick" }
        });
        let downgraded = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "maint-worker".into(),
                target: GoalLoopTarget::Template(MissionTemplate {
                    goal: "Downgrade and bounded event check".into(),
                    subtasks: vec!["Task".into()],
                }),
                locked_profile: AutomationProfile::WorkspaceWrite,
                startup_ceiling: AutomationProfile::FullControl,
                limits: LoopLimits {
                    max_iterations: 80,
                    max_duration_secs: 600,
                    no_progress_limit: 20, // hits no-progress unless reset? Wait: test event cap separately!
                    repeated_error_limit: 5,
                },
                clock: &clock,
                executor: &iter_exec,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| emergency.load(Ordering::Acquire),
                active_profile: &|| Ok(*active.lock().unwrap()),
            },
        )
        .unwrap();
        assert_eq!(downgraded.stop_reason, LoopStopReason::NoProgress);

        // Dedicated profile downgrade on iteration 2
        *active.lock().unwrap() = AutomationProfile::FullControl;
        let downgraded_mid = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "maint-worker".into(),
                target: GoalLoopTarget::Template(MissionTemplate {
                    goal: "Mid-loop profile downgrade".into(),
                    subtasks: vec!["Task".into()],
                }),
                locked_profile: AutomationProfile::FullControl,
                startup_ceiling: AutomationProfile::FullControl,
                limits: LoopLimits::default(),
                clock: &clock,
                executor: &ScriptedExecutor(|req: &IterationRequest| {
                    if req.iteration == 2 {
                        *active.lock().unwrap() = AutomationProfile::WorkspaceWrite;
                    }
                    IterationOutcome::NoChange { note_code: "work" }
                }),
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| emergency.load(Ordering::Acquire),
                active_profile: &|| Ok(*active.lock().unwrap()),
            },
        )
        .unwrap();
        assert_eq!(downgraded_mid.stop_reason, LoopStopReason::ProfileDowngraded);
        assert_eq!(downgraded_mid.iterations, 2);

        // Verify MAX_LOOP_EVENTS cap stays bounded at 64 when > 64 iterations execute cleanly.
        let subtasks: Vec<String> = (1..=13).map(|i| format!("Subtask {i}")).collect();
        let bounded = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "maint-worker".into(),
                target: GoalLoopTarget::Template(MissionTemplate {
                    goal: "Bounded event log".into(),
                    subtasks,
                }),
                locked_profile: AutomationProfile::ReadOnly,
                startup_ceiling: AutomationProfile::ReadOnly,
                limits: LoopLimits {
                    max_iterations: 70,
                    max_duration_secs: 3600,
                    no_progress_limit: 6,
                    repeated_error_limit: 5,
                },
                clock: &clock,
                executor: &ScriptedExecutor(|req: &IterationRequest| {
                    if req.iteration % 5 == 0 && !req.open_subtask_ids.is_empty() {
                        IterationOutcome::Progressed {
                            completed_subtask_ids: vec![req.open_subtask_ids[0].clone()],
                            note_code: "step",
                        }
                    } else {
                        IterationOutcome::NoChange { note_code: "wait" }
                    }
                }),
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| emergency.load(Ordering::Acquire),
                active_profile: &|| Ok(AutomationProfile::ReadOnly),
            },
        )
        .unwrap();
        assert_eq!(bounded.stop_reason, LoopStopReason::Completed);
        assert_eq!(bounded.iterations, 65);
        assert_eq!(bounded.events.len(), MAX_LOOP_EVENTS);
        assert!(bounded.events_truncated);
    }

    #[test]
    fn schedule_catalogue_rejects_freeform_fields_and_excess_limits() {
        let bad_cmd = serde_json::json!({
            "version": 1,
            "max_concurrent": 1,
            "schedules": [{
                "id": "nightly",
                "label": "Nightly",
                "enabled": true,
                "definition": "maint-worker",
                "profile": "read-only",
                "rule": { "kind": "every_minutes", "minutes": 60 },
                "missed_policy": "skip",
                "command": "cmd.exe /c whoami",
                "mission_template": { "goal": "Check", "subtasks": ["One"] },
                "loop_limits": { "max_iterations": 2, "max_duration_secs": 60, "no_progress_limit": 2 }
            }]
        });
        assert!(ScheduleCatalogue::decode(bad_cmd.to_string().as_bytes()).is_err());

        let bad_ctx = serde_json::json!({
            "version": 1,
            "max_concurrent": 1,
            "schedules": [{
                "id": "ctx_leak",
                "label": "Bad",
                "enabled": true,
                "definition": "maint-worker",
                "profile": "read-only",
                "rule": { "kind": "daily_utc", "hour": 3, "minute": 0 },
                "missed_policy": "skip",
                "mission_template": { "goal": "Check", "subtasks": ["One"] },
                "loop_limits": { "max_iterations": 2, "max_duration_secs": 60, "no_progress_limit": 2 }
            }]
        });
        assert!(ScheduleCatalogue::decode(bad_ctx.to_string().as_bytes()).is_err());
    }

    #[test]
    fn scheduler_recovers_missed_runs_with_skip_and_run_once_on_start() {
        let env = TempDb::new("restart-recovery");
        let t0 = 1_700_000_400; // Multiple of 300s (every 5 minutes)
        let cat = ScheduleCatalogue {
            version: 1,
            max_concurrent: 2,
            schedules: vec![
                sample_schedule("skip_sched", ScheduleRule::EveryMinutes { minutes: 5 }, MissedRunPolicy::Skip),
                sample_schedule("catch_sched", ScheduleRule::EveryMinutes { minutes: 5 }, MissedRunPolicy::RunOnceOnStart),
            ],
        };
        let mut prior = PersistedSchedulerState::default();
        prior.last_seen_unix = Some(t0);
        prior.schedules.insert(
            "skip_sched".into(),
            PersistedScheduleState { last_scheduled_slot: Some(t0), ..Default::default() },
        );
        prior.schedules.insert(
            "catch_sched".into(),
            PersistedScheduleState { last_scheduled_slot: Some(t0), ..Default::default() },
        );

        // Simulate Bridge offline across 5 missed 5-minute slots (+1500s)
        let t_restart = t0 + 1_500;
        let encoded = prior.encode().unwrap();
        let reloaded = PersistedSchedulerState::decode(&encoded).unwrap();
        let mut sched = AutomationScheduler::new(
            true,
            cat,
            approved_agents(2),
            AutomationProfile::FullControl,
            reloaded,
        );
        {
            let guard = env.db.lock().unwrap();
            sched.recover_on_start(guard.connection(), t_restart).unwrap();
        }

        let due = sched.due_schedule_ids(t_restart);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, "catch_sched");

        // Consume the single catch-up run; calling due_schedule_ids again returns empty.
        let lease = sched.try_begin_run("catch_sched", due[0].1, false, t_restart).unwrap();
        assert!(sched.due_schedule_ids(t_restart).is_empty());
        let dummy_summary = LoopRunSummary {
            mission_id: "mis_00000000000000000000000000000001".into(),
            schedule_id: Some("catch_sched".into()),
            definition_name: "maint-worker".into(),
            locked_profile: AutomationProfile::WorkspaceWrite,
            started_at_utc: format_utc_rfc3339(t_restart),
            finished_at_utc: format_utc_rfc3339(t_restart + 1),
            iterations: 1,
            stop_reason: LoopStopReason::Completed,
            detail_code: None,
            events: Vec::new(),
            events_truncated: false,
        };
        sched.finish_run(lease, &dummy_summary, t_restart + 1);
        assert_eq!(sched.try_begin_run("catch_sched", due[0].1, false, t_restart + 1).err(),
            Some(ScheduleRefusal::SlotAlreadyClaimed));
        let snap = sched.snapshot(t_restart + 1);
        assert_eq!(snap.schedules[0].last_result.as_ref().unwrap().status, ScheduleRunStatus::SkippedMissed);
        assert_eq!(snap.schedules[1].last_result.as_ref().unwrap().status, ScheduleRunStatus::Completed);
    }

    #[test]
    fn scheduler_enforces_single_cycle_per_schedule_and_global_concurrency_ceiling() {
        let env = TempDb::new("concurrency");
        let now = 1_700_000_000;
        let cat = ScheduleCatalogue {
            version: 1,
            max_concurrent: 4, // Bounded down to agents' max_concurrent = 2!
            schedules: vec![
                sample_schedule("s1", ScheduleRule::EveryMinutes { minutes: 10 }, MissedRunPolicy::Skip),
                sample_schedule("s2", ScheduleRule::EveryMinutes { minutes: 10 }, MissedRunPolicy::Skip),
                sample_schedule("s3", ScheduleRule::EveryMinutes { minutes: 10 }, MissedRunPolicy::Skip),
            ],
        };
        let mut sched = AutomationScheduler::new(
            true,
            cat,
            approved_agents(2),
            AutomationProfile::FullControl,
            PersistedSchedulerState::default(),
        );
        {
            let guard = env.db.lock().unwrap();
            sched.recover_on_start(guard.connection(), now).unwrap();
        }
        assert_eq!(sched.effective_max_concurrent(), 2);

        let lease1 = sched.try_begin_run("s1", None, true, now).unwrap();
        // Same schedule overlaps -> refused
        assert_eq!(sched.try_begin_run("s1", None, true, now).err(), Some(ScheduleRefusal::AlreadyRunning));

        // Second distinct schedule fits under cap=2
        let lease2 = sched.try_begin_run("s2", None, true, now).unwrap();
        // Third distinct schedule hits global ceiling -> refused
        assert_eq!(sched.try_begin_run("s3", None, true, now).err(), Some(ScheduleRefusal::ConcurrencyLimitReached));

        let summary1 = LoopRunSummary {
            mission_id: "mis_00000000000000000000000000000002".into(),
            schedule_id: Some("s1".into()),
            definition_name: "maint-worker".into(),
            locked_profile: AutomationProfile::WorkspaceWrite,
            started_at_utc: format_utc_rfc3339(now),
            finished_at_utc: format_utc_rfc3339(now),
            iterations: 1,
            stop_reason: LoopStopReason::Completed,
            detail_code: None,
            events: Vec::new(),
            events_truncated: false,
        };
        sched.finish_run(lease1, &summary1, now + 1);
        // Slot freed -> s3 succeeds
        let lease3 = sched.try_begin_run("s3", None, true, now + 1).unwrap();
        sched.finish_run(lease2, &summary1, now + 2);
        sched.finish_run(lease3, &summary1, now + 2);

        // Profile ceiling check & emergency stop pause
        let above_ceiling_cat = ScheduleCatalogue {
            version: 1,
            max_concurrent: 2,
            schedules: vec![ScheduleConfig {
                profile: AutomationProfile::FullControl,
                ..sample_schedule("high", ScheduleRule::EveryMinutes { minutes: 10 }, MissedRunPolicy::Skip)
            }],
        };
        let mut restricted = AutomationScheduler::new(
            true,
            above_ceiling_cat,
            approved_agents(2),
            AutomationProfile::WorkspaceWrite,
            PersistedSchedulerState::default(),
        );
        assert_eq!(
            restricted.try_begin_run("high", None, true, now).err(),
            Some(ScheduleRefusal::ProfileCeilingExceeded)
        );
        {
            let guard = env.db.lock().unwrap();
            restricted.set_emergency_stop(guard.connection(), true, now).unwrap();
        }
        assert!(restricted.is_emergency_stopped());
        assert_eq!(
            restricted.try_begin_run("high", None, true, now).err(),
            Some(ScheduleRefusal::EmergencyStopped)
        );
    }

    #[test]
    fn handoff_omits_cancelled_subtasks_and_bounds_the_latest_states() {
        let env = TempDb::new("handoff-cancelled");
        let mut guard = env.db.lock().unwrap();
        let conn = guard.connection_mut();
        let actor = create_context(conn).unwrap();
        let handle = &actor.context_handle;
        let marker = "PRIVATE_FIXTURE_TEXT";
        let mission_id = create_mission(conn, handle, CreateMissionRequest {
            goal: marker.into(),
            project_id: None,
            actor_context_handle: handle.clone(),
            operation_id: new_id("op"),
            idempotency_key: "handoff-create".into(),
        }).unwrap().mission_id;

        let mut pending = Vec::new();
        for index in 0..21 {
            let mut sub = create_subtask(conn, handle, CreateSubtaskRequest {
                mission_id: mission_id.clone(),
                goal: format!("{marker} {index}"),
                idempotency_key: format!("handoff-sub-{index}"),
                assignee_context_id: Some(actor.context_id.clone()),
            }).unwrap().subtask;
            let transitions: &[&str] = match index {
                0 => &["cancelled"],
                1 => &["in_progress", "completed"],
                _ => &[],
            };
            for &status in transitions {
                sub = update_subtask(conn, handle, UpdateSubtaskRequest {
                    mission_id: mission_id.clone(),
                    subtask_id: sub.subtask_id,
                    if_revision: sub.revision,
                    status: status.into(),
                    idempotency_key: format!("handoff-{index}-{status}"),
                    summary: Some(marker.into()),
                }).unwrap().subtask;
            }
            if (2..20).contains(&index) {
                pending.push(sub.subtask_id);
            }
            if index >= 19 {
                let projection = MinimalRedactedHandoff.project(conn, &mission_id).unwrap();
                assert!(!projection.handoff.contains(marker));
                let value: serde_json::Value = serde_json::from_str(&projection.handoff).unwrap();
                assert_eq!(value["open_subtasks"], serde_json::json!(pending));
                assert_eq!(value["completed_subtasks"], 1);
                assert_eq!(projection.truncated, index == 20);
                assert_eq!(value["truncated"], projection.truncated);
            }
        }
    }

    #[test]
    fn goal_loop_resumes_existing_unfinished_mission_and_redacts_handoff() {
        let env = TempDb::new("resume-existing");
        let secret_marker = "SECRET_GOAL_TEXT_SHOULD_NOT_LEAK";
        let (mission_id, actor_handle) = {
            let mut guard = env.db.lock().unwrap();
            let conn = guard.connection_mut();
            let actor = create_context(conn).unwrap();
            let mission = create_mission(
                conn,
                &actor.context_handle,
                CreateMissionRequest {
                    goal: format!("Maintenance {secret_marker}"),
                    project_id: None,
                    actor_context_handle: actor.context_handle.clone(),
                    operation_id: new_id("op"),
                    idempotency_key: "resume-create-1".into(),
                },
            )
            .unwrap();
            let sub1 = create_subtask(
                conn,
                &actor.context_handle,
                CreateSubtaskRequest {
                    mission_id: mission.mission_id.clone(),
                    goal: "Already finished step".into(),
                    idempotency_key: "resume-sub-1".into(),
                    assignee_context_id: Some(actor.context_id.clone()),
                },
            )
            .unwrap()
            .subtask;
            let wip = update_subtask(
                conn,
                &actor.context_handle,
                UpdateSubtaskRequest {
                    mission_id: mission.mission_id.clone(),
                    subtask_id: sub1.subtask_id,
                    if_revision: sub1.revision,
                    status: "in_progress".into(),
                    idempotency_key: "resume-wip-1".into(),
                    summary: None,
                },
            )
            .unwrap()
            .subtask;
            update_subtask(
                conn,
                &actor.context_handle,
                UpdateSubtaskRequest {
                    mission_id: mission.mission_id.clone(),
                    subtask_id: wip.subtask_id,
                    if_revision: wip.revision,
                    status: "completed".into(),
                    idempotency_key: "resume-done-1".into(),
                    summary: Some("Done previously".into()),
                },
            )
            .unwrap();
            // Create an unassigned open subtask left over from before restart
            create_subtask(
                conn,
                &actor.context_handle,
                CreateSubtaskRequest {
                    mission_id: mission.mission_id.clone(),
                    goal: "Remaining step".into(),
                    idempotency_key: "resume-sub-2".into(),
                    assignee_context_id: None,
                },
            )
            .unwrap();
            let mut revision = crate::mission::get_mission(conn, &actor.context_handle, &mission.mission_id).unwrap().revision;
            for summary in [
                "loop:older", "handoff:retained", "loop:resume", "handoff:latest",
                "ordinary note one", "ordinary note two", "ordinary note three", "Loop:not-a-marker",
            ] {
                revision = crate::mission::checkpoint_mission(
                    conn, &actor.context_handle, &mission.mission_id, summary, revision,
                ).unwrap().revision;
            }
            (mission.mission_id, actor.context_handle)
        };

        let clock = ManualClock::new(1_700_000_000);
        let emergency = AtomicBool::new(false);
        let handoff = MinimalRedactedHandoff;
        let notifier = NoopNotifier;
        // A refused resume must not append a terminal checkpoint or
        // change the existing mission revision before admission.
        let before = {
            let guard = env.db.lock().unwrap();
            let conn = guard.connection();
            [conn.query_row("SELECT COUNT(*) FROM mission_checkpoints",[],|r|r.get::<_,i64>(0)).unwrap(),
             conn.query_row("SELECT COUNT(*) FROM operations",[],|r|r.get::<_,i64>(0)).unwrap(),
             conn.query_row("SELECT current_revision FROM missions WHERE mission_id=?1",
                [&mission_id],|r|r.get::<_,i64>(0)).unwrap()]
        };
        let refused = run_goal_loop(&env.db, GoalLoopConfig {
            schedule_id:None,definition_name:"maint-worker".into(),
            target:GoalLoopTarget::ExistingMission { mission_id:mission_id.clone(),actor_handle:actor_handle.clone() },
            locked_profile:AutomationProfile::FullControl,startup_ceiling:AutomationProfile::FullControl,
            limits:LoopLimits::default(),clock:&clock,
            executor:&ScriptedExecutor(|_: &IterationRequest|panic!("refused resume must not execute")),
            handoff:&handoff,notifier:&notifier,emergency_flag:&||false,
            active_profile:&||Ok(AutomationProfile::WorkspaceWrite),
        }).unwrap();
        assert_eq!(refused.stop_reason,LoopStopReason::ProfileDowngraded);
        assert_eq!(refused.iterations,0);
        {
            let guard=env.db.lock().unwrap();
            let conn=guard.connection();
            assert_eq!([conn.query_row("SELECT COUNT(*) FROM mission_checkpoints",[],|r|r.get::<_,i64>(0)).unwrap(),
                conn.query_row("SELECT COUNT(*) FROM operations",[],|r|r.get::<_,i64>(0)).unwrap(),
                conn.query_row("SELECT current_revision FROM missions WHERE mission_id=?1",
                    [&mission_id],|r|r.get::<_,i64>(0)).unwrap()],before);
        }
        let seen_handoff = Mutex::new(String::new());
        let exec = ScriptedExecutor(|req: &IterationRequest| {
            *seen_handoff.lock().unwrap() = req.handoff.handoff.clone();
            assert_eq!(req.open_subtask_ids.len(), 1);
            IterationOutcome::Completed { note_code: "resumed_done" }
        });

        let summary = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "maint-worker".into(),
                target: GoalLoopTarget::ExistingMission {
                    mission_id: mission_id.clone(),
                    actor_handle: actor_handle.clone(),
                },
                locked_profile: AutomationProfile::WorkspaceWrite,
                startup_ceiling: AutomationProfile::FullControl,
                limits: LoopLimits::default(),
                clock: &clock,
                executor: &exec,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| emergency.load(Ordering::Acquire),
                active_profile: &|| Ok(AutomationProfile::WorkspaceWrite),
            },
        )
        .unwrap();

        assert_eq!(summary.stop_reason, LoopStopReason::Completed);
        assert_eq!(summary.iterations, 1);
        let captured = seen_handoff.lock().unwrap().clone();
        assert!(!captured.contains(secret_marker));
        assert!(!captured.contains(&actor_handle));
        assert!(captured.len() <= MAX_HANDOFF_BYTES);
        let value: serde_json::Value = serde_json::from_str(&captured).unwrap();
        assert_eq!(value["recent_checkpoints"], serde_json::json!([
            "handoff:latest", "loop:resume", "handoff:retained",
        ]));

        // Verify DailyUtc & WeeklyUtc UTC slot math deterministically.
        let ts_wed_12_00 = 1_700_049_600u64; // 2023-11-15T12:00:00Z (Wednesday)
        let daily = ScheduleRule::DailyUtc { hour: 13, minute: 0 };
        assert_eq!(daily.most_recent_slot(ts_wed_12_00), Some(ts_wed_12_00 - 82_800));
        assert_eq!(daily.next_slot(ts_wed_12_00), Some(ts_wed_12_00 + 3_600));
        let weekly = ScheduleRule::WeeklyUtc { weekday: ScheduleWeekday::Wed, hour: 12, minute: 0 };
        assert_eq!(weekly.most_recent_slot(ts_wed_12_00), Some(ts_wed_12_00));
        assert_eq!(weekly.next_slot(ts_wed_12_00), Some(ts_wed_12_00 + 7 * 86_400));
    }

    #[test]
    fn schedule_catalogue_validates_existing_mission_xor_template_and_preserves_legacy() {
        let legacy = serde_json::json!({
            "version": 1,
            "max_concurrent": 1,
            "schedules": [{
                "id": "legacy",
                "label": "Legacy template schedule",
                "enabled": true,
                "definition": "maint-worker",
                "profile": "workspace-write",
                "rule": { "kind": "every_minutes", "minutes": 15 },
                "missed_policy": "skip",
                "mission_template": { "goal": "Check", "subtasks": ["Step"] },
                "loop_limits": { "max_iterations": 2, "max_duration_secs": 60, "no_progress_limit": 2 }
            }]
        });
        let decoded_legacy = ScheduleCatalogue::decode(legacy.to_string().as_bytes()).unwrap();
        assert!(decoded_legacy.schedules[0].mission_template.is_some());
        assert!(decoded_legacy.schedules[0].existing_mission.is_none());

        let mis = format!("mis_{}", "1".repeat(32));
        let sub = format!("sub_{}", "2".repeat(32));
        let qualified = serde_json::json!({
            "version": 1,
            "max_concurrent": 1,
            "schedules": [{
                "id": "codex-maint",
                "label": "Codex source review",
                "enabled": true,
                "definition": "codex-review",
                "profile": "full-control",
                "rule": { "kind": "every_minutes", "minutes": 30 },
                "missed_policy": "skip",
                "existing_mission": { "mission_id": mis, "subtask_id": sub },
                "loop_limits": { "max_iterations": 1, "max_duration_secs": 120, "no_progress_limit": 1 }
            }]
        });
        let decoded_qual = ScheduleCatalogue::decode(qualified.to_string().as_bytes()).unwrap();
        assert_eq!(decoded_qual.schedules[0].existing_mission.as_ref().unwrap().subtask_id, sub);

        let sched = AutomationScheduler::new(
            true,
            decoded_qual,
            approved_agents(1),
            AutomationProfile::FullControl,
            PersistedSchedulerState::default(),
        );
        let view = &sched.snapshot(1_700_000_000).schedules[0];
        assert_eq!(view.target_mission_id.as_deref(), Some(mis.as_str()));
        assert_eq!(view.target_subtask_id.as_deref(), Some(sub.as_str()));

        let both = serde_json::json!({
            "version": 1,
            "max_concurrent": 1,
            "schedules": [{
                "id": "both",
                "label": "Both",
                "enabled": true,
                "definition": "maint-worker",
                "profile": "full-control",
                "rule": { "kind": "every_minutes", "minutes": 15 },
                "missed_policy": "skip",
                "mission_template": { "goal": "Check", "subtasks": ["Step"] },
                "existing_mission": { "mission_id": mis, "subtask_id": sub },
                "loop_limits": { "max_iterations": 2, "max_duration_secs": 60, "no_progress_limit": 2 }
            }]
        });
        assert!(ScheduleCatalogue::decode(both.to_string().as_bytes()).is_err());

        let neither = serde_json::json!({
            "version": 1,
            "max_concurrent": 1,
            "schedules": [{
                "id": "neither",
                "label": "Neither",
                "enabled": true,
                "definition": "maint-worker",
                "profile": "full-control",
                "rule": { "kind": "every_minutes", "minutes": 15 },
                "missed_policy": "skip",
                "loop_limits": { "max_iterations": 2, "max_duration_secs": 60, "no_progress_limit": 2 }
            }]
        });
        assert!(ScheduleCatalogue::decode(neither.to_string().as_bytes()).is_err());

        let bad_id = serde_json::json!({
            "version": 1,
            "max_concurrent": 1,
            "schedules": [{
                "id": "bad",
                "label": "Bad IDs",
                "enabled": true,
                "definition": "maint-worker",
                "profile": "full-control",
                "rule": { "kind": "every_minutes", "minutes": 15 },
                "missed_policy": "skip",
                "existing_mission": { "mission_id": "ctx_1234", "subtask_id": sub },
                "loop_limits": { "max_iterations": 1, "max_duration_secs": 60, "no_progress_limit": 1 }
            }]
        });
        assert!(ScheduleCatalogue::decode(bad_id.to_string().as_bytes()).is_err());
    }

    #[test]
    fn qualified_existing_subtask_verifies_sqlite_and_never_retries_ambiguous_effect() {
        struct SupervisedExecutor<F>(F);
        impl<F> LoopExecutor for SupervisedExecutor<F>
        where
            F: Fn(&IterationRequest, &IterationControl<'_>) -> IterationOutcome + Send + Sync,
        {
            fn run_iteration(&self, _request: &IterationRequest) -> IterationOutcome {
                unreachable!("supervised path expected")
            }

            fn run_iteration_supervised(
                &self,
                request: &IterationRequest,
                control: &IterationControl<'_>,
            ) -> IterationOutcome {
                (self.0)(request, control)
            }
        }

        let env = TempDb::new("qualified-subtask");
        let handoff = MinimalRedactedHandoff;
        let notifier = NoopNotifier;
        let clock = ManualClock::new(1_700_000_000);
        let (owner_handle, mission_id, sub_id, sub_rev) = {
            let mut guard = env.db.lock().unwrap();
            let conn = guard.connection_mut();
            let actor = create_context(conn).unwrap();
            let mission = create_mission(
                conn,
                &actor.context_handle,
                CreateMissionRequest {
                    goal: "Qualified review".into(),
                    project_id: None,
                    actor_context_handle: actor.context_handle.clone(),
                    operation_id: new_id("op"),
                    idempotency_key: "qual-mis-1".into(),
                },
            )
            .unwrap();
            let sub = create_subtask(
                conn,
                &actor.context_handle,
                CreateSubtaskRequest {
                    mission_id: mission.mission_id.clone(),
                    goal: "Review pinned Rust files".into(),
                    idempotency_key: "qual-sub-1".into(),
                    assignee_context_id: Some(actor.context_id.clone()),
                },
            )
            .unwrap()
            .subtask;
            (actor.context_handle, mission.mission_id, sub.subtask_id, sub.revision)
        };

        let calls = AtomicUsize::new(0);
        let fake_progressed = SupervisedExecutor(|req: &IterationRequest, control: &IterationControl<'_>| {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req.target_subtask_id.as_deref(), Some(sub_id.as_str()));
            assert!(!control.is_emergency_stopped());
            assert!(control.is_profile_valid());
            assert!(!control.is_budget_exhausted());
            IterationOutcome::Progressed {
                completed_subtask_ids: vec![sub_id.clone()],
                note_code: "fake_progressed",
            }
        });
        let unverified = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "codex-review".into(),
                target: GoalLoopTarget::QualifiedExistingSubtask {
                    mission_id: mission_id.clone(),
                    subtask_id: sub_id.clone(),
                },
                locked_profile: AutomationProfile::FullControl,
                startup_ceiling: AutomationProfile::FullControl,
                limits: LoopLimits {
                    max_iterations: 5,
                    max_duration_secs: 600,
                    no_progress_limit: 5,
                    repeated_error_limit: 5,
                },
                clock: &clock,
                executor: &fake_progressed,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| false,
                active_profile: &|| Ok(AutomationProfile::FullControl),
            },
        )
        .unwrap();
        assert_eq!(unverified.stop_reason, LoopStopReason::AmbiguousEffect);
        assert_eq!(unverified.detail_code.as_deref(), Some("AGENT_EFFECT_UNVERIFIED"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        calls.store(0, Ordering::SeqCst);
        let real_complete = SupervisedExecutor(|req: &IterationRequest, _control: &IterationControl<'_>| {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req.target_subtask_id.as_deref(), Some(sub_id.as_str()));
            let mut guard = env.db.lock().unwrap();
            let conn = guard.connection_mut();
            let wip = update_subtask(
                conn,
                &owner_handle,
                UpdateSubtaskRequest {
                    mission_id: mission_id.clone(),
                    subtask_id: sub_id.clone(),
                    if_revision: sub_rev,
                    status: "in_progress".into(),
                    idempotency_key: "qual-wip-1".into(),
                    summary: None,
                },
            )
            .unwrap()
            .subtask;
            update_subtask(
                conn,
                &owner_handle,
                UpdateSubtaskRequest {
                    mission_id: mission_id.clone(),
                    subtask_id: sub_id.clone(),
                    if_revision: wip.revision,
                    status: "completed".into(),
                    idempotency_key: "qual-done-1".into(),
                    summary: Some("Verified receipt".into()),
                },
            )
            .unwrap();
            IterationOutcome::Progressed {
                completed_subtask_ids: vec![sub_id.clone()],
                note_code: "real_done",
            }
        });
        let completed = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "codex-review".into(),
                target: GoalLoopTarget::QualifiedExistingSubtask {
                    mission_id: mission_id.clone(),
                    subtask_id: sub_id.clone(),
                },
                locked_profile: AutomationProfile::FullControl,
                startup_ceiling: AutomationProfile::FullControl,
                limits: LoopLimits {
                    max_iterations: 3,
                    max_duration_secs: 600,
                    no_progress_limit: 2,
                    repeated_error_limit: 2,
                },
                clock: &clock,
                executor: &real_complete,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| false,
                active_profile: &|| Ok(AutomationProfile::FullControl),
            },
        )
        .unwrap();
        assert_eq!(completed.stop_reason, LoopStopReason::Completed);
        assert_eq!(completed.iterations, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let cp_count: i64 = env
            .db
            .lock()
            .unwrap()
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM mission_checkpoints WHERE mission_id=?1",
                [&mission_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cp_count, 0);

        calls.store(0, Ordering::SeqCst);
        let noop_exec = SupervisedExecutor(|_: &IterationRequest, _: &IterationControl<'_>| {
            calls.fetch_add(1, Ordering::SeqCst);
            IterationOutcome::NoChange { note_code: "never" }
        });
        let already = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "codex-review".into(),
                target: GoalLoopTarget::QualifiedExistingSubtask {
                    mission_id: mission_id.clone(),
                    subtask_id: sub_id.clone(),
                },
                locked_profile: AutomationProfile::FullControl,
                startup_ceiling: AutomationProfile::FullControl,
                limits: LoopLimits::default(),
                clock: &clock,
                executor: &noop_exec,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| false,
                active_profile: &|| Ok(AutomationProfile::FullControl),
            },
        )
        .unwrap();
        assert_eq!(already.stop_reason, LoopStopReason::Completed);
        assert_eq!(already.iterations, 0);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn iteration_control_reports_live_budget_emergency_and_downgrade_signals() {
        struct BudgetSupervised<F>(F);
        impl<F> LoopExecutor for BudgetSupervised<F>
        where
            F: Fn(&IterationRequest, &IterationControl<'_>) -> IterationOutcome + Send + Sync,
        {
            fn admit_template(&self, _: &str) -> Result<(), &'static str> { Ok(()) }
            fn run_iteration(&self, _request: &IterationRequest) -> IterationOutcome {
                unreachable!("supervised path expected")
            }
            fn run_iteration_supervised(
                &self,
                request: &IterationRequest,
                control: &IterationControl<'_>,
            ) -> IterationOutcome {
                (self.0)(request, control)
            }
        }

        let env = TempDb::new("iter-control");
        let clock = ManualClock::new(1_700_000_000);
        let handoff = MinimalRedactedHandoff;
        let notifier = NoopNotifier;
        let exec = BudgetSupervised(|_: &IterationRequest, control: &IterationControl<'_>| {
            assert_eq!(control.remaining_duration_secs(), 60);
            clock.advance(60);
            assert!(control.is_budget_exhausted());
            assert_eq!(control.remaining_duration_secs(), 0);
            IterationOutcome::NoChange { note_code: "interrupted_stop_confirmed" }
        });
        let summary = run_goal_loop(
            &env.db,
            GoalLoopConfig {
                schedule_id: None,
                definition_name: "maint-worker".into(),
                target: GoalLoopTarget::Template(MissionTemplate {
                    goal: "Verify live clock control".into(),
                    subtasks: vec!["Step".into()],
                }),
                locked_profile: AutomationProfile::ReadOnly,
                startup_ceiling: AutomationProfile::ReadOnly,
                limits: LoopLimits {
                    max_iterations: 5,
                    max_duration_secs: 60,
                    no_progress_limit: 5,
                    repeated_error_limit: 5,
                },
                clock: &clock,
                executor: &exec,
                handoff: &handoff,
                notifier: &notifier,
                emergency_flag: &|| false,
                active_profile: &|| Ok(AutomationProfile::ReadOnly),
            },
        )
        .unwrap();
        assert_eq!(summary.stop_reason, LoopStopReason::MaxDuration);
        assert_eq!(summary.iterations, 1);
    }
