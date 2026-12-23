//! End-to-end smoke for the disposable worker. Only a synthetic read is brokered.
mod sdk;
mod read_batches;
use sdk::{sdk, MAX_OUTPUT, MAX_SOURCE};
mod guest;
mod worker;
mod worker_limits; // Selected by prepare.py, never a runtime or Cargo switch.
#[cfg(test)]
mod guest_contract;

use std::time::{Duration, Instant};
use serde_json::json;

fn run(
    code: &str, deadline: Instant, cancelled: &(dyn Fn() -> bool + Sync),
    read: impl FnMut(serde_json::Value) -> Result<serde_json::Value, &'static str>,
) -> Result<serde_json::Value, &'static str> {
    worker::run_guarded(code, deadline, cancelled, read, worker_limits::attach, worker_limits::within)
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some(worker::ROLE) {
        if worker_limits::enter().is_err() || worker::serve().is_none() { std::process::exit(1) }
        return
    }
    let deadline = || Instant::now() + Duration::from_secs(10);
    let code = r#"const n=7; return [Date.now(), eval("n * 6"),
        Function("return 42")(), eval("bridge.readFile('fixture').content")]"#;
    let mut calls = 0;
    let value = run(code, deadline(), &|| false, |request| {
        calls += 1;
        assert_eq!(request, json!({"operation":"read_file","path":"fixture"}));
        Ok(json!({"content":"ok"}))
    });
    assert_eq!(value, Ok(json!([0, 42, 42, "ok"])));
    assert_eq!(calls, 1);
    assert_eq!(run(code, deadline(), &|| false, |_| Err("denied")), Err("denied"));
    let mut reads = 0;
    let aggregate = "return Array.from({length:8},()=>JSON.parse(bridge.readFile('s').content).n).reduce((a,n)=>a+n)";
    assert_eq!(run(aggregate, deadline(), &|| false, |_| { reads += 1; Ok(json!({"content":"{\"n\":5}"})) }), Ok(json!(40)));
    assert_eq!(reads, 8);
    assert!(run("return 42", deadline(), &|| true, |_| panic!("unexpected read")).is_err());
    let denied: Result<(), _> = Err(std::io::Error::other("fixture guard refusal"));
    assert!(worker::run_guarded(code, deadline(), &|| false, |_| panic!("post-refusal read"), |_| denied, |_, _| true).is_err());
    let sample = || run("return [Math.random(),Math.random()]", deadline(), &|| false, |_| Err("unexpected read")).unwrap();
    let pair = sample();
    assert_eq!(pair, sample(), "fresh workers must reset their JS-only stream");
    assert_ne!(pair[0], pair[1]);
    for i in 0..2 { assert!((0.0..1.0).contains(&pair[i].as_f64().unwrap())); }
}
