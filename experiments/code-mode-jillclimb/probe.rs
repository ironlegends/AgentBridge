//! End-to-end smoke for the disposable worker. Only a synthetic read is brokered.
mod sdk;
mod read_batches;
use sdk::{sdk, MAX_OUTPUT, MAX_SOURCE};
mod guest;
mod worker;
#[cfg(test)]
mod guest_contract;

use std::time::{Duration, Instant};
use serde_json::json;

fn main() {
    if std::env::args().nth(1).as_deref() == Some(worker::ROLE) {
        if worker::serve().is_none() { std::process::exit(1) }
        return
    }
    let deadline = || Instant::now() + Duration::from_secs(10);
    let code = r#"const n=7; return [Date.now(), eval("n * 6"),
        Function("return 42")(), eval("bridge.readFile('fixture').content")]"#;
    let mut calls = 0;
    let value = worker::run(code, deadline(), &|| false, |request| {
        calls += 1;
        assert_eq!(request, json!({"operation":"read_file","path":"fixture"}));
        Ok(json!({"content":"ok"}))
    });
    assert_eq!(value, Ok(json!([0, 42, 42, "ok"])));
    assert_eq!(calls, 1);
    assert_eq!(worker::run(code, deadline(), &|| false, |_| Err("denied")), Err("denied"));
}
