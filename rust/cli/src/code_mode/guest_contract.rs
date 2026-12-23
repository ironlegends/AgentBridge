//! Behavior shared by Code Mode programs across fresh worker realms.
use super::guest::run;
use serde_json::json;

#[test]
fn zero_clock_and_dynamic_js_stay_inside_the_call() {
    let result = run(r#"
        const scale = 7;
        return [Date.now(), new Date().getTime(), eval("scale * 6"),
                Function("n", "return n * 7")(6), Function("return typeof bridge")(),
                eval("bridge.readFile('fixture').content"), eval("typeof stringify"),
                this === undefined, eval("this === undefined"), arguments.length, arguments[0],
                performance.now(), performance.timeOrigin];
    "#, |args| {
        assert_eq!(args, json!({"operation":"read_file","path":"fixture"}));
        Some(json!({"content":"ok"}))
    });
    assert_eq!(result, Some(json!([0, 0, 42, 42, "undefined", "ok", "undefined", true, true, 1, {}, 0, 0])));
}

#[test]
fn synchronous_reads_compose_in_a_fresh_guest() {
    let output = run(r#"
        globalThis.mark = 1;
        return bridge.listDirectory("docs").entries.map(e =>
            bridge.readFile(e.path, 0, 1).content.toUpperCase());
    "#, |step| {
        match step["operation"].as_str()? {
            "list_directory" if step["path"] == "docs" => Some(json!({"entries":[{"path":"docs/a"},{"path":"docs/b"}]})),
            "read_file" if step["length"] == 1 => Some(json!({"content":step["path"]})),
            _ => None,
        }
    });
    assert_eq!(output, Some(json!(["DOCS/A","DOCS/B"])));
    let globals = run("return [typeof mark,typeof require,typeof process,typeof fetch,typeof Deno];", |_| None);
    assert_eq!(globals, Some(json!(vec!["undefined"; 5])));
    let sample = || run("return [Math.random(),Math.random()]", |_| None).unwrap();
    let pair = sample();
    assert_eq!(pair, sample());
    assert_ne!(pair[0], pair[1]);
    assert!((0..2).all(|i| (0.0..1.0).contains(&pair[i].as_f64().unwrap())));
}

#[test]
fn aggregate_eight_bounded_documents_before_the_fuel_cutoff() {
    let result = run(r#"
        return Array.from({length:8},(_,i)=>{
            const lines=bridge.readFile('docs/'+i).content.toLowerCase().split('\n');
            return lines.filter(line=>line.includes('ready')).length;
        })
    "#, |_| Some(json!({"content":("Ready ".repeat(16)+"\n").repeat(100)})));
    assert_eq!(result, Some(json!(vec![100;8])));
}

#[test]
fn no_data_on_trap_overflow_or_denied_call() {
    for code in ["for(;;){}", "return 'x'.repeat(100000)", "throw Error('private')",
        "try { bridge.fileInfo('x') } catch {} return 'ignore refusal'",
        "return new ArrayBuffer(1000000000)", "return Promise.resolve(123)"] {
        assert_eq!(run(code, |_| None), None, "{code}");
    }
}
