// SPDX-License-Identifier: Apache-2.0
// Measurement-only code inserted into the existing opt-in Windows qualification module.
// It does not dispatch workstation tools, contact providers, or open operator state.
fn step5_size_capture(router: &Router, profile: &str, sequence: usize, expected: usize) {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::time::Instant;

    const PROTOCOL: &str = "2025-11-25";
    let out = PathBuf::from(std::env::var_os("AB_EVAL_OUT").unwrap());
    let sync = |message: &Value| router.handle_str(&message.to_string());
    let initialize: Value = serde_json::from_str(&sync(&json!({
        "jsonrpc":"2.0", "id":0, "method":"initialize",
        "params":{"protocolVersion":PROTOCOL,"clientInfo":{"name":"local-size-probe","version":"1"},"capabilities":{}}
    })).unwrap()).unwrap();
    assert_eq!(initialize["result"]["protocolVersion"], PROTOCOL);
    assert!(sync(&json!({"jsonrpc":"2.0","method":"notifications/initialized"})).is_none());
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string();
    for temperature in ["cold", "warm"] {
        let start = Instant::now();
        let wire = router.handle_str(&request).unwrap();
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        let reply: Value = serde_json::from_str(&wire).unwrap();
        assert!(reply.get("error").is_none());
        assert_eq!(reply["id"], 1);
        assert!(reply["result"].get("nextCursor").is_none());
        let tools = reply["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), expected);
        let names: BTreeSet<_> = tools.iter().map(|tool| tool["name"].as_str().unwrap()).collect();
        assert_eq!(names.len(), expected);
        let compact = serde_json::to_vec(tools).unwrap();
        let largest = tools.iter().max_by_key(|tool| serde_json::to_vec(tool).unwrap().len()).unwrap();
        let mut sizes: Vec<usize> = tools.iter().map(|tool| serde_json::to_vec(tool).unwrap().len()).collect();
        sizes.sort_unstable();
        let n = sizes.len();
        assert_eq!(compact.len(), sizes.iter().sum::<usize>() + n + 1);
        let snapshot = out.join(format!("{profile}.json"));
        let wrapped = serde_json::to_vec(&json!({"tools":tools})).unwrap();
        if sequence == 1 && temperature == "cold" {
            std::fs::OpenOptions::new().create_new(true).write(true).open(&snapshot).unwrap().write_all(&wrapped).unwrap();
        } else {
            assert_eq!(std::fs::read(&snapshot).unwrap(), wrapped);
        }
        let hex = |b: &[u8]| Sha256::digest(b).iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let row = json!({
            "profile":profile, "sequence":sequence, "first_or_repeat":temperature, "count":n,
            "tools_array_bytes":compact.len(), "tool_median_bytes":(sizes[(n-1)/2]+sizes[n/2]) as f64/2.0,
            "tool_max_bytes":sizes[n-1], "tool_max_name":largest["name"], "application_jsonrpc_bytes":wire.len(),
            "tools_array_sha256":hex(&compact), "application_jsonrpc_sha256":hex(wire.as_bytes()),
            "elapsed_router_ns":elapsed_ns, "network_bytes":null, "tokens":null
        });
        writeln!(std::fs::OpenOptions::new().append(true).create(true).open(out.join("runs.jsonl")).unwrap(), "{row}").unwrap();
    }
}

#[test]
fn step5_catalogue_size_sample() {
    use crate::catalogue_selection::CatalogueSelection as Sel;

    let edition = crate::capability_manifest::DOCUMENTED_CATALOGUE_SHA256;
    let mut seed = bench(false, false, |_, _| {});
    seed.selected["catalogue_sha256"] = json!(edition);
    let built = attach(&seed);
    let baseline: Vec<_> = built.runtime.router.published_tools().into_iter().cloned().collect();
    built.manifest.verify_catalogue(&baseline).unwrap();
    assert_eq!(catalogue_digest(&baseline).unwrap(), edition);
    shutdown(built, &seed.db);
    for (name, count, preset) in [
        ("unified", 46, Sel::Unified), ("mission-focus", 10, Sel::MissionFocus), ("core", 19, Sel::Core),
        ("code", 19, Sel::Code), ("desktop", 10, Sel::Desktop), ("automation", 18, Sel::Automation),
        ("extensions", 6, Sel::Extensions)
    ] {
        let mut expected: Vec<_> = baseline.iter().filter(|d| preset.allows(&d.name)).cloned().collect();
        if preset == Sel::MissionFocus {
            expected.extend(crate::mission_focus::definitions());
            crate::actor_proof::advertise(&mut expected);
            crate::mission_focus::document(&mut expected);
        }
        let seal = catalogue_digest(&expected).unwrap();
        assert_eq!(expected.len(), count);
        for seq in 1..=3 {
            let mut b = bench(false, false, |_, _| {});
            if preset == Sel::MissionFocus {
                let mut db = CoreDatabase::open_existing(&b.db).unwrap();
                let conn = db.connection_mut();
                let owner = agent_bridge_missions::create_context(conn).unwrap();
                let mission = agent_bridge_missions::dispatch_tool(conn, "agent_bridge_mission_create", &json!({
                    "actor_context_handle":owner.context_handle, "goal":"Synthetic catalogue fixture", "idempotency_key":"local-fixture"
                })).unwrap();
                b.selected["focused_mission_id"] = mission["mission_id"].clone();
            }
            b.selected["catalogue"] = json!(preset.name());
            b.selected["catalogue_sha256"] = json!(seal);
            let attached = attach(&b);
            let actual: Vec<_> = attached.runtime.router.published_tools().into_iter().cloned().collect();
            attached.manifest.verify_catalogue(&actual).unwrap();
            assert_eq!(catalogue_digest(&actual).unwrap(), seal);
            step5_size_capture(&attached.runtime.router, name, seq, count);
            shutdown(attached, &b.db);
        }
    }
    for (name, writable, count) in [("stdio-read", false, 22), ("stdio-write", true, 27)] {
        for seq in 1..=3 {
            let b = bench(false, false, |_, _| {});
            let mut supervisors = Vec::new();
            let profile = if writable { DesktopProfile::WorkspaceWrite } else { DesktopProfile::ReadOnly };
            let (router, db) = super::open_qualified(&b.db, Some(super::Workspace {
                root: b.workspace.clone(), write_files: writable, profile
            }), None, None, None, None, None, Sel::Unified, super::MissionTransport::Foreground, &mut supervisors).unwrap();
            step5_size_capture(&router, name, seq, count);
            drop(router);
            for supervisor in supervisors.iter_mut().rev() { supervisor.shutdown().unwrap(); }
            drop(supervisors); drop(db);
        }
    }
}
