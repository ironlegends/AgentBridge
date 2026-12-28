// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

use agent_bridge_gateway::{modern::VERSION, GatewayConfig, McpGateway, ToolCallResult, ToolDefinition, ToolMapHandler};
use serde_json::{json, Value};
use std::sync::{atomic::{AtomicUsize, Ordering}, Arc};

const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAP_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

fn gateway() -> (McpGateway<ToolMapHandler>, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let observed = count.clone();
    let mut handlers = ToolMapHandler::new();
    handlers.register("echo", move |_| {
        observed.fetch_add(1, Ordering::SeqCst);
        let trace = agent_bridge_gateway::trace::current();
        Ok(ToolCallResult::text(trace.as_ref().map_or("synthetic", |c| c.trace_id())))
    });
    let catalog = vec![ToolDefinition::new("echo", None, json!({"type":"object"}))];
    (McpGateway::new(GatewayConfig::new("fixture", "1").with_instructions("test"), catalog, handlers), count)
}

fn req(method: &str, params: Value) -> Value {
    let mut p = params;
    p["_meta"] = json!({(VERSION_KEY): VERSION, (CAP_KEY): {}});
    json!({"jsonrpc":"2.0", "id": 1, "method":method, "params":p})
}

#[test]
fn discovery_and_list_are_stateless() {
    let (gw, count) = gateway();
    let listed = gw.handle_modern(req("tools/list", json!({}))).unwrap().result.unwrap();
    assert_eq!(listed["tools"][0]["name"], "echo");
    assert_eq!(listed["resultType"], "complete");
    assert_eq!(listed["_meta"][INFO_KEY]["name"], "fixture");
    assert_eq!(listed["ttlMs"], 0);
    assert_eq!(listed["cacheScope"], "private");
    let discovered = gw.handle_modern(req("server/discover", json!({}))).unwrap().result.unwrap();
    assert_eq!(discovered["supportedVersions"], json!([VERSION]));
    assert_eq!(discovered["capabilities"], json!({"tools":{}}));
    assert_eq!(discovered["instructions"], "test");
    assert_eq!(discovered["ttlMs"], 0);
    assert_eq!(discovered["cacheScope"], "private");
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn valid_call_reuses_existing_handler_and_catalog() {
    let (gw, count) = gateway();
    let response = gw.handle_modern(req("tools/call", json!({"name":"echo"}))).unwrap().result.unwrap();
    assert_eq!(response["resultType"], "complete");
    assert_eq!(response["content"][0]["text"], "synthetic");
    let unknown = gw.handle_modern(req("tools/call", json!({"name":"not-published"}))).unwrap();
    assert_eq!(unknown.error.unwrap().code, -32602);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[test]
fn malformed_metadata_never_dispatches() {
    let (gw, count) = gateway();
    for meta in [Value::Null, json!({}), json!({(VERSION_KEY): VERSION}), json!({(VERSION_KEY): VERSION, (CAP_KEY): []}), json!({(VERSION_KEY): VERSION, (CAP_KEY): {}, "io.modelcontextprotocol/clientInfo": {"name":"spoof"}})] {
        let mut call = req("tools/call", json!({"name":"echo"}));
        call["params"]["_meta"] = meta;
        assert_eq!(gw.handle_modern(call).unwrap().error.unwrap().code, -32602);
    }
    let mut call = req("tools/call", json!({"name":"echo"}));
    call["params"].as_object_mut().unwrap().remove("_meta");
    assert_eq!(gw.handle_modern(call).unwrap().error.unwrap().code, -32602);
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn wrong_version_returns_structured_error_without_dispatch() {
    let (gw, count) = gateway();
    let mut call = req("tools/call", json!({"name":"echo"}));
    call["params"]["_meta"][VERSION_KEY] = json!("2025-06-18");
    let error = gw.handle_modern(call).unwrap().error.unwrap();
    assert_eq!(error.code, -32022);
    assert_eq!(error.data.unwrap(), json!({"supported":[VERSION], "requested":"2025-06-18"}));
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn modern_rejects_legacy_methods_and_unimplemented_continuations() {
    let (gw, count) = gateway();
    for method in ["initialize", "ping", "tasks/get", "subscriptions/listen"] {
        assert_eq!(gw.handle_modern(req(method, json!({}))).unwrap().error.unwrap().code, -32601);
    }
    for key in ["inputResponses", "inputRequestState", "task"] {
        assert_eq!(gw.handle_modern(req("tools/call", json!({"name":"echo", (key): {}}))).unwrap().error.unwrap().code, -32602);
    }
    let mut notification = req("tools/call", json!({"name":"echo"}));
    notification.as_object_mut().unwrap().remove("id");
    assert!(gw.handle_modern(notification).is_none());
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn undeclared_task_requests_name_the_missing_extension() {
    let gw = gateway().0.with_tasks("echo", |_, _, _| unreachable!());
    for method in ["tasks/get", "tasks/update", "tasks/cancel"] {
        let raw = gw.handle_authenticated(&req(method, json!({"taskId":"t"})).to_string(), Some("owner")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&raw).unwrap()["error"], json!({"code":-32021, "message":"Tasks capability required",
            "data":{"requiredCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}), "{method}");
    }
}

#[test]
fn legacy_route_does_not_advertise_modern_version() {
    let (gw, count) = gateway();
    assert!(!gw.supported_protocol_versions().iter().any(|v| v == VERSION));
    assert_eq!(gw.handle_value(req("server/discover", json!({}))).unwrap().error.unwrap().code, -32601);
    let init = gw.handle_value(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":VERSION}})).unwrap().result.unwrap();
    assert_ne!(init["protocolVersion"], VERSION);
    assert!(init.get("resultType").is_none());
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn request_state_never_reaches_a_legacy_tool_handler() {
    let (gw, count) = gateway();
    for key in ["requestState", "inputResponses", "inputRequestState", "task", "unexpected"] {
        let mut frame = req("tools/call", json!({"name":"echo", (key): "untrusted"}));
        assert_eq!(gw.handle_modern(frame.clone()).unwrap().error.unwrap().code, -32602);
        if key != "unexpected" {
            frame["params"].as_object_mut().unwrap().remove("_meta");
            assert_eq!(gw.handle_value(frame).unwrap().error.unwrap().code, -32602);
        }
    }
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn stdio_modern_and_legacy_use_the_same_bounded_framing_without_downgrade() {
    use agent_bridge_gateway::{modern::StdioEra, stdio};
    use std::io::Cursor;
    let (gw, count) = gateway();
    let legacy_call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}});
    let frames = [
        req("server/discover", json!({})),
        legacy_call.clone(),
        req("tools/call", json!({"name":"echo"})),
    ];
    let input = frames.iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
    let mut output = Vec::new();
    let mut route = StdioEra::default();
    stdio::serve(Cursor::new(input), &mut output, |raw| route.dispatch(&gw, raw)).unwrap();
    let replies: Vec<Value> = String::from_utf8(output).unwrap().lines()
        .map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["result"]["resultType"], "complete");
    assert_eq!(replies[1]["error"]["code"], -32602);
    assert_eq!(replies[2]["result"]["content"][0]["text"], "synthetic");

    let mut legacy = StdioEra::default();
    let notification = json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo"}});
    assert!(legacy.dispatch(&gw, &notification.to_string()).is_none());
    let denied: Value = serde_json::from_str(&legacy.dispatch(&gw, &legacy_call.to_string()).unwrap()).unwrap();
    assert_eq!(denied["error"]["code"], -32602);
    let init = json!({"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
    let init: Value = serde_json::from_str(&legacy.dispatch(&gw, &init.to_string()).unwrap()).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    let mixed: Value = serde_json::from_str(&legacy.dispatch(&gw, &req("tools/call", json!({"name":"echo"})).to_string()).unwrap()).unwrap();
    assert_eq!(mixed["error"]["code"], -32602);
    let legacy_ok: Value = serde_json::from_str(&legacy.dispatch(&gw, &legacy_call.to_string()).unwrap()).unwrap();
    assert_eq!(legacy_ok["result"]["content"][0]["text"], "synthetic");
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[test]
fn explicit_modern_marker_with_invalid_metadata_does_not_downgrade() {
    let (gw, count) = gateway();
    let mut request = req("tools/call", json!({"name":"echo"}));
    request["params"]["_meta"].as_object_mut().unwrap().remove(VERSION_KEY);
    let reply: Value = serde_json::from_str(&gw.handle_str(&request.to_string()).unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], -32602);
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn duplicate_json_keys_are_rejected_before_dispatch() {
    let (gw, count) = gateway();
    let mut raw = req("tools/call", json!({"name":"echo","arguments":{"value":1}})).to_string();
    raw = raw.replace("\"value\":1", "\"value\":1,\"value\":2");
    assert!(agent_bridge_gateway::modern::parse_unique(&raw).is_err());
    assert!(agent_bridge_gateway::modern::parse_unique(r#"[{"a":1,"\u0061":2}]"#).is_err());
    let reply: Value = serde_json::from_str(&gw.handle_str(&raw).unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], -32700);
    let mut route = agent_bridge_gateway::modern::StdioEra::default();
    let reply: Value = serde_json::from_str(&route.dispatch(&gw, &raw).unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], -32700);

    // A later duplicate cannot hide a modern marker and fix the legacy era:
    // the frame is refused and the next legacy call still needs initialize.
    let hidden = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
    let reply: Value = serde_json::from_str(&gw.handle_str(hidden).unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], -32700);
    let mut route = agent_bridge_gateway::modern::StdioEra::default();
    let reply: Value = serde_json::from_str(&route.dispatch(&gw, hidden).unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], -32700);
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}).to_string();
    let reply: Value = serde_json::from_str(&route.dispatch(&gw, &call).unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], -32602);
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn legacy_listing_refuses_unissued_cursors_and_errors_never_echo_long_versions() {
    let (gw, _) = gateway();
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"unissued"}});
    assert_eq!(gw.handle_value(list).unwrap().error.unwrap().code, -32602);
    let long = "9".repeat(600);
    let mut call = req("tools/call", json!({"name":"echo"}));
    call["params"]["_meta"][VERSION_KEY] = json!(long);
    let reply = gw.handle_str(&call.to_string()).unwrap();
    assert!(!reply.contains(&long[..64]), "{reply}");
}


#[test]
fn modern_catalog_order_is_stable_and_cache_hints_are_not_legacy_fields() {
    let catalog = vec![
        ToolDefinition::new("zeta", None, json!({"type":"object"})),
        ToolDefinition::new("alpha", None, json!({"type":"object"})),
    ];
    let mut handlers = ToolMapHandler::new();
    handlers.register("zeta", |_| Ok(ToolCallResult::text("z")));
    handlers.register("alpha", |_| Ok(ToolCallResult::text("a")));
    let gw = McpGateway::new(GatewayConfig::new("fixture", "1"), catalog, handlers);
    let listed = gw.handle_modern(req("tools/list", json!({}))).unwrap().result.unwrap();
    assert_eq!(listed["tools"][0]["name"], "alpha");
    assert_eq!(listed["tools"][1]["name"], "zeta");
    assert_eq!(listed["ttlMs"], 0);
    assert_eq!(listed["cacheScope"], "private");
    let invalid = gw.handle_modern(req("tools/list", json!({"cursor":"unissued"}))).unwrap();
    assert_eq!(invalid.error.unwrap().code, -32602);
    let legacy = gw.handle_value(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap().result.unwrap();
    assert!(legacy.get("ttlMs").is_none());
    assert!(legacy.get("cacheScope").is_none());
}

#[test]
fn app_view_is_attached_to_its_published_tool_in_both_eras() {
    use agent_bridge_gateway::apps::{AppView, UI_EXTENSION, UI_MIME_TYPE};
    let build = |tool| {
        let view = AppView { uri: "ui://fixture/view.html", name: "View",
            description: "d", html: "<!doctype html><title>v</title>", tool };
        let mut handlers = ToolMapHandler::new();
        handlers.register("missions", |_| Ok(ToolCallResult::text("[]")));
        handlers.register("echo", |_| Ok(ToolCallResult::text("e")));
        handlers.register("skills", |args| match args.get("uri") {
            Some(_) => Err(agent_bridge_gateway::ToolDispatchError::invalid_params("unknown skill resource")),
            None => {
                let value = json!({"resources":[{"uri":"skill://a/SKILL.md"}], "cursor": args.get("cursor")});
                Ok(ToolCallResult::structured(value.to_string(), value))
            }
        });
        let catalog = ["missions", "echo", "skills"].map(|n| ToolDefinition::new(n, None, json!({"type":"object"}))).to_vec();
        McpGateway::new(GatewayConfig::new("fixture", "1").with_app(view).with_skills("skills"), catalog, handlers)
    };
    let legacy = |gw: &McpGateway<ToolMapHandler>, method: &str, params: Value| {
        gw.handle_value(json!({"jsonrpc":"2.0","id":1,"method":method,"params":params})).unwrap()
    };
    let gw = build("missions");
    let modern = |method, params| gw.handle_modern(req(method, params)).unwrap();
    // The published definitions used for the seals stay free of `_meta`.
    assert!(!serde_json::to_string(&gw.published_tools()).unwrap().contains("_meta"));
    let init = legacy(&gw, "initialize", json!({"protocolVersion":"2025-06-18"})).result.unwrap();
    assert_eq!((&init["capabilities"]["extensions"][UI_EXTENSION], &init["capabilities"]["resources"]), (&json!({}), &json!({})));
    assert_eq!(modern("server/discover", json!({})).result.unwrap()["capabilities"]["extensions"][UI_EXTENSION], json!({}));
    let with_ui = |method: &str, mime: &str| {
        let mut request = req(method, json!({}));
        request["params"]["_meta"][CAP_KEY]["extensions"][UI_EXTENSION] = json!({"mimeTypes":[mime]});
        gw.handle_modern(request).unwrap().result.unwrap()
    };
    let plain = modern("tools/list", json!({})).result.unwrap();
    assert!(plain["tools"].as_array().unwrap().iter().all(|t| t.get("_meta").is_none()));
    assert_eq!(with_ui("tools/list", "text/plain"), plain);
    let ui = with_ui("tools/list", UI_MIME_TYPE);
    let revision = "io.github.ironlegends/catalogRevision";
    assert_ne!(plain["_meta"][revision], ui["_meta"][revision]);
    assert_eq!(with_ui("server/discover", UI_MIME_TYPE)["_meta"][revision], ui["_meta"][revision]);
    for tools in [&legacy(&gw, "tools/list", json!({})).result.unwrap()["tools"], &ui["tools"]] {
        let meta = |name: &str| tools.as_array().unwrap().iter().find(|t| t["name"] == name).unwrap().get("_meta").cloned();
        assert_eq!((meta("missions"), meta("echo")), (Some(json!({"ui":{"resourceUri":"ui://fixture/view.html"}})), None));
    }
    // In 2026-07-28 the app view starts the first resource page. Skill resources follow.
    let first = modern("resources/list", json!({})).result.unwrap();
    let templates = "resources/templates/list";
    let current = modern(templates, json!({})).result.unwrap();
    assert_eq!(current["ttlMs"], 0);
    assert_eq!(current["cacheScope"], "private");
    for result in [legacy(&gw, templates, json!({})).result.unwrap(), current] {
        assert_eq!(result["resourceTemplates"], json!([]));
        assert!(result.get("nextCursor").is_none());
    }
    for listed in [&legacy(&gw, "resources/list", json!({})).result.unwrap(), &first] {
        let view = &listed["resources"][0];
        assert_eq!((&view["uri"], &view["mimeType"]), (&json!("ui://fixture/view.html"), &json!(UI_MIME_TYPE)));
    }
    assert_eq!(first["resources"][1]["uri"], "skill://a/SKILL.md");
    assert_eq!((&first["ttlMs"], &first["cacheScope"]), (&json!(0), &json!("private")));
    let next = modern("resources/list", json!({"cursor":"a"})).result.unwrap();
    assert_eq!((next["resources"].as_array().unwrap().len(), &next["cursor"]), (1, &json!("a")));
    let uri = json!({"uri":"ui://fixture/view.html"});
    for read in [legacy(&gw, "resources/read", uri.clone()), modern("resources/read", uri)] {
        assert_eq!(read.result.unwrap()["contents"][0]["_meta"]["ui"]["csp"], json!({"connectDomains":[],"resourceDomains":[]}));
    }
    for (method, params) in [("resources/read", json!({"uri":"ui://fixture/other.html"})), ("resources/read", json!({})),
        (templates, json!({"cursor":"unused"})), (templates, json!({"uri":"ui://fixture/view.html"})),
        ("resources/list", json!({"cursor":7})), ("resources/list", json!({"cursor":null})),
        ("resources/read", json!({"uri":"ui://fixture/view.html","x":1}))] {
        assert_eq!(legacy(&gw, method, params.clone()).error.unwrap().code, -32602, "{method} {params}");
        assert_eq!(modern(method, params.clone()).error.unwrap().code, -32602, "{method} {params}");
    }
    assert_eq!(legacy(&gw, "resources/list", json!({"cursor":"x"})).error.unwrap().code, -32602);
    // If the listing omits the tool, the gateway neither advertises nor serves its view.
    let hidden = build("absent");
    assert!(legacy(&hidden, "initialize", json!({"protocolVersion":"2025-06-18"})).result.unwrap()["capabilities"]
        .get("extensions").is_none());
    assert_eq!(legacy(&hidden, "resources/list", json!({})).error.unwrap().code, -32601);
    assert_eq!(legacy(&hidden, templates, json!({})).error.unwrap().code, -32601);
    let hidden_list = hidden.handle_modern(req("resources/list", json!({}))).unwrap().result.unwrap();
    assert_eq!(hidden_list["resources"], json!([{"uri":"skill://a/SKILL.md"}]));
    let hidden_read = hidden.handle_modern(req("resources/read", json!({"uri":"ui://fixture/view.html"}))).unwrap();
    assert_eq!(hidden_read.error.unwrap().code, -32602);
}

fn revision_gateway(description: &str, ttl_ms: u64) -> McpGateway<ToolMapHandler> {
    let mut handlers = ToolMapHandler::new();
    handlers.register("echo", |_| Ok(ToolCallResult::text("synthetic")));
    McpGateway::new(GatewayConfig::new("fixture", "1").with_catalog_ttl_ms(ttl_ms),
        vec![ToolDefinition::new("echo", Some(description.into()), json!({"type":"object"}))], handlers)
}

#[test]
fn configured_ttl_stays_private_and_revision_tracks_the_listed_catalog() {
    const REVISION: &str = "io.github.ironlegends/catalogRevision";
    let gw = revision_gateway("first", 300_000);
    let listed = gw.handle_modern(req("tools/list", json!({}))).unwrap().result.unwrap();
    let discovered = gw.handle_modern(req("server/discover", json!({}))).unwrap().result.unwrap();
    for result in [&listed, &discovered] {
        assert_eq!(result["ttlMs"], 300_000);
        assert_eq!(result["cacheScope"], "private", "a per-grant catalog is never public");
    }
    let revision = listed["_meta"][REVISION].as_str().unwrap();
    assert_eq!(revision.len(), 64);
    assert_eq!(discovered["_meta"][REVISION], revision);
    let same = revision_gateway("first", 0).handle_modern(req("tools/list", json!({}))).unwrap().result.unwrap();
    assert_eq!(same["_meta"][REVISION], revision, "the revision depends on the catalog, not the TTL");
    let changed = revision_gateway("second", 300_000).handle_modern(req("tools/list", json!({}))).unwrap().result.unwrap();
    assert_ne!(changed["_meta"][REVISION], revision);
    let called = gw.handle_modern(req("tools/call", json!({"name":"echo"}))).unwrap().result.unwrap();
    assert!(called.get("ttlMs").is_none() && called.get("cacheScope").is_none());
    assert!(called["_meta"].get(REVISION).is_none(), "tool results are not cacheable");
}
#[test]
fn handle_str_routes_each_frame_to_its_own_era() {
    let (gw, count) = gateway();
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
    let init: Value = serde_json::from_str(&gw.handle_str(&init.to_string()).unwrap()).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    let legacy = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}});
    let legacy: Value = serde_json::from_str(&gw.handle_str(&legacy.to_string()).unwrap()).unwrap();
    assert!(legacy["result"].get("resultType").is_none());
    assert!(legacy["result"].get("_meta").is_none());
    let modern: Value = serde_json::from_str(&gw.handle_str(&req("tools/call", json!({"name":"echo"})).to_string()).unwrap()).unwrap();
    assert_eq!(modern["result"]["resultType"], "complete");
    assert_eq!(modern["result"]["_meta"][INFO_KEY]["name"], "fixture");
    let removed: Value = serde_json::from_str(&gw.handle_str(&req("ping", json!({})).to_string()).unwrap()).unwrap();
    assert_eq!(removed["error"]["code"], -32601);
    assert_eq!(removed["id"], 1);
    let notification = json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,
        "_meta":{(VERSION_KEY):VERSION,(CAP_KEY):{}}}});
    assert!(gw.handle_str(&notification.to_string()).is_none());
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[test]
fn parameter_header_annotations_are_not_republished_to_modern_clients() {
    let schema = json!({"type":"object","properties":{
        "region":{"type":"string","x-mcp-header":"Region"},
        "nested":{"type":"object","properties":{"zone":{"type":"string","x-mcp-header":"Zone"}}}}});
    let mut handlers = ToolMapHandler::new();
    handlers.register("echo", |_| Ok(ToolCallResult::text("synthetic")));
    let gw = McpGateway::new(GatewayConfig::new("fixture", "1"),
        vec![ToolDefinition::new("echo", None, schema.clone())], handlers);
    let listed = gw.handle_modern(req("tools/list", json!({}))).unwrap().result.unwrap();
    let published = listed["tools"][0]["inputSchema"].to_string();
    assert!(!published.contains("x-mcp-header"), "{published}");
    assert_eq!(listed["tools"][0]["inputSchema"]["properties"]["nested"]["properties"]["zone"]["type"], "string");
    let legacy = gw.handle_value(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap().result.unwrap();
    assert_eq!(legacy["tools"][0]["inputSchema"], schema);
}

#[test]
fn trace_context_is_scoped_to_the_tool_call_in_both_eras() {
    let (gw, _) = gateway();
    let id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent = format!("00-{id}-00f067aa0ba902b7-01");
    for (parent, expected) in [(parent.as_str(), id), ("00-bad", "synthetic")] {
        let mut call = req("tools/call", json!({"name":"echo"}));
        call["params"]["_meta"]["traceparent"] = json!(parent);
        let modern = gw.handle_modern(call.clone()).unwrap();
        call["params"]["_meta"] = json!({"traceparent":parent});
        let legacy = gw.handle_value(call).unwrap();
        for answer in [modern.result, legacy.result] {
            assert_eq!(answer.unwrap()["content"][0]["text"], expected, "{parent}");
        }
        assert!(agent_bridge_gateway::trace::current().is_none());
    }
}

#[test]
fn tool_errors_remain_complete_results_in_the_modern_era() {
    let mut handlers = ToolMapHandler::new();
    handlers.register("fails", |_| Ok(ToolCallResult::tool_error("intentional")));
    let gw = McpGateway::new(GatewayConfig::new("fixture", "1"),
        vec![ToolDefinition::new("fails", None, json!({"type":"object"}))], handlers);
    let result = gw.handle_modern(req("tools/call", json!({"name":"fails"}))).unwrap().result.unwrap();
    assert_eq!(result["isError"], true);
    assert_eq!(result["resultType"], "complete");
}

#[test]
fn webhook_subscriptions_are_validated_then_forwarded_in_both_eras() {
    use agent_bridge_gateway::{modern::EventDefinition, JsonRpcError, ToolDispatchError};
    let mut handlers = ToolMapHandler::new();
    handlers.register("source", |_| Ok(ToolCallResult::text("{}")));
    handlers.register("hook", |args| match args.get("url").and_then(Value::as_str) {
        Some("https://down.fixture/") => Err(ToolDispatchError::Protocol(
            JsonRpcError::new(agent_bridge_gateway::modern::CALLBACK_ENDPOINT_ERROR, "CallbackEndpointError", Some(json!({"reason":"timeout"}))))),
        _ => Ok(ToolCallResult::text(Value::Object(args).to_string())),
    });
    let event = EventDefinition { name: "thing.happened".into(), description: "d".into(),
        input_schema: json!({"type":"object"}), payload_schema: json!({"type":"object"}),
        handler: "source".into(), webhook: Some("hook".into()) };
    let poll_only = EventDefinition { name: "poll.only".into(), webhook: None, ..event.clone() };
    let gw = McpGateway::new(GatewayConfig::new("fixture", "1").with_events(vec![event, poll_only]), vec![], handlers);
    let subscribe_frame = br#"{"method":"events\/subscribe"}"#;
    assert!(!gateway().0.needs_webhook_principal(subscribe_frame));
    assert!(gw.needs_webhook_principal(subscribe_frame));
    assert!(gw.needs_webhook_principal(br#"{"method":"events/unsubscribe"}"#));
    assert!(!gw.needs_webhook_principal(br#"{"method":"tools/call","params":{"method":"events/subscribe"}}"#));
    assert!(!gw.needs_webhook_principal(br#"{"method":"events/poll","method":"events/subscribe"}"#));
    let modern = |method: &str, params| gw.handle_modern(req(method, params)).unwrap();
    assert_eq!(modern("server/discover", json!({})).result.unwrap()["capabilities"]["events"], json!({}));
    assert_eq!(modern("events/list", json!({})).result.unwrap()["events"][0]["delivery"], json!(["poll", "webhook"]));
    let secret = format!("whsec_{}", "A".repeat(32));
    let delivery = json!({"mode":"webhook","url":"https://hook.fixture/","secret":secret});
    let with = |change: Value| {
        let mut params = json!({"name":"thing.happened","delivery":delivery});
        params.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        params
    };
    let subscribed = modern("events/subscribe", with(json!({"arguments":{"who":"me"},"ttlMs":5}))).result.unwrap();
    assert_eq!(subscribed["op"], "subscribe");
    assert_eq!(subscribed["arguments"], json!({"who":"me"}));
    assert_eq!((&subscribed["secret"], &subscribed["cursor"], &subscribed["ttl_ms"]), (&json!(secret), &Value::Null, &json!(5)));
    for callback in [delivery.clone(), json!({"url":"https://hook.fixture/"})] {
        let removed = modern("events/unsubscribe", with(json!({"delivery":callback}))).result.unwrap();
        assert_eq!((&removed["op"], removed.get("secret")), (&json!("unsubscribe"), None));
    }
    let replay = modern("events/subscribe", with(json!({"cursor":"0","maxAgeMs":500}))).result.unwrap();
    assert_eq!(replay["max_age_ms"], 500);
    for (params, code) in [
        (json!({"name":"thing.happened"}), -32602),
        (with(json!({"delivery":{"mode":"poll"}})), -32026),
        (with(json!({"delivery":{"mode":"webhook","url":"https://hook.fixture/"}})), -32602),
        (with(json!({"delivery":{"mode":"webhook","url":"https://hook.fixture/","secret":secret,"x":1}})), -32602),
        (with(json!({"ttlMs":"soon"})), -32602),
        (with(json!({"maxAgeMs":-1})), -32602),
        (with(json!({"maxAgeMs":315_360_000_001u64,"cursor":"0"})), -32602),
        (with(json!({"cursor":7})), -32602),
        (with(json!({"arguments":[]})), -32602),
        (with(json!({"extra":true})), -32602),
        (with(json!({"delivery":{"mode":"webhook","url":"https://down.fixture/","secret":secret}})), -32027),
    ] {
        let error = modern("events/subscribe", params.clone()).error.unwrap();
        assert_eq!(error.code, code, "{params}");
    }
    // Legacy sessions can only discover event types they can subscribe to.
    let legacy = |id: u64, method: &str, params: Value|
        gw.handle_value(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})).unwrap();
    let init = legacy(1, "initialize", json!({"protocolVersion":"2025-06-18"})).result.unwrap();
    assert_eq!(init["capabilities"]["events"], json!({}));
    assert_eq!(legacy(2, "events/subscribe", with(json!({}))).result.unwrap()["op"], "subscribe");
    let legacy_list = gw.handle_value(json!({"jsonrpc":"2.0","id":4,"method":"events/list"})).unwrap().result.unwrap();
    assert_eq!(legacy_list["events"][0]["delivery"], json!(["webhook"]));
    assert_eq!(legacy_list["events"].as_array().unwrap().len(), 1);
    assert_eq!(legacy(5, "events/subscribe", with(json!({"extra":true}))).error.unwrap().code, -32602);
    assert_eq!(legacy(3, "events/poll", json!({"name":"thing.happened"})).error.unwrap().code, -32601);
}

#[test]
fn events_poll_reuses_the_handler_and_maps_errors() {
    use agent_bridge_gateway::modern::EventDefinition;
    let mut handlers = ToolMapHandler::new();
    handlers.register("source", |args| match args.get("who").and_then(Value::as_str) {
        Some("stranger") => Ok(ToolCallResult::tool_error("denied")),
        _ => Ok(ToolCallResult::text(json!({"events":[{"eventId":"e1","timestamp":"t","data":{"seen":args}}],
            "cursor":"1","truncated":false,"hasMore":false}).to_string())),
    });
    let event = EventDefinition { name: "thing.happened".into(), description: "d".into(),
        input_schema: json!({"type":"object"}), payload_schema: json!({"type":"object"}), handler: "source".into(), webhook: None };
    let gw = McpGateway::new(GatewayConfig::new("fixture", "1").with_events(vec![event]), vec![], handlers);
    let discovered = gw.handle_modern(req("server/discover", json!({}))).unwrap().result.unwrap();
    assert_eq!(discovered["capabilities"]["extensions"], json!({"io.modelcontextprotocol/events":{}}));
    let listed = gw.handle_modern(req("events/list", json!({}))).unwrap().result.unwrap();
    assert_eq!(listed["events"][0]["delivery"], json!(["poll"]));
    let polled = gw.handle_modern(req("events/poll", json!({"name":"thing.happened",
        "arguments":{"who":"me"},"cursor":"0","maxAgeMs":1000,"maxEvents":500}))).unwrap().result.unwrap();
    assert_eq!(polled["events"][0]["name"], "thing.happened");
    assert_eq!(polled["events"][0]["data"]["seen"],
        json!({"who":"me","cursor":"0","max_age_ms":1000,"max_events":100}));
    assert_eq!((polled["nextPollMs"].as_u64().is_some(), &polled["resultType"]), (true, &json!("complete")));
    for (params, code) in [
        (json!({"name":"nope"}), -32023),
        (json!({"arguments":{}}), -32602),
        (json!({"name":"thing.happened","cursor":"0","maxAgeMs":9007199254740991u64}), -32602),
        (json!({"name":"thing.happened","arguments":{"who":"stranger"}}), -32024),
        (json!({"name":"thing.happened","arguments":{"cursor":"9"}}), -32602),
        (json!({"name":"thing.happened","maxEvents":0}), -32602),
        (json!({"name":"thing.happened","cursor":7}), -32602),
        (json!({"name":"thing.happened","extra":true}), -32602),
    ] {
        let error = gw.handle_modern(req("events/poll", params.clone())).unwrap().error.unwrap();
        assert_eq!(error.code, code, "{params}");
    }
    // An event source is not a tool, and a plain router offers no Events extension.
    assert_eq!(gw.handle_modern(req("tools/call", json!({"name":"source"}))).unwrap().error.unwrap().code, -32602);
    let (plain, _) = gateway();
    assert_eq!(plain.handle_modern(req("events/list", json!({}))).unwrap().error.unwrap().code, -32601);
    let named = |method: &str, name: &str| {
        let mut params = json!({"name":name,"arguments":{}});
        if matches!(method, "events/subscribe" | "events/unsubscribe") {
            params["delivery"] = json!({"url":"https://fixture.invalid/hook"});
            if method == "events/subscribe" {
                params["delivery"]["mode"] = json!("webhook");
                params["delivery"]["secret"] = json!(format!("whsec_{}", "A".repeat(32)));
            }
        }
        req(method, params)
    };
    for method in ["events/poll", "events/stream", "events/subscribe", "events/unsubscribe"] {
        assert_eq!(plain.handle_modern(named(method, "thing.happened")).unwrap().error.unwrap().code, -32601);
        assert_eq!(gw.handle_modern(named(method, "nope")).unwrap().error.unwrap().code, -32023);
    }
    for (method, mode) in [("events/stream", "push"), ("events/subscribe", "webhook")] {
        let error = gw.handle_modern(named(method, "thing.happened")).unwrap().error.unwrap();
        assert_eq!(error.code, -32026);
        assert_eq!(error.data, Some(json!({"feature":"deliveryMode","value":mode})));
    }
    let missing = gw.handle_modern(named("events/unsubscribe", "thing.happened")).unwrap().error.unwrap();
    assert_eq!((missing.code, missing.data), (-32023, Some(json!({"kind":"subscription"}))));
    for cursor in [None, Some(Value::Null)] {
        let mut params = json!({"name":"thing.happened","maxAgeMs":315_360_000_001u64});
        if let Some(cursor) = cursor { params["cursor"] = cursor; }
        let fresh = gw.handle_modern(req("events/poll", params)).unwrap().result.unwrap();
        assert_eq!(fresh["events"][0]["data"]["seen"], json!({}));
    }
}

#[test]
fn skills_are_served_only_through_a_published_source() {
    use agent_bridge_gateway::{modern::SKILLS_EXTENSION, ToolDispatchError};
    let mut handlers = ToolMapHandler::new();
    handlers.register("skills", |args| match args.get("uri").and_then(Value::as_str) {
        None if args["action"] == "read" => Ok(ToolCallResult::text("ordinary result")),
        Some("skill://a/SKILL.md") | None => Ok(ToolCallResult::structured("", json!({
            "method": args["method"], "cursor": args.get("cursor"), "ratio": 1.0000000000000007
        }))),
        _ => Err(ToolDispatchError::invalid_params("unknown skill resource")),
    });
    let tool = ToolDefinition::new("skills", None, json!({"type":"object"}));
    let config = || GatewayConfig::new("fixture", "1").with_skills("skills");
    let gw = McpGateway::new(config(), vec![tool], handlers);
    let call = |method, params| gw.handle_modern(req(method, params)).unwrap();
    let discovered = call("server/discover", json!({})).result.unwrap();
    assert_eq!(discovered["capabilities"]["extensions"][SKILLS_EXTENSION], json!({"directoryRead":false}));
    assert_eq!(discovered["capabilities"]["resources"], json!({}));
    let listed = call("skills/list", json!({})).result.unwrap();
    assert_eq!((&listed["method"], &listed["ttlMs"], &listed["cacheScope"]), (&json!("skills/list"), &json!(0), &json!("private")));
    assert_eq!(listed["ratio"].as_f64(), Some(1.0000000000000007));
    let paged = call("resources/list", json!({"cursor":"a"})).result.unwrap();
    assert_eq!(paged["cursor"], "a");
    for (method, params, code) in [
        ("skills/get", json!({"uri":"skill://a/SKILL.md"}), None),
        ("resources/read", json!({"uri":"skill://a/SKILL.md"}), None),
        ("resources/list", json!({}), None),
        ("resources/read", json!({"uri":"skill://b/SKILL.md"}), Some(-32602)),
        ("skills/get", json!({}), Some(-32602)),
        ("skills/list", json!({"cursor":7}), Some(-32602)),
        ("skills/list", json!({"cursor":null}), Some(-32602)),
        ("skills/get", json!({"uri":"skill://a/SKILL.md","name":"a"}), Some(-32602)),
    ] {
        let response = call(method, params.clone());
        assert_eq!(response.error.map(|e| e.code), code, "{method} {params}");
        if let Some(result) = response.result {
            assert_eq!((&result["ttlMs"], &result["cacheScope"]), (&json!(0), &json!("private")), "{method}");
        }
    }
    let legacy = gw.handle_value(json!({"jsonrpc":"2.0","id":1,"method":"skills/list","params":{}}));
    assert_eq!(legacy.unwrap().error.unwrap().code, -32601);
    let hidden = McpGateway::new(config(), vec![], ToolMapHandler::new());
    let discovered = hidden.handle_modern(req("server/discover", json!({}))).unwrap().result.unwrap();
    assert!(discovered["capabilities"].get("resources").is_none());
    assert_eq!(hidden.handle_modern(req("resources/templates/list", json!({}))).unwrap().error.unwrap().code, -32601);
    assert_eq!(hidden.handle_modern(req("skills/list", json!({}))).unwrap().error.unwrap().code, -32601);

    // The internal action is unavailable to tools/call in either era.
    for (action, code) in [("mcp", Some(-32602)), ("read", None)] {
        let args = json!({"name":"skills","arguments":{"action":action,"method":"skills/list"}});
        let modern = call("tools/call", args.clone());
        let legacy = gw.handle_value(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":args})).unwrap();
        for response in [modern, legacy] {
            assert_eq!(response.error.map(|e| e.code), code, "{action}");
        }
    }
}
