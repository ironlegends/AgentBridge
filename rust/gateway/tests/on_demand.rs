// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

use agent_bridge_gateway::on_demand::{CALL, SEARCH};
use agent_bridge_gateway::{modern, GatewayConfig, McpGateway, ToolCallResult, ToolDefinition, ToolMapHandler};
use serde_json::{json, Value};

const TOOLS: [(&str, &str); 4] = [
    ("read_file", "Read a text file."),
    ("edit_file", "Replace text in an observed file."),
    ("start_process", "Start a command and return its session."),
    ("mission_checkpoint", "Save progress in a mission."),
];

fn full() -> McpGateway<ToolMapHandler> {
    let mut handlers = ToolMapHandler::new();
    let tools = TOOLS.map(|(name, description)| {
        handlers.register(name, move |args| Ok(ToolCallResult::text(json!({"ran":name,"args":args}).to_string())));
        ToolDefinition::new(name, Some(description.into()),
            json!({"type":"object","properties":{"path":{"type":"string","x-mcp-header":"Path"}}}))
    });
    McpGateway::new(GatewayConfig::new("fixture", "1"), tools.to_vec(), handlers)
}

fn full_of(names: &[&str]) -> McpGateway<ToolMapHandler> {
    let mut handlers = ToolMapHandler::new();
    for name in names { handlers.register(*name, |_| Ok(ToolCallResult::text(""))); }
    let tools = names.iter().map(|name| ToolDefinition::new(*name, None, json!({"type":"object"}))).collect();
    McpGateway::new(GatewayConfig::new("many", "1"), tools, handlers)
}

fn frame(method: &str, mut params: Value, modern_era: bool) -> String {
    if modern_era {
        params["_meta"] = json!({(modern::VERSION_KEY):modern::VERSION,(modern::CAPABILITIES_KEY):{}});
    }
    json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string()
}

fn send(gateway: &McpGateway<ToolMapHandler>, raw: &str) -> Value {
    serde_json::from_str(&gateway.handle_str(raw).unwrap()).unwrap()
}

fn text(reply: &Value) -> Value {
    serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn short_listing_keeps_the_whole_catalogue_published() {
    let (plain, view) = (full(), full().with_on_demand(&["read_file", "absent"]));
    assert_eq!(plain.published_tools(), view.published_tools());
    for era in [false, true] {
        let listed = send(&view, &frame("tools/list", json!({}), era));
        let mut names: Vec<_> = listed["result"]["tools"].as_array().unwrap().iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned()).collect();
        names.sort();
        assert_eq!(names, [CALL, SEARCH, "read_file"]);
        let call = listed["result"]["tools"].as_array().unwrap().iter().find(|tool| tool["name"] == CALL).unwrap();
        assert_eq!(call["inputSchema"]["properties"]["tool"]["enum"], json!(["edit_file", "start_process", "mission_checkpoint"]));
        // A client that already knows the name can still call the tool directly.
        let direct = send(&view, &frame("tools/call", json!({"name":"edit_file"}), era));
        assert_eq!(text(&direct)["ran"], "edit_file");
    }
    let started = send(&view, &frame("initialize", json!({"protocolVersion":"2025-11-25"}), false));
    assert_eq!(started["result"]["serverInfo"]["name"], "fixture-on-demand");
    assert!(started["result"]["instructions"].as_str().unwrap().contains(SEARCH));
}

#[test]
fn search_returns_schemas_and_never_runs_a_tool() {
    let view = full().with_on_demand(&["read_file"]);
    let search = |args: Value| send(&view, &frame("tools/call", json!({"name":SEARCH,"arguments":args}), true));
    let found = |query: &str| {
        let page = text(&search(json!({"query":query})));
        let names = |key: &str, field: &str| page[key].as_array().unwrap().iter()
            .map(|tool| tool.get(field).unwrap_or(tool).as_str().unwrap().to_owned()).collect::<Vec<_>>();
        (names("tools", "name"), names("other_tools", "none"))
    };
    let exact = text(&search(json!({"query":"edit_file"})));
    assert_eq!(exact["tools"][0]["inputSchema"], json!({"type":"object","properties":{"path":{"type":"string"}}}));
    assert_eq!(found("start_process, edit_file").0, ["start_process", "edit_file"]);
    assert_eq!(found("run processes").0, ["start_process"]);
    // A tool already listed is returned only for an exact name match.
    assert_eq!(found("file").0, ["edit_file"]);
    assert_eq!(found("read_file").0, ["read_file"]);
    assert_eq!(found("zzz"), (vec![], vec![]));
    assert_eq!(found(&"é".repeat(512)), (vec![], vec![]));
    assert_eq!(search(json!({"query":"é".repeat(513)}))["error"]["code"], -32602);
    for bad in [json!({}), json!({"query":" "}), json!({"query":1}), json!({"query":"q".repeat(513)}),
        json!({"query":"edit_file","tool":"edit_file"})] {
        assert_eq!(search(bad)["error"]["code"], -32602);
    }
    let many = full_of(&["save_a", "save_b", "save_c", "save_d", "save_e"]).with_on_demand(&[]);
    let page = text(&send(&many, &frame("tools/call", json!({"name":SEARCH,"arguments":{"query":"save"}}), true)));
    assert_eq!(page["tools"].as_array().unwrap().len(), 3);
    assert_eq!(page["other_tools"], json!(["save_d", "save_e"]));
}

#[test]
fn unwrap_yields_the_exact_ordinary_call_or_nothing() {
    let view = full().with_on_demand(&["read_file"]);
    for era in [false, true] {
        let args = json!({"path":"a","n":1.5});
        let mut wrapped: Value = serde_json::from_str(&frame("tools/call",
            json!({"name":CALL,"arguments":{"tool":"edit_file","arguments":args}}), era)).unwrap();
        wrapped["params"]["requestState"] = json!("opaque");
        let mut direct: Value = serde_json::from_str(&frame("tools/call",
            json!({"name":"edit_file","arguments":args}), era)).unwrap();
        direct["params"]["requestState"] = json!("opaque");
        let call = view.unwrap_call(&wrapped.to_string()).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&call).unwrap(), direct);
        assert!(view.unwrap_call(&call).is_none(), "an ordinary call stays as sent");
        assert!(full().unwrap_call(&wrapped.to_string()).is_none(), "the default view knows no wrapper");
    }
    let bare = view.unwrap_call(&frame("tools/call", json!({"name":CALL,"arguments":{"tool":"edit_file"}}), true)).unwrap();
    assert_eq!(text(&send(&view, &bare)), json!({"ran":"edit_file","args":{}}));

    // Without expansion the router refuses the call and runs no handler.
    for arguments in [json!({"tool":"read_file"}), json!({"tool":"edit_file","arguments":null}),
        json!({"tool":"absent"}), json!({"tool":CALL,"arguments":{"tool":"edit_file"}}), json!({"tool":SEARCH}),
        json!({"tool":"edit_file","arguments":[]}), json!({"tool":"edit_file","path":"a"}), json!({"tool":1}), json!({})] {
        let raw = frame("tools/call", json!({"name":CALL,"arguments":arguments}), true);
        assert!(view.unwrap_call(&raw).is_none(), "{raw}");
        assert_eq!(send(&view, &raw)["result"]["isError"], true, "{raw}");
    }
    let duplicate = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{CALL}","arguments":{{"tool":"read_file","tool":"edit_file"}}}}}}"#);
    assert!(view.unwrap_call(&duplicate).is_none());
    assert_eq!(send(&view, &duplicate)["error"]["code"], -32700);
    assert!(view.unwrap_call("[]").is_none() && view.unwrap_call("{").is_none());
}
