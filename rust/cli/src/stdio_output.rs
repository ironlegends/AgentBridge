//! Output contracts for the foreground MCP workspace. Workstation OAuth and
//! named catalogues keep the definitions selected by their existing digests.
use super::{Router, ToolContent, ToolDefinition, ToolHandler, ToolMapHandler, tool_docs};
use agent_bridge_gateway::stdio::MAX_FRAME_BYTES;
use serde_json::{Value, json};
use std::sync::Arc;

const LEGACY_JSON: &str = "legacy_json";

pub(super) fn attach(tools: &mut [ToolDefinition], handlers: &mut ToolMapHandler) {
    let plain = Arc::new(handlers.clone());
    for tool in tools {
        let name = tool.name.clone();
        let Some(schema) = tool_docs::stdio_mission_output_schema(&name)
            .or_else(|| workspace_schema(&name)) else { continue };
        tool.output_schema = Some(if may_exceed_frame(&name) { bounded_schema(schema) } else { schema });
        let plain = Arc::clone(&plain);
        handlers.register(name.clone(), move |args| {
            let mut result = plain.call(&name, args)?;
            if result.is_error {
                return Ok(result);
            }
            if let [ToolContent::Text { text }] = result.content.as_slice() {
                let value: Value = serde_json::from_str(text)
                    .map_err(|_| super::ToolDispatchError::internal("Invalid workspace tool JSON"))?;
                result.structured_content = Some(match (name.as_str(), value) {
                    ("agent_bridge_mission_list", Value::Array(rows)) => json!({"missions":rows}),
                    ("agent_bridge_mission_checkpoints", Value::Array(rows)) => json!({"checkpoints":rows}),
                    (_, value @ Value::Object(_)) => value,
                    _ => return Err(super::ToolDispatchError::internal("Invalid workspace tool result shape")),
                });
            }
            Ok(result)
        });
    }
}

fn may_exceed_frame(name: &str) -> bool {
    matches!(name,
        "agent_bridge_mission_list" | "agent_bridge_mission_checkpoints" |
        "agent_bridge_mission_subtask_list" | "desktop_list_directory" |
        "desktop_read_file" | "desktop_search" | "desktop_artifact_manage")
}

fn bounded_schema(full: Value) -> Value {
    json!({
        "type":"object",
        "oneOf":[full, {
            "type":"object",
            "description":"The complete JSON result is in content[0].text when including it twice would exceed the stdio frame limit.",
            "properties":{
                (LEGACY_JSON): {
                    "type":"object",
                    "properties":{"content_index":{"const":0}},
                    "required":["content_index"],
                    "additionalProperties":false
                }
            },
            "required":[LEGACY_JSON],
            "additionalProperties":false
        }]
    })
}

/// Preserve the request ID and exact legacy text whenever possible. Only the
/// advertised large-result projection can change, after one dispatch.
pub(super) fn bound_reply(router: &Router, request: &str, reply: String) -> String {
    if reply.len() <= MAX_FRAME_BYTES {
        return reply;
    }
    let replacement = || {
        let request: Value = serde_json::from_str(request).ok()?;
        if request["method"] != "tools/call" {
            return None;
        }
        let name = request["params"]["name"].as_str()?;
        if !may_exceed_frame(name) || !router.published_tools().iter().any(|tool| {
            tool.name == name && tool.output_schema.is_some()
        }) {
            return None;
        }
        let mut reply: Value = serde_json::from_str(&reply).ok()?;
        let result = reply.get_mut("result")?;
        if result["isError"] == true || !result["content"][0]["text"].is_string() {
            return None;
        }
        let original = std::mem::replace(
            result.get_mut("structuredContent")?,
            json!({(LEGACY_JSON):{"content_index":0}}),
        );
        let referenced = reply.to_string();
        if referenced.len() <= MAX_FRAME_BYTES {
            return Some(referenced);
        }
        let result = reply.get_mut("result")?;
        result["structuredContent"] = original;
        result["content"] = json!([]);
        let structured_only = reply.to_string();
        (structured_only.len() <= MAX_FRAME_BYTES).then_some(structured_only)
    };
    replacement().unwrap_or(reply)
}

pub(super) fn list_schema(field: &str, item: Value) -> Value {
    json!({
        "type":"object",
        "properties":{(field):{"type":"array","items":item}},
        "required":[field]
    })
}

fn file_info_schema() -> Value {
    json!({
        "type":"object",
        "properties": {
            "path":{"type":"string"}, "kind":{"enum":["file","directory"]},
            "bytes":{"type":["integer","null"]}, "modified_unix_ms":{"type":["integer","null"]},
            "read_only":{"type":"boolean"}
        },
        "required":["path","kind","bytes","modified_unix_ms","read_only"]
    })
}

fn policy_schema() -> Value {
    json!({
        "type":"object",
        "properties":{
            "crate":{"type":"string"}, "crate_version":{"type":"string"},
            "contract_version":{"type":"integer"}, "workspace":{"type":"string"},
            "profile":{"type":"string"}, "file_access":{"type":"string"}, "paths":{"type":"string"},
            "tools":{"type":"array","items":{"type":"string"}},
            "observation_capacity":{"type":"integer"}, "observation_ttl_seconds":{"type":"integer"},
            "observation_scope":{"type":"string"}, "artifact_scope":{"type":"string"},
            "unsupported":{"type":"array","items":{"type":"string"}},
            "limits":{"type":"object","additionalProperties":{"type":"integer"}}
        },
        "required":["crate","crate_version","contract_version","workspace","profile","file_access",
            "paths","tools","observation_capacity","observation_ttl_seconds","observation_scope",
            "artifact_scope","unsupported","limits"]
    })
}

fn search_schema() -> Value {
    json!({
        "type":"object",
        "properties":{
            "path":{"type":"string"}, "search_type":{"enum":["files","content"]},
            "matches":{"type":"array","items":{
                "type":"object",
                "properties":{
                    "path":{"type":"string"}, "kind":{"enum":["file","content"]},
                    "bytes":{"type":"integer"}, "line":{"type":"integer"},
                    "excerpt":{"type":"string"}, "match":{"type":"string"}, "match_truncated":{"type":"boolean"}
                },
                "required":["path","kind"],
                "oneOf":[
                    {"properties":{"kind":{"const":"file"}},"required":["bytes"]},
                    {"properties":{"kind":{"const":"content"}},"required":["line","excerpt","match","match_truncated"]}
                ]
            }},
            "truncated":{"type":"boolean"}, "scanned":{"type":"integer"},
            "bytes_scanned":{"type":"integer"}, "skipped_unsafe":{"type":"integer"},
            "results":{"type":"array","items":{
                "type":"object",
                "properties":{
                    "type":{"enum":["file","content"]}, "file":{"type":"string"},
                    "line":{"type":"integer"}, "match":{"type":"string"}
                },
                "required":["type","file"],
                "oneOf":[
                    {"properties":{"type":{"const":"file"}}},
                    {"properties":{"type":{"const":"content"}},"required":["line","match"]}
                ]
            }},
            "resultCount":{"type":"integer"}, "complete":{"type":"boolean"}, "timedOut":{"type":"boolean"}
        },
        "required":["path","search_type","matches","truncated","scanned","bytes_scanned","skipped_unsafe",
            "results","resultCount","complete","timedOut"]
    })
}

fn artifact_schema() -> Value {
    let metadata = json!({
        "type":"object",
        "properties":{
            "artifact_id":{"type":"string"}, "source_path":{"type":"string"},
            "size_bytes":{"type":"integer"}, "sha256":{"type":"string"},
            "created_at":{"type":"string"}, "expires_at":{"type":"string"},
            "retention_seconds":{"type":"integer"}
        },
        "required":["artifact_id","source_path","size_bytes","sha256","created_at","expires_at","retention_seconds"]
    });
    json!({
        "type":"object",
        "properties":{
            "action":{"enum":["publish","list","get","read","delete"]},
            "artifact":metadata, "artifacts":{"type":"array","items":metadata},
            "count":{"type":"integer"}, "total":{"type":"integer"}, "truncated":{"type":"boolean"},
            "artifact_id":{"type":"string"}, "deleted":{"type":"boolean"},
            "encoding":{"enum":["utf8","base64"]}, "offset":{"type":"integer"},
            "bytes_read":{"type":"integer"}, "next_offset":{"type":"integer"},
            "total_bytes":{"type":"integer"}, "eof":{"type":"boolean"}, "has_more":{"type":"boolean"},
            "sha256":{"type":"string"}, "chunk_sha256":{"type":"string"}, "content":{"type":"string"}
        },
        "required":["action"],
        "oneOf":[
            {"properties":{"action":{"enum":["publish","get"]}},"required":["artifact"]},
            {"properties":{"action":{"const":"list"}},"required":["artifacts","count","total","truncated"]},
            {"properties":{"action":{"const":"read"}},"required":["artifact_id","encoding","offset",
                "bytes_read","next_offset","total_bytes","eof","has_more","sha256","chunk_sha256","content"]},
            {"properties":{"action":{"const":"delete"}},"required":["artifact_id","deleted"]}
        ]
    })
}

fn workspace_schema(name: &str) -> Option<Value> {
    Some(match name {
        "agent_bridge_status" => json!({
            "type":"object",
            "properties":{
                "ok":{"type":"boolean"}, "version":{"type":"string"}, "active_backend":{"type":"string"},
                "database_schema":{"type":"integer"}, "vendor_contract":{"type":"null"},
                "vendor_tools":{"type":"integer"}, "desktop_profile":{"type":"string"},
                "channel":{"type":"string"}, "production":{"type":"boolean"}
            },
            "required":["ok","version","active_backend","database_schema","vendor_contract","vendor_tools",
                "desktop_profile","channel","production"]
        }),
        "agent_bridge_context_create" => json!({
            "type":"object",
            "properties":{
                "context_id":{"type":"string","description":"Public actor ID for invitations."},
                "context_handle":{"type":"string","description":"Private handle. Keep it secret."},
                "next_sequence":{"type":"integer"}, "proof_version":{"type":"integer"},
                "recovered":{"type":"boolean"}
            },
            "required":["context_id"],
            "oneOf":[{"required":["context_handle"]},{"required":["next_sequence"]}]
        }),
        "desktop_policy_status" => policy_schema(),
        "desktop_get_file_info" => file_info_schema(),
        "desktop_list_directory" => json!({
            "type":"object",
            "properties":{
                "path":{"type":"string"}, "depth":{"type":"integer"},
                "entries":{"type":"array","items":file_info_schema()},
                "truncated":{"type":"boolean"}, "scanned":{"type":"integer"}, "skipped_unsafe":{"type":"integer"}
            },
            "required":["path","depth","entries","truncated","scanned","skipped_unsafe"]
        }),
        "desktop_read_file" => json!({
            "type":"object",
            "properties":{
                "path":{"type":"string"}, "offset":{"type":"integer"}, "length":{"type":"integer"},
                "total_lines":{"type":"integer"}, "truncated":{"type":"boolean"}, "content":{"type":"string"},
                "sha256":{"type":"string"}, "observation_id":{"type":"string"},
                "observation_ttl_seconds":{"type":"integer"}
            },
            "required":["path","offset","length","total_lines","truncated","content","sha256","observation_id",
                "observation_ttl_seconds"]
        }),
        "desktop_search" => search_schema(),
        "desktop_artifact_manage" => artifact_schema(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridge_gateway::{GatewayConfig, McpGateway, ToolCallResult};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn structured_only_when_legacy_reference_exceeds_frame() {
        let mut data = json!({
            "path": "fixture.txt",
            "offset": 0,
            "length": 1,
            "total_lines": 1,
            "truncated": false,
            "content": "",
            "sha256": "0".repeat(64),
            "observation_id": "fixture",
            "observation_ttl_seconds": 300
        });
        // Calibrate an actual legacy success at the exact frame boundary.
        // Each additional unescaped ASCII byte adds one byte on the wire.
        let empty_legacy = json!({
            "jsonrpc":"2.0", "id":"boundary-44",
            "result": ToolCallResult::text(data.to_string())
        }).to_string();
        assert_eq!(MAX_FRAME_BYTES, 1_048_576);
        data["content"] = json!("x".repeat(MAX_FRAME_BYTES.checked_sub(empty_legacy.len()).unwrap()));

        let calls = Arc::new(AtomicUsize::new(0));
        let observed_calls = Arc::clone(&calls);
        let body = data.to_string();
        let mut handlers = ToolMapHandler::new();
        handlers.register("desktop_read_file", move |_| {
            observed_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ToolCallResult::text(body.clone()))
        });
        let mut tools = vec![ToolDefinition::new(
            "desktop_read_file", None, json!({"type":"object"}),
        )];
        attach(&mut tools, &mut handlers);
        let router = McpGateway::new(GatewayConfig::new("fixture", "1"), tools, handlers);
        let request = json!({"jsonrpc":"2.0","id":"boundary-44","method":"tools/call",
            "params":{"name":"desktop_read_file","arguments":{}}}).to_string();
        let reply = router.handle_str(&request).unwrap();
        assert!(reply.len() > MAX_FRAME_BYTES);
        let full: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(full["result"]["structuredContent"], data);

        let mut legacy = full.clone();
        legacy["result"].as_object_mut().unwrap().remove("structuredContent");
        assert_eq!(legacy.to_string().len(), 1_048_576);
        assert_eq!(legacy["result"]["content"][0]["text"].as_str().unwrap(), data.to_string());

        let mut referenced = full.clone();
        referenced["result"]["structuredContent"] = json!({(LEGACY_JSON):{"content_index":0}});
        assert_eq!(referenced.to_string().len(), 1_048_632);

        let mut expected = full;
        expected["result"]["content"] = json!([]);
        assert!(expected.to_string().len() <= MAX_FRAME_BYTES);
        let bounded = bound_reply(&router, &request, reply);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(bounded.len() <= MAX_FRAME_BYTES, "structured-only fallback must fit");
        let actual: Value = serde_json::from_str(&bounded).unwrap();
        assert_eq!(actual["id"], "boundary-44");
        assert_eq!(actual, expected);
    }
}
