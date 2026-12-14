//! Optional response projections over the existing, guarded provider calls.
use crate::capability_manifest::{canonical_digest, strict_hash};
use agent_bridge_gateway::{ToolContent, ToolDefinition, ToolDispatchError, ToolHandler, ToolMapHandler};
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, path::Path, sync::Arc};

pub(crate) fn attach(tools: &mut [ToolDefinition], handlers: &mut ToolMapHandler) {
    let original = Arc::new(handlers.clone());
    for tool in tools {
        let mut fields = json!({});
        fields["output"] = match tool.name.as_str() {
            crate::read_batches::TOOL_NAME => json!({"type":"string","enum":["values"],
                "description":"On full success return ordered values without row labels. Partial or failed calls keep the original results and reasons."}),
            "desktop_search" => json!({"type":"string","enum":["locations","counts"],
                "description":"Group returned hits by path, with line numbers or counts. Check truncated and timedOut."}),
            "desktop_read_file" => json!({"type":"string","enum":["metadata"],
                "description":"Return line range and digest without content or a write observation."}),
            "desktop_list_directory" => {
                fields["name_contains"] = json!({"type":"string","minLength":1,"maxLength":256,
                    "description":"Case-sensitive substring of the relative path, before paging. Requires output=names."});
                fields["offset"] = json!({"type":"integer","minimum":0,"maximum":200,"description":"Zero-based filtered offset for output=names."});
                fields["limit"] = json!({"type":"integer","minimum":1,"maximum":200,"description":"Page size for output=names."});
                json!({"type":"string","enum":["names"],
                    "description":"Page relative names within the bounded provider listing. next_offset continues this listing only. Check truncated."})
            }
            "agent_bridge_mission_list" => json!({"type":"string","enum":["summary"],
                "description":"Keep IDs, revisions, status and up to 160 goal characters or invitation role, state and cursor."}),
            "desktop_ui_snapshot" => {
                fields["if_elements_sha256"] = json!({"type":"string","minLength":64,"maxLength":64,
                    "description":"With output=minimal and tree enabled, omit unchanged minimal elements matching this lowercase SHA-256."});
                json!({"type":"string","enum":["minimal"],
                    "description":"Keep observation, selectors, names and states. Compare only minimal elements. Check element_limit_reached."})
            }
            _ => continue,
        };
        let name = tool.name.clone();
        let Some(properties) = tool.input_schema["properties"].as_object_mut() else { continue };
        if !original.has_handler(&name) { continue; }
        properties.extend(fields.as_object().unwrap().clone());
        let schema = json!({"properties":fields,"required":["output"]});
        let provider = Arc::clone(&original);
        handlers.register(name.clone(), move |mut args| {
            let options: Map<_, _> = schema["properties"].as_object().unwrap().keys()
                .filter_map(|key| args.remove(key).map(|val| (key.clone(),val))).collect();
            if options.is_empty() { return provider.call(&name, args); }
            let options = Value::Object(crate::windows_tools::validate_arguments(&schema, options)?);
            if let Some(hash) = options["if_elements_sha256"].as_str() {
                if !strict_hash(hash) || args.get("include_tree") == Some(&Value::Bool(false)) {
                    return Err(ToolDispatchError::invalid_params("Expected a lowercase elements digest and a tree"));
                }
            }
            let maximum = args.get("max_elements").and_then(Value::as_f64).unwrap_or(80.0) as usize;
            // The signed actor must authorize exactly the requested output.
            // Unified Core strips this field only after signature verification.
            #[cfg(windows)]
            if name == "agent_bridge_mission_list"
                && args.get("actor_context_handle").and_then(Value::as_str)
                    .is_some_and(|handle| handle.starts_with("abp1:"))
            {
                args.insert("output".into(), options["output"].clone());
            }
            let mut result = provider.call(&name, args)?;
            if result.is_error { return Ok(result); }
            let invalid = || ToolDispatchError::internal("INVALID_PROJECTION_SOURCE");
            let Some(ToolContent::Text { text }) = result.content.first_mut() else { return Err(invalid()) };
            let data = serde_json::from_str(text).map_err(|_|invalid())?;
            let projected = project(data, &options, maximum).ok_or_else(invalid)?;
            *text = projected.to_string();
            if result.structured_content.is_some() { result.structured_content = Some(projected); }
            Ok(result)
        });
    }
}

fn project(mut data: Value, options: &Value, maximum: usize) -> Option<Value> {
    match options["output"].as_str()? {
        "values" => {
            let rows = data["results"].as_array()?;
            if data["complete"] == true && rows.iter().all(|r| r["status"] == "ok" && r.get("result").is_some()) {
                return Some(json!({"complete":true,"values":rows.iter().map(|r| &r["result"]).collect::<Vec<_>>()}));
            }
        }
        mode @ ("locations" | "counts") => {
            let object = data.as_object_mut()?;
            let hits = object.remove("matches")?;
            object.remove("results");
            let mut groups = BTreeMap::new();
            for hit in hits.as_array()? {
                groups.entry(hit["path"].as_str()?).or_insert_with(Vec::new).push(hit["line"].as_u64());
            }
            let rows: Vec<_> = groups.into_iter().map(|(path,hits)| {
                if mode == "counts" { json!({"path":path,"count":hits.len()}) }
                else { json!({"path":path,"lines":hits.into_iter().flatten().collect::<Vec<_>>()}) }
            }).collect();
            object.insert(mode.into(),Value::Array(rows));
        }
        "metadata" => data.as_object_mut()?.retain(|key,_|matches!(key.as_str(),
            "path"|"offset"|"length"|"total_lines"|"truncated"|"sha256")),
        "names" => {
            let entries = data.as_object_mut()?.remove("entries")?;
            let base = data["path"].as_str()?;
            let base = Path::new(if base == "." { "" } else { base });
            let filter = options["name_contains"].as_str().unwrap_or("");
            let start = options["offset"].as_u64().unwrap_or(0) as usize;
            let limit = options["limit"].as_u64().unwrap_or(200) as usize;
            let mut names = Vec::new();
            for entry in entries.as_array()? {
                let path = Path::new(entry["path"].as_str()?).strip_prefix(base).ok()?.to_str()?;
                if path.contains(filter) { names.push(path.to_owned()); }
            }
            data["matched_count"] = json!(names.len());
            if start + limit < names.len() { data["next_offset"] = json!(start+limit); }
            data["names"] = json!(names.into_iter().skip(start).take(limit).collect::<Vec<_>>());
        }
        "summary" => {
            let rows = if data.is_array() { &mut data } else { data.get_mut("invitations")? };
            for row in rows.as_array_mut()? {
                row.as_object_mut()?.retain(|key,_|matches!(key.as_str(),
                    "mission_id"|"revision"|"status"|"goal"|"caller_role"|"caller_state"));
                if let Some(goal) = row["goal"].as_str() {
                    if let Some((end,_)) = goal.char_indices().nth(160) {
                        row["goal"] = json!(&goal[..end]);
                        row["goal_truncated"] = json!(true);
                    }
                }
            }
        }
        "minimal" => {
            if let Some(elements) = data.get_mut("elements") {
                for item in elements.as_array_mut()? {
                    item.as_object_mut()?.retain(|key,_|matches!(key.as_str(),
                        "type"|"name"|"selector"|"isEnabled"|"isOffscreen"|"isSelected"|"isInvokable"|"expandState"|"toggleState"));
                }
                let hash = canonical_digest(elements).ok()?;
                let unchanged = options["if_elements_sha256"] == hash;
                data["element_limit_reached"] = json!(elements.as_array()?.len() >= maximum);
                data["elements_sha256"] = json!(hash);
                data["elements_unchanged"] = json!(unchanged);
                if unchanged { data.as_object_mut()?.remove("elements"); }
            }
        }
        _ => return None,
    }
    Some(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridge_gateway::ToolCallResult;

    fn fixture(name: &str, response: ToolCallResult) -> ToolMapHandler {
        let mut handlers = ToolMapHandler::new();
        handlers.register(name, move |args| {
            if args.contains_key("output") {
                return Err(agent_bridge_gateway::ToolDispatchError::invalid_params("unknown field"));
            }
            Ok(response.clone())
        });
        let mut tools = [ToolDefinition::new(name,None,json!({"type":"object","properties":{}}))];
        attach(&mut tools, &mut handlers);
        handlers
    }

    fn projected(name: &str, args: Value, data: Value) -> Value {
        let provider = fixture(name, ToolCallResult::text(data.to_string()));
        let result = provider.call(name, args.as_object().unwrap().clone()).unwrap();
        let ToolContent::Text { text } = &result.content[0] else { panic!() };
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn search_compacts_both_copies_and_preserves_partial_results() {
        let data = json!({"matches":[{"path":"a","line":3,"excerpt":"private"},{"path":"a","line":9}],
            "results":[{"match":"private"}],"resultCount":2,"truncated":true,"complete":false,"timedOut":true,"skipped_unsafe":1});
        let name = "desktop_search";
        let original = ToolCallResult::text(data.to_string());
        assert_eq!(fixture(name, original.clone()).call(name, Default::default()).unwrap(), original);
        let locations = projected(name,json!({"output":"locations"}),data.clone());
        assert_eq!(locations,json!({"locations":[{"path":"a","lines":[3,9]}],"resultCount":2,
            "truncated":true,"complete":false,"timedOut":true,"skipped_unsafe":1}));
        let counts = projected(name,json!({"output":"counts"}),data);
        assert_eq!(counts["counts"],json!([{"path":"a","count":2}]));
        let error = ToolCallResult::tool_error("denied");
        let args = json!({"output":"counts"});
        assert_eq!(fixture(name,error.clone()).call(name,args.as_object().unwrap().clone()).unwrap(), error);
    }

    #[test]
    fn metadata_does_not_grant_an_unseen_write_observation() {
        let data = json!({"path":"a","sha256":"hash","content":"private","truncated":true,"observation_id":"private"});
        assert_eq!(projected("desktop_read_file",json!({"output":"metadata"}),data),
            json!({"path":"a","sha256":"hash","truncated":true}));
    }

    #[test]
    fn names_filter_before_paging_and_keep_source_truncation() {
        let data = json!({"path":"root","truncated":true,"entries":[{"path":"root/a"},{"path":"root/b.rs"},{"path":"root/c.rs"},{"path":"root/d.rs"}]});
        let result = projected("desktop_list_directory",json!({"output":"names","name_contains":".rs","offset":1,"limit":1}),data);
        assert_eq!(result,json!({"path":"root","truncated":true,"names":["c.rs"],"matched_count":3,"next_offset":2}));
    }

    #[test]
    fn mission_summary_retains_revisions_and_invitation_cursor() {
        let attached = json!([{"mission_id":"m","revision":2,"status":"active","goal":"é".repeat(161),"actor_context_handle":"hidden"}]);
        let result = projected("agent_bridge_mission_list", json!({"output":"summary"}), attached);
        assert_eq!(result,json!([{"mission_id":"m","revision":2,"status":"active","goal":"é".repeat(160),"goal_truncated":true}]));
        let page = json!({"invitations":[{"mission_id":"m","revision":2,"owner_context_id":"x","caller_role":"worker"}],"next_cursor":"m"});
        let summary = projected("agent_bridge_mission_list",json!({"output":"summary"}),page);
        assert_eq!(summary,json!({"invitations":[{"mission_id":"m","revision":2,"caller_role":"worker"}],"next_cursor":"m"}));
    }

    #[cfg(windows)]
    #[test]
    fn signed_mission_list_verifies_the_entire_request_before_projection() {
        let name = "agent_bridge_mission_list";
        let args = json!({"actor_context_handle":"abp1:fixture","view":"invitations","limit":2,"output":"summary"});
        let expected = args.clone();
        let mut handlers = ToolMapHandler::new();
        handlers.register(name, move |received| {
            assert_eq!(Value::Object(received),expected);
            Ok(ToolCallResult::text(r#"{"invitations":[]}"#))
        });
        let mut tools = [ToolDefinition::new(name,None,json!({"type":"object","properties":{}}))];
        attach(&mut tools, &mut handlers);
        handlers.call(name,args.as_object().unwrap().clone()).unwrap();
    }

    #[test]
    fn compact_batches_keep_failures_and_only_flatten_complete_successes() {
        let name = crate::read_batches::TOOL_NAME;
        for complete in [true, false] {
            let response = json!({"complete":complete, "stop_reason":if complete { Value::Null } else { json!("timeout") },
                "results":[{"index":0, "status":"ok", "result":{"/bytes":42}}]});
            let provider = fixture(name, ToolCallResult::text(response.to_string()));
            let result = provider.call(name, json!({"output":"values"}).as_object().unwrap().clone()).unwrap();
            let ToolContent::Text { text } = &result.content[0] else { panic!() };
            let expected = if complete { json!({"complete":true,"values":[{"/bytes":42}]}) } else { response };
            assert_eq!(serde_json::from_str::<Value>(text).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_invalid_or_incomplete_options_before_dispatch() {
        let name = "desktop_list_directory";
        let provider = fixture(name, ToolCallResult::text("{}"));
        for args in [json!({"output":"names","limit":201}), json!({"offset":1}), json!({"output":"metadata"})] {
            assert!(matches!(provider.call(name,args.as_object().unwrap().clone()), Err(ToolDispatchError::Protocol(error)) if error.code == -32602));
        }
    }

    #[test]
    fn unchanged_elements_keep_fresh_observation_and_warning() {
        let name = "desktop_ui_snapshot";
        let mut data = json!({"elements":[{"selector":"button","value":"private"}],"computer_observation_id":"old","semantic_tree_status":"limited"});
        let first = projected(name,json!({"output":"minimal"}),data.clone());
        assert_eq!(first["elements"],json!([{"selector":"button"}]));
        data["computer_observation_id"] = json!("new");
        let next = projected(name,json!({"output":"minimal","if_elements_sha256":first["elements_sha256"]}),data);
        assert_eq!(next["elements_unchanged"],true);
        assert!(next.get("elements").is_none());
        assert_eq!(next["computer_observation_id"],"new");
        assert_eq!(next["semantic_tree_status"],"limited");
    }
}
