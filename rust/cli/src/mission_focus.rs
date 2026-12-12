//! One operator-selected mission on a distinct OAuth capability seal.
pub(crate) const SEARCH: &str = "agent_bridge_mission_tool_search";
pub(crate) const CALL: &str = "agent_bridge_mission_tool_call";
pub(crate) const BOOTSTRAP: &[&str] = &[
    "agent_bridge_context_create",
    "desktop_read_file",
    "agent_bridge_mission_observe",
    "agent_bridge_mission_attach",
    "agent_bridge_mission_checkpoints",
    "agent_bridge_mission_subtask_list",
    SEARCH,
    CALL,
];

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::runtime::{RuntimeError, SharedCoreDatabase};
    use crate::session_profile::ProfileControl;
    use agent_bridge_desktop::DesktopProfile;
    use agent_bridge_gateway::{ToolCallResult, ToolDefinition, ToolDispatchError, ToolHandler, ToolMapHandler};
    use agent_bridge_missions::{BridgeError, Result};
    use ring::{hmac, rand::{SecureRandom, SystemRandom}};
    use serde_json::{Value, json};
    use std::sync::Arc;

    const GET: &str = "agent_bridge_mission_get";
    const CHECKPOINT: &str = "agent_bridge_mission_checkpoint";
    const QUERY_LIMIT: usize = 256;
    const TICKET_TTL: u64 = 300;

    const DISCOVERY: &[(&str, &str, &str)] = &[
        (GET, "Read the current mission goal and revision.",
            "read inspect view mission goal revision lire mission objectif révision"),
        (CHECKPOINT, "Save a summary at the observed mission revision.",
            "write save record checkpoint summary progress consigner écrire résumé conclusion avancement"),
    ];

    pub(crate) fn attach(
        mission: &str, database: SharedCoreDatabase, profile: ProfileControl,
        tools: &mut Vec<ToolDefinition>, handlers: &mut ToolMapHandler,
    ) -> std::result::Result<(), RuntimeError> {
        let standard = handlers.clone();
        for name in BOOTSTRAP.iter().copied().filter(|name| name.starts_with("agent_bridge_mission_")
            && !matches!(*name, SEARCH | CALL))
        {
            let scope = mission.to_owned();
            let inner = standard.clone();
            handlers.register(name, move |args| {
                if args.get("mission_id").and_then(Value::as_str) != Some(scope.as_str())
                    || !has_proof(args.get("actor_context_handle"))
                {
                    return Ok(ToolCallResult::tool_error("FOCUSED_MISSION_ACCESS_DENIED"));
                }
                inner.call(name, args)
            });
        }
        handlers.register("agent_bridge_context_create", move |args| {
            if args.is_empty() {
                return Ok(ToolCallResult::tool_error("FOCUSED_MISSION_REQUIRES_SIGNED_ACTOR"));
            }
            standard.call("agent_bridge_context_create", args)
        });

        tools.extend(definitions());
        let mut secret = [0; 32];
        SystemRandom::new().fill(&mut secret).map_err(|_| "Mission search authority unavailable")?;
        let signing_key = Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &secret));
        for name in [SEARCH, CALL] {
            let scope = mission.to_owned();
            let connection = Arc::clone(&database);
            let live = profile.clone();
            let key = signing_key.clone();
            handlers.register(name, move |args| {
                if args.get("mission_id").and_then(Value::as_str) != Some(scope.as_str())
                    || !has_proof(args.get("actor_context_handle"))
                {
                    return Ok(ToolCallResult::tool_error("FOCUSED_MISSION_ACCESS_DENIED"));
                }
                let active = live.read().map_err(|_| ToolDispatchError::internal("PROFILE_STATE_UNAVAILABLE"))?;
                let mut db = connection.lock().map_err(|_| ToolDispatchError::internal("CORE_UNAVAILABLE"))?;
                let result = crate::actor_proof::run_with(&mut db, name, args,
                    |db, operation, data, _| dispatch(db, operation, data, *active != DesktopProfile::ReadOnly, &key));
                Ok(match result {
                    Ok(value) => ToolCallResult::text(value.to_string()),
                    Err(error) => ToolCallResult::tool_error(format!("CORE_{}: {}", error.code, error.message)),
                })
            });
        }
        Ok(())
    }

    pub(crate) fn definitions() -> [ToolDefinition; 2] {
        let actor = json!({"type":"string","description":"A current proof signed for this exact tool and arguments."});
        let mission = json!({"type":"string","description":"The operator-selected mission ID."});
        [
            ToolDefinition::new(SEARCH,
                Some("Find approved actions for the selected mission. Requires an attached signed actor. Search by task and intent.".into()),
                json!({"type":"object","additionalProperties":false,"properties":{
                    "actor_context_handle":actor,"mission_id":mission,
                    "query":{"type":"string","minLength":1,"maxLength":QUERY_LIMIT}
                },"required":["actor_context_handle","mission_id","query"]})),
            ToolDefinition::new(CALL,
                Some("Run a permitted action by exact name in the selected mission. For a checkpoint, provide summary and if_revision. Reconcile uncertain writes with the checkpoint list.".into()),
                json!({"type":"object","additionalProperties":false,"properties":{
                    "actor_context_handle":actor,"mission_id":mission,
                    "tool":{"type":"string","maxLength":80,"description":"Use an exact name returned by mission tool search."},
                    "discovery_ticket":{"type":"string","maxLength":88,"description":"Take the short-lived ticket from the search result for this action."},
                    "summary":{"type":"string","minLength":1,"maxLength":4096},
                    "if_revision":{"type":"integer","minimum":1,"maximum":9007199254740991_i64}
                },"required":["actor_context_handle","mission_id","tool","discovery_ticket"]})),
        ]
    }

    pub(crate) fn document(tools: &mut [ToolDefinition]) {
        for tool in tools {
            let description = match tool.name.as_str() {
                "agent_bridge_context_create" => Some(
                    "Enroll a signed actor with distinct public verification and recovery keys. Use the challenge to read its sequence. The public actor ID can receive an invitation from the mission owner."
                ),
                "agent_bridge_mission_observe" => Some(
                    "Read your invitation state, role and revision in the selected mission."
                ),
                "agent_bridge_mission_checkpoints" => Some(
                    "Read saved progress summaries in the selected mission, newest revision first."
                ),
                "desktop_read_file" => Some(
                    "Read a bounded page from a file under the workspace approved with OAuth. The workspace boundary applies independently of mission membership."
                ),
                _ => None,
            };
            if let Some(description) = description {
                tool.description = Some(description.into());
            }
            if tool.input_schema.pointer("/properties/mission_id").is_some()
                && !matches!(tool.name.as_str(), SEARCH | CALL)
            {
                tool.input_schema["properties"]["mission_id"]["description"] =
                    json!("Operator-selected mission ID provided with the invitation.");
                tool.input_schema["properties"]["actor_context_handle"]["description"] =
                    json!("A current proof signed for this exact tool and arguments.");
            }
        }
    }

    fn has_proof(value: Option<&Value>) -> bool {
        value.and_then(Value::as_str).is_some_and(|text| text.starts_with("abp1:"))
    }

    fn denied() -> BridgeError {
        BridgeError::new("SECURITY_DENIED", "Focused mission action is unavailable.")
    }

    fn terms(text: &str) -> impl Iterator<Item = String> + '_ {
        text.split(|ch: char| !ch.is_alphanumeric())
            .filter(|token| token.chars().count() >= 3)
            .map(str::to_lowercase)
    }

    fn ticket_payload(args: &Value, tool: &str, expires: u64) -> Vec<u8> {
        // The authenticator binds the existing actor and exact mission but
        // never returns or stores either private credential in the ticket.
        json!(["mission-focus-v1",args["actor_context_handle"],args["mission_id"],tool,expires])
            .to_string().into_bytes()
    }

    fn valid_ticket(args: &Value, tool: &str, key: &hmac::Key, now: u64) -> bool {
        let Some(ticket) = args["discovery_ticket"].as_str().filter(|ticket| ticket.len() <= 88) else { return false; };
        let Some((expiry, tag)) = ticket.split_once(':') else { return false; };
        let Ok(expires) = expiry.parse::<u64>() else { return false; };
        let mut signature = [0; 32];
        expires > now && expires <= now.saturating_add(TICKET_TTL)
            && hex::decode_to_slice(tag, &mut signature).is_ok()
            && hmac::verify(key, &ticket_payload(args, tool, expires), &signature).is_ok()
    }

    fn dispatch(db: &mut agent_bridge_core::CoreDatabase, name: &str, args: Value, writable: bool, key: &hmac::Key)
        -> Result<Value>
    {
        let actor = json!({
            "actor_context_handle":args["actor_context_handle"],
            "mission_id":args["mission_id"],
        });
        let mission = crate::actor_proof::dispatch(db, GET, actor.clone())?;
        let can_write = writable && matches!(mission["status"].as_str(), Some("active" | "blocked"));
        let size = args.as_object().ok_or_else(denied)?.len();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| denied())?.as_secs();
        if name == SEARCH {
            let query = args["query"].as_str()
                .filter(|query| size == 3 && !query.trim().is_empty() && query.len() <= QUERY_LIMIT)
                .ok_or_else(|| BridgeError::new("INVALID_PAYLOAD", "Provide a query of 1–256 UTF-8 bytes."))?;
            let words: std::collections::BTreeSet<_> = terms(query).collect();
            let mut matches = DISCOVERY.iter().filter_map(|&(tool, description, keywords)| {
                if tool == CHECKPOINT && !can_write { return None; }
                let score = terms(keywords).filter(|term| words.contains(term)).count();
                (score > 0).then_some((score, tool, description))
            }).collect::<Vec<_>>();
            matches.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
            let expires = now.saturating_add(TICKET_TTL);
            return Ok(json!({"tools":matches.into_iter().map(|(_, tool, description)| {
                let tag = hmac::sign(key, &ticket_payload(&args, tool, expires));
                let ticket = format!("{expires}:{}", hex::encode(tag.as_ref()));
                json!({"name":tool,"description":description,"discovery_ticket":ticket})
            }).collect::<Vec<_>>() }));
        }
        match args["tool"].as_str() {
            Some(GET) if size == 4 && valid_ticket(&args, GET, key, now) => Ok(mission),
            Some(CHECKPOINT) if can_write && size == 6 && valid_ticket(&args, CHECKPOINT, key, now)
                && args["summary"].is_string() && args["if_revision"].is_i64() => {
                let mut checkpoint = actor;
                checkpoint["summary"] = args["summary"].clone();
                checkpoint["if_revision"] = args["if_revision"].clone();
                crate::actor_proof::dispatch(db, CHECKPOINT, checkpoint)
            }
            _ => Err(denied()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use agent_bridge_core::CoreDatabase;

        #[test]
        fn focused_discovery_rechecks_membership_and_live_write_rights() {
            let root = crate::test_state_base().join(format!("ab-focus-{}", std::process::id()));
            std::fs::create_dir(&root).unwrap();
            let mut db = CoreDatabase::initialize_new(root.join("focus.sqlite")).unwrap();
            let key = hmac::Key::new(hmac::HMAC_SHA256, &[5; 32]);
            let owner = agent_bridge_missions::create_context(db.connection_mut()).unwrap();
            let outsider = agent_bridge_missions::create_context(db.connection_mut()).unwrap();
            let mission = crate::actor_proof::dispatch(&mut db, "agent_bridge_mission_create", json!({
                "actor_context_handle":owner.context_handle, "goal":"README", "idempotency_key":"create"
            })).unwrap();
            let mut search = json!({"actor_context_handle":owner.context_handle,
                "mission_id":mission["mission_id"], "query":"consigner le résumé"});
            assert_eq!(dispatch(&mut db, SEARCH, search.clone(), false, &key).unwrap()["tools"], json!([]));
            let found = dispatch(&mut db, SEARCH, search.clone(), true, &key).unwrap();
            assert_eq!(found["tools"][0]["name"], CHECKPOINT);
            search["actor_context_handle"] = json!(outsider.context_handle);
            assert_eq!(dispatch(&mut db, SEARCH, search, true, &key).unwrap_err().code, "SECURITY_DENIED");
            let invited = crate::actor_proof::dispatch(&mut db, "agent_bridge_mission_grant", json!({
                "actor_context_handle":owner.context_handle, "mission_id":mission["mission_id"],
                "target_context_id":outsider.context_id, "if_revision":mission["revision"]
            })).unwrap();
            let attached = crate::actor_proof::dispatch(&mut db, "agent_bridge_mission_attach", json!({
                "actor_context_handle":outsider.context_handle, "mission_id":mission["mission_id"],
                "if_revision":invited["revision"]
            })).unwrap();
            let mut call = json!({"actor_context_handle":owner.context_handle, "mission_id":mission["mission_id"],
                "tool":CHECKPOINT, "summary":"README checked", "if_revision":attached["revision"]});
            assert_eq!(dispatch(&mut db, CALL, call.clone(), true, &key).unwrap_err().code, "SECURITY_DENIED");
            call["discovery_ticket"] = found["tools"][0]["discovery_ticket"].clone();
            let mut borrowed = call.clone();
            borrowed["actor_context_handle"] = json!(outsider.context_handle);
            assert_eq!(dispatch(&mut db, CALL, borrowed, true, &key).unwrap_err().code, "SECURITY_DENIED");
            assert_eq!(dispatch(&mut db, CALL, call.clone(), false, &key).unwrap_err().code, "SECURITY_DENIED");
            assert!(dispatch(&mut db, CALL, call.clone(), true, &key).is_ok());
            assert_eq!(dispatch(&mut db, CALL, call.clone(), true, &key).unwrap_err().code, "CONFLICT_REVISION");
            call["tool"] = json!("desktop_start_process");
            assert_eq!(dispatch(&mut db, CALL, call, true, &key).unwrap_err().code, "SECURITY_DENIED");
            drop(db);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}

#[cfg(windows)]
pub(crate) use windows::{attach, document};
#[cfg(all(test, windows, feature = "qualification"))]
pub(crate) use windows::definitions;
