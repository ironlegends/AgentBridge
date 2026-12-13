//! Documentary metadata for the foreground server and explicitly selected workstation catalogues.
use super::{RuntimeError, ToolDefinition};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolDocs {
    description: Option<String>,
    #[serde(default)]
    stdio_description: Option<String>,
    annotations: Value,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
    restricted_parameters: Option<BTreeMap<String, String>>,
}

type CatalogueDocs = BTreeMap<String, ToolDocs>;

fn apply(tools: &mut [ToolDefinition], docs: &CatalogueDocs) -> Result<(), RuntimeError> {
    for tool in tools {
        let Some(entry) = docs.get(&tool.name) else { continue };
        if let Some(description) = &entry.description {
            tool.description = Some(description.clone());
        }
        tool.annotations = Some(entry.annotations.clone());
        for (name, description) in &entry.parameters {
            let field = tool.input_schema["properties"].get_mut(name)
                .and_then(Value::as_object_mut)
                .ok_or("Documented parameter missing from the tool schema")?;
            field.insert("description".into(), Value::String(description.clone()));
        }
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::capability_manifest::catalogue_digest;
    use serde_json::json;

    #[test]
    fn stdio_explains_identity_without_changing_workstation_docs() {
        let base = vec![ToolDefinition::new(
            "agent_bridge_context_create",
            None,
            json!({"type":"object","properties":{},"additionalProperties":false}),
        )];
        let mut workstation = base.clone();
        apply(&mut workstation, &stdio_docs().unwrap()).unwrap();
        let mut foreground = base;
        document_stdio_workspace(&mut foreground).unwrap();

        let boundary = "does not create or join a mission";
        assert!(foreground[0].description.as_deref().unwrap().contains(boundary));
        assert!(!workstation[0].description.as_deref().unwrap().contains(boundary));
        assert_eq!(foreground[0].input_schema, workstation[0].input_schema);
        assert_eq!(foreground[0].annotations, workstation[0].annotations);
    }

    #[test]
    fn workstation_selects_recovery_without_changing_older_catalogues() {
        let base = vec![ToolDefinition::new(
            "agent_bridge_context_create",
            None,
            json!({"type":"object","properties":{},"additionalProperties":false}),
        )];
        let mut documented = base.clone();
        apply(&mut documented, &stdio_docs().unwrap()).unwrap();
        let mut recovery = documented.clone();
        crate::actor_proof::advertise(&mut recovery);
        for expected in [&base, &documented, &recovery] {
            let digest = catalogue_digest(expected).unwrap();
            let mut selected = base.clone();
            select_workstation_docs(&mut selected, &digest).unwrap();
            assert_eq!(selected.len(), base.len());
            assert_eq!(catalogue_digest(&selected).unwrap(), digest);
        }
    }
}

fn stdio_docs() -> Result<CatalogueDocs, RuntimeError> {
    Ok(serde_json::from_str(include_str!("../../../contracts/stdio-workspace-tool-docs.json"))?)
}

pub(super) fn advertise_cancellation(tools: &mut [ToolDefinition]) {
    for tool in tools {
        match tool.name.as_str() {
            "agent_bridge_mission_complete" => {
                tool.description = Some("As mission owner, complete or cancel the mission at the observed revision after resolving its open subtasks. Use the same arguments and idempotency key to retry.".into());
                tool.input_schema["properties"]["outcome"] = json!({
                    "type":"string", "enum":["completed","cancelled"], "default":"completed",
                    "description":"Choose cancelled for abandonment. Resolve all open subtasks first. Only the mission owner may perform this transition."
                });
            }
            "agent_bridge_mission_subtask_update" => {
                tool.description = Some("Update assigned work at the current revision. The owner can cancel abandoned work with a reason after reconciling active attempts. A replayed acknowledgement records no new mutation.".into());
                if let Some(states) = tool.input_schema["properties"]["status"]["enum"].as_array_mut() {
                    states.push(json!("cancelled"));
                }
                tool.input_schema["properties"]["status"]["description"] = json!(
                    "Only the mission owner may set cancelled. Supply the cancellation reason as summary. Reconcile active attempts first."
                );
            }
            _ => {}
        }
    }
}

// Apply after workspace documentation; leave the sealed workstation and
// historical mission-only definitions untouched.
pub(super) fn advertise_stdio_cancellation(tools: &mut [ToolDefinition]) {
    advertise_cancellation(tools);
    for tool in tools {
        match tool.name.as_str() {
            "agent_bridge_mission_complete" => {
                tool.description = Some("Close the entire mission as its owner: outcome completed finishes it, cancelled abandons it. Resolve all open subtasks first and pass the current mission revision. For one assignment, use agent_bridge_mission_subtask_update. Retry with the original arguments and idempotency key.".into());
            }
            "agent_bridge_mission_subtask_update" => {
                tool.description = Some("Report progress on one assigned subtask at its own revision: in_progress, then blocked or completed. The mission owner can release an in-progress assignment as blocked or cancel abandoned work after reconciling active attempts. Returns the updated subtask and replay indicator. To close the whole mission, use agent_bridge_mission_complete.".into());
                tool.input_schema["properties"]["status"]["description"] = json!(
                    "Start assigned work with in_progress, then use blocked or completed. Only the mission owner may set cancelled on pending, blocked or in-progress work after reconciling active attempts."
                );
                tool.input_schema["properties"]["summary"]["description"] = json!(
                    "Required for blocked, completed or cancelled work. State the blocker, release or cancellation reason, or result. Optional for in_progress."
                );
            }
            _ => {}
        }
    }
}

pub(super) fn uses_cancellation_option(name: &str, arguments: &Map<String, Value>) -> bool {
    match name {
        "agent_bridge_mission_complete" => arguments.contains_key("outcome"),
        "agent_bridge_mission_subtask_update" => arguments.get("status").and_then(Value::as_str) == Some("cancelled"),
        _ => false,
    }
}

pub(super) fn advertise_invitations(tools: &mut [ToolDefinition]) {
    if let Some(tool) = tools.iter_mut().find(|tool| tool.name == "agent_bridge_mission_list") {
        tool.description = Some(
            "Find missions to which your context is attached, or pass view=\"invitations\" to page pending invitations without exposing mission goals. Defaults to attached missions.".into()
        );
        tool.input_schema["properties"]["view"] = json!({
            "type": "string",
            "enum": ["attached", "invitations"],
            "default": "attached",
            "description": "Use invitations to list pending invitations as safe observation records without exposing mission goals. Omit or use attached for joined missions."
        });
        tool.input_schema["properties"]["cursor"] = json!({
            "type": "string",
            "pattern": "^mis_[0-9a-f]{32}$",
            "description": "Pagination cursor for view=invitations. Pass next_cursor from the previous page to continue."
        });
    }
}

pub(super) fn uses_invitations_option(name: &str, arguments: &Map<String, Value>) -> bool {
    name == "agent_bridge_mission_list" && (arguments.contains_key("view") || arguments.contains_key("cursor"))
}

pub(super) fn document_stdio_workspace(tools: &mut [ToolDefinition]) -> Result<(), RuntimeError> {
    let mut docs = stdio_docs()?;
    // Existing Workstation OAuth grants bind the original catalogue text.
    for entry in docs.values_mut() {
        if let Some(description) = entry.stdio_description.take() {
            entry.description = Some(description);
        }
    }
    apply(tools, &docs)
}

fn mission_schema() -> Value {
    json!({
            "type": "object",
            "properties": {
                "mission_id": {"type":"string","description":"Public ID of this mission."},
                "goal": {"type":"string","description":"Work requested for the mission."},
                "status": {"type":"string","description":"Current mission lifecycle status."},
                "revision": {"type":"integer","description":"Revision to use for the next mission-level change."},
                "project_id": {"type":"string","description":"Associated project ID, when present."},
                "actor_context_handle": {"type":"string","description":"Stored SHA-256 actor reference. Use your own private context handle to authenticate."},
                "created_at": {"type":"string","description":"Mission creation timestamp."},
                "updated_at": {"type":"string","description":"Timestamp of the latest mission update."}
            },
            "required": ["mission_id","goal","status","revision","actor_context_handle","created_at","updated_at"]
        })
}

fn subtask_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "subtask_id": {"type":"string","description":"Public ID of this assignment."},
            "mission_id": {"type":"string","description":"Public ID of the parent mission."},
            "goal": {"type":"string","description":"Work requested for this assignment."},
            "assignee_context_id": {"type":"string","description":"Public context ID of the assignee, when assigned."},
            "status": {"type":"string","description":"Current subtask lifecycle status."},
            "summary": {"type":"string","description":"Saved report from a subtask status update, when present."},
            "release_reason": {"type":"string","description":"Recorded reason for releasing the assignment, when present."},
            "revision": {"type":"integer","description":"Revision to use for the next change to this subtask."},
            "created_revision": {"type":"integer","description":"Stable creation position used to paginate subtasks."},
            "mission_revision": {"type":"integer","description":"Mission revision associated with the last subtask change."},
            "created_at": {"type":"string","description":"Subtask creation timestamp."},
            "updated_at": {"type":"string","description":"Timestamp of the latest subtask change."}
        },
        "required": [
            "subtask_id","mission_id","goal","status","revision","created_revision",
            "mission_revision","created_at","updated_at"
        ]
    })
}

fn observation_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "mission_id": {"type":"string","description":"Public ID of the observed mission."},
            "revision": {"type":"integer","description":"Current mission revision, suitable for accepting an invitation."},
            "owner_context_id": {"type":"string","description":"Public context ID of the current mission owner."},
            "caller_role": {"type":"string","description":"The caller's role in the mission."},
            "caller_state": {"type":"string","description":"The caller's invitation or attachment state."}
        },
        "required": ["mission_id","revision","owner_context_id","caller_role","caller_state"]
    })
}

pub(super) fn stdio_mission_output_schema(name: &str) -> Option<Value> {
    Some(match name {
        "agent_bridge_mission_create" | "agent_bridge_mission_get"
        | "agent_bridge_mission_grant" | "agent_bridge_mission_attach"
        | "agent_bridge_mission_transfer" | "agent_bridge_mission_checkpoint"
        | "agent_bridge_mission_complete" => mission_schema(),
        "agent_bridge_mission_observe" => observation_schema(),
        "agent_bridge_mission_subtask_create" | "agent_bridge_mission_subtask_assign"
        | "agent_bridge_mission_subtask_update" => json!({
            "type": "object",
            "properties": {
                "subtask": subtask_schema(),
                "replayed": {"type":"boolean","description":"True when returning an earlier acknowledgement without a new change."}
            },
            "required": ["subtask","replayed"]
        }),
        "agent_bridge_mission_list" => json!({
            "type": "object",
            "oneOf": [
                super::stdio_output::list_schema("missions", mission_schema()),
                {
                    "type": "object",
                    "properties": {
                        "invitations": {"type":"array","items":observation_schema()},
                        "next_cursor": {"type":"string","description":"Pass as cursor on the next view=invitations call."}
                    },
                    "required": ["invitations"]
                }
            ]
        }),
        "agent_bridge_mission_checkpoints" => super::stdio_output::list_schema("checkpoints", json!({
            "type":"object",
            "properties": {
                "checkpoint_id":{"type":"string"}, "mission_id":{"type":"string"},
                "summary":{"type":"string"}, "revision":{"type":"integer"}
            },
            "required":["checkpoint_id","mission_id","summary","revision"]
        })),
        "agent_bridge_mission_subtask_list" => json!({
            "type":"object",
            "properties": {
                "subtasks":{"type":"array","items":subtask_schema()},
                "next_after_created_revision":{"type":"integer"}
            },
            "required":["subtasks"]
        }),
        _ => return None,
    })
}

pub(super) fn stdio_workspace_instructions(writable: bool) -> String {
    let files = if writable {
        "This workspace permits file writes. Check desktop_policy_status for limits."
    } else {
        "Project files are read-only in this workspace. Mission records can still change."
    };
    format!("{files} Use tools/list: agent_bridge_* manages actor and mission records; desktop_* accesses the workspace and separate temporary artifacts. \
        Use agent_bridge_mission_observe before agent_bridge_mission_attach; agent_bridge_mission_checkpoint writes progress, agent_bridge_mission_checkpoints reads it. \
        agent_bridge_mission_complete closes or cancels the whole mission; agent_bridge_mission_subtask_update changes one assignment. \
        Only the mission owner may set subtask status=cancelled with a reason, or mission outcome=cancelled after resolving open subtasks. \
        Reconcile active attempts first and use current revisions. Member detachment and context revocation are not available here.")
}

// The operator selects an entire serialized catalogue by its existing digest mechanism.
// A legacy manifest must receive exactly its original definitions. Normal startup still
// checks handler membership and the complete digest before admitting an OAuth client.
pub(super) fn select_workstation_docs(
    tools: &mut Vec<ToolDefinition>, selected_digest: &str,
) -> Result<(), RuntimeError> {
    use crate::capability_manifest::catalogue_digest;
    if catalogue_digest(tools)? == selected_digest {
        return Ok(());
    }

    let mut docs = stdio_docs()?;
    docs.retain(|name, _| name.starts_with("agent_bridge_mission_") || name == "agent_bridge_context_create");
    let mut workstation: CatalogueDocs =
        serde_json::from_str(include_str!("../../../contracts/workstation-tool-docs.json"))?;
    if tools.iter().any(|t| t.name == "desktop_start_process"
        && t.input_schema.pointer("/properties/executable").is_some()) {
        for entry in workstation.values_mut() {
            if let Some(parameters) = entry.restricted_parameters.take() {
                entry.parameters = parameters;
            }
        }
    }
    docs.extend(workstation);
    let mut documented = tools.clone();
    apply(&mut documented, &docs)?;
    if catalogue_digest(&documented)? == selected_digest {
        *tools = documented;
        return Ok(());
    }
    let mut invitations = documented.clone();
    advertise_invitations(&mut invitations);
    if catalogue_digest(&invitations)? == selected_digest {
        *tools = invitations;
        return Ok(());
    }
    #[cfg(windows)]
    {
        crate::actor_proof::advertise(&mut documented);
        if documented.iter().any(|tool| tool.name == crate::mission_focus::SEARCH) {
            crate::mission_focus::document(&mut documented);
        }
        if catalogue_digest(&documented)? == selected_digest {
            *tools = documented;
            return Ok(());
        }
        advertise_cancellation(&mut documented);
        if catalogue_digest(&documented)? == selected_digest {
            *tools = documented;
            return Ok(());
        }
        advertise_invitations(&mut documented);
        if catalogue_digest(&documented)? == selected_digest {
            *tools = documented;
        }
    }
    Ok(())
}
