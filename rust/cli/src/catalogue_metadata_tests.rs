//! Portable catalogue assembly, overlay metadata, and schema contract tests.
use super::*;
use crate::capability_manifest::{
    catalogue_digest, selected_tool_names, DOCUMENTED_CATALOGUE_SHA256,
    INVITATIONS_CATALOGUE_SHA256, ORIGINAL_CATALOGUE_SHA256,
    RESTRICTED_DOCUMENTED_CATALOGUE_SHA256, RESTRICTED_INVITATIONS_CATALOGUE_SHA256,
    RESTRICTED_ORIGINAL_CATALOGUE_SHA256,
};
use crate::catalogue_selection::CatalogueSelection;
use agent_bridge_core::CoreDatabase;
use agent_bridge_desktop::unified::{FileScope, UnifiedFileConfig, UnifiedFiles};
use agent_bridge_desktop::{DesktopConfig, DesktopFiles, DesktopProfile};
use agent_bridge_gateway::{ToolDefinition, ToolMapHandler};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

#[derive(serde::Deserialize)]
struct RawOverlayEntry {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    stdio_description: Option<String>,
    annotations: Value,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
}

struct TempFixture {
    root: PathBuf,
    project: PathBuf,
    settings: PathBuf,
    private_root: PathBuf,
    db: PathBuf,
}

impl TempFixture {
    fn new(label: &str) -> Self {
        let base = crate::test_state_base();
        let root = base.join(format!(
            "catalogue-meta-{label}-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        let raw_project = root.join("workspace");
        let settings = root.join("settings");
        let private_root = root.join("private");
        let db = root.join("core.sqlite");
        std::fs::create_dir_all(&raw_project).unwrap();
        set_owner_only(&root);
        agent_bridge_lifecycle::initialize_operator_settings(&private_root).unwrap();
        set_owner_only(&private_root);
        agent_bridge_lifecycle::initialize_operator_settings(&settings).unwrap();
        let canonical = std::fs::canonicalize(&raw_project).unwrap();
        let project = canonical
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .map(PathBuf::from)
            .unwrap_or(canonical);
        drop(CoreDatabase::initialize_new(&db).unwrap());
        Self {
            root,
            project,
            settings,
            private_root,
            db,
        }
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn set_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn effective_read_only(annotations: &Value) -> bool {
    annotations
        .get("readOnlyHint")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn assert_invitations_list_schema(tool: &ToolDefinition) {
    let props = tool.input_schema["properties"]
        .as_object()
        .expect("agent_bridge_mission_list missing properties");
    let view = props.get("view").expect("missing view property");
    assert_eq!(view.get("type"), Some(&Value::String("string".into())));
    assert_eq!(view.get("enum"), Some(&serde_json::json!(["attached", "invitations"])));
    assert_eq!(view.get("default"), Some(&Value::String("attached".into())));
    assert!(
        view.get("description")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "view property missing non-empty description"
    );

    let cursor = props.get("cursor").expect("missing cursor property");
    assert_eq!(cursor.get("type"), Some(&Value::String("string".into())));
    assert_eq!(
        cursor.get("pattern"),
        Some(&Value::String("^mis_[0-9a-f]{32}$".into()))
    );
    assert!(
        cursor
            .get("description")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "cursor property missing non-empty description"
    );
}

/// Validate MCP annotation field names, strict value types, and the repository
/// convention forbidding explicit simultaneous `readOnlyHint: true` and `destructiveHint: true`.
fn validate_annotations(tool_name: &str, annotations: &Value) -> Result<(), String> {
    let map = annotations
        .as_object()
        .ok_or_else(|| format!("{tool_name}: annotations must be a JSON object"))?;
    for (key, value) in map {
        match key.as_str() {
            "title" => {
                if !value.is_string() {
                    return Err(format!("{tool_name}: annotation 'title' must be a string"));
                }
            }
            "readOnlyHint" | "destructiveHint" | "idempotentHint" | "openWorldHint" => {
                if !value.is_boolean() {
                    return Err(format!("{tool_name}: annotation '{key}' must be a boolean"));
                }
            }
            other => {
                return Err(format!("{tool_name}: unknown annotation key '{other}'"));
            }
        }
    }
    // Repository convention: never declare explicit readOnlyHint=true with destructiveHint=true.
    // Objects such as {"readOnlyHint": true} omit destructiveHint and are explicitly valid.
    if map.get("readOnlyHint").and_then(Value::as_bool) == Some(true)
        && map.get("destructiveHint").and_then(Value::as_bool) == Some(true)
    {
        return Err(format!(
            "{tool_name}: readOnlyHint=true contradicts destructiveHint=true"
        ));
    }
    Ok(())
}

fn validate_stdio_output_schemas(
    tools: &[ToolDefinition],
    expected_names: &BTreeSet<&str>,
) -> Result<(), String> {
    let actual_names: BTreeSet<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    if &actual_names != expected_names {
        return Err(format!(
            "stdio tool set mismatch: actual={actual_names:?}, expected={expected_names:?}"
        ));
    }
    for tool in tools {
        if tool.output_schema.is_none() {
            return Err(format!("{}: missing stdio outputSchema", tool.name));
        }
    }
    Ok(())
}

fn validate_doc_overlay_against_real_schemas(
    docs: &BTreeMap<String, RawOverlayEntry>,
    known_tools: &BTreeSet<&str>,
    real_schemas: &BTreeMap<String, Value>,
) -> Result<(), String> {
    for (tool_name, entry) in docs {
        if !known_tools.contains(tool_name.as_str()) {
            return Err(format!("orphan documented tool '{tool_name}'"));
        }
        validate_annotations(tool_name, &entry.annotations)?;
        if let Some(schema) = real_schemas.get(tool_name) {
            let props = schema
                .get("properties")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("{tool_name}: missing real inputSchema.properties"))?;
            for param in entry.parameters.keys() {
                if !props.contains_key(param) {
                    return Err(format!(
                        "{tool_name}: documented parameter '{param}' missing from real inputSchema"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn build_portable_workstation(fix: &TempFixture, startup: DesktopProfile, code: bool) -> Vec<ToolDefinition> {
    let db = Arc::new(Mutex::new(CoreDatabase::open_existing(&fix.db).unwrap()));
    let live = ProfileControl::new(startup);
    let commands = Arc::new(
        crate::command_catalogue::CommandCatalogueSnapshot::load(&fix.settings).unwrap(),
    );
    let mut catalogue = Vec::new();
    let mut handlers = ToolMapHandler::new();

    let files = Arc::new(
        UnifiedFiles::open(UnifiedFileConfig {
            workspace: fix.project.clone(),
            scope: FileScope::Workspace,
            protected_roots: vec![fix.settings.clone()],
            private_root: fix.private_root.clone(),
        })
        .unwrap(),
    );
    let ext_scope = super::attach_desktop_surface(
        &super::Workspace {
            root: fix.project.clone(),
            write_files: true,
            profile: DesktopProfile::FullyUnlocked,
        },
        Some(&db),
        &fix.db,
        Some(&fix.settings),
        super::DesktopSurface {
            local_attempt: None,
            web_read_only: false,
            task_rooms: true,
            settings_tools: true,
            terminal_tool: false,
            processes: false,
        },
        &mut catalogue,
        &mut handlers,
        &mut Vec::new(),
        None,
        Some(&live),
    )
    .unwrap()
    .unwrap();
    catalogue.retain(|definition| {
        !matches!(
            definition.name.as_str(),
            "desktop_mcp_manage"
                | "desktop_mcp_tool_inspect"
                | "desktop_mcp_tool_search"
                | "desktop_mcp_tool_call"
        )
    });
    crate::extensions::attach_unified(&fix.settings, &mut catalogue, &mut handlers, ext_scope)
        .unwrap();

    let specs = files.tool_catalog();
    let file_names: BTreeSet<&str> = specs.iter().map(|spec| spec.name).collect();
    catalogue.retain(|definition| !file_names.contains(definition.name.as_str()));
    for spec in specs {
        catalogue.push(ToolDefinition::new(
            spec.name,
            Some(spec.description.into()),
            spec.input_schema,
        ));
    }

    crate::unified_core::attach(
        Arc::clone(&db),
        &fix.project,
        commands.clone(),
        live.clone(),
        crate::unified_core::Options { allow_import: true, code_mode: code, ..Default::default() },
        &mut catalogue,
        &mut handlers,
    )
    .unwrap();

    let terminal_workspace = Arc::new(
        DesktopFiles::open(
            DesktopConfig::new(&fix.project)
                .with_session_profile(DesktopProfile::FullyUnlocked)
                .allow_workspace_write(),
        )
        .unwrap(),
    );
    let supervisor = crate::terminal::attach_unified(
        &fix.settings,
        &fix.project,
        &fix.db,
        &mut catalogue,
        &mut handlers,
        true,
        terminal_workspace,
        live.shared(),
        crate::agent_desktop::AgentDesktopHandle::disabled(),
        &fix.private_root,
        commands,
        false,
    )
    .unwrap();
    assert_eq!(supervisor.is_some(), startup.permits_processes());
    if let Some(mut supervisor) = supervisor { supervisor.shutdown().unwrap(); }

    let browser_defs: Vec<ToolDefinition> = serde_json::from_str(include_str!(
        "../../../contracts/browser-tools-v1.json"
    ))
    .unwrap();
    catalogue.extend(browser_defs);
    let windows_defs: Vec<ToolDefinition> = serde_json::from_str(include_str!(
        "../../../contracts/windows-tools-v1.json"
    ))
    .unwrap();
    catalogue.extend(windows_defs);

    catalogue.push(ToolDefinition::new(
        "agent_bridge_status",
        Some("Report the exact selected tool capability, family counts, live profile and component qualification.".into()),
        serde_json::json!({"type": "object", "properties": {}, "additionalProperties": false}),
    ));

    if code {
        let base = if startup == DesktopProfile::FullyUnlocked { INVITATIONS_CATALOGUE_SHA256 }
            else { RESTRICTED_INVITATIONS_CATALOGUE_SHA256 };
        super::tool_docs::select_workstation_docs(&mut catalogue, base).unwrap();
        assert_eq!(catalogue_digest(&catalogue).unwrap(), base);
        // The portable fixture uses Windows definitions without native providers.
        handlers.register("desktop_ui_snapshot", |_| unreachable!());
        crate::read_batches::attach(files.clone(), live.clone(), &mut catalogue, &mut handlers);
        crate::code_mode::attach(files, live, &mut catalogue, &mut handlers);
        crate::compact::attach(&mut catalogue, &mut handlers);
        check_read_instructions(&catalogue, &handlers, true, true);
        handlers.remove("desktop_read_batch");
        check_read_instructions(&catalogue, &handlers, true, false);
        handlers.remove("bridge_execute");
    }
    check_read_instructions(&catalogue, &handlers, false, false);
    catalogue
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn local_attempt_refuses_inputs_replaced_during_consent() {
    let fix = TempFixture::new("attempt");
    let db = fix.private_root.join("attempt.sqlite");
    drop(CoreDatabase::initialize_new(&db).unwrap());
    let target = crate::capability_manifest::AttemptSelection {
        mission_id: format!("mis_{}", "1".repeat(32)),
        subtask_id: format!("sub_{}", "2".repeat(32)),
        base_commit: "a".repeat(40),
    };
    crate::terminal::unix_local_revision::approve(&fix.settings);
    for expected in ["ATTEMPT_WORKTREE_CHANGED", "ATTEMPT_APPROVAL_CHANGED"] {
        let transport = MissionTransport::LocalAttempt(LocalAttempt {
            target: target.clone(),
            directory: pin_attempt_directory(&fix.project).unwrap(),
            commands: Arc::new(crate::command_catalogue::CommandCatalogueSnapshot::load(&fix.settings).unwrap()),
        });
        let mut work = qualified_workspace(&db, Some((&fix.project, false)), Some(&fix.settings)).unwrap().unwrap();
        work.profile = DesktopProfile::FullControl;
        if expected == "ATTEMPT_WORKTREE_CHANGED" {
            std::fs::rename(&fix.project, fix.root.join("original")).unwrap();
            std::fs::create_dir(&fix.project).unwrap();
        } else {
            std::fs::write(fix.settings.join("commands.json"), "{}").unwrap();
        }
        let result = open_qualified(&db, Some(work), Some(&fix.settings), None, None, None, None,
            CatalogueSelection::Unified, transport, &mut Vec::new());
        assert_eq!(result.err().expect("accepted changed inputs").to_string(), expected);
    }
}

#[test]
fn local_skill_discovery_respects_catalogue_and_live_revocation() {
    use agent_bridge_desktop::skills::SkillManager;
    use agent_bridge_gateway::modern::{CAPABILITIES_KEY, SKILLS_EXTENSION, VERSION, VERSION_KEY};

    let fix = TempFixture::new("skills");
    let store = agent_bridge_lifecycle::operator_skill_directory(&fix.settings).unwrap();
    std::fs::create_dir(fix.project.join("demo")).unwrap();
    let text = "---\nname: demo\ndescription: Example\n---\nRead only.\n";
    std::fs::write(fix.project.join("demo/SKILL.md"), text).unwrap();
    SkillManager::import_operator_directory(&store, &fix.project, "demo", true, || true, |_| true).unwrap();
    for selected in [CatalogueSelection::Core, CatalogueSelection::Code] {
        let (router, _db) = open_qualified(
            &fix.db, Some(Workspace { root: fix.project.clone(), write_files: false, profile: DesktopProfile::ReadOnly }),
            Some(&fix.settings), None, None, None,
            #[cfg(any(windows, unix))] None,
            selected, Default::default(), &mut Vec::new(),
        ).unwrap();
        let call = |method: &str, mut params: Value| {
            params["_meta"] = json!({(VERSION_KEY):VERSION, (CAPABILITIES_KEY):{}});
            let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
            serde_json::from_str::<Value>(&router.handle_str(&request.to_string()).unwrap()).unwrap()
        };
        let discovery = call("server/discover", json!({}));
        let capabilities = &discovery["result"]["capabilities"]["extensions"];
        let read = || call("resources/read", json!({"uri":"skill://demo/SKILL.md"}));
        if selected == CatalogueSelection::Core {
            assert!(capabilities.get(SKILLS_EXTENSION).is_none());
            assert_eq!(call("skills/list", json!({}))["error"]["code"], -32601);
            assert!(read().get("error").is_some());
        } else {
            assert_eq!(capabilities[SKILLS_EXTENSION]["directoryRead"], false);
            assert_eq!(call("skills/list", json!({}))["result"]["skills"][0]["frontmatter"]["description"], "Example");
            assert_eq!(read()["result"]["contents"][0]["text"], text);
            SkillManager::revoke_operator_import(&store, "demo", || true).unwrap();
            assert_eq!(read()["error"]["code"], -32602);
            assert_eq!(call("skills/list", json!({}))["result"]["skills"], json!([]));
        }
    }
}

#[test]
fn stdio_read_only_assembled_catalogue_has_exact_22_tools_output_schemas_and_annotations() {
    let fix = TempFixture::new("stdio-ro");
    let mut supervisors = Vec::new();
    let (router, _db) = super::open_qualified(
        &fix.db,
        Some(super::Workspace {
            root: fix.project.clone(),
            write_files: false,
            profile: DesktopProfile::ReadOnly,
        }),
        None,
        None,
        None,
        None,
        #[cfg(any(windows, unix))]
        None,
        CatalogueSelection::Unified,
        super::MissionTransport::Foreground,
        &mut supervisors,
    )
    .unwrap();

    let tools: Vec<ToolDefinition> = router.published_tools().into_iter().cloned().collect();
    let expected: BTreeSet<&str> = [
        "agent_bridge_status",
        "agent_bridge_context_create",
        "agent_bridge_mission_create",
        "agent_bridge_mission_get",
        "agent_bridge_mission_list",
        "agent_bridge_mission_observe",
        "agent_bridge_mission_grant",
        "agent_bridge_mission_attach",
        "agent_bridge_mission_transfer",
        "agent_bridge_mission_checkpoint",
        "agent_bridge_mission_checkpoints",
        "agent_bridge_mission_complete",
        "agent_bridge_mission_subtask_create",
        "agent_bridge_mission_subtask_assign",
        "agent_bridge_mission_subtask_update",
        "agent_bridge_mission_subtask_list",
        "desktop_policy_status",
        "desktop_get_file_info",
        "desktop_list_directory",
        "desktop_read_file",
        "desktop_search",
        "desktop_artifact_manage",
    ]
    .into_iter()
    .collect();
    assert_eq!(tools.len(), 22);
    validate_stdio_output_schemas(&tools, &expected).unwrap();

    for tool in &tools {
        let annotations = tool
            .annotations
            .as_ref()
            .unwrap_or_else(|| panic!("{}: missing stdio annotations", tool.name));
        validate_annotations(&tool.name, annotations).unwrap();
    }

    let list = tools
        .iter()
        .find(|t| t.name == "agent_bridge_mission_list")
        .unwrap();
    assert_invitations_list_schema(list);

    let complete = tools
        .iter()
        .find(|t| t.name == "agent_bridge_mission_complete")
        .unwrap();
    let outcomes = complete.input_schema["properties"]["outcome"]["enum"]
        .as_array()
        .unwrap();
    assert!(outcomes.iter().any(|v| v == "cancelled"));

    let subtask_update = tools
        .iter()
        .find(|t| t.name == "agent_bridge_mission_subtask_update")
        .unwrap();
    let statuses = subtask_update.input_schema["properties"]["status"]["enum"]
        .as_array()
        .unwrap();
    assert!(statuses.iter().any(|v| v == "cancelled"));

    let stdio_docs: BTreeMap<String, RawOverlayEntry> = serde_json::from_str(include_str!(
        "../../../contracts/stdio-workspace-tool-docs.json"
    ))
    .unwrap();
    let real_schemas: BTreeMap<String, Value> = tools
        .iter()
        .map(|t| (t.name.clone(), t.input_schema.clone()))
        .collect();
    validate_doc_overlay_against_real_schemas(&stdio_docs, &expected, &real_schemas).unwrap();
}

#[test]
fn stdio_workspace_write_assembled_catalogue_adds_exact_five_tool_delta() {
    let fix_ro = TempFixture::new("stdio-delta-ro");
    let fix_rw = TempFixture::new("stdio-delta-rw");
    let mut supervisors = Vec::new();
    let (ro_router, _db1) = super::open_qualified(
        &fix_ro.db,
        Some(super::Workspace {
            root: fix_ro.project.clone(),
            write_files: false,
            profile: DesktopProfile::ReadOnly,
        }),
        None,
        None,
        None,
        None,
        #[cfg(any(windows, unix))]
        None,
        CatalogueSelection::Unified,
        super::MissionTransport::Foreground,
        &mut supervisors,
    )
    .unwrap();
    let (rw_router, _db2) = super::open_qualified(
        &fix_rw.db,
        Some(super::Workspace {
            root: fix_rw.project.clone(),
            write_files: true,
            profile: DesktopProfile::WorkspaceWrite,
        }),
        None,
        None,
        None,
        None,
        #[cfg(any(windows, unix))]
        None,
        CatalogueSelection::Unified,
        super::MissionTransport::Foreground,
        &mut supervisors,
    )
    .unwrap();

    let ro_names: BTreeSet<String> = ro_router
        .published_tools()
        .into_iter()
        .map(|t| t.name.clone())
        .collect();
    let rw_tools: Vec<ToolDefinition> = rw_router.published_tools().into_iter().cloned().collect();
    let rw_names: BTreeSet<String> = rw_tools.iter().map(|t| t.name.clone()).collect();

    assert_eq!(ro_names.len(), 22);
    assert_eq!(rw_tools.len(), 27);
    let delta: BTreeSet<&str> = rw_names
        .difference(&ro_names)
        .map(String::as_str)
        .collect();
    let expected_delta: BTreeSet<&str> = [
        "desktop_create_directory",
        "desktop_write_file",
        "desktop_edit_file",
        "desktop_move_file",
        "desktop_task_manage",
    ]
    .into_iter()
    .collect();
    assert_eq!(delta, expected_delta);

    for tool in &rw_tools {
        if ro_names.contains(&tool.name) {
            assert!(
                tool.output_schema.is_some(),
                "{}: baseline tool lost outputSchema in writable view",
                tool.name
            );
        }
        if let Some(annotations) = &tool.annotations {
            validate_annotations(&tool.name, annotations).unwrap();
        }
    }
}

fn check_read_instructions(tools: &[ToolDefinition], handlers: &ToolMapHandler, code: bool, batch: bool) {
    use agent_bridge_gateway::modern::{CAPABILITIES_KEY, VERSION, VERSION_KEY};
    let config = super::unified::workstation_config(tools, handlers);
    let router = McpGateway::new(config, tools.to_vec(), handlers.clone());
    for (method, params) in [
        ("initialize", json!({"protocolVersion":"2025-11-25"})),
        ("server/discover", json!({"_meta":{(VERSION_KEY):VERSION, (CAPABILITIES_KEY):{}}})),
    ] {
        let frame = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let reply: Value = serde_json::from_str(&router.handle_str(&frame.to_string()).unwrap()).unwrap();
        let result = reply.get("result").unwrap();
        if code {
            let instructions = result["instructions"].as_str().expect("missing Code Mode guidance");
            assert!(instructions.contains("bridge_execute"));
            assert_eq!(instructions.contains("desktop_read_batch"), batch);
        } else {
            assert!(result.get("instructions").is_none());
        }
    }
}

#[test]
fn portable_seals_preserve_the_shared_code_mode_contracts() {
    let fix = TempFixture::new("portable-seals");
    let digests = [DesktopProfile::ReadOnly, DesktopProfile::FullyUnlocked].map(|startup| {
        let mut tools = build_portable_workstation(&fix, startup, true);
        tools.retain(|t| !matches!(t.name.as_str(),
            "desktop_agent_desktop" | "desktop_ui_action" | "desktop_ui_windows" | "desktop_ui_snapshot" |
            "desktop_browser_session" | "desktop_browser_act" | "desktop_browser_snapshot"));
        assert_eq!(tools.len(), 43);
        catalogue_digest(&tools).unwrap()
    });
    use crate::capability_manifest::{PORTABLE_RESTRICTED_SHA256, PORTABLE_CODE_SHA256};
    assert_eq!(digests, [PORTABLE_RESTRICTED_SHA256, PORTABLE_CODE_SHA256]);
}

#[test]
fn on_demand_names_every_workstation_tool_and_returns_its_exact_card() {
    use agent_bridge_gateway::on_demand::SEARCH;
    let fix = TempFixture::new("on-demand-search");
    let tools = build_portable_workstation(&fix, DesktopProfile::FullyUnlocked, true);
    let gateway = || {
        let mut handlers = ToolMapHandler::new();
        for tool in &tools { handlers.register(tool.name.clone(), |_| Ok(ToolCallResult::text(""))); }
        McpGateway::new(GatewayConfig::new("search", "1"), tools.clone(), handlers)
    };
    let view = gateway().with_on_demand(crate::catalogue_selection::ON_DEMAND);
    let send = |frame: Value| view.handle_str(&frame.to_string()).unwrap();
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let (full, short) = (gateway().handle_str(&list.to_string()).unwrap(), send(list));
    println!("tools/list: {} bytes, on demand: {} bytes", full.len(), short.len());
    let listed = |raw: &str| serde_json::from_str::<Value>(raw).unwrap()["result"]["tools"].as_array().unwrap().clone();
    let search = |query: &str| {
        let raw = send(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":SEARCH,"arguments":{"query":query}}}));
        let reply: Value = serde_json::from_str(&raw).unwrap();
        serde_json::from_str::<Value>(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()["tools"].as_array().unwrap().clone()
    };
    let short = listed(&short);
    let hidden = short.last().unwrap()["inputSchema"]["properties"]["tool"]["enum"].as_array().unwrap();
    assert_eq!(short.len() - 2 + hidden.len(), tools.len());
    for card in listed(&full).iter().filter(|card| !short.iter().any(|shown| shown["name"] == card["name"])) {
        assert!(hidden.contains(&card["name"]));
        assert_eq!(&search(card["name"].as_str().unwrap()), std::slice::from_ref(card));
    }
    for (query, expected) in [
        ("edit a file", "desktop_edit_file"),
        ("replace text in a file", "desktop_edit_file"),
        ("create a new file", "desktop_write_file"),
        ("rename a file", "desktop_move_file"),
        ("create a directory", "desktop_create_directory"),
        ("file size and modification date", "desktop_get_file_info"),
        ("run a shell command", "desktop_start_process"),
        ("read the output of a running process", "desktop_read_process"),
        ("send input to a process", "desktop_interact_process"),
        ("stop a process", "desktop_terminate_process"),
        ("run a predefined project command", "agent_bridge_project_command"),
        ("which commands are allowed", "desktop_list_allowed_commands"),
        ("save progress in a mission", "agent_bridge_mission_checkpoint"),
        ("finish a mission", "agent_bridge_mission_complete"),
        ("create a subtask", "agent_bridge_mission_subtask_create"),
        ("click a button in the browser", "desktop_browser_act"),
        ("call an extension tool", "desktop_mcp_tool_call"),
        ("add an MCP server", "desktop_mcp_manage"),
        ("load a skill", "desktop_skill_manage"),
    ] {
        assert!(search(query).iter().any(|card| card["name"] == expected), "{query}");
    }
}

#[test]
fn code_mode_editions_retain_invitation_and_process_contracts() {
    let fix = TempFixture::new("workstation-code-mode");
    let digests = [DesktopProfile::WorkspaceWrite, DesktopProfile::FullyUnlocked].map(|startup| {
        let tools = build_portable_workstation(&fix, startup, true);
        assert_eq!(tools.len(), 50);
        let find = |name| tools.iter().find(|t| t.name == name).unwrap();
        assert_invitations_list_schema(find("agent_bridge_mission_list"));
        assert_eq!(find("desktop_start_process").input_schema.pointer("/properties/executable").is_some(),
            startup != DesktopProfile::FullyUnlocked);
        for name in ["desktop_read_batch", "desktop_search", "desktop_list_directory", "desktop_read_file", "desktop_ui_snapshot", "agent_bridge_mission_list"] {
            assert!(find(name).input_schema.pointer("/properties/output").is_some(), "{name}");
        }
        catalogue_digest(&tools).unwrap()
    });
    use crate::capability_manifest::{CODE_MODE_CATALOGUE_SHA256, RESTRICTED_CODE_MODE_CATALOGUE_SHA256};
    assert_eq!(digests, [RESTRICTED_CODE_MODE_CATALOGUE_SHA256, CODE_MODE_CATALOGUE_SHA256]);
}

#[test]
fn approved_foreground_has_a_distinct_exact_catalogue() {
    let fixture=TempFixture::new("foreground-seal");
    let baseline=build_portable_workstation(&fixture,DesktopProfile::FullyUnlocked,false);
    let mut raw=baseline.clone();
    crate::windows_tools::enable_foreground_contract(&mut raw).unwrap();
    let passive=baseline.iter().find(|tool|tool.name=="desktop_ui_action").unwrap();
    let foreground=raw.iter().find(|tool|tool.name=="desktop_ui_action").unwrap();
    assert!(passive.input_schema.pointer("/properties/delivery_mode").is_none());
    assert_eq!(foreground.input_schema["properties"]["delivery_mode"]["enum"],json!(["background","foreground"]));
    for (edition,seal) in [("original",ORIGINAL_CATALOGUE_SHA256),
        ("documented",DOCUMENTED_CATALOGUE_SHA256),("invitations",INVITATIONS_CATALOGUE_SHA256)]{
        let mut expected=baseline.clone();
        super::tool_docs::select_workstation_docs(&mut expected,seal).unwrap();
        assert_eq!(catalogue_digest(&expected).unwrap(),seal);
        crate::windows_tools::enable_foreground_contract(&mut expected).unwrap();
        let next=catalogue_digest(&expected).unwrap();
        let mut actual=raw.clone();
        super::tool_docs::select_workstation_docs(&mut actual,&next).unwrap();
        assert_eq!(catalogue_digest(&actual).unwrap(),next);
        assert_ne!(next,seal);
        println!("foreground-{edition}: {next}");
    }
    let mut code=build_portable_workstation(&fixture,DesktopProfile::FullyUnlocked,true);
    let old=crate::capability_manifest::CODE_MODE_CATALOGUE_SHA256;
    assert_eq!(catalogue_digest(&code).unwrap(),old);
    crate::windows_tools::enable_foreground_contract(&mut code).unwrap();
    let next=catalogue_digest(&code).unwrap();
    assert_ne!(next,old);
    println!("foreground-code-mode: {next}");
}

#[test]
fn restricted_workstation_editions_preserve_the_process_boundary() {
    for startup in [DesktopProfile::WorkspaceWrite, DesktopProfile::ReadOnly, DesktopProfile::FullControl] {
        let fix = TempFixture::new("workstation-restricted");
        let baseline = build_portable_workstation(&fix, startup, false);
        assert_eq!(baseline.len(), 46);
        assert_eq!(catalogue_digest(&baseline).unwrap(), RESTRICTED_ORIGINAL_CATALOGUE_SHA256);
        for seal in [RESTRICTED_DOCUMENTED_CATALOGUE_SHA256, RESTRICTED_INVITATIONS_CATALOGUE_SHA256] {
            let mut tools = baseline.clone();
            super::tool_docs::select_workstation_docs(&mut tools, seal).unwrap();
            assert_eq!(catalogue_digest(&tools).unwrap(), seal);
            let fields = |name: &str| &tools.iter().find(|t| t.name == name).unwrap().input_schema["properties"];
            let start = fields("desktop_start_process");
            assert!(start["executable"]["description"].is_string());
            assert!(start["arguments"]["description"].is_string());
            assert!(start.get("program").is_none() && start.get("args").is_none());
            assert!(fields("desktop_interact_process").get("eof").is_none());
            assert_eq!(fields("agent_bridge_mission_list").get("view").is_some(),
                seal == RESTRICTED_INVITATIONS_CATALOGUE_SHA256);
        }
        let mut wrong_profile = baseline;
        super::tool_docs::select_workstation_docs(&mut wrong_profile, INVITATIONS_CATALOGUE_SHA256).unwrap();
        assert_eq!(catalogue_digest(&wrong_profile).unwrap(), RESTRICTED_ORIGINAL_CATALOGUE_SHA256);
    }
}

#[test]
fn workstation_editions_portable_overlays_verify_digests_content_and_isolation() {
    let fix = TempFixture::new("workstation-46");
    let baseline = build_portable_workstation(&fix, DesktopProfile::FullyUnlocked, false);
    let expected_names: BTreeSet<&str> = selected_tool_names(false).collect();
    let actual_names: BTreeSet<&str> = baseline.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(baseline.len(), 46);
    assert_eq!(actual_names, expected_names);

    let stdio_docs: BTreeMap<String, RawOverlayEntry> = serde_json::from_str(include_str!(
        "../../../contracts/stdio-workspace-tool-docs.json"
    ))
    .unwrap();
    let workstation_docs: BTreeMap<String, RawOverlayEntry> = serde_json::from_str(include_str!(
        "../../../contracts/workstation-tool-docs.json"
    ))
    .unwrap();
    let mission_overlay_names: BTreeSet<&str> = stdio_docs
        .keys()
        .filter(|name| name.starts_with("agent_bridge_mission_") || *name == "agent_bridge_context_create")
        .map(String::as_str)
        .collect();
    let workstation_overlay_names: BTreeSet<&str> =
        workstation_docs.keys().map(String::as_str).collect();
    let overlap: BTreeSet<&str> = mission_overlay_names
        .intersection(&workstation_overlay_names)
        .copied()
        .collect();
    assert_eq!(mission_overlay_names.len(), 15);
    assert_eq!(workstation_overlay_names.len(), 35);
    assert_eq!(
        overlap,
        [
            "agent_bridge_mission_get",
            "agent_bridge_mission_observe",
            "agent_bridge_mission_checkpoint",
            "agent_bridge_mission_checkpoints",
        ]
        .into_iter()
        .collect()
    );
    let union: BTreeSet<&str> = mission_overlay_names
        .union(&workstation_overlay_names)
        .copied()
        .collect();
    assert_eq!(union, expected_names);

    let real_schemas: BTreeMap<String, Value> = baseline
        .iter()
        .map(|t| (t.name.clone(), t.input_schema.clone()))
        .collect();
    validate_doc_overlay_against_real_schemas(&workstation_docs, &expected_names, &real_schemas)
        .unwrap();
    let mission_subset: BTreeMap<String, RawOverlayEntry> = serde_json::from_str::<
        BTreeMap<String, RawOverlayEntry>,
    >(include_str!("../../../contracts/stdio-workspace-tool-docs.json"))
    .unwrap()
    .into_iter()
    .filter(|(k, _)| k.starts_with("agent_bridge_mission_") || k == "agent_bridge_context_create")
    .collect();
    validate_doc_overlay_against_real_schemas(&mission_subset, &expected_names, &real_schemas)
        .unwrap();

    let original_digest = catalogue_digest(&baseline).unwrap();
    let mut documented_seed = baseline.clone();
    // Apply overlay through the real merged JSON helper via select_workstation_docs on a sentinel
    // won't select, so derive expected documented/invitations digests from the same real JSON maps.
    let mut merged_docs: BTreeMap<String, RawOverlayEntry> = mission_subset;
    merged_docs.extend(serde_json::from_str::<BTreeMap<String, RawOverlayEntry>>(
        include_str!("../../../contracts/workstation-tool-docs.json"),
    )
    .unwrap());
    for tool in &mut documented_seed {
        let entry = merged_docs.get(&tool.name).unwrap();
        if let Some(description) = &entry.description {
            tool.description = Some(description.clone());
        }
        tool.annotations = Some(entry.annotations.clone());
        for (param, description) in &entry.parameters {
            let field = tool.input_schema["properties"]
                .get_mut(param)
                .and_then(Value::as_object_mut)
                .unwrap();
            field.insert("description".into(), Value::String(description.clone()));
        }
    }
    let documented_digest = catalogue_digest(&documented_seed).unwrap();
    let mut invitations_seed = documented_seed.clone();
    super::tool_docs::advertise_invitations(&mut invitations_seed);
    let invitations_digest = catalogue_digest(&invitations_seed).unwrap();

    assert_ne!(original_digest, documented_digest);
    assert_ne!(documented_digest, invitations_digest);
    assert_ne!(original_digest, invitations_digest);

    let mut cand_original = baseline.clone();
    super::tool_docs::select_workstation_docs(&mut cand_original, &original_digest).unwrap();
    assert_eq!(catalogue_digest(&cand_original).unwrap(), original_digest);
    assert!(cand_original.iter().all(|t| t.annotations.is_none()));

    let mut cand_documented = baseline.clone();
    super::tool_docs::select_workstation_docs(&mut cand_documented, &documented_digest).unwrap();
    assert_eq!(catalogue_digest(&cand_documented).unwrap(), documented_digest);
    assert!(cand_documented.iter().all(|t| t.annotations.is_some()));
    let doc_list = cand_documented
        .iter()
        .find(|t| t.name == "agent_bridge_mission_list")
        .unwrap();
    assert!(doc_list.input_schema.pointer("/properties/view").is_none());

    let mut cand_invitations = baseline.clone();
    super::tool_docs::select_workstation_docs(&mut cand_invitations, &invitations_digest).unwrap();
    assert_eq!(
        catalogue_digest(&cand_invitations).unwrap(),
        invitations_digest
    );
    let inv_list = cand_invitations
        .iter()
        .find(|t| t.name == "agent_bridge_mission_list")
        .unwrap();
    assert_invitations_list_schema(inv_list);

    // stdio_description text must never leak into any workstation edition, and every
    // documented workstation edition tool must pass annotation validation cleanly.
    for edition_tools in [&cand_documented, &cand_invitations] {
        for tool in edition_tools.iter() {
            validate_annotations(&tool.name, tool.annotations.as_ref().unwrap()).unwrap();
        }
        for (name, entry) in &stdio_docs {
            if let Some(stdio_only) = &entry.stdio_description {
                let ws_tool = edition_tools.iter().find(|t| &t.name == name).unwrap();
                let ws_desc = ws_tool.description.as_deref().unwrap_or("");
                if Some(stdio_only) != entry.description.as_ref() {
                    assert_ne!(
                        ws_desc, stdio_only,
                        "{name}: stdio_description leaked into workstation edition"
                    );
                }
            }
        }
    }
    let overlap_tool = cand_documented
        .iter()
        .find(|t| t.name == "agent_bridge_mission_get")
        .unwrap();
    assert_eq!(
        overlap_tool.description.as_deref(),
        workstation_docs["agent_bridge_mission_get"].description.as_deref()
    );

    // Verify unmatched digest leaves the candidate catalogue unchanged (proving digest+content check matters).
    let mut cand_unknown = baseline.clone();
    super::tool_docs::select_workstation_docs(&mut cand_unknown, &"0".repeat(64)).unwrap();
    assert_eq!(catalogue_digest(&cand_unknown).unwrap(), original_digest);

    // Every startup family and edition needs its own 64-character lowercase hex seal.
    let sealed = [
        ORIGINAL_CATALOGUE_SHA256,
        DOCUMENTED_CATALOGUE_SHA256,
        INVITATIONS_CATALOGUE_SHA256,
        RESTRICTED_ORIGINAL_CATALOGUE_SHA256,
        RESTRICTED_DOCUMENTED_CATALOGUE_SHA256,
        RESTRICTED_INVITATIONS_CATALOGUE_SHA256,
    ];
    let sealed_set: BTreeSet<&str> = sealed.into_iter().collect();
    assert_eq!(sealed_set.len(), 6);
    for digest in sealed {
        assert!(crate::capability_manifest::strict_hash(digest));
    }

    let mut handlers = ToolMapHandler::new();
    for tool in &baseline {
        handlers.register(tool.name.clone(), |_| Ok(agent_bridge_gateway::ToolCallResult::text("{}")));
    }
    let config = agent_bridge_gateway::GatewayConfig::new("fixture", "1").with_app(crate::runtime::MISSIONS_VIEW);
    let router = agent_bridge_gateway::McpGateway::new(config, baseline, handlers);
    // The startup seal covers the definitions. Annotations apply only to the published list.
    let published: Vec<ToolDefinition> = router.published_tools().into_iter().cloned().collect();
    assert_eq!(catalogue_digest(&published).unwrap(), ORIGINAL_CATALOGUE_SHA256);
    let listed = router.handle_value(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap().result.unwrap();
    let view = listed["tools"].as_array().unwrap().iter().find(|t| t["name"] == "agent_bridge_mission_list").unwrap();
    assert_eq!(view["_meta"]["ui"]["resourceUri"], "ui://agent-bridge/missions.html");
}

#[test]
fn intentional_desktop_read_file_annotation_difference_preserves_effective_false() {
    let stdio_docs: BTreeMap<String, RawOverlayEntry> = serde_json::from_str(include_str!(
        "../../../contracts/stdio-workspace-tool-docs.json"
    ))
    .unwrap();
    let workstation_docs: BTreeMap<String, RawOverlayEntry> = serde_json::from_str(include_str!(
        "../../../contracts/workstation-tool-docs.json"
    ))
    .unwrap();

    let stdio_ann = &stdio_docs["desktop_read_file"].annotations;
    let ws_ann = &workstation_docs["desktop_read_file"].annotations;
    assert!(stdio_ann.get("readOnlyHint").is_none());
    assert_eq!(ws_ann.get("readOnlyHint"), Some(&Value::Bool(false)));
    assert!(!effective_read_only(stdio_ann));
    assert!(!effective_read_only(ws_ann));
}

#[test]
fn mission_focus_portable_selection_exposes_exact_ten_names() {
    // Portable name-set verification only; Windows Mission Focus providers are tested separately.
    let expected: BTreeSet<&str> = crate::mission_focus::BOOTSTRAP
        .iter()
        .copied()
        .chain(["agent_bridge_status", "desktop_policy_status"])
        .collect();
    assert_eq!(expected.len(), 10);

    let allowed: BTreeSet<&str> = selected_tool_names(false)
        .chain([crate::mission_focus::SEARCH, crate::mission_focus::CALL])
        .filter(|name| CatalogueSelection::MissionFocus.allows(name))
        .collect();
    assert_eq!(allowed, expected);
    assert!(!CatalogueSelection::MissionFocus.allows("desktop_write_file"));
    assert!(!CatalogueSelection::MissionFocus.allows("desktop_start_process"));
}

#[test]
fn negative_regressions_reject_orphan_tool_missing_param_missing_output_schema_and_bad_annotations() {
    let mut known: BTreeSet<&str> = ["agent_bridge_status", "desktop_read_file"].into_iter().collect();
    let mut schemas = BTreeMap::new();
    schemas.insert(
        "desktop_read_file".to_owned(),
        serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
    );

    let orphan_docs: BTreeMap<String, RawOverlayEntry> = serde_json::from_value(serde_json::json!({
        "desktop_orphan_tool": {"annotations": {"readOnlyHint": true}}
    }))
    .unwrap();
    assert!(validate_doc_overlay_against_real_schemas(&orphan_docs, &known, &schemas).is_err());

    let bad_param_docs: BTreeMap<String, RawOverlayEntry> = serde_json::from_value(serde_json::json!({
        "desktop_read_file": {
            "annotations": {"readOnlyHint": false},
            "parameters": {"nonexistent_param": "Should be rejected"}
        }
    }))
    .unwrap();
    assert!(validate_doc_overlay_against_real_schemas(&bad_param_docs, &known, &schemas).is_err());

    let mut stdio_sample = vec![
        ToolDefinition::new("agent_bridge_status", None, serde_json::json!({"type": "object"})),
        ToolDefinition::new("desktop_read_file", None, serde_json::json!({"type": "object"})),
    ];
    stdio_sample[0].output_schema = Some(serde_json::json!({"type": "object"}));
    assert!(validate_stdio_output_schemas(&stdio_sample, &known).is_err());
    stdio_sample[1].output_schema = Some(serde_json::json!({"type": "object"}));
    assert!(validate_stdio_output_schemas(&stdio_sample, &known).is_ok());

    known.clear();
    assert!(validate_annotations("ok_ro", &serde_json::json!({"readOnlyHint": true})).is_ok());
    assert!(validate_annotations("ok_ow", &serde_json::json!({"openWorldHint": false})).is_ok());
    assert!(validate_annotations(
        "bad_contradiction",
        &serde_json::json!({"readOnlyHint": true, "destructiveHint": true})
    )
    .is_err());
    assert!(validate_annotations("bad_str", &serde_json::json!({"readOnlyHint": "true"})).is_err());
    assert!(validate_annotations("bad_int", &serde_json::json!({"readOnlyHint": 1})).is_err());
    assert!(validate_annotations("bad_key", &serde_json::json!({"extraHint": true})).is_err());
}
