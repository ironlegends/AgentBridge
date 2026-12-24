use super::*;
use crate::agent_desktop::{self, AgentDesktopConfig};
use agent_bridge_desktop::DesktopProfile;
use agent_bridge_gateway::{GatewayConfig, McpGateway};
use serde_json::{json, Value};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use crate::owned_children::{ChildSpec, OwnedChild};
use crate::operation_admission::OperationAdmission;

static TEST_ID: AtomicU64 = AtomicU64::new(1);
fn config() -> WindowsToolsConfig {
    let root = PathBuf::from(std::env::var_os("AGENT_BRIDGE_NATIVE_TEST_BUNDLE").expect("native bundle test selection"));
    let manifest = std::fs::read(root.join("manifest.json")).unwrap();
    use sha2::{Digest, Sha256};
    let seal:String=Sha256::digest(manifest).iter().map(|b|format!("{b:02x}")).collect();
    assert_eq!(seal,std::env::var("AGENT_BRIDGE_NATIVE_TEST_MANIFEST_SHA256").expect("externally pinned native manifest"));
    WindowsToolsConfig { bundle_root: root, manifest_sha256: seal, interactive_app: None,interactive_foreground:false,
        state_root: std::env::temp_dir().join(format!("ab-native-tests-{}-{}", std::process::id(), TEST_ID.fetch_add(1,Ordering::Relaxed))) }
}
fn native_config(config: &WindowsToolsConfig) -> AgentDesktopConfig {
    AgentDesktopConfig { bundle_root: config.bundle_root.clone(), manifest_sha256: config.manifest_sha256.clone(),
        state_root: config.state_root.join("desktops"), desktops: vec![] }
}
fn invoke(gateway: &McpGateway<ToolMapHandler>, tool: &str, arguments: Value) -> Value {
    serde_json::to_value(gateway.handle_value(json!({"jsonrpc":"2.0","id":10,
        "method":"tools/call","params":{"name":tool,"arguments":arguments}})).unwrap()).unwrap()
}
fn text_value(response: &Value) -> Value {
    assert!(response.get("error").is_none(), "{response}");
    assert_ne!(response["result"]["isError"], true, "{response}");
    serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn packaged_native_preflight_is_read_only_and_rejects_wrong_seals() {
    let config = config();
    assert!(!config.state_root.exists());
    validate_bundle(&config).expect("actual pinned native package must pass preflight");
    agent_desktop::validate_bundle(&native_config(&config)).unwrap();
    assert!(!config.state_root.exists(), "preflight must never create runtime state");
    let mut changed = config.clone();
    changed.manifest_sha256 = "0".repeat(64);
    assert!(validate_bundle(&changed).is_err());
}

#[test]
fn four_native_handlers_cross_the_real_mcp_schema_boundary() {
    let config = config();
    let profile = ProfileControl::new(DesktopProfile::FullyUnlocked);
    let mut catalog = Vec::new();
    let mut handlers = ToolMapHandler::new();
    let (desktops, mut desktop_owner) = agent_desktop::attach(native_config(&config), profile.clone(),
        Arc::new(|_, _| Err("no task binding in this isolated test".into())), &mut catalog, &mut handlers)
        .expect("native desktop provider must attach real handlers");
    let mut ui_owner = attach(config.clone(), profile.clone(), desktops, OperationAdmission::default(), &mut catalog, &mut handlers).unwrap();
    profile.register_revoker(DesktopProfile::FullControl, ui_owner.revoker()).unwrap();
    profile.register_revoker(DesktopProfile::FullControl, desktop_owner.revoker()).unwrap();
    let gateway = McpGateway::new(GatewayConfig::new("native-test", "1"), catalog, handlers);
    let listed = gateway.handle_value(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})).unwrap();
    assert_eq!(listed.result.unwrap()["tools"].as_array().unwrap().len(), 4);
    let status = text_value(&invoke(&gateway, "desktop_agent_desktop", json!({"action":"status"})));
    assert_eq!(status["configured"], false);
    assert_eq!(status["desktops"].as_array().unwrap().len(), 0);
    for (args, expected) in [
        (json!({"action":"start"}), "AGENT_DESKTOP_SELECTION_REQUIRED"),
        (json!({"action":"start","desktop_number":2}), "AGENT_DESKTOP_NOT_CONFIGURED"),
        (json!({"action":"stop"}), "AGENT_DESKTOP_LEASE_REQUIRED"),
        (json!({"action":"stop","lease_id":bundle::uuid().unwrap()}), "AGENT_DESKTOP_LEASE_EXPIRED"),
    ] {
        let reply = invoke(&gateway, "desktop_agent_desktop", args);
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        assert_eq!(reply["result"]["content"][0]["text"], expected);
    }
    let list = text_value(&invoke(&gateway, "desktop_ui_windows", json!({"app":"agent-bridge-native-fixture-not-running"})));
    assert!(list.as_array().unwrap().is_empty());
    let wrong = invoke(&gateway, "desktop_ui_action", json!({"window_id":"not-a-uuid",
        "computer_observation_id":"not-a-uuid","action":"click"}));
    assert!(wrong.get("error").is_some(), "bad schemas must be rejected before dispatch: {wrong}");
    for arguments in [json!({"app":"fixture","unexpected":true}),json!({"include_untitled":"true"}),json!({"app":"x".repeat(257)})] {
        let invalid=invoke(&gateway,"desktop_ui_windows",arguments);assert!(invalid.get("error").is_some(),"{invalid}");
    }
    profile.set(DesktopProfile::ReadOnly).unwrap();
    let status = invoke(&gateway, "desktop_agent_desktop", json!({"action":"status"}));
    assert_eq!(status["result"]["content"][0]["text"], "PROFILE_FULL_CONTROL_REQUIRED");
    let denied = invoke(&gateway, "desktop_ui_windows", json!({"app":"agent-bridge-native-fixture-not-running"}));
    assert_eq!(denied["result"]["isError"], true);
    ui_owner.shutdown().unwrap(); desktop_owner.shutdown().unwrap();
    drop(gateway); drop(ui_owner); drop(desktop_owner);
    if config.state_root.exists() { std::fs::remove_dir_all(config.state_root).unwrap(); }
}

struct Rig {
    gateway: McpGateway<ToolMapHandler>, desktops: crate::agent_desktop::AgentDesktopHandle,
    ui_owner: ProviderOwner, desktop_owner: ProviderOwner, profile: ProfileControl, config:WindowsToolsConfig,effects:OperationAdmission,
}
impl Rig {
    fn new(bindings: Vec<crate::agent_desktop::DesktopBinding>) -> Self {
        Self::for_app(bindings, None)
    }
    fn for_app(bindings: Vec<crate::agent_desktop::DesktopBinding>,app:Option<PathBuf>) -> Self {
        Self::for_app_mode(bindings,app,false)
    }
    fn for_app_mode(bindings:Vec<crate::agent_desktop::DesktopBinding>,app:Option<PathBuf>,foreground:bool)->Self{
        let mut config=config();config.interactive_app=app;config.interactive_foreground=foreground; eprintln!("native fixture state root={}",config.state_root.display()); let profile=ProfileControl::new(DesktopProfile::FullyUnlocked);
        let mut catalog=Vec::new(); let mut handlers=ToolMapHandler::new(); let mut native=native_config(&config); native.desktops=bindings;
        let (desktops,desktop_owner)=agent_desktop::attach(native,profile.clone(),Arc::new(|task,context| {
            if task == "fixture-task" && context == "fixture-context" {Ok(())} else {Err("TEST_TASK_BINDING_INVALID".into())}
        }),&mut catalog,&mut handlers).unwrap();
        let effects=OperationAdmission::default();
        let ui_owner=attach(config.clone(),profile.clone(),desktops.clone(),effects.clone(),&mut catalog,&mut handlers).unwrap();
        profile.register_revoker(DesktopProfile::FullControl,ui_owner.revoker()).unwrap();
        profile.register_revoker(DesktopProfile::FullControl,desktop_owner.revoker()).unwrap();
        let gateway=McpGateway::new(GatewayConfig::new("native-fixture-test","1"),catalog,handlers);
        Self{gateway,desktops,ui_owner,desktop_owner,profile,config,effects}
    }
    fn call(&self,name:&str,args:Value)->Value { invoke(&self.gateway,name,args) }
    fn snapshot(&self,id:&str,lease:Option<&str>,image:bool)->Value {
        let mut args=json!({"window_id":id,"include_tree":true,"include_screenshot":image,"interactive_only":false,"max_elements":200});
        if let Some(lease)=lease { args["agent_desktop_lease_id"]=json!(lease); }
        self.call("desktop_ui_snapshot",args)
    }
    fn close(mut self) { self.ui_owner.shutdown().unwrap(); self.desktop_owner.shutdown().unwrap(); let root=self.config.state_root.clone(); drop(self); std::fs::remove_dir_all(root).unwrap(); }
}
impl Drop for Rig {fn drop(&mut self){let _=self.ui_owner.shutdown();let _=self.desktop_owner.shutdown();}}

struct Fixture {child:OwnedChild,state:PathBuf,root:PathBuf,_image_pin:std::fs::File}
impl Fixture {
    fn passive()->Self { Self::launch(true) }
    fn launch(passive:bool)->Self {
        let root=std::env::temp_dir().join(format!("ab-native-fixture-{}-{}",std::process::id(),TEST_ID.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&root).unwrap(); let state=root.join("state.json");
        let (executable,image_pin)=crate::test_process_fixture::native_gui_fixture();
        let mut arguments=vec![state.clone().into_os_string()];
        if passive {arguments.push("--passive".into());}
        let child=OwnedChild::spawn(&ChildSpec{cwd:executable.parent().unwrap().to_path_buf(),executable,
            arguments,env_overrides:Default::default()}).unwrap();
        let fixture=Self{child,state,root,_image_pin:image_pin}; fixture.wait(|state|state["hwnd"].as_u64().is_some_and(|h|h>0) && state["rendered"]==true);
        assert_eq!(fixture.read()["console"],false); fixture
    }
    fn read(&self)->Value {
        std::fs::read(&self.state).ok().and_then(|bytes|serde_json::from_slice(&bytes).ok()).unwrap_or(Value::Null)
    }
    fn wait(&self,condition:impl Fn(&Value)->bool)->Value {
        let until=Instant::now()+Duration::from_secs(5);
        loop { let value=self.read(); if condition(&value){return value;} assert!(Instant::now()<until,"fixture condition failed: {value}"); std::thread::sleep(Duration::from_millis(25)); }
    }
    fn stop(&mut self) { self.child.terminate().unwrap(); let until=Instant::now()+Duration::from_secs(3);
        while self.child.finish().unwrap().is_none(){assert!(Instant::now()<until);std::thread::sleep(Duration::from_millis(10));} }
}
impl Drop for Fixture {fn drop(&mut self){self.stop();let _=std::fs::remove_dir_all(&self.root);}}
fn select_fixture(rig:&Rig,fixture:&Fixture,lease:Option<&str>)->String {
    let mut args=json!({"app":"agent-bridge-native-fixture"});
    if let Some(lease)=lease {args["agent_desktop_lease_id"]=json!(lease);}
    let windows=text_value(&rig.call("desktop_ui_windows",args));
    let hwnd=fixture.read()["hwnd"].as_u64().unwrap();
    let native=rig.desktops.window(hwnd).unwrap();
    assert_eq!(native.pid,fixture.child.root_pid());
    assert!(fixture.child.owns_process(native.pid).unwrap() && !native.is_hud && native.tid!=0);
    assert_eq!(native.title,format!("Agent Bridge Native Fixture {}",native.pid));
    let [window]=windows.as_array().unwrap().as_slice() else {panic!("expected only the owned fixture")};
    assert_eq!(window["title"],native.title);
    assert_eq!(window["class_name"],native.class_name);
    window["window_id"].as_str().unwrap().to_owned()
}
fn selectors(snapshot:&Value)->std::collections::BTreeMap<String,String> {
    snapshot["elements"].as_array().unwrap().iter().filter_map(|element|Some((element["automationId"].as_str()?.to_owned(),element["selector"].as_str()?.to_owned()))).collect()
}

/// Scope + schema + transport in one pass: this uses the real MCP gateway and
/// the Cua worker against a desktop fixture owned by the test, never other apps.
#[test]
fn cua_semantic_snapshot_and_refusals_cross_real_gateway(){
    let fixture=Fixture::passive();
    let unapproved=Rig::new(vec![]);
    for image in [false,true] {
        let id=select_fixture(&unapproved,&fixture,None);
        let denial=unapproved.snapshot(&id,None,image);
        assert_eq!(denial["result"]["content"],json!([{"type":"text","text":"CUA_INTERACTIVE_APP_APPROVAL_REQUIRED"}]));
    }
    unapproved.close();
    let rig=Rig::for_app(vec![],Some(PathBuf::from(std::env::var_os("AGENT_BRIDGE_NATIVE_TEST_FIXTURE").unwrap())));
    let id=select_fixture(&rig,&fixture,None);
    let snap=text_value(&rig.snapshot(&id,None,false));
    assert_eq!(snap["scope"],"interactive-app-with-owned-dialogs");
    assert_eq!(snap["window"]["window_id"],id);
    assert!(snap["elements"].as_array().unwrap().iter().any(|el|el["automationId"]=="ValueBox"),"{snap}");
    let known=selectors(&snap);
    assert_eq!(snap["action_capability"],true);
    let args=json!({"window_id":id,"computer_observation_id":snap["computer_observation_id"],"action":"set_value",
        "selector":known["ValueBox"],"value":"literal scoped proof","observe_after":"none"});
    let edit=text_value(&rig.call("desktop_ui_action",args.clone()));
    assert_eq!(edit["effect"],"confirmed","{edit}");
    fixture.wait(|value|value["value"]=="literal scoped proof");
    assert_eq!(rig.call("desktop_ui_action",args)["result"]["content"][0]["text"],"UI_OBSERVATION_EXPIRED_OR_CONSUMED");
    let snap=text_value(&rig.snapshot(&id,None,false));
    let invoked=fixture.read()["invoked"].as_u64().unwrap();
    let clicked=text_value(&rig.call("desktop_ui_action",json!({"window_id":id,"computer_observation_id":snap["computer_observation_id"],
        "action":"click","selector":selectors(&snap)["InvokeButton"],"observe_after":"none"})));
    assert_eq!(clicked["effect"],"unverifiable","{clicked}");
    fixture.wait(|value|value["invoked"].as_u64()==Some(invoked+1));
    let fresh=text_value(&rig.snapshot(&id,None,false));
    let literal="line one\r\nline two";
    let multiline=rig.call("desktop_ui_action",json!({"window_id":id,"computer_observation_id":fresh["computer_observation_id"],
        "action":"set_value","selector":selectors(&fresh)["ValueBox"],"value":literal,"observe_after":"none"}));
    assert_eq!(text_value(&multiline)["effect"],"confirmed");
    fixture.wait(|value|value["value"]==literal);
    let fresh=text_value(&rig.snapshot(&id,None,false));
    let bad=rig.call("desktop_ui_action",json!({"window_id":id,"computer_observation_id":fresh["computer_observation_id"],
        "action":"set_value","selector":selectors(&fresh)["ValueBox"],"value":"😀".repeat(17000),"observe_after":"none"}));
    assert_eq!(bad["result"]["content"][0]["text"],"CUA_EDIT_TEXT_INVALID");
    assert_eq!(fixture.read()["value"],literal);
    let fresh=text_value(&rig.snapshot(&id,None,false));
    let typed=rig.call("desktop_ui_action",json!({"window_id":id,"computer_observation_id":fresh["computer_observation_id"],
        "action":"send_keys","selector":selectors(&fresh)["KeysBox"],"keys":"native-key-proof","verbatim":true,"observe_after":"none"}));
    assert_eq!(text_value(&typed)["effect"],"confirmed");
    fixture.wait(|state|state["keys"]=="native-key-proof");
    let snap=text_value(&rig.snapshot(&id,None,false));
    let scroller=&selectors(&snap)["ScrollHost"];
    let before=fixture.read()["scroll_offset"].as_f64().unwrap();
    let steps=json!({"window_id":id,"computer_observation_id":snap["computer_observation_id"],"action":"scroll",
        "selector":scroller,"to":"bottom","observe_after":"none"});
    let scrolled=text_value(&rig.call("desktop_ui_action",steps.clone()));
    assert!(matches!(scrolled["effect"].as_str(),Some("confirmed"|"unverifiable")));
    let after=fixture.wait(|value|value["scroll_offset"].as_f64().is_some_and(|px|px>before));
    eprintln!("Cua semantic scroll offset: {before} to {}; receipt: {}",after["scroll_offset"],scrolled["effect"]);
    assert_eq!(rig.call("desktop_ui_action",steps)["result"]["content"][0]["text"],"UI_OBSERVATION_EXPIRED_OR_CONSUMED");
    let image=rig.call("desktop_ui_snapshot",json!({"window_id":id,"include_tree":false,"include_screenshot":true}));
    let meta=text_value(&image);
    assert!(meta.get("elements").is_none());
    assert_eq!(meta["screenshot"]["scope"],"window");
    assert_eq!(image["result"]["content"][1]["mimeType"],"image/png");
    assert!(image["result"]["content"][1]["data"].as_str().unwrap().starts_with("iVBORw0KGgo"));
    let id=select_fixture(&rig,&fixture,None);
    rig.profile.review_authority().latch_emergency_shutdown();
    assert_eq!(rig.snapshot(&id,None,false)["result"]["content"][0]["text"],"CUA_REVOKED");
    drop(fixture);rig.close();
}
/// Physical qualification requires a local, explicitly active disposable fixture.
#[test]
#[ignore = "requires owner-approved foreground input on the visible fixture"]
fn approved_foreground_gestures_cross_real_gateway(){
    let fixture=Fixture::launch(false);
    let rig=Rig::for_app_mode(vec![],Some(PathBuf::from(std::env::var_os("AGENT_BRIDGE_NATIVE_TEST_FIXTURE").unwrap())),true);
    let hwnd=fixture.read()["hwnd"].as_u64().unwrap();
    let until=Instant::now()+Duration::from_secs(12);
    while !rig.desktops.window(hwnd).unwrap().foreground{
        assert!(Instant::now()<until,"activate this disposable fixture locally before qualification");
        std::thread::sleep(Duration::from_millis(50));
    }
    let id=select_fixture(&rig,&fixture,None);
    let act=|mut action:Value,field:&str,end:Option<&str>|{
        let snap=text_value(&rig.snapshot(&id,None,false));
        assert_eq!(snap["foreground_requires_explicit_delivery"],true);
        let found=selectors(&snap);
        action[if end.is_some(){"from"}else{"selector"}]=json!(found[field]);
        if let Some(end)=end{action["drag_to"]=json!(found[end]);}
        action["window_id"]=json!(id);action["computer_observation_id"]=snap["computer_observation_id"].clone();
        action["delivery_mode"]=json!("foreground");action["observe_after"]=json!("none");
        let reply=text_value(&rig.call("desktop_ui_action",action));
        assert_eq!(reply["delivery_mode"],"foreground");
        assert_eq!(reply["effect"],"unverifiable","{reply}");
    };
    let initial=fixture.read()["invoked"].as_u64().unwrap();
    act(json!({"action":"click"}),"InvokeButton",None);
    fixture.wait(|value|value["invoked"]==initial+1);
    act(json!({"action":"hover","dwell_ms":150}),"HoverButton",None);
    fixture.wait(|value|value["hovered"].as_u64().unwrap_or(0)>0);
    act(json!({"action":"click"}),"KeysBox",None);
    act(json!({"action":"send_keys","keys":"foreground-proof","verbatim":true}),"KeysBox",None);
    fixture.wait(|value|value["keys"]=="foreground-proof");
    act(json!({"action":"drag","hold_ms":150,"dwell_ms":150}),"DragSource",Some("DragTarget"));
    fixture.wait(|value|value["dragged"].as_u64().unwrap_or(0)>0);
    let before=fixture.read()["scroll_offset"].as_f64().unwrap();
    act(json!({"action":"scroll","wheel":-3}),"ScrollHost",None);
    fixture.wait(|value|value["scroll_offset"].as_f64().is_some_and(|n|n>before));
    let snap=text_value(&rig.snapshot(&id,None,false));
    rig.profile.review_authority().latch_emergency_shutdown();
    assert!(rig.call("desktop_ui_action",json!({"window_id":id,"computer_observation_id":snap["computer_observation_id"],
        "action":"click","delivery_mode":"foreground","selector":selectors(&snap)["InvokeButton"]}))["result"]["isError"]==true);
    drop(fixture);rig.close();
}

struct DedicatedDesktop {handle:crate::agent_desktop::AgentDesktopHandle,binding:crate::agent_desktop::DesktopBinding}
impl DedicatedDesktop {
    fn create(handle:&agent_desktop::AgentDesktopHandle)->Self {
        assert!(handle.local_pool_candidates().unwrap().len()<127,"no room for another test desktop");
        let binding=handle.local_create_desktop().unwrap();
        eprintln!("created test desktop GUID={} number={}",binding.desktop_id,binding.desktop_number);
        Self{binding,handle:handle.clone()}
    }
}
impl Drop for DedicatedDesktop {
    fn drop(&mut self){
        // Cleanup follows only our original GUID, even after desktop renumbering.
        if let Ok(pool)=self.handle.local_pool_candidates() {
            if let Some(owned)=pool.iter().find(|item|item.desktop_id==self.binding.desktop_id) {
                if self.handle.current_desktop().is_ok_and(|id|id!=owned.desktop_id) {
                    let _=self.handle.local_remove_desktop(owned);
                }
            }
        }
    }
}

#[test]
fn disappeared_and_renumbered_desktops_require_a_new_selection() {
    let creator=Rig::new(vec![]);
    let before=creator.desktops.current_desktop().unwrap();
    let pool=creator.desktops.local_pool_candidates().unwrap();
    assert!(pool.len()<=125,"two disposable desktops required in addition to Desktop 1");
    let first=DedicatedDesktop::create(&creator.desktops);
    let second=DedicatedDesktop::create(&creator.desktops);
    let stale=[first.binding.clone(),second.binding.clone()];
    let rig=Rig::new(stale.to_vec());
    drop(first);
    let now=creator.desktops.local_pool_candidates().unwrap();
    assert!(!now.iter().any(|d|d.desktop_id==stale[0].desktop_id));
    assert!(now.iter().any(|d|d.desktop_id==stale[1].desktop_id && d.desktop_number==stale[0].desktop_number));
    for desktop in stale {
        let result=rig.call("desktop_agent_desktop",json!({"action":"start","desktop_number":desktop.desktop_number}));
        assert_eq!(result["result"]["isError"],true);
        assert!(result["result"]["content"][0]["text"].as_str().unwrap().contains("AGENT_DESKTOP_BINDING_CHANGED"));
    }
    rig.close();
    drop(second);
    assert_eq!(creator.desktops.local_pool_candidates().unwrap(),pool);
    assert_eq!(creator.desktops.current_desktop().unwrap(),before);
    creator.close();
}

#[test]
fn dedicated_lease_preserves_passive_exact_semantics() {
    let creator=Rig::new(vec![]);
    let before=creator.desktops.current_desktop().unwrap();
    let dedicated=DedicatedDesktop::create(&creator.desktops);
    let owned_id=dedicated.binding.desktop_id.clone();
    let unchanged=||assert!(creator.desktops.current_desktop().is_ok_and(|id|id==before),"initial desktop changed");
    unchanged();
    let rig=Rig::new(vec![dedicated.binding.clone()]);
    // Fixture drops before rig and the disposable desktop even when an assertion fails.
    let fixture=Fixture::passive();
    let initial=fixture.read();
    assert!(initial["value"].is_string()&&initial["changed"].is_u64(),"fictional fixture state unreadable");
    unchanged();
    let started=text_value(&rig.call("desktop_agent_desktop",json!({"action":"start","desktop_number":dedicated.binding.desktop_number})));
    let lease=started["control"]["lease_id"].as_str().unwrap();
    unchanged();
    let native=rig.desktops.verify_lease(lease).unwrap();
    rig.desktops.place_owned_tree(&native,&fixture.child,Duration::from_secs(5)).unwrap();
    unchanged();
    let id=select_fixture(&rig,&fixture,Some(lease));
    let snap=text_value(&rig.snapshot(&id,Some(lease),false));
    unchanged();
    let rows=snap["elements"].as_array().unwrap();
    let edit_index=rows.iter().position(|row|row["automationId"]=="ValueBox").unwrap();
    assert_eq!(snap["supported_actions"],json!(["wait"]));
    assert_eq!(snap["action_capability"],false);
    assert_eq!(snap["mutation_unavailable_reason"],"CUA_VIRTUAL_DESKTOP_PASSIVE_ROUTE_UNAVAILABLE");
    assert!(rows.iter().all(|row|row.get("selector").is_none()&&row.get("actions").is_none()));
    assert!(snap.get("foreground_actions").is_none()&&snap.get("drag_scope").is_none());
    // The previously actionable WPF control must now be refused at admission,
    // including an attempt to omit the lease from the action arguments.
    let mut edit=json!({"window_id":id,"computer_observation_id":snap["computer_observation_id"],
        "agent_desktop_lease_id":lease,"action":"set_value","selector":format!("cua:{edit_index}"),
        "value":"must not land","observe_after":"none"});
    let refused=rig.call("desktop_ui_action",edit.clone());
    assert_eq!(refused["result"]["isError"],true);
    assert_eq!(refused["result"]["content"][0]["text"],"CUA_VIRTUAL_DESKTOP_PASSIVE_ROUTE_UNAVAILABLE");
    assert_eq!(rig.call("desktop_ui_action",edit.clone())["result"]["content"][0]["text"],"UI_OBSERVATION_EXPIRED_OR_CONSUMED");
    let passive=||text_value(&rig.call("desktop_ui_snapshot",json!({"window_id":id,
        "agent_desktop_lease_id":lease,"include_tree":false,"include_screenshot":false})));
    let snap=passive();
    assert_eq!(snap["supported_actions"],json!(["wait"]));
    edit["computer_observation_id"]=snap["computer_observation_id"].clone();
    edit.as_object_mut().unwrap().remove("agent_desktop_lease_id");
    assert_eq!(rig.call("desktop_ui_action",edit)["result"]["content"][0]["text"],"CUA_VIRTUAL_DESKTOP_PASSIVE_ROUTE_UNAVAILABLE");
    let snap=passive();
    let wait=text_value(&rig.call("desktop_ui_action",json!({"window_id":id,"computer_observation_id":snap["computer_observation_id"],
        "action":"wait","agent_desktop_lease_id":lease,"wait_ms":0,"observe_after":"none"})));
    assert_eq!(wait["effect"],"confirmed");
    unchanged();
    assert!(rig.desktops.verify_lease(lease).is_ok());
    assert_eq!(fixture.read()["value"],initial["value"]);
    assert_eq!(fixture.read()["changed"],initial["changed"]);
    let trace=std::fs::read_to_string(rig.config.state_root.join("diagnostics.jsonl")).unwrap();
    assert!(trace.lines().all(|line|serde_json::from_str::<Value>(line).unwrap()["operation"]=="cua_view"),"a mutating worker operation was admitted");
    let snap=passive();
    text_value(&rig.call("desktop_agent_desktop",json!({"action":"stop","lease_id":lease})));
    assert!(rig.desktops.verify_lease(lease).is_err());
    let stale=rig.call("desktop_ui_action",json!({"window_id":id,"computer_observation_id":snap["computer_observation_id"],
        "agent_desktop_lease_id":lease,"action":"wait","wait_ms":0,"observe_after":"none"}));
    assert_eq!(stale["result"]["isError"],true);
    drop(fixture);rig.close();drop(dedicated);
    assert_eq!(creator.desktops.local_cleanup_status(&owned_id,&before).ok(),Some((true,true)),"dedicated test desktop cleanup incomplete");
    creator.close();
}

#[test]
fn cua_opt_in_window_drag_crosses_real_gateway() {
    use base64::{engine::general_purpose::STANDARD,Engine};
    use windows_sys::Win32::Foundation::POINT;
    #[link(name="user32")]
    unsafe extern "system" {
        fn GetCursorPos(point:*mut POINT)->i32;
        fn GetForegroundWindow()->isize;
    }
    let fixture=Fixture::passive();
    let path=PathBuf::from(std::env::var_os("AGENT_BRIDGE_NATIVE_TEST_FIXTURE").unwrap());
    let evidence=PathBuf::from(std::env::var_os("AB_CUA_DRAG_EVIDENCE").unwrap());
    let rig=Rig::for_app(vec![],Some(path));
    let select=|hwnd:u64|{
        let native=rig.desktops.window(hwnd).unwrap();
        let listed=text_value(&rig.call("desktop_ui_windows",json!({"app":"agent-bridge-native-fixture"})));
        listed.as_array().unwrap().iter().find(|w|w["title"]==native.title)
            .unwrap()["window_id"].as_str().unwrap().to_owned()
    };
    let target=select(fixture.read()["hwnd"].as_u64().unwrap());
    let sibling=select(fixture.read()["sibling"].as_u64().unwrap());
    assert_eq!(rig.desktops.window(fixture.read()["sibling"].as_u64().unwrap()).unwrap().pid,fixture.child.root_pid());
    let observation=text_value(&rig.snapshot(&target,None,false));
    let drag=|id:&str,observation:&Value,to:&str|json!({
        "window_id":id,"computer_observation_id":observation["computer_observation_id"],
        "action":"drag","from":"59,92","drag_to":to,"observe_after":"none"
    });
    assert_eq!(observation["drag_scope"]["coordinates"],"client_pixels");
    assert!(observation["supported_actions"].as_array().unwrap().contains(&json!("drag")));
    assert_eq!(rig.call("desktop_ui_action",drag(&target,&observation,"32000,93"))["result"]["content"][0]["text"],"CUA_WINDOW_DRAG_BOUNDS");
    let no_opt_in=text_value(&rig.snapshot(&sibling,None,false));
    assert!(no_opt_in.get("drag_scope").is_none() && !no_opt_in["supported_actions"].as_array().unwrap().contains(&json!("drag")));
    assert_eq!(rig.call("desktop_ui_action",drag(&sibling,&no_opt_in,"234,93"))["result"]["content"][0]["text"],"CUA_WINDOW_DRAG_UNAVAILABLE");
    assert_eq!(fixture.read()["dropped"],0);
    let bystander=Fixture::passive();
    let snapshot=|name:&str| {
        let reply=rig.snapshot(&target,None,true);
        let view=text_value(&reply);
        let image=&reply["result"]["content"][1];
        assert_eq!(image["mimeType"],"image/png");
        let png=STANDARD.decode(image["data"].as_str().unwrap()).unwrap();
        std::fs::write(evidence.join(format!("{name}.png")),png).unwrap();
        view
    };
    let before=snapshot("before-drop");
    let pointer=||unsafe{
        let mut pos=POINT{x:0,y:0}; assert_ne!(GetCursorPos(&mut pos),0);
        (GetForegroundWindow(),pos.x,pos.y)
    };
    let unchanged=pointer();
    let action=drag(&target,&before,"234,93");
    let result=text_value(&rig.call("desktop_ui_action",action.clone()));
    assert_eq!(result["effect"],"unverifiable");
    let state=fixture.wait(|v|v["dropped"]==1);
    assert!(state["moves"].as_u64().is_some_and(|m|m>=3));
    assert_eq!(pointer(),unchanged,"fixture must not move the global pointer or take focus");
    assert_eq!(bystander.read()["dropped"],0);
    assert_eq!(bystander.read()["moves"],0);
    assert_eq!(rig.call("desktop_ui_action",action)["result"]["content"][0]["text"],"UI_OBSERVATION_EXPIRED_OR_CONSUMED");
    let _=snapshot("after-drop");
    let windows=text_value(&rig.call("desktop_ui_windows",json!({"app":"agent-bridge-native-fixture"})));
    let bystander_title=format!("Agent Bridge Native Fixture {}",bystander.child.root_pid());
    let bystander_id=windows.as_array().unwrap().iter().find(|w|w["title"]==bystander_title).unwrap()["window_id"].as_str().unwrap();
    let fresh=text_value(&rig.snapshot(bystander_id,None,false));
    let request=drag(bystander_id,&fresh,"234,93");
    assert!(fresh["supported_actions"].as_array().unwrap().contains(&json!("drag")));
    let stable_during_abort=pointer();
    let stopped=std::thread::scope(|scope|{
        let gesture=scope.spawn(||rig.call("desktop_ui_action",request.clone()));
        bystander.wait(|v|v["pressed"]==true && v["moves"]==1);
        rig.effects.close();
        gesture.join().unwrap()
    });
    assert_eq!(stopped["result"]["isError"],true);
    let aborted=bystander.wait(|v|v["releases"]==1 && v["pressed"]==false);
    assert_eq!(aborted["cancelled"],1);
    assert_eq!(aborted["dropped"],0);
    assert_eq!(pointer(),stable_during_abort,"cancellation must not move the global pointer or take focus");
    assert!(aborted["moves"].as_u64().is_some_and(|m|(1..8).contains(&m)));
    assert_eq!(rig.call("desktop_ui_action",request)["result"]["isError"],true);
    assert_eq!(fixture.read()["dropped"],1);
    println!("app opt-in drop=1; moves={}; non-opted same-process sibling refused; bystander untouched until selected; pointer/focus unchanged; no replay; STOP after move {} released app gesture without drop",state["moves"],aborted["moves"]);
    drop(bystander);drop(fixture);rig.close();
}
