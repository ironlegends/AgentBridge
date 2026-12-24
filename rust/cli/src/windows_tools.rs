//! Cua worker with private stdio; no public driver endpoint or secondary UI engine.
pub(crate) mod bundle;
mod runner;
mod process_pin;
mod provider;
use crate::agent_desktop::AgentDesktopHandle;
use crate::provider_owner::ProviderOwner;
use crate::runtime::RuntimeError;
use crate::session_profile::ProfileControl;
use agent_bridge_gateway::{ToolDefinition, ToolMapHandler, ToolDispatchError};
use serde_json::{Map, Value};
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub(crate) struct WindowsToolsConfig {
    pub(crate) bundle_root: PathBuf,
    pub(crate) manifest_sha256: String,
    pub(crate) state_root: PathBuf,
    pub(crate) interactive_app: Option<PathBuf>,
    pub(crate) interactive_foreground:bool,
}
pub(crate) fn definitions(foreground:bool) -> Result<Vec<ToolDefinition>, RuntimeError> {
    let mut tools:Vec<ToolDefinition>=serde_json::from_str(include_str!("../../../contracts/windows-tools-v1.json"))?;
    if foreground{enable_foreground_contract(&mut tools)?;}
    Ok(tools)
}
// Physical input belongs only to the distinct, locally selected foreground
// capability; the temporary Virtual Desktop restriction applies to both.
pub(crate) fn enable_foreground_contract(tools:&mut [ToolDefinition])->Result<(),RuntimeError>{
    let action=tools.iter_mut().find(|tool|tool.name=="desktop_ui_action").ok_or("CUA_ACTION_SCHEMA_MISSING")?;
    action.description=Some("Perform one serialized observed-window action. Virtual Desktop leases temporarily permit observation and wait only. Background application scope permits offered semantic or app-opt-in window effects; physical input requires the locally approved application and explicit delivery_mode foreground. Background drag uses client pixels; foreground pointer uses observed selectors or screen pixels. No automatic fallback.".into());
    action.input_schema["properties"]["delivery_mode"]=serde_json::json!({"type":"string","enum":["background","foreground"],"default":"background"});
    Ok(())
}
pub(crate) fn validate_arguments(schema: &Value, mut args: Map<String,Value>) -> Result<Map<String,Value>,ToolDispatchError> {
    let invalid=||ToolDispatchError::invalid_params("NATIVE_ARGUMENT_SCHEMA_INVALID");
    let properties=schema["properties"].as_object().ok_or_else(invalid)?;
    if args.keys().any(|key|!properties.contains_key(key)) {return Err(invalid());}
    if let Some(required)=schema["required"].as_array() {
        if required.iter().any(|key|key.as_str().is_none_or(|key|!args.contains_key(key))) {return Err(invalid());}
    }
    for (key,value) in &mut args {
        let field=&properties[key];
        if let Some(choices)=field["enum"].as_array() {if !choices.contains(value){return Err(invalid());}}
        match field["type"].as_str() {
            Some("string")=>{
                let text=value.as_str().ok_or_else(invalid)?;let length=text.encode_utf16().count() as u64;
                if text.contains('\0') || field["minLength"].as_u64().is_some_and(|minimum|length<minimum)
                    || field["maxLength"].as_u64().is_some_and(|maximum|length>maximum) {return Err(invalid());}
                if field["format"]=="uuid" {if !bundle::valid_uuid(text){return Err(invalid());}*value=Value::String(text.to_ascii_lowercase());}
            }
            Some("boolean")=>{if !value.is_boolean(){return Err(invalid());}}
            Some("integer")=>{
                let number=value.as_f64().filter(|number|number.is_finite()&&number.fract()==0.0).ok_or_else(invalid)?;
                if number<i32::MIN as f64 || number>i32::MAX as f64 || field["minimum"].as_f64().is_some_and(|minimum|number<minimum)
                    || field["maximum"].as_f64().is_some_and(|maximum|number>maximum) {return Err(invalid());}
                *value=Value::from(number as i64);
            }
            _=>return Err(invalid()),
        }
    }
    Ok(args)
}
pub(crate) fn validate_bundle(config: &WindowsToolsConfig) -> Result<(), RuntimeError> {
    bundle::Resources::verify(&config.bundle_root, &config.manifest_sha256).map(|_| ())
}
pub(crate) fn attach(config: WindowsToolsConfig, profile: ProfileControl, desktops: AgentDesktopHandle,
    effects:crate::operation_admission::OperationAdmission, catalog: &mut Vec<ToolDefinition>, handlers: &mut ToolMapHandler) -> Result<ProviderOwner, RuntimeError> {
    provider::attach(config, profile, desktops, effects, catalog, handlers)
}

#[cfg(all(test, windows, feature = "qualification"))]
mod tests;
