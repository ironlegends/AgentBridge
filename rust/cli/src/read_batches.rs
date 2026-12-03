//! Optional, authenticated project reads. This is not a tool dispatcher.
use crate::session_profile::ProfileControl;
use agent_bridge_desktop::unified::UnifiedFiles;
use agent_bridge_gateway::{ToolCallResult, ToolDefinition, ToolDispatchError, ToolMapHandler};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::time::{Duration, Instant};

pub(crate) const TOOL_NAME: &str = "desktop_read_batch";
const MAX_STEPS: usize = 8;
const MAX_INPUT: usize = 32 * 1024;
const MAX_ITEM: usize = 64 * 1024;
const MAX_OUTPUT: usize = 256 * 1024;
const MIN_OUTPUT: usize = 4096;
const MAX_POINTERS: usize = 8;
const MAX_POINTER_BYTES: usize = 256;
const MAX_PATH: usize = 1024;
const MAX_LINES: u32 = 256;
const MAX_RESULTS: u32 = 32;
const MAX_TIMEOUT_MS: u64 = 10_000;

fn default_timeout() -> u64 { 5_000 }
fn default_lines() -> u32 { 128 }
fn default_results() -> u32 { 20 }
fn default_output() -> usize { MAX_OUTPUT }
fn default_item_output() -> usize { MAX_ITEM }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    steps: Vec<Step>,
    #[serde(default = "default_timeout")]
    timeout_ms: u64,
    #[serde(default)]
    stop_on_error: bool,
    #[serde(default = "default_output")]
    max_output_bytes: usize,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    ReadFile {
        path: String,
        #[serde(default)] offset: i64,
        #[serde(default = "default_lines")] length: u32,
        #[serde(default)] projection: Vec<String>,
        #[serde(default = "default_item_output")] max_output_bytes: usize,
    },
    FileInfo {
        path: String,
        #[serde(default)] projection: Vec<String>,
        #[serde(default = "default_item_output")] max_output_bytes: usize,
    },
    ListDirectory {
        path: String,
        #[serde(default)] projection: Vec<String>,
        #[serde(default = "default_item_output")] max_output_bytes: usize,
    },
    FindFiles {
        path: String,
        pattern: String,
        #[serde(default = "default_results")] max_results: u32,
        #[serde(default)] projection: Vec<String>,
        #[serde(default = "default_item_output")] max_output_bytes: usize,
    },
}

impl Step {
    fn operation(&self) -> &'static str {
        match self {
            Self::ReadFile {..} => "read_file",
            Self::FileInfo {..} => "file_info",
            Self::ListDirectory {..} => "list_directory",
            Self::FindFiles {..} => "find_files",
        }
    }

    // Only these four typed adapters can be reached. No generic argument
    // object, arbitrary name, nested batch, result interpolation or URI.
    fn request(&self) -> (&'static str, Value) {
        match self {
            Self::ReadFile {path,offset,length,..} =>
                ("desktop_read_file",json!({"path":path,"offset":offset,"length":length})),
            Self::FileInfo {path,..} =>
                ("desktop_get_file_info",json!({"path":path})),
            Self::ListDirectory {path,..} =>
                ("desktop_list_directory",json!({"path":path,"depth":1})),
            Self::FindFiles {path,pattern,max_results,..} =>
                ("desktop_search",json!({"path":path,"pattern":pattern,
                    "search_type":"files","include_hidden":false,"literal_search":true,
                    "max_results":max_results,"timeout_ms":1000})),
        }
    }

    fn output_options(&self) -> (&[String], usize) {
        match self {
            Self::ReadFile { projection, max_output_bytes, .. }
            | Self::FileInfo { projection, max_output_bytes, .. }
            | Self::ListDirectory { projection, max_output_bytes, .. }
            | Self::FindFiles { projection, max_output_bytes, .. } => (projection, *max_output_bytes),
        }
    }

    fn valid(&self) -> bool {
        let (pointers, max_output_bytes) = self.output_options();
        if !(1..=MAX_ITEM).contains(&max_output_bytes) {
            return false;
        }
        if pointers.len()>MAX_POINTERS || pointers.iter().enumerate().any(|(index,pointer)|
            !valid_pointer(pointer) || pointers[..index].contains(pointer)) {
            return false;
        }
        let path = match self {
            Self::ReadFile {path,offset,length,..} => {
                if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(offset)
                    || !(1..=MAX_LINES).contains(length) { return false; }
                path
            }
            Self::FileInfo {path,..} | Self::ListDirectory {path,..} => path,
            Self::FindFiles {path,pattern,max_results,..} => {
                if pattern.is_empty() || pattern.len()>128
                    || pattern.chars().any(char::is_control)
                    || !(1..=MAX_RESULTS).contains(max_results) { return false; }
                path
            }
        };
        !path.is_empty() && path.len()<=MAX_PATH
            && !path.chars().any(char::is_control)
    }
}

// RFC 6901 string form, not URI fragments, wildcards or expressions.
fn valid_pointer(pointer:&str) -> bool {
    if pointer.len()>MAX_POINTER_BYTES || pointer.chars().any(char::is_control)
        || (!pointer.is_empty() && !pointer.starts_with('/')) { return false; }
    let mut bytes=pointer.bytes();
    while let Some(byte)=bytes.next() {
        if byte==b'~' && !matches!(bytes.next(),Some(b'0'|b'1')) { return false; }
    }
    true
}

fn project_result(value: Value, pointers: &[String], max_bytes: usize) -> Result<Value, &'static str> {
    let projected = if pointers.is_empty() {
        value
    } else {
        let mut result = Map::new();
        for pointer in pointers {
            let field = value.pointer(pointer).ok_or("READ_BATCH_PROJECTION_MISSING")?;
            result.insert(pointer.clone(), field.clone());
        }
        Value::Object(result)
    };
    if serde_json::to_vec(&projected).map_or(true, |bytes| bytes.len() > max_bytes) {
        return Err("READ_BATCH_ITEM_OUTPUT_LIMIT");
    }
    Ok(projected)
}

fn parse(arguments: Map<String,Value>) -> Result<Batch,ToolDispatchError> {
    let value=Value::Object(arguments);
    if serde_json::to_vec(&value).map_or(true,|bytes|bytes.len()>MAX_INPUT) {
        return Err(ToolDispatchError::invalid_params("READ_BATCH_INPUT_LIMIT"));
    }
    let batch:Batch=serde_json::from_value(value)
        .map_err(|_|ToolDispatchError::invalid_params("READ_BATCH_INVALID_INPUT"))?;
    if batch.steps.is_empty() || batch.steps.len()>MAX_STEPS
        || !(100..=MAX_TIMEOUT_MS).contains(&batch.timeout_ms)
        || !(MIN_OUTPUT..=MAX_OUTPUT).contains(&batch.max_output_bytes)
        || !batch.steps.iter().all(Step::valid) {
        return Err(ToolDispatchError::invalid_params("READ_BATCH_INPUT_LIMIT"));
    }
    Ok(batch)
}

pub(crate) fn definition() -> ToolDefinition {
    let path=json!({"type":"string","minLength":1,"maxLength":MAX_PATH,
        "description":"Relative path in the locally selected project; no absolute paths or URLs."});
    let projection=json!({"type":"array","maxItems":MAX_POINTERS,"uniqueItems":true,
        "items":{"type":"string","maxLength":MAX_POINTER_BYTES,"pattern":"^(?:/(?:[^~]|~[01])*)?$"},
        "description":"Optional RFC 6901 JSON pointers into this item's sanitized result. An empty list preserves the full result."});
    let item_output = json!({"type":"integer", "minimum":1, "maximum":MAX_ITEM, "default":MAX_ITEM,
        "description":"Maximum compact UTF-8 JSON bytes in this step's returned result, after projection."});
    ToolDefinition::new(TOOL_NAME,Some(
        "Run an ordered bounded batch of authorized project-document reads. No commands, mutations, external calls, nesting or arbitrary tools. Each item is checked and charged separately.".into()),
        json!({"type":"object","additionalProperties":false,"required":["steps"],
            "properties":{
                "timeout_ms":{"type":"integer","minimum":100,"maximum":MAX_TIMEOUT_MS,"default":5000},
                "stop_on_error":{"type":"boolean","default":false},
                "max_output_bytes":{"type":"integer","minimum":MIN_OUTPUT,"maximum":MAX_OUTPUT,"default":MAX_OUTPUT},
                "steps":{"type":"array","minItems":1,"maxItems":MAX_STEPS,"items":{"oneOf":[
                    {"type":"object","additionalProperties":false,"required":["operation","path"],"properties":{
                        "operation":{"const":"read_file"},"path":path,"projection":projection,"max_output_bytes":item_output,
                        "offset":{"type":"integer","minimum":-9007199254740991_i64,"maximum":9007199254740991_i64,"default":0},
                        "length":{"type":"integer","minimum":1,"maximum":MAX_LINES,"default":128}}},
                    {"type":"object","additionalProperties":false,"required":["operation","path"],"properties":{
                        "operation":{"const":"file_info"},"path":path,"projection":projection,"max_output_bytes":item_output}},
                    {"type":"object","additionalProperties":false,"required":["operation","path"],"properties":{
                        "operation":{"const":"list_directory"},"path":path,"projection":projection,"max_output_bytes":item_output}},
                    {"type":"object","additionalProperties":false,"required":["operation","path","pattern"],"properties":{
                        "operation":{"const":"find_files"},"path":path,"projection":projection,"max_output_bytes":item_output,
                        "pattern":{"type":"string","minLength":1,"maxLength":128},
                        "max_results":{"type":"integer","minimum":1,"maximum":MAX_RESULTS,"default":20}}}
                ]}}
            }}))
}

// Request lifetime, not a client-supplied cancellation switch. The admitted
// blocking worker retains its normal owner/permit until the current read ends.
pub(crate) struct CancelOnDrop(Arc<AtomicBool>);
impl CancelOnDrop {
    pub(crate) fn new() -> Self { Self(Arc::new(AtomicBool::new(false))) }
    pub(crate) fn flag(&self) -> Arc<AtomicBool> { Arc::clone(&self.0) }
}
impl Drop for CancelOnDrop {
    fn drop(&mut self) { self.0.store(true,Ordering::Release); }
}

/// Minimal transport receipt: no paths, arguments, projection or file data.
pub(crate) struct ItemReceipt {
    pub(crate) name: &'static str,
    pub(crate) started: Instant,
    pub(crate) accepted: bool,
    pub(crate) reason: Option<&'static str>,
}

pub(crate) fn is_fixed_read(name:&str)->bool {
    matches!(name,"desktop_read_file"|"desktop_get_file_info"|"desktop_list_directory"|"desktop_search")
}

struct RequestAuthority {
    cancelled: Arc<AtomicBool>,
    check: Box<dyn Fn(bool) -> Result<(), &'static str>>,
    published: Box<dyn Fn(&str) -> bool>,
    receipts: Vec<ItemReceipt>,
}
thread_local! {
    static AUTHORITY: RefCell<Option<RequestAuthority>> = const { RefCell::new(None) };
}

// The authenticated transport installs this scope for a synchronous dispatch.
// No remote argument can install it; it is restored even after an unwind.
pub(crate) fn with_observed_authority<T>(
    cancelled: Arc<AtomicBool>,
    check: impl Fn(bool) -> Result<(), &'static str> + 'static,
    published: impl Fn(&str)->bool + 'static,
    dispatch: impl FnOnce() -> T,
) -> (T,Vec<ItemReceipt>) {
    struct Restore(Option<RequestAuthority>);
    impl Drop for Restore {
        fn drop(&mut self) { AUTHORITY.replace(self.0.take()); }
    }
    let _restore=Restore(AUTHORITY.replace(Some(RequestAuthority{
        cancelled,check:Box::new(check),published:Box::new(published),receipts:Vec::new(),
    })));
    let result=dispatch();
    let receipts=AUTHORITY.with_borrow_mut(|scope|scope.as_mut()
        .map(|authority|std::mem::take(&mut authority.receipts)).unwrap_or_default());
    (result,receipts)
}

fn authority(charge:bool) -> Result<(), &'static str> {
    AUTHORITY.with_borrow(|value| {
        let current=value.as_ref().ok_or("READ_BATCH_AUTHORITY_REQUIRED")?;
        if current.cancelled.load(Ordering::Acquire) { return Err("READ_BATCH_CANCELLED"); }
        (current.check)(charge)
    })
}

fn published(name:&str)->bool {
    is_fixed_read(name) && AUTHORITY.with_borrow(|scope|scope.as_ref()
        .is_some_and(|authority|(authority.published)(name)))
}

fn retain_receipts(receipts:Vec<ItemReceipt>) {
    AUTHORITY.with_borrow_mut(|scope| {
        if let Some(authority)=scope { authority.receipts=receipts; }
    });
}

fn cancellation_flag() -> Result<Arc<AtomicBool>, &'static str> {
    AUTHORITY.with_borrow(|value|value.as_ref().map(|value|Arc::clone(&value.cancelled))
        .ok_or("READ_BATCH_AUTHORITY_REQUIRED"))
}

fn stop_reason(deadline:Instant,cancelled:&AtomicBool) -> Option<&'static str> {
    if cancelled.load(Ordering::Acquire) { Some("READ_BATCH_CANCELLED") }
    else if Instant::now()>=deadline { Some("READ_BATCH_TIME_LIMIT") }
    else { None }
}

fn row(index:usize,step:&Step,status:&str,reason:Option<&str>) -> Value {
    let mut value=json!({"index":index,"operation":step.operation(),"status":status});
    if let Some(reason)=reason { value["reason"]=json!(reason); }
    value
}

fn payload(rows:&[Value],stop:Option<&str>) -> Value {
    json!({"complete":stop.is_none(),"stop_reason":stop,"results":rows})
}

fn encoded_size(value:&Value) -> usize {
    serde_json::to_vec(&ToolCallResult::text(value.to_string()))
        .map_or(usize::MAX,|bytes|bytes.len())
}

fn withhold(rows:&mut [Value]) {
    for row in rows {
        if let Some(fields)=row.as_object_mut() {
            if fields.remove("result").is_some() {
                fields.insert("status".into(),json!("withheld"));
                fields.insert("reason".into(),json!("READ_BATCH_AUTHORITY_ENDED"));
            }
        }
    }
}

// The underlying project reader owns path validation, physical handles and
// bounded reads. Its error messages may contain local details; return only a
// fixed failure code. Never export an observation capability from a batch.
fn business(envelope:Value) -> Result<Value,&'static str> {
    if envelope["isError"]==true { return Err("PROJECT_READ_UNAVAILABLE"); }
    let Some(text)=envelope["content"].as_array()
        .filter(|blocks|blocks.len()==1)
        .and_then(|blocks|blocks[0].get("text")).and_then(Value::as_str)
        else { return Err("READ_BATCH_INVALID_PROVIDER_RESPONSE"); };
    if text.len()>MAX_ITEM { return Err("READ_BATCH_ITEM_OUTPUT_LIMIT"); }
    let mut value:Value=serde_json::from_str(text)
        .map_err(|_|"READ_BATCH_INVALID_PROVIDER_RESPONSE")?;
    let fields=value.as_object_mut().ok_or("READ_BATCH_INVALID_PROVIDER_RESPONSE")?;
    fields.remove("observation_id");
    fields.remove("observation_ttl_seconds");
    Ok(value)
}

fn execute(
    batch:Batch,
    cancelled:Arc<AtomicBool>,
    allowed:impl Fn(&str,&Value)->bool,
    dispatch:impl Fn(&str,&Value,Instant,Arc<AtomicBool>)->Result<Value,&'static str>,
) -> ToolCallResult {
    let deadline=Instant::now()+Duration::from_millis(batch.timeout_ms);
    let mut rows:Vec<_>=batch.steps.iter().enumerate()
        .map(|(index,step)|row(index,step,"skipped",Some("READ_BATCH_NOT_EXECUTED"))).collect();
    let mut stop=None;
    let mut next=0;
    let mut attempted=Vec::new();
    for (index,step) in batch.steps.iter().enumerate() {
        next=index;
        if let Some(reason)=stop_reason(deadline,&cancelled) {
            stop=Some(reason); break;
        }
        let (name,args)=step.request();
        attempted.push((index,name,Instant::now()));
        // Revalidate even before inspecting this item's permitted path.
        // Invalid paths do not consume a quota unit or touch the provider.
        if let Err(reason)=authority(false) {
            withhold(&mut rows); stop=Some(reason); break;
        }
        if !published(name) || !allowed(name,&args) {
            rows[index]=row(index,step,"denied",Some("PROJECT_READ_DENIED"));
            next=index+1;
            if batch.stop_on_error { stop=Some("READ_BATCH_STOP_ON_ERROR"); break; }
            continue;
        }
        if let Some(reason)=stop_reason(deadline,&cancelled) {
            stop=Some(reason); break;
        }
        if let Err(reason)=authority(true) {
            if reason!="READ_BATCH_QUOTA_EXHAUSTED" { withhold(&mut rows); }
            stop=Some(reason); break;
        }
        if let Some(reason)=stop_reason(deadline,&cancelled) {
            stop=Some(reason); break;
        }
        let result=dispatch(name,&args,deadline,Arc::clone(&cancelled));
        // A read that returned after revocation or timeout is not disclosed.
        if let Err(reason)=authority(false) {
            withhold(&mut rows);
            rows[index]=row(index,step,"withheld",Some(reason));
            stop=Some(reason); next=index+1; break;
        }
        if let Some(reason)=stop_reason(deadline,&cancelled) {
            rows[index]=row(index,step,"failed",Some(reason));
            stop=Some(reason); next=index+1; break;
        }
        let (pointers, max_bytes) = step.output_options();
        rows[index]=match result.and_then(|value|project_result(value,pointers,max_bytes)) {
            Ok(value)=>{
                let mut item=row(index,step,"ok",None);
                item["result"]=value;
                item
            }
            Err(reason)=>row(index,step,"failed",Some(reason)),
        };
        next=index+1;
        // Reserve room for final status/reason metadata on every row.
        if encoded_size(&payload(&rows,None))>batch.max_output_bytes-2048 {
            rows[index]=row(index,step,"failed",Some("READ_BATCH_OUTPUT_LIMIT"));
            stop=Some("READ_BATCH_OUTPUT_LIMIT"); break;
        }
        if batch.stop_on_error && rows[index]["status"]!="ok" {
            stop=Some("READ_BATCH_STOP_ON_ERROR"); break;
        }
    }
    // The authority may have ended after the last item, including an entirely
    // denied batch. Do not retain successful content under a revoked bearer.
    if let Err(reason)=authority(false) {
        withhold(&mut rows);
        stop=Some(reason);
    }
    if stop.is_none() { stop=stop_reason(deadline,&cancelled); }
    if let Some(reason)=stop {
        for (index,step) in batch.steps.iter().enumerate().skip(next) {
            rows[index]=row(index,step,"skipped",Some(reason));
        }
    }
    let response=payload(&rows,stop);
    let fits=encoded_size(&response)<=batch.max_output_bytes-32;
    // Finalize only the items actually considered. A withheld or oversized
    // result must not create successful session activity.
    retain_receipts(attempted.into_iter().map(|(index,name,started)|{
        let accepted=fits && rows[index]["status"]=="ok";
        let reason=if accepted {None}
            else if !fits {Some("READ_BATCH_OUTPUT_LIMIT")}
            else {Some(match rows[index]["reason"].as_str() {
                Some("PROJECT_READ_DENIED")=>"PROJECT_READ_DENIED",
                Some("READ_BATCH_QUOTA_EXHAUSTED")=>"READ_BATCH_QUOTA_EXHAUSTED",
                Some("READ_BATCH_AUTHORITY_CHANGED"|"READ_BATCH_AUTHORITY_ENDED")=>"READ_BATCH_AUTHORITY_CHANGED",
                Some("READ_BATCH_CANCELLED")=>"READ_BATCH_CANCELLED",
                Some("READ_BATCH_TIME_LIMIT")=>"READ_BATCH_TIME_LIMIT",
                Some("READ_BATCH_OUTPUT_LIMIT")=>"READ_BATCH_OUTPUT_LIMIT",
                _=>"PROJECT_READ_UNAVAILABLE",
            })};
        ItemReceipt{name,started,accepted,reason}
    }).collect());
    if !fits {
        return ToolCallResult::tool_error("READ_BATCH_OUTPUT_LIMIT");
    }
    // A refused/failed-only batch must not establish client activity.
    // Keep the historical ordered text payload, but mark the MCP outcome.
    let mut result=ToolCallResult::text(response.to_string());
    result.is_error=!rows.iter().any(|row|row["status"]=="ok");
    result
}

pub(crate) fn attach(
    files:Arc<UnifiedFiles>,profile:ProfileControl,
    catalogue:&mut Vec<ToolDefinition>,handlers:&mut ToolMapHandler,
) {
    catalogue.push(definition());
    handlers.register(TOOL_NAME,move |args| {
        let batch=parse(args)?;
        let cancelled=match cancellation_flag() {
            Ok(flag)=>flag,
            Err(reason)=>return Ok(ToolCallResult::tool_error(reason)),
        };
        Ok(execute(batch,cancelled,UnifiedFiles::project_read_allowed,
            |name,args,deadline,cancelled| {
                // The active profile is checked for every item, and its read
                // guard remains held only for that item. All four profiles
                // permit these strictly narrower project reads.
                let live=profile.shared();
                let _active=live.try_read().map_err(|_|"READ_BATCH_PROFILE_UNAVAILABLE")?;
                business(files.project_read_item(name,args,deadline,cancelled))
            }))
    });
}

