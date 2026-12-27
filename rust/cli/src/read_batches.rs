//! Optional, authenticated project reads. This is not a tool dispatcher.
use crate::audit_history::usage::Program;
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
pub(crate) const MAX_ITEM: usize = 64 * 1024;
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
    effects: crate::operation_admission::OperationAdmission,
    check: Box<dyn Fn(bool) -> Result<(), &'static str>>,
    published: Box<dyn Fn(&str) -> bool>,
    receipts: Vec<ItemReceipt>,
    program: Option<Program>,
}
thread_local! {
    static AUTHORITY: RefCell<Option<RequestAuthority>> = const { RefCell::new(None) };
}

// The authenticated transport installs this scope for a synchronous dispatch.
// No remote argument can install it; it is restored even after an unwind.
pub(crate) fn with_observed_authority<T>(
    cancelled: Arc<AtomicBool>,
    effects: crate::operation_admission::OperationAdmission,
    check: impl Fn(bool) -> Result<(), &'static str> + 'static,
    published: impl Fn(&str)->bool + 'static,
    dispatch: impl FnOnce() -> T,
) -> (T,Vec<ItemReceipt>,Option<Program>) {
    struct Restore(Option<RequestAuthority>);
    impl Drop for Restore {
        fn drop(&mut self) { AUTHORITY.replace(self.0.take()); }
    }
    let _restore=Restore(AUTHORITY.replace(Some(RequestAuthority{
        cancelled,effects,check:Box::new(check),published:Box::new(published),receipts:Vec::new(),program:None,
    })));
    let result=dispatch();
    let scope = AUTHORITY.take().expect("installed read authority");
    (result, scope.receipts, scope.program)
}

fn authority(charge:bool) -> Result<(), &'static str> {
    AUTHORITY.with_borrow(|value| {
        let current=value.as_ref().ok_or("READ_BATCH_AUTHORITY_REQUIRED")?;
        if current.cancelled.load(Ordering::Acquire) || !current.effects.is_open() { return Err("READ_BATCH_CANCELLED"); }
        (current.check)(charge)
    })
}

fn published(name:&str)->bool {
    is_fixed_read(name) && AUTHORITY.with_borrow(|scope|scope.as_ref()
        .is_some_and(|authority|(authority.published)(name)))
}

fn retain_receipts(receipts:Vec<ItemReceipt>) {
    AUTHORITY.with_borrow_mut(|scope| {
        if let Some(authority)=scope { authority.receipts.extend(receipts); }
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

// The outer text envelope and the separators between rows stay constant.
// Only the escaped JSON for the replaced row changes the provisional size.
fn replace_row(slot: &mut Value, replacement: Value, size: &mut usize) {
    *size = size.checked_sub(encoded_size(slot))
        .and_then(|rest| rest.checked_add(encoded_size(&replacement)))
        .unwrap_or(usize::MAX);
    *slot = replacement;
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

fn checked_batch(
    batch:Batch,
    cancelled:Arc<AtomicBool>,
    deadline:Instant,
    mut dispatch:impl FnMut(&str,&Value,Instant,Arc<AtomicBool>)->Result<Value,&'static str>,
) -> Result<Value,&'static str> {
    let rows:Vec<_>=batch.steps.iter().enumerate()
        .map(|(index,step)|row(index,step,"skipped",Some("READ_BATCH_NOT_EXECUTED"))).collect();
    let mut response = json!({"complete":true,"stop_reason":null});
    response["results"] = Value::Array(rows);
    let mut size = encoded_size(&response);
    let rows = response["results"].as_array_mut().expect("batch rows");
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
            withhold(rows); stop=Some(reason); break;
        }
        if !published(name) || !UnifiedFiles::project_read_allowed(name,&args) {
            replace_row(&mut rows[index], row(index,step,"denied",Some("PROJECT_READ_DENIED")), &mut size);
            next=index+1;
            if batch.stop_on_error { stop=Some("READ_BATCH_STOP_ON_ERROR"); break; }
            continue;
        }
        if let Some(reason)=stop_reason(deadline,&cancelled) {
            stop=Some(reason); break;
        }
        if let Err(reason)=authority(true) {
            if reason!="READ_BATCH_QUOTA_EXHAUSTED" { withhold(rows); }
            stop=Some(reason); break;
        }
        if let Some(reason)=stop_reason(deadline,&cancelled) {
            stop=Some(reason); break;
        }
        let result=dispatch(name,&args,deadline,Arc::clone(&cancelled));
        // A read that returned after revocation or timeout is not disclosed.
        if let Err(reason)=authority(false) {
            withhold(rows);
            rows[index]=row(index,step,"withheld",Some(reason));
            stop=Some(reason); next=index+1; break;
        }
        if let Some(reason)=stop_reason(deadline,&cancelled) {
            rows[index]=row(index,step,"failed",Some(reason));
            stop=Some(reason); next=index+1; break;
        }
        let (pointers, max_bytes) = step.output_options();
        let item=match result.and_then(|value|project_result(value,pointers,max_bytes)) {
            Ok(value)=>{
                let mut item=row(index,step,"ok",None);
                item["result"]=value;
                item
            }
            Err(reason)=>row(index,step,"failed",Some(reason)),
        };
        replace_row(&mut rows[index], item, &mut size);
        next=index+1;
        // Reserve room for final status/reason metadata on every row.
        if size>batch.max_output_bytes-2048 {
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
        withhold(rows);
        stop=Some(reason);
    }
    if stop.is_none() { stop=stop_reason(deadline,&cancelled); }
    if let Some(reason)=stop {
        for (index,step) in batch.steps.iter().enumerate().skip(next) {
            rows[index]=row(index,step,"skipped",Some(reason));
        }
        response["complete"] = json!(false);
        response["stop_reason"] = json!(reason);
    }
    let fits=encoded_size(&response)<=batch.max_output_bytes-32;
    let rows = &response["results"];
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
    if !fits { return Err("READ_BATCH_OUTPUT_LIMIT"); }
    Ok(response)
}

type ReadResult = Result<Value, &'static str>;

// The worker may choose its next read dynamically. A one-item batch shares
// all path, projection, grant, quota and audit checks with static batches.
pub(crate) fn program(
    source: &str,
    dispatch: impl Fn(&str, &Value, Instant, Arc<AtomicBool>) -> ReadResult,
    run: impl FnOnce(Instant, &(dyn Fn() -> bool + Sync), &mut dyn FnMut(Value) -> ReadResult) -> ReadResult,
) -> Result<String, &'static str> {
    authority(false)?;
    let flag = cancellation_flag()?;
    let effects = AUTHORITY.with_borrow(|scope| scope.as_ref().map(|a| a.effects.clone()))
        .ok_or("READ_BATCH_AUTHORITY_REQUIRED")?;
    let cancelled = || flag.load(Ordering::Acquire) || !effects.is_open();
    let deadline = Instant::now() + Duration::from_millis(MAX_TIMEOUT_MS);
    let mut remaining = MAX_OUTPUT;
    let mut count = 0;
    let mut stats = Program::default();
    let mut reference = Some(0);
    let result = run(deadline, &cancelled, &mut |args| {
        if count == MAX_STEPS || remaining == 0 || args.to_string().len() > 4096 {
            return Err("CODE_MODE_READ_LIMIT");
        }
        count += 1;
        let step: Step = serde_json::from_value(args).map_err(|_| "CODE_MODE_INVALID_READ")?;
        if !step.valid() { return Err("CODE_MODE_INVALID_READ"); }
        // A directory may be partial without a truncation flag. Projected values
        // can omit or repeat fields from the original direct response.
        if matches!(step, Step::ListDirectory { .. }) || !step.output_options().0.is_empty() {
            reference = None;
        }
        let batch = Batch { steps: vec![step], timeout_ms: MAX_TIMEOUT_MS,
            stop_on_error: true, max_output_bytes: MAX_OUTPUT };
        let started = Instant::now();
        let mut response = checked_batch(batch, flag.clone(), deadline, |name, args, end, cancel| {
            // Compare the same explicit arguments and business JSON, never replay the read.
            let result = dispatch(name, args, end, cancel)?;
            if result["truncated"] == true {
                reference = None;
            } else if let Some(bytes) = &mut reference {
                *bytes += json!({"name":name,"arguments":args}).to_string().len() as u64;
            }
            Ok(result)
        })?;
        stats.read_us += started.elapsed().as_micros() as u64;
        let row = &mut response["results"][0];
        if row["status"] != "ok" {
            return Err(AUTHORITY.with_borrow(|scope| scope.as_ref()
                .and_then(|a| a.receipts.last()?.reason)).unwrap_or("PROJECT_READ_UNAVAILABLE"));
        }
        let value = row["result"].take();
        let bytes = value.to_string().len();
        remaining = remaining.checked_sub(bytes).ok_or("CODE_MODE_READ_LIMIT")?;
        stats.reads += 1;
        stats.intermediate_bytes += bytes as u64;
        Ok(value)
    });
    let result = authority(false).and_then(|_| match stop_reason(deadline, &flag) {
        Some(reason) => Err(reason),
        None => result,
    });
    if let Err(reason) = result {
        AUTHORITY.with_borrow_mut(|scope| {
            if let Some(authority) = scope {
                for item in &mut authority.receipts {
                    item.accepted = false;
                    item.reason.get_or_insert(reason);
                }
            }
        });
    }
    let output = result?.to_string();
    let request = json!({"name":crate::code_mode::EXECUTE,"arguments":{"code":source}});
    stats.content_bytes = (request.to_string().len() + output.len()) as u64;
    stats.reference_bytes = reference.filter(|_| stats.reads > 0).map(|n| n + stats.intermediate_bytes);
    AUTHORITY.with_borrow_mut(|scope| {
        if let Some(authority) = scope { authority.program = Some(stats); }
    });
    Ok(output)
}

pub(crate) fn reader<'a>(files: &'a UnifiedFiles, profile: &'a ProfileControl)
    -> impl Fn(&str, &Value, Instant, Arc<AtomicBool>) -> ReadResult + 'a {
    move |name, args, deadline, cancelled| {
        // The active profile is checked for every item, and its read
        // guard remains held only for that item. All four profiles
        // permit these strictly narrower project reads.
        let live = profile.shared();
        let _active = live.try_read().map_err(|_| "READ_BATCH_PROFILE_UNAVAILABLE")?;
        business(files.project_read_item(name, args, deadline, cancelled))
    }
}

/// Each direct call is already charged and audited by the HTTP transport.
/// It still needs the same live grant, cancellation and final disclosure gate.
pub(crate) fn direct(files: &UnifiedFiles, profile: &ProfileControl, name: &str, args: &Value) -> ReadResult {
    let flag = cancellation_flag()?;
    let deadline = Instant::now() + Duration::from_millis(MAX_TIMEOUT_MS);
    authority(false)?;
    if !published(name) || !UnifiedFiles::project_read_allowed(name, args) {
        return Err("PROJECT_READ_DENIED");
    }
    let result = reader(files, profile)(name, args, deadline, flag.clone());
    authority(false)?;
    if let Some(reason) = stop_reason(deadline, &flag) { return Err(reason); }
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
        let deadline = Instant::now() + Duration::from_millis(batch.timeout_ms);
        let response = match checked_batch(batch, cancelled, deadline, reader(&files, &profile)) {
            Ok(response) => response,
            Err(reason) => return Ok(ToolCallResult::tool_error(reason)),
        };
        // A refused/failed-only batch must not establish client activity.
        // Keep the historical ordered text payload, but mark the MCP outcome.
        let mut result = ToolCallResult::text(response.to_string());
        result.is_error = !response["results"].as_array().is_some_and(|rows|
            rows.iter().any(|row| row["status"] == "ok"));
        Ok(result)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn batch_accounts_for_escaped_results_and_prior_denials_at_the_exact_limit() {
        let text = "é\"\\\n".repeat(400);
        let steps = json!([
            {"operation":"read_file","path":"../denied"},
            {"operation":"read_file","path":"a.txt"},
            {"operation":"read_file","path":"b.txt"},
            {"operation":"read_file","path":"c.txt"}
        ]);
        let run = |limit| {
            let batch = parse(json!({"steps":steps,"max_output_bytes":limit}).as_object().unwrap().clone()).unwrap();
            with_observed_authority(Arc::default(), Default::default(), |_| Ok(()), |_| true, ||
                checked_batch(batch, Arc::default(), Instant::now()+Duration::from_secs(5),
                    |_,_,_,_| Ok(json!({"content":text}))))
        };
        let mut expected = run(MAX_OUTPUT).0.unwrap();
        expected["results"][3] = json!({"index":3,"operation":"read_file","status":"skipped",
            "reason":"READ_BATCH_NOT_EXECUTED"});
        let limit = serde_json::to_vec(&ToolCallResult::text(expected.to_string())).unwrap().len() + 2048;
        for (budget, index) in [(limit-1, 2), (limit, 3)] {
            let (response, receipts, _) = run(budget);
            let response = response.unwrap();
            assert_eq!(response["stop_reason"], "READ_BATCH_OUTPUT_LIMIT");
            assert_eq!(response["results"][index]["reason"], "READ_BATCH_OUTPUT_LIMIT");
            assert_eq!(receipts.len(), index + 1);
            assert!(!receipts[0].accepted && !receipts[index].accepted);
            assert!(receipts[1..index].iter().all(|r| r.accepted));
        }
    }

    #[test]
    fn program_measures_content_once_and_skips_incomplete_references() {
        let source = "return 'é';";
        for (count, truncated) in [(0, false), (1, true), (2, false)] {
            let text = json!({"content":"café","truncated":truncated});
            let (result, receipts, stats) = with_observed_authority(Arc::default(), Default::default(),
                |_| Ok(()), |_| true, || program(source, |_,_,_,_| Ok(text.clone()), |_,_,read| {
                    for _ in 0..count {
                        read(json!({"operation":"read_file","path":"report"}))?;
                    }
                    Ok(json!("é"))
                }));
            let output = result.unwrap();
            let stats = stats.unwrap();
            assert_eq!(receipts.len(), count);
            assert_eq!(stats.reads, count as u64);
            assert_eq!(stats.intermediate_bytes, (text.to_string().len() * count) as u64);
            assert_eq!(stats.content_bytes, (r#"{"name":"bridge_execute","arguments":{"code":"return 'é';"}}"#.len()
                + output.len()) as u64);
            let direct = r#"{"name":"desktop_read_file","arguments":{"path":"report","offset":0,"length":128}}"#;
            assert_eq!(stats.reference_bytes, (count > 0 && !truncated)
                .then_some(((direct.len() + text.to_string().len()) * count) as u64));
        }
        for step in [json!({"operation":"list_directory","path":"."}),
            json!({"operation":"read_file","path":"report","projection":["","/content"]})] {
            let (result, _, stats) = with_observed_authority(Arc::default(), Default::default(),
                |_| Ok(()), |_| true, || program(source, |_,_,_,_| Ok(json!({"content":"a","entries":[]})),
                    |_,_,read| read(step)));
            assert!(result.is_ok());
            assert_eq!(stats.unwrap().reference_bytes, None);
        }
    }

    #[test]
    fn program_requires_live_authority_and_withholds_all_data_on_revocation() {
        let dispatch = |_: &str, _: &Value, _, _| Ok(json!({"content":"never export"}));
        assert_eq!(program("", dispatch, |_,_,_| panic!("spawned")), Err("READ_BATCH_AUTHORITY_REQUIRED"));
        let revoked = Rc::new(Cell::new(false));
        let flag = revoked.clone();
        let (result, receipts, stats) = with_observed_authority(Arc::default(), Default::default(),
            move |_| if flag.get() { Err("READ_BATCH_AUTHORITY_CHANGED") } else { Ok(()) },
            |_| true, || program("", dispatch, |_,_,read| {
                let step = json!({"operation":"read_file","path":"docs/report"});
                read(step.clone())?;
                let result = read(step)?;
                revoked.set(true);
                Ok(result)
            }));
        assert_eq!(result, Err("READ_BATCH_AUTHORITY_CHANGED"));
        assert!(stats.is_none());
        assert_eq!(receipts.len(), 2);
        assert!(receipts.iter().all(|r| !r.accepted && r.reason == Some("READ_BATCH_AUTHORITY_CHANGED")));
    }

    #[test]
    fn program_checks_publication_paths_budget_and_quota_before_each_read() {
        for (case, expected, count) in [
            ("unpublished","PROJECT_READ_DENIED",0), ("unsafe","PROJECT_READ_DENIED",0),
            ("quota","READ_BATCH_QUOTA_EXHAUSTED",1), ("steps","CODE_MODE_READ_LIMIT",8),
            ("size","CODE_MODE_READ_LIMIT",5), ("cancel","READ_BATCH_CANCELLED",1),
        ] {
            let charged = Cell::new(0);
            let reads = Cell::new(0);
            let flag = Arc::<AtomicBool>::default();
            let (result, receipts, stats) = with_observed_authority(flag.clone(), Default::default(), move |charge| {
                if charge {
                    if case == "quota" && charged.get() == 1 { return Err("READ_BATCH_QUOTA_EXHAUSTED"); }
                    charged.set(charged.get()+1);
                }
                Ok(())
            }, move |_| case != "unpublished", || program("", |_,_,_,_| {
                reads.set(reads.get()+1);
                if case == "cancel" { flag.store(true, Ordering::Release); }
                Ok(json!({"content":"x".repeat(if case=="size" { 65510 } else { 1 })}))
            }, |_,_,read| {
                for _ in 0..9 {
                    read(json!({"operation":"read_file", "path":if case=="unsafe" { "../secret" } else { "file" }}))?;
                }
                Ok(Value::Null)
            }));
            assert_eq!(result, Err(expected), "{case}");
            assert!(stats.is_none());
            assert_eq!(reads.get(), count, "{case}");
            assert!(receipts.iter().all(|r| !r.accepted));
        }
    }

    #[test]
    fn closing_admission_cancels_computation_even_between_reads() {
        let effects = crate::operation_admission::OperationAdmission::default();
        let (result, _, _) = with_observed_authority(Arc::default(), effects.clone(),
            |_| Ok(()), |_| true, || program("", |_,_,_,_| panic!("read"), |_, cancelled, _| {
                assert!(!cancelled());
                effects.close();
                assert!(cancelled());
                Ok(json!("withheld"))
            }));
        assert_eq!(result, Err("READ_BATCH_CANCELLED"));
    }
}
