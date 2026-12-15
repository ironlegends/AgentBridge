//! MCP 2026-07-28 Tasks. The operation owns the original key. Its execution
//! points to the ordinary mission subtask, which remains the source of progress.
use crate::{store::*, subtask::{read_subtask, CreateSubtaskRequest, MissionSubtask, UpdateSubtaskRequest}};
use agent_bridge_leases::{LeaseCoordinator, ResourceLeaseGrant, UtcTimestamp, MAX_TTL};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::time::Duration;

pub const TOOL: &str = "agent_bridge_mission_subtask_create";
const METHOD: &str = "MCP.Subtask.Create";
const RETENTION: Duration = Duration::from_secs(86400);

pub struct Access<'a> {
    pub subject: &'a str,
    pub tasks: bool,
    pub form: bool,
    pub cancel: bool,
    pub signer: Option<(String, [u8; 32])>,
}

#[derive(Serialize, Deserialize)]
struct Binding {
    id: String,
    actor: String,
    request: CreateSubtaskRequest,
    lease: Option<ResourceLeaseGrant>,
    signer: Option<(String, String)>,
    cancellable: bool,
}

fn refused() -> BridgeError { denied("Unknown, expired or unauthorized continuation.") }
fn form_required() -> BridgeError { BridgeError::new("FORM_REQUIRED", "Form elicitation capability required.") }

fn prompts() -> Value {
    json!({"confirm":{"method":"elicitation/create","params":{"mode":"form",
        "message":"Create the requested mission subtask?",
        "requestedSchema":{"type":"object","properties":{"confirm":{"type":"boolean"}},
            "required":["confirm"]}}}})
}

fn answer(response: &Value) -> Result<bool> {
    match response["action"].as_str() {
        Some("cancel" | "decline") => Ok(false),
        Some("accept") => response["content"]["confirm"].as_bool().ok_or_else(refused),
        _ => Err(invalid("Expected a confirmation response.")),
    }
}

fn issue(tx: &Transaction<'_>, access: &Access<'_>, args: &Value, params: &Map<String, Value>) -> Result<String> {
    crate::tool_contract(TOOL, args)?;
    let mut request: CreateSubtaskRequest = crate::decode(args)?;
    request.validate()?;
    // All fields are scalar. Direct MRTR binds the exact proof already consumed
    // on the first round. A fresh signed task retry binds the same native actor.
    let original = if !access.tasks && access.signer.is_some() {
        params.get("arguments").ok_or_else(refused)?
    } else { args };
    let fields = original.as_object().ok_or_else(refused)?.iter().collect::<std::collections::BTreeMap<_, _>>();
    let digest = digest_json(&(METHOD, access.subject, access.tasks, fields))?;
    if let Some(state) = params.get("requestState") {
        return replay::<Binding>(tx, &request.idempotency_key, &digest)?
            .filter(|b| state == &b.id).map(|b| b.id).ok_or_else(refused);
    }
    let actor = require_context(tx, crate::required(args, "actor_context_handle")?)?;
    membership(tx, &request.mission_id, &actor, true)?;
    if let Some(prior) = replay::<Binding>(tx, &request.idempotency_key, &digest)? { return Ok(prior.id); }
    let id = new_id(if access.tasks { "tsk" } else { "mrtr" });
    let key = std::mem::replace(&mut request.idempotency_key, new_id("mcp"));
    let created = now();
    let (state, lease, subtask) = if access.form {
        if let Some(target) = &request.assignee_context_id { attached_assignee(tx, &request.mission_id, target)?; }
        crate::subtask::open_mission(tx, &request.mission_id)?;
        let grant = LeaseCoordinator::new().acquire_in_transaction(tx,
            &[format!("service:mcp-input:{}", sha256_hex(&key))], &id, MAX_TTL).map_err(|_| refused())?;
        ("input_required", Some(grant), None)
    } else {
        ("working", None, Some(request.create_in(tx, &actor)?.subtask.subtask_id))
    };
    // A signature over creation cannot authorize a different signed mutation.
    let signer = access.signer.as_ref().map(|(id, key)| (id.clone(), sha256_hex(key)));
    let binding = Binding { id: id.clone(), actor, request, lease, cancellable: access.cancel && signer.is_none(), signer };
    insert_operation(tx, &id, &binding.request.mission_id, &key, &digest, &binding, METHOD)?;
    tx.execute("INSERT INTO executions(execution_id,attempt,operation_id,owner_instance,state,created_utc,
                updated_utc,checkpoint_ref) VALUES(?1,1,?1,?2,?3,?4,?4,?5)",
        params![id, access.subject, state, created, subtask])?;
    Ok(id)
}

fn result(subtask: MissionSubtask, replayed: bool) -> Value {
    let data = json!({"subtask":subtask,"replayed":replayed});
    json!({"resultType":"complete","content":[{"type":"text","text":data.to_string()}],
        "structuredContent":data,"isError":false})
}

struct Execution {
    binding: Binding,
    state: String,
    created: UtcTimestamp,
    updated: String,
    subtask: Option<String>,
}

impl Execution {
    fn load(tx: &Connection, subject: &str, id: &str) -> Result<Self> {
        let (raw, state, created, updated, subtask): (String, String, String, String, Option<String>) =
            tx.query_row("SELECT o.result_json,e.state,e.created_utc,e.updated_utc,e.checkpoint_ref
                FROM executions e JOIN operations o ON e.operation_id=o.operation_id
                WHERE e.execution_id=?1 AND e.owner_instance=?2 AND o.tool_name=?3",
                params![id, subject, METHOD], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .optional()?.ok_or_else(refused)?;
        let binding: Binding = serde_json::from_str(&raw)?;
        let created = UtcTimestamp::parse(&created).map_err(|_| refused())?;
        let now = UtcTimestamp::now();
        let ttl = if state == "input_required" { MAX_TTL } else { RETENTION };
        if binding.id != id || created > now || created.checked_add(ttl).map_err(|_| refused())? <= now {
            return Err(refused());
        }
        membership(tx, &binding.request.mission_id, &binding.actor, true)?;
        if let Some((context, digest)) = &binding.signer {
            let current = crate::signed_actors::credential(tx, context, subject)?;
            if sha256_hex(current.verification_key) != *digest { return Err(refused()); }
        }
        if state == "input_required" {
            let grant = binding.lease.as_ref().ok_or_else(refused)?;
            if !LeaseCoordinator::new().is_current(tx, grant).map_err(|_| refused())? { return Err(refused()); }
        }
        Ok(Self { binding, state, created, updated, subtask })
    }

    fn step(&self, tx: &Connection) -> Result<MissionSubtask> {
        read_subtask(tx, &self.binding.request.mission_id, self.subtask.as_deref().ok_or_else(refused)?)?
            .ok_or_else(refused)
    }

    fn consume(&mut self, tx: &Transaction<'_>, accept: bool) -> Result<()> {
        let b = &self.binding;
        if self.state != "input_required" { return Err(refused()); }
        let next = if !accept { "cancelled" } else {
            match b.request.create_in(tx, &b.actor) {
                Ok(started) => {
                    self.subtask = Some(started.subtask.subtask_id);
                    "working"
                }
                Err(e) if e.code == "INVALID_TRANSITION" => "failed",
                Err(e) => return Err(e),
            }
        };
        LeaseCoordinator::new().release_in_transaction(tx, b.lease.as_ref().ok_or_else(refused)?)
            .map_err(|_| refused())?;
        self.updated = now();
        if tx.execute("UPDATE executions SET state=?2,updated_utc=?3,checkpoint_ref=?4,revision=revision+1
            WHERE execution_id=?1 AND state='input_required'", params![b.id, next, self.updated, self.subtask])? != 1 {
            return Err(refused());
        }
        self.state = next.into();
        Ok(())
    }

    fn view(&self, tx: &Connection, detail: bool, form: bool) -> Result<Value> {
        let mut task = json!({"taskId":self.binding.id, "status":self.state, "createdAt":self.created,
            "lastUpdatedAt":self.updated, "ttlMs":RETENTION.as_millis(), "pollIntervalMs":1000});
        if !detail { task["resultType"] = json!("task"); }
        match self.state.as_str() {
            "input_required" => {
                if !form { return Err(form_required()); }
                task["ttlMs"] = json!(MAX_TTL.as_millis());
                if detail { task["inputRequests"] = prompts(); }
            }
            "working" => {
                let step = self.step(tx)?;
                task["lastUpdatedAt"] = json!(step.updated_at);
                task["statusMessage"] = json!(step.subtask_id);
                if matches!(step.status.as_str(), "completed" | "cancelled") {
                    task["status"] = json!(step.status);
                    if detail && step.status == "completed" { task["result"] = result(step, false); }
                }
            }
            "failed" if detail => task["error"] = json!({"code":-32603,"message":"Mission closed before confirmation."}),
            "cancelled" | "failed" => {}
            _ => return Err(refused()),
        }
        Ok(task)
    }

    fn cancel(&mut self, tx: &Transaction<'_>, allowed: bool) -> Result<()> {
        if self.state == "input_required" { return self.consume(tx, false); }
        if self.state == "working" && self.binding.cancellable && allowed {
            let step = self.step(tx)?;
            if !matches!(step.status.as_str(), "cancelled" | "completed") {
                let cancel = UpdateSubtaskRequest { mission_id: step.mission_id, subtask_id: step.subtask_id,
                    if_revision: step.revision, status:"cancelled".into(), idempotency_key:new_id("cancel"),
                    summary:Some("Cancelled by the task owner.".into()) };
                if let Err(err) = cancel.update_in(tx, &self.binding.actor) {
                    if err.code != "ATTEMPT_RECONCILIATION_REQUIRED" { return Err(err); }
                }
            }
        }
        Ok(())
    }
}

/// Arguments are the original tool arguments after transport actor verification.
/// The request never supplies a task owner, lease, or replacement arguments.
pub fn dispatch(conn: &mut Connection, access: Access<'_>, method: &str, params: &Map<String, Value>,
    args: &Value, observe: impl FnOnce(crate::ActivityAttribution)) -> Result<Value> {
    if access.subject.is_empty() || (!access.tasks && method != "tools/call") { return Err(refused()); }
    let task_id = || params.get("taskId").and_then(Value::as_str)
        .filter(|id| valid_id("tsk", id)).ok_or_else(refused);
    if method == "tasks/get" {
        verify_schema(conn)?;
        let tx = conn.transaction()?;
        return Execution::load(&tx, access.subject, task_id()?)?.view(&tx, true, access.form);
    }
    let (reply, binding) = write(conn, |tx| {
        let state = params.get("requestState");
        let inputs = params.get("inputResponses");
        let id = if method == "tools/call" {
            if state.is_some() != inputs.is_some() || (state.is_some() && access.tasks) { return Err(refused()); }
            issue(tx, &access, args, params)?
        } else { task_id()?.to_owned() };
        let mut execution = Execution::load(tx, access.subject, &id)?;
        let reply = match method {
            "tools/call" if access.tasks => execution.view(tx, false, access.form)?,
            "tools/call" if access.form => {
                if let Some(inputs) = inputs {
                    if inputs.as_object().is_none_or(|o| o.len() != 1) { return Err(refused()); }
                    execution.consume(tx, answer(&inputs["confirm"])?)?;
                }
                match execution.state.as_str() {
                    "input_required" => json!({"resultType":"input_required","requestState":id,"inputRequests":prompts()}),
                    "working" => {
                        let b = &execution.binding;
                        result(b.request.receipt(tx, &b.actor)?.1.ok_or_else(refused)?, inputs.is_none())
                    }
                    _ => json!({"isError":true,"content":[{"type":"text","text":"Subtask creation not completed."}]}),
                }
            }
            "tasks/update" => {
                let map = inputs.and_then(Value::as_object).ok_or_else(|| invalid("Expected inputResponses."))?;
                if let Some(value) = map.get("confirm").filter(|_| execution.state == "input_required") {
                    if !access.form { return Err(form_required()); }
                    execution.consume(tx, answer(value)?)?;
                }
                json!({})
            }
            "tasks/cancel" => {
                execution.cancel(tx, access.cancel)?;
                json!({})
            }
            _ => return Err(refused()),
        };
        Ok((reply, execution.binding))
    })?;
    crate::AuthenticatedContext(binding.actor)
        .observe_attached_mission_success(conn, &binding.request.mission_id, observe);
    Ok(reply)
}
