//! #56-C: closed opt-in remote attempt mandate ("worker_conversation_v1") on the
//! existing schema-v7 ledger (`operations`, `executions`, `events`, `resource_leases`).
//! Pure database logic: no OS guard, no network call, no new table or migration.
use super::{
    conflict, corrupt, lease_error, public_actor, require_active, transition, uncertain, BlockReason, Coordinator,
    Review, ReviewDecision, CLAIM_MAX, EVENT, HEARTBEAT_MIN, LEASE_TTL,
};
use crate::{store::*, subtask::read_subtask};
use agent_bridge_leases::{bind_operation_id, Clock, ResourceLeaseGrant, UtcTimestamp};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

pub const MAX_REMOTE_BINDINGS: usize = 8;
const REMOTE_PREPARE: &str = "Mission.RemoteAttempt.Prepare";
const HANDOFF_EVENT: &str = "mission.attempt.handoff";
const EMERGENCY_STOP_CODE: &str = "EMERGENCY_STOP_ACTIVE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMandateKind { WorkerConversationV1 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteProvider { Chatgpt, Gemini, Mcp }

impl RemoteProvider {
    pub fn as_str(self) -> &'static str {
        match self { Self::Chatgpt => "chatgpt", Self::Gemini => "gemini", Self::Mcp => "mcp" }
    }
}

fn valid_binding_id(v: &str) -> bool {
    (1..=64).contains(&v.len()) && v.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}
fn valid_printable_ascii(v: &str, max: usize, allow_at: bool) -> bool {
    !v.trim().is_empty() && (1..=max).contains(&v.len()) && v.bytes().all(|b| (0x20..=0x7e).contains(&b) && (allow_at || b != b'@'))
}
fn valid_safe_ref(v: &str) -> bool {
    !v.trim().is_empty() && v.chars().count() <= 256 && !v.chars().any(char::is_control)
}
fn err_stop() -> BridgeError { BridgeError::new(EMERGENCY_STOP_CODE, "Emergency stop is active.") }
fn subtask_missing() -> BridgeError { denied("Approved subtask is missing.") }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteBinding {
    pub binding_id: String,
    pub provider: RemoteProvider,
    pub account_ref: String,
    pub conversation_id: String,
}

impl RemoteBinding {
    pub fn validate(&self) -> Result<()> {
        if !valid_binding_id(&self.binding_id) { return Err(invalid("Invalid remote binding_id.")); }
        if !valid_printable_ascii(&self.account_ref, 64, false) { return Err(invalid("Invalid remote account_ref.")); }
        if !valid_printable_ascii(&self.conversation_id, 256, true) { return Err(invalid("Invalid remote conversation_id.")); }
        Ok(())
    }

    /// SHA-256 hex computed before `normalize_resource_key` lowercasing.
    pub fn resource_sha256(&self) -> String {
        let payload = format!("worker-conversation-v1\0{}\0{}\0{}", self.provider.as_str(), self.account_ref, self.conversation_id);
        sha256_hex(payload.as_bytes())
    }
    pub fn resource_key(&self) -> String { format!("service:worker-conversation-v1:{}", self.resource_sha256()) }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteScope { pub mission_id: String, pub bindings: Vec<RemoteBinding> }

impl RemoteScope {
    pub fn validate(&self) -> Result<()> {
        require_id("mis", &self.mission_id)?;
        if self.bindings.is_empty() || self.bindings.len() > MAX_REMOTE_BINDINGS {
            return Err(invalid("Remote attempts require 1-8 bindings."));
        }
        let mut ids = BTreeSet::new();
        for b in &self.bindings {
            b.validate()?;
            if !ids.insert(b.binding_id.as_str()) { return Err(invalid("Duplicate remote binding_id.")); }
        }
        Ok(())
    }
    pub fn resolve_binding(&self, binding_id: &str) -> Result<&RemoteBinding> {
        self.bindings.iter().find(|b| b.binding_id == binding_id).ok_or_else(|| denied("Unknown remote binding_id."))
    }
    pub fn plan_for(&self, subtask_id: &str, binding_id: &str) -> Result<RemoteMandate> {
        self.validate()?;
        require_id("sub", subtask_id)?;
        let binding = self.resolve_binding(binding_id)?;
        let plan = RemoteMandate {
            mandate: RemoteMandateKind::WorkerConversationV1,
            mission_id: self.mission_id.clone(),
            subtask_id: subtask_id.to_owned(),
            binding_id: binding.binding_id.clone(),
            provider: binding.provider,
            resource_sha256: binding.resource_sha256(),
        };
        plan.validate()?;
        Ok(plan)
    }
    pub fn verify_plan(&self, plan: &RemoteMandate) -> Result<()> {
        self.validate()?;
        plan.validate()?;
        if plan.mission_id != self.mission_id { return Err(denied("Remote attempt differs from approved mission scope.")); }
        let binding = self.resolve_binding(&plan.binding_id)?;
        if binding.provider != plan.provider || binding.resource_sha256() != plan.resource_sha256 {
            return Err(denied("Remote attempt differs from approved binding."));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteMandate {
    pub mandate: RemoteMandateKind,
    pub mission_id: String,
    pub subtask_id: String,
    pub binding_id: String,
    pub provider: RemoteProvider,
    pub resource_sha256: String,
}

impl RemoteMandate {
    pub fn validate(&self) -> Result<()> {
        require_id("mis", &self.mission_id)?;
        require_id("sub", &self.subtask_id)?;
        if !valid_binding_id(&self.binding_id) || !super::hex(&self.resource_sha256, 64) {
            return Err(invalid("Invalid remote attempt mandate."));
        }
        Ok(())
    }
    pub fn resource(&self) -> String { format!("service:worker-conversation-v1:{}", self.resource_sha256) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitStage { Single }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileDecision { EffectConfirmed, NoEffectConfirmed }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteState {
    Prepared, Claimed, BlockedQuota, BlockedApproval, Running,
    Unknown, AwaitingReview, ReviewedPass, ReviewedFailed, ReconciledNoEffect,
}

impl RemoteState {
    fn db(self) -> &'static str {
        match self {
            Self::Prepared => "ab_attempt_prepared",
            Self::Claimed => "ab_attempt_claimed",
            Self::BlockedQuota => "ab_attempt_blocked_quota",
            Self::BlockedApproval => "ab_attempt_blocked_approval",
            Self::Running => "ab_attempt_running",
            Self::Unknown => "ab_attempt_unknown",
            Self::AwaitingReview => "ab_attempt_awaiting_review",
            Self::ReviewedPass => "ab_attempt_reviewed_pass",
            Self::ReviewedFailed => "ab_attempt_reviewed_failed",
            Self::ReconciledNoEffect => "ab_attempt_reconciled_no_effect",
        }
    }
    pub fn is_terminal(self) -> bool { matches!(self, Self::ReviewedPass | Self::ReviewedFailed | Self::ReconciledNoEffect) }
    pub fn is_unresolved_hold(self) -> bool { matches!(self, Self::Running | Self::Unknown | Self::AwaitingReview) }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDeposit {
    pub receipt_id: String, pub depositor_context_id: String, pub result_ref: String,
    pub result_sha256: String, pub deposited_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteReconciliation {
    pub reconciler_context_id: String, pub decision: ReconcileDecision,
    pub evidence_ref: String, pub reconciled_at: UtcTimestamp,
}

/// Operator approval and live observations stay in the embedding host.
#[derive(Clone, PartialEq, Eq)]
pub struct HostSession {
    pub binding: RemoteBinding, pub workspace_ref: String, pub model: String,
    pub session_ref: String, pub worker_context_id: String,
}

pub struct HostReceipt { pub send_id: String, pub provider_message_id: String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDelivery {
    pub send_id: String, pub session_sha256: String, pub checkpoint_id: String,
    pub receipt_sha256: Option<String>,
}

fn latest_checkpoint(conn: &Connection, mission: &str) -> Result<String> {
    conn.query_row("SELECT checkpoint_id FROM mission_checkpoints WHERE mission_id=?1 ORDER BY revision DESC LIMIT 1",
        [mission], |row| row.get(0)).optional()?.ok_or_else(|| denied("Supervised delivery requires a mission checkpoint."))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteAttempt {
    pub attempt_id: String, pub plan: RemoteMandate, pub revision: i64, pub state: RemoteState,
    pub claimant_context_id: Option<String>, pub claim_instance_id: Option<String>,
    pub worker_context_id: Option<String>, pub subtask_revision: Option<i64>,
    pub heartbeat_at: Option<UtcTimestamp>, pub committed_stage: Option<CommitStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<RemoteDelivery>,
    pub candidate_deposit: Option<RemoteDeposit>, pub deposit: Option<RemoteDeposit>,
    pub reconciliation: Option<RemoteReconciliation>, pub review: Option<Review>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffParty { pub context_id: Option<String>, pub claim_instance_id: Option<String> }

impl HandoffParty {
    fn actor(id: &str) -> Self { Self { context_id: Some(id.to_owned()), claim_instance_id: None } }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffRevisions { pub mission: i64, pub subtask: i64, pub attempt: i64 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectState { NotCommitted, Unknown, Known }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffDecision { ObserveOnly, ContinueUncommitted, Close }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffReceipt {
    pub version: u32, pub receipt_id: String, pub mission_id: String, pub subtask_id: String,
    pub attempt_id: String, pub binding_id: String, pub from: HandoffParty, pub to: HandoffParty,
    pub worker_context_id: Option<String>, pub revisions: HandoffRevisions, pub stage: Option<CommitStage>,
    pub effect_state: EffectState, pub evidence_refs: Vec<String>, pub decision: HandoffDecision,
    pub accepted_by: String, pub accepted_at: UtcTimestamp,
}

// Grant and bound operation identity remain in the ledger, never an MCP
// reply, checkpoint, or handoff receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRemote {
    attempt: RemoteAttempt,
    root_operation_id: String,
    grant: Option<ResourceLeaseGrant>,
    claim_count: i64,
    claimed_at: Option<UtcTimestamp>,
    record_id: String,
    responsible_context_id: Option<String>,
    responsible_claim_instance_id: Option<String>,
    #[serde(default)]
    handoff_receipt: Option<HandoffReceipt>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteObservation {
    pub attempt: RemoteAttempt, pub lease_current: bool, pub hold_active: bool,
    pub reconciliation_required: bool, pub handoff_receipts: Vec<HandoffReceipt>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteMutation {
    pub attempt: RemoteAttempt,
    pub replayed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_authorized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_receipt: Option<HandoffReceipt>,
}

struct HandoffSpec {
    from: HandoffParty, to: HandoffParty, subtask_revision: i64, stage: Option<CommitStage>,
    effect_state: EffectState, evidence_refs: Vec<String>, decision: HandoffDecision, accepted_by: String,
}

struct RemoteTx { hash: String, actor: String, stored: StoredRemote, now: Option<UtcTimestamp> }

fn replayed_mutation(prior: StoredRemote, send_authorized: Option<bool>, keep_handoff: bool) -> RemoteMutation {
    RemoteMutation {
        attempt: prior.attempt,
        replayed: true,
        send_authorized,
        handoff_receipt: if keep_handoff { prior.handoff_receipt } else { None },
    }
}

fn remote_request_key(key: &str) -> Result<String> {
    require_key(key)?;
    Ok(format!("remote-attempt-request-v1:{}", sha256_hex(key.as_bytes())))
}

fn remote_request_digest(
    action: &str, hash: &str, plan: &RemoteMandate, id: Option<&str>, revision: i64, extra: serde_json::Value,
) -> Result<String> {
    if !(1..=9_007_199_254_740_991).contains(&revision) { return Err(invalid("Observed revision required.")); }
    digest_json(&json!({"version": 1, "action": action, "actor": hash, "plan": plan, "attempt_id": id, "if_revision": revision, "extra": extra}))
}

fn is_owner(tx: &Connection, mission: &str, actor_hash: &str) -> Result<bool> {
    let role: Option<(String, String)> = tx
        .query_row("SELECT role, state FROM mission_memberships WHERE mission_id=?1 AND context_hash=?2", params![mission, actor_hash], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(matches!(role, Some((ref r, ref s)) if s == "attached" && r == "owner"))
}

fn require_not_emergency_stopped(tx: &Connection) -> Result<()> {
    let stopped = crate::automation::read_emergency_stop(tx)
        .map_err(|_| BridgeError::new("INTERNAL_ERROR", "Emergency stop state unavailable."))?;
    if stopped { return Err(err_stop()); }
    Ok(())
}

fn require_mission_non_terminal(tx: &Connection, mission_id: &str) -> Result<()> {
    let mission = fetch_mission(tx, mission_id)?;
    if matches!(mission.status.as_str(), "completed" | "cancelled") { return Err(transition()); }
    Ok(())
}

pub(super) fn find_remote_attempt(conn: &Connection, mission: &str, subtask: &str) -> Result<Option<String>> {
    let mut stmt = conn.prepare(
        "SELECT e.execution_id FROM executions e JOIN operations o ON o.operation_id=e.operation_id \
         WHERE o.mission_id=?1 AND o.tool_name=?2 AND json_extract(o.result_json,'$.attempt.plan.subtask_id')=?3 LIMIT 2",
    )?;
    let mut rows = stmt.query(params![mission, REMOTE_PREPARE, subtask])?;
    let id = rows.next()?.map(|r| r.get(0)).transpose()?;
    if rows.next()?.is_some() { return Err(corrupt()); }
    Ok(id)
}

fn load_remote(conn: &Connection, mission: &str, id: &str) -> Result<StoredRemote> {
    require_id("mis", mission)?;
    require_id("att", id)?;
    let row: Option<(String, String, i64, String, String, String, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT root.result_json, current.result_json, e.revision, e.state, e.operation_id, \
                    e.checkpoint_ref, e.command_digest, e.owner_instance \
             FROM executions e JOIN operations root ON root.operation_id=e.operation_id \
             JOIN operations current ON current.operation_id=e.checkpoint_ref AND current.mission_id=root.mission_id \
             WHERE e.execution_id=?1 AND root.mission_id=?2 AND root.tool_name=?3",
            params![id, mission, REMOTE_PREPARE],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        )
        .optional()?;
    let (root, current, revision, state, operation, record, digest, owner) =
        row.ok_or_else(|| BridgeError::new("NOT_FOUND", "Attempt not found."))?;
    let initial: StoredRemote = serde_json::from_str(&root).map_err(|_| corrupt())?;
    let current: StoredRemote = serde_json::from_str(&current).map_err(|_| corrupt())?;
    let a = &current.attempt;
    a.plan.validate()?;
    if a.plan.mission_id != mission || a.attempt_id != id || a.revision != revision || a.state.db() != state
        || current.root_operation_id != operation || current.record_id != record
        || initial.attempt.plan != a.plan || initial.attempt.attempt_id != a.attempt_id || initial.root_operation_id != operation
        || digest.as_deref() != Some(digest_json(&a.plan)?.as_str()) || owner != a.claimant_context_id
    {
        return Err(corrupt());
    }
    if let Some(cli) = &a.claim_instance_id { require_id("cli", cli).map_err(|_| corrupt())?; }
    if let Some(grant) = &current.grant {
        let bound = bind_operation_id(mission, &operation).map_err(lease_error)?;
        if grant.operation_id != bound || grant.keys != [a.plan.resource()] || grant.fences.len() != 1 || grant.fences.values().any(|f| *f <= 0) {
            return Err(corrupt());
        }
    }
    if matches!(a.state, RemoteState::Claimed | RemoteState::Running) != current.grant.is_some() { return Err(corrupt()); }
    Ok(current)
}

fn has_other_unresolved_hold(conn: &Connection, exclude_attempt_id: &str, resource_sha256: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM executions e JOIN operations o ON o.operation_id=e.operation_id \
         WHERE o.tool_name=?1 AND e.execution_id<>?2 \
           AND json_extract(o.result_json,'$.attempt.plan.resource_sha256')=?3 \
           AND e.state IN ('ab_attempt_running','ab_attempt_unknown','ab_attempt_awaiting_review'))",
        params![REMOTE_PREPARE, exclude_attempt_id, resource_sha256], |r| r.get(0),
    )?)
}

fn recent_handoff_receipts(conn: &Connection, mission: &str, attempt_id: &str) -> Result<Vec<HandoffReceipt>> {
    let mut stmt = conn.prepare(
        "SELECT payload_redacted FROM events WHERE mission_id=?1 AND event_type=?2 AND json_extract(payload_redacted,'$.attempt_id')=?3 ORDER BY event_seq DESC LIMIT 5",
    )?;
    let mut rows = stmt.query(params![mission, HANDOFF_EVENT, attempt_id])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let raw: String = row.get(0)?;
        out.push(serde_json::from_str(&raw).map_err(|_| corrupt())?);
    }
    out.reverse();
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn record_remote(
    tx: &Transaction<'_>, stored: &mut StoredRemote, key: &str, digest: &str, method: &str, now: UtcTimestamp,
    bump_mission: bool, send_authorized: Option<bool>, handoff: Option<HandoffSpec>,
) -> Result<RemoteMutation> {
    let before = stored.attempt.revision;
    stored.attempt.revision = before.checked_add(1).ok_or_else(conflict)?;
    stored.record_id = new_id("op");
    let mission_revision = if bump_mission {
        let mission = fetch_mission(tx, &stored.attempt.plan.mission_id)?;
        touch(tx, &mission, mission.revision)?.revision
    } else {
        fetch_mission(tx, &stored.attempt.plan.mission_id)?.revision
    };
    let receipt = handoff.map(|spec| HandoffReceipt {
        version: 1, receipt_id: new_id("rcpt"),
        mission_id: stored.attempt.plan.mission_id.clone(), subtask_id: stored.attempt.plan.subtask_id.clone(),
        attempt_id: stored.attempt.attempt_id.clone(), binding_id: stored.attempt.plan.binding_id.clone(),
        from: spec.from, to: spec.to, worker_context_id: stored.attempt.worker_context_id.clone(),
        revisions: HandoffRevisions { mission: mission_revision, subtask: spec.subtask_revision, attempt: stored.attempt.revision },
        stage: spec.stage, effect_state: spec.effect_state, evidence_refs: spec.evidence_refs,
        decision: spec.decision, accepted_by: spec.accepted_by, accepted_at: now,
    });
    stored.handoff_receipt = receipt.clone();
    let a = &stored.attempt;
    insert_operation(tx, &stored.record_id, &a.plan.mission_id, key, digest, stored, method)?;
    let heartbeat = a.heartbeat_at.map(|v| v.to_iso8601_o());
    let updated = tx.execute(
        "UPDATE executions SET state=?1,revision=?2,owner_instance=?3,heartbeat_utc=?4,updated_utc=?5,checkpoint_ref=?6 \
         WHERE execution_id=?7 AND operation_id=?8 AND revision=?9",
        params![a.state.db(), a.revision, a.claimant_context_id, heartbeat, now.to_iso8601_o(), stored.record_id, a.attempt_id, stored.root_operation_id, before],
    )?;
    if updated != 1 { return Err(conflict()); }
    append_event(tx, &a.plan.mission_id, Some(&stored.record_id), EVENT, &json!({"attempt_id": a.attempt_id, "state": a.state}).to_string())?;
    if let Some(ref receipt) = receipt {
        let encoded = serde_json::to_string(receipt)
            .map_err(|_| BridgeError::new("INTERNAL_ERROR", "Handoff receipt encoding failed."))?;
        append_event(tx, &a.plan.mission_id, Some(&stored.record_id), HANDOFF_EVENT, &encoded)?;
    }
    Ok(RemoteMutation { attempt: a.clone(), replayed: false, send_authorized, handoff_receipt: receipt })
}

fn check_remote_plan(stored: &StoredRemote, plan: &RemoteMandate) -> Result<()> {
    if &stored.attempt.plan != plan { return Err(denied("Remote attempt differs from approved mandate.")); }
    Ok(())
}

fn replay_remote_ack(tx: &Transaction<'_>, key: &str, digest: &str, scope: &RemoteScope, id: Option<&str>) -> Result<Option<StoredRemote>> {
    let prior: Option<StoredRemote> = replay(tx, key, digest)?;
    if let Some(prior) = prior {
        scope.verify_plan(&prior.attempt.plan)?;
        if id.is_some_and(|expected| expected != prior.attempt.attempt_id) { return Err(corrupt()); }
        return Ok(Some(prior));
    }
    Ok(None)
}

impl<C: Clock + Clone> Coordinator<C> {
    fn current_remote(&self, conn: &Connection, stored: &StoredRemote) -> Result<bool> {
        let Some(grant) = &stored.grant else { return Ok(false); };
        let now = self.clock.utc_now();
        let (claimed, heartbeat) = (stored.claimed_at.ok_or_else(corrupt)?, stored.attempt.heartbeat_at.ok_or_else(corrupt)?);
        if now < heartbeat || heartbeat < claimed || now >= claimed.checked_add(CLAIM_MAX).map_err(lease_error)? { return Ok(false); }
        self.leases().is_current(conn, grant).map_err(lease_error)
    }

    fn release_remote(&self, tx: &Transaction<'_>, stored: &mut StoredRemote) -> Result<()> {
        if let Some(grant) = stored.grant.take() {
            self.leases().release_in_transaction(tx, &grant).map_err(lease_error)?;
        }
        stored.attempt.heartbeat_at = None;
        stored.claimed_at = None;
        Ok(())
    }

    fn require_remote_claimant(&self, tx: &Transaction<'_>, stored: &StoredRemote, actor: &str) -> Result<()> {
        if stored.attempt.claimant_context_id.as_deref() != Some(actor) {
            return Err(denied("Only the current claimed context can act."));
        }
        require_active(tx, &stored.attempt.plan.mission_id)?;
        let task = read_subtask(tx, &stored.attempt.plan.mission_id, &stored.attempt.plan.subtask_id)?.ok_or_else(subtask_missing)?;
        if !matches!(task.status.as_str(), "pending" | "in_progress")
            || task.assignee_context_id != stored.attempt.worker_context_id
            || Some(task.revision) != stored.attempt.subtask_revision
        {
            return Err(BridgeError::new("ASSIGNMENT_CHANGED", "Observe and reconcile the subtask revision."));
        }
        let worker = task.assignee_context_id.as_deref().ok_or_else(|| denied("Remote worker is no longer assigned."))?;
        attached_assignee(tx, &stored.attempt.plan.mission_id, worker)?;
        if !self.current_remote(tx, stored)? { return Err(BridgeError::new("STALE_FENCE", "Attempt lease is not current.")); }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn run_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
        method: &str, extra: serde_json::Value, owner_only: bool, stop: Option<&dyn Fn() -> bool>,
        on_replay: impl FnOnce(&Transaction<'_>, &StoredRemote, StoredRemote) -> Result<RemoteMutation>,
        apply: impl FnOnce(&Transaction<'_>, &mut RemoteTx) -> Result<(bool, Option<bool>, Option<HandoffSpec>)>,
    ) -> Result<RemoteMutation> {
        scope.validate()?;
        let key = remote_request_key(key)?;
        require_id("att", id)?;
        write(conn, |tx| {
            if let Some(stop_requested) = stop {
                require_not_emergency_stopped(tx)?;
                if stop_requested() { return Err(err_stop()); }
            }
            let hash = require_context(tx, handle)?;
            membership(tx, &scope.mission_id, &hash, owner_only)?;
            let actor = public_actor(tx, &hash)?;
            let stored = load_remote(tx, &scope.mission_id, id)?;
            scope.verify_plan(&stored.attempt.plan)?;
            let digest = remote_request_digest(method, &hash, &stored.attempt.plan, Some(id), revision, extra)?;
            if let Some(prior) = replay_remote_ack(tx, &key, &digest, scope, Some(id))? {
                return on_replay(tx, &stored, prior);
            }
            let mut ctx = RemoteTx { hash, actor, stored, now: None };
            let (bump_mission, send_authorized, handoff) = apply(tx, &mut ctx)?;
            let now = ctx.now.unwrap_or_else(|| self.clock.utc_now());
            record_remote(tx, &mut ctx.stored, &key, &digest, method, now, bump_mission, send_authorized, handoff)
        })
    }

    /// Owner prepares one immutable remote attempt bound to an approved binding.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, subtask_id: &str, binding_id: &str,
        if_mission_revision: i64, key: &str,
    ) -> Result<RemoteMutation> {
        let plan = scope.plan_for(subtask_id, binding_id)?;
        let key = remote_request_key(key)?;
        write(conn, |tx| {
            let hash = require_context(tx, handle)?;
            membership(tx, &plan.mission_id, &hash, true)?;
            let digest = remote_request_digest(REMOTE_PREPARE, &hash, &plan, None, if_mission_revision, json!(null))?;
            if let Some(prior) = replay_remote_ack(tx, &key, &digest, scope, None)? {
                check_remote_plan(&prior, &plan)?;
                return Ok(replayed_mutation(prior, None, false));
            }
            let mission = require_active(tx, &plan.mission_id)?;
            if mission.revision != if_mission_revision { return Err(conflict()); }
            let task = read_subtask(tx, &plan.mission_id, &plan.subtask_id)?.ok_or_else(subtask_missing)?;
            if matches!(task.status.as_str(), "completed" | "cancelled") { return Err(transition()); }
            if super::find_attempt(tx, &plan.mission_id, &plan.subtask_id)?.is_some()
                || find_remote_attempt(tx, &plan.mission_id, &plan.subtask_id)?.is_some()
            {
                return Err(BridgeError::new("ATTEMPT_EXISTS", "Observe the existing attempt."));
            }
            let (id, op) = (new_id("att"), new_id("op"));
            let a = RemoteAttempt {
                attempt_id: id, plan: plan.clone(), revision: 1, state: RemoteState::Prepared,
                claimant_context_id: None, claim_instance_id: None, worker_context_id: task.assignee_context_id.clone(),
                subtask_revision: None, heartbeat_at: None, committed_stage: None,
                delivery: None, candidate_deposit: None, deposit: None, reconciliation: None, review: None,
            };
            let stored = StoredRemote {
                attempt: a.clone(), root_operation_id: op.clone(), grant: None, claim_count: 0, claimed_at: None,
                record_id: op.clone(), responsible_context_id: None, responsible_claim_instance_id: None, handoff_receipt: None,
            };
            let now = self.clock.utc_now().to_iso8601_o();
            touch(tx, &mission, if_mission_revision)?;
            insert_operation(tx, &op, &plan.mission_id, &key, &digest, &stored, REMOTE_PREPARE)?;
            tx.execute(
                "INSERT INTO executions(execution_id,attempt,operation_id,state,created_utc,updated_utc,revision,checkpoint_ref,command_digest) \
                 VALUES(?1,1,?2,?3,?4,?4,1,?2,?5)",
                params![a.attempt_id, op, a.state.db(), now, digest_json(&plan)?],
            )?;
            append_event(tx, &plan.mission_id, Some(&op), EVENT, &json!({"attempt_id": a.attempt_id, "state": a.state}).to_string())?;
            Ok(RemoteMutation { attempt: a, replayed: false, send_authorized: None, handoff_receipt: None })
        })
    }

    /// Owner or current subtask assignee claims before commit.
    pub fn claim_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
    ) -> Result<RemoteMutation> {
        self.claim_remote_guarded(conn, handle, scope, id, revision, key, || false)
    }

    pub fn claim_remote_guarded(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
        stop_requested: impl Fn() -> bool,
    ) -> Result<RemoteMutation> {
        self.run_remote(
            conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Claim", json!(null), false, Some(&stop_requested),
            |tx, stored, prior| {
                if stored.attempt.state.is_unresolved_hold() { return Err(uncertain()); }
                if stored.attempt.state.is_terminal() { return Err(transition()); }
                if stored.attempt.revision == prior.attempt.revision && !self.current_remote(tx, stored)? {
                    return Err(BridgeError::new("STALE_FENCE", "Claimed attempt lease has expired."));
                }
                Ok(replayed_mutation(prior, None, true))
            },
            |tx, ctx| {
                let s = &mut ctx.stored;
                if s.attempt.revision != revision { return Err(conflict()); }
                let state = s.attempt.state;
                if !matches!(state, RemoteState::Prepared | RemoteState::BlockedQuota | RemoteState::BlockedApproval | RemoteState::Claimed)
                    || s.attempt.committed_stage.is_some()
                {
                    return Err(if state.is_unresolved_hold() { uncertain() } else { transition() });
                }
                if state == RemoteState::Claimed && self.current_remote(tx, s)? {
                    return Err(BridgeError::new("RESOURCE_BUSY", "Attempt is already claimed."));
                }
                let plan = s.attempt.plan.clone();
                require_active(tx, &plan.mission_id)?;
                let task = read_subtask(tx, &plan.mission_id, &plan.subtask_id)?.ok_or_else(subtask_missing)?;
                let Some(assignee) = task.assignee_context_id.as_deref() else { return Err(denied("Assigned subtask is required.")); };
                if !matches!(task.status.as_str(), "pending" | "in_progress") {
                    return Err(denied("Subtask must be pending or in_progress to claim."));
                }
                attached_assignee(tx, &plan.mission_id, assignee)?;
                if ctx.actor != assignee && !is_owner(tx, &plan.mission_id, &ctx.hash)? {
                    return Err(denied("Only the mission owner or subtask assignee can claim."));
                }
                if has_other_unresolved_hold(tx, id, &plan.resource_sha256)? { return Err(uncertain()); }
                let owner = bind_operation_id(&plan.mission_id, &s.root_operation_id).map_err(lease_error)?;
                let grant = self.leases().acquire_in_transaction(tx, &[plan.resource()], &owner, LEASE_TTL).map_err(lease_error)?;

                let (prev_claimant, prev_responsible, prev_instance) = (
                    s.attempt.claimant_context_id.clone(), s.responsible_context_id.clone(), s.responsible_claim_instance_id.clone(),
                );
                let new_instance = new_id("cli");
                let now = self.clock.utc_now();
                s.claim_count = s.claim_count.checked_add(1).ok_or_else(conflict)?;
                s.grant = Some(grant);
                s.attempt.state = RemoteState::Claimed;
                s.attempt.claimant_context_id = Some(ctx.actor.clone());
                s.attempt.claim_instance_id = Some(new_instance.clone());
                s.attempt.worker_context_id = Some(assignee.to_owned());
                s.attempt.subtask_revision = Some(task.revision);
                s.claimed_at = Some(now);
                s.attempt.heartbeat_at = Some(now);
                ctx.now = Some(now);
                s.responsible_context_id = Some(ctx.actor.clone());
                s.responsible_claim_instance_id = Some(new_instance.clone());

                let takeover = state == RemoteState::Claimed
                    || (matches!(state, RemoteState::BlockedQuota | RemoteState::BlockedApproval) && prev_claimant.as_deref() != Some(ctx.actor.as_str()));
                let handoff = takeover.then(|| HandoffSpec {
                    from: HandoffParty { context_id: prev_responsible, claim_instance_id: prev_instance },
                    to: HandoffParty { context_id: Some(ctx.actor.clone()), claim_instance_id: Some(new_instance) },
                    subtask_revision: task.revision, stage: None, effect_state: EffectState::NotCommitted,
                    evidence_refs: Vec::new(), decision: HandoffDecision::ContinueUncommitted, accepted_by: ctx.actor.clone(),
                });
                Ok((false, None, handoff))
            },
        )
    }

    pub fn heartbeat_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
    ) -> Result<RemoteMutation> {
        self.change_remote(conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Heartbeat", json!(null), false, false, |tx, s, actor| {
            if s.attempt.state != RemoteState::Claimed || s.attempt.committed_stage.is_some() { return Err(transition()); }
            self.require_remote_claimant(tx, s, actor)?;
            let now = self.clock.utc_now();
            let last = s.attempt.heartbeat_at.ok_or_else(corrupt)?;
            if now < last.checked_add(HEARTBEAT_MIN).map_err(lease_error)? {
                return Err(BridgeError::new("HEARTBEAT_THROTTLED", "Heartbeat cadence is at least five seconds."));
            }
            if now.checked_add(LEASE_TTL).map_err(lease_error)? > s.claimed_at.ok_or_else(corrupt)?.checked_add(CLAIM_MAX).map_err(lease_error)? {
                return Err(BridgeError::new("ATTEMPT_CLAIM_LIMIT", "Maximum continuous claim duration reached; let the lease expire."));
            }
            let renewed = self.leases().renew_in_transaction(tx, s.grant.as_ref().ok_or_else(corrupt)?, LEASE_TTL).map_err(lease_error)?;
            s.grant = Some(renewed);
            s.attempt.heartbeat_at = Some(now);
            Ok((None, None))
        })
    }

    pub fn block_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str, reason: BlockReason,
    ) -> Result<RemoteMutation> {
        self.change_remote(conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Block", json!(reason), false, false, |tx, s, actor| {
            if s.attempt.state != RemoteState::Claimed || s.attempt.committed_stage.is_some() { return Err(transition()); }
            self.require_remote_claimant(tx, s, actor)?;
            self.release_remote(tx, s)?;
            s.attempt.state = match reason {
                BlockReason::Quota => RemoteState::BlockedQuota,
                BlockReason::Approval => RemoteState::BlockedApproval,
                BlockReason::Unknown => RemoteState::Unknown,
            };
            Ok((None, None))
        })
    }

    /// Short transaction authorizing the single remote dispatch.
    /// Fresh call returns `send_authorized: Some(true)`; replay returns `replayed: true, send_authorized: Some(false)`.
    pub fn commit_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str, stage: CommitStage,
    ) -> Result<RemoteMutation> {
        self.commit_remote_guarded(conn, handle, scope, id, revision, key, stage, || false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_remote_guarded(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
        stage: CommitStage, stop_requested: impl Fn() -> bool,
    ) -> Result<RemoteMutation> {
        self.commit_inner(conn, handle, scope, id, revision, key, stage, stop_requested, None)
    }

    /// Trusted local host only. The operator pins the session independently of
    /// the host's authenticated observation. Never take either from MCP input.
    /// The host returns None on stop, revocation or missing evidence. At the
    /// effect boundary it must compare the live session and submit atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn deliver_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
        approved: &HostSession, current: impl Fn() -> Option<HostSession>,
        submit_if_current: impl FnOnce(&HostSession, &RemoteAttempt) -> Option<HostReceipt>,
    ) -> Result<RemoteObservation> {
        let live = || current().is_some_and(|session| &session == approved);
        let binding = &approved.binding;
        if binding.provider == RemoteProvider::Mcp || scope.resolve_binding(&binding.binding_id)? != binding
            || ![&approved.workspace_ref, &approved.model, &approved.session_ref].iter()
                .all(|s| valid_printable_ascii(s, 128, false)) || !live()
        { return Err(denied("Authenticated conversation does not match approval.")); }
        let committed = self.commit_inner(conn, handle, scope, id, revision, key, CommitStage::Single, || false, Some(approved))?;
        if committed.send_authorized != Some(true) || committed.replayed {
            return self.get_remote_by_id(conn, handle, scope, id);
        }
        let a = &committed.attempt;
        let send = a.delivery.as_ref().ok_or_else(corrupt)?;
        // No provider call holds a transaction. A crash leaves the durable hold.
        let ready = live() && Self::read_remote_tx(conn, handle, scope, "att", id, |tx| {
            require_not_emergency_stopped(tx)?;
            let stored = load_remote(tx, &scope.mission_id, id)?;
            let actor = require_context(tx, handle)?;
            membership(tx, &scope.mission_id, &actor, true)?;
            self.require_remote_claimant(tx, &stored, &public_actor(tx, &actor)?)?;
            Ok(stored.attempt.revision == a.revision && latest_checkpoint(tx, &scope.mission_id)? == send.checkpoint_id)
        }).unwrap_or(false);
        let receipt = ready.then(|| submit_if_current(approved, a)).flatten()
            .filter(|ack| ack.send_id == send.send_id && valid_safe_ref(&ack.provider_message_id)
                && ack.provider_message_id != binding.conversation_id)
            .map(|ack| sha256_hex(ack.provider_message_id.as_bytes()));
        // The public send ID cannot double as a caller-controlled request key.
        self.change_remote(conn, handle, scope, id, a.revision, &new_id("op"),
            "Mission.RemoteAttempt.Delivery", json!({"receipt":receipt}), true, true, |tx, s, _| {
                if s.attempt.state != RemoteState::Running || s.attempt.delivery.as_ref() != Some(send) {
                    return Err(uncertain());
                }
                if receipt.is_none() {
                    self.release_remote(tx, s)?;
                    s.attempt.state = RemoteState::Unknown;
                }
                s.attempt.delivery.as_mut().ok_or_else(corrupt)?.receipt_sha256 = receipt;
                Ok((None, None))
            }).map_err(|_| uncertain())?;
        self.get_remote_by_id(conn, handle, scope, id)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_inner(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
        stage: CommitStage, stop_requested: impl Fn() -> bool, host: Option<&HostSession>,
    ) -> Result<RemoteMutation> {
        let mut extra = json!({"stage": stage});
        let session = host.map(|h| digest_json(&(&h.binding, &h.workspace_ref, &h.model, &h.session_ref, &h.worker_context_id))).transpose()?;
        if let Some(hash) = &session { extra["session_sha256"] = json!(hash); }
        self.run_remote(
            conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Commit", extra, host.is_some(), Some(&stop_requested),
            |tx, stored, prior| {
                if stored.attempt.state == RemoteState::Running && self.current_remote(tx, stored)? {
                    return Ok(replayed_mutation(prior, Some(false), false));
                }
                Err(if stored.attempt.state.is_unresolved_hold() { uncertain() } else { transition() })
            },
            |tx, ctx| {
                let s = &mut ctx.stored;
                if s.attempt.revision != revision { return Err(conflict()); }
                if s.attempt.state != RemoteState::Claimed || s.attempt.committed_stage.is_some() {
                    return Err(if s.attempt.state.is_unresolved_hold() { uncertain() } else { transition() });
                }
                self.require_remote_claimant(tx, s, &ctx.actor)?;
                if has_other_unresolved_hold(tx, id, &s.attempt.plan.resource_sha256)? { return Err(uncertain()); }
                if let (Some(h), Some(session_sha256)) = (host, session) {
                    if h.binding.binding_id != s.attempt.plan.binding_id
                        || s.attempt.worker_context_id.as_ref() != Some(&h.worker_context_id)
                    { return Err(denied("Remote assignment does not match approved worker.")); }
                    let busy: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM executions e JOIN operations o ON o.operation_id=e.checkpoint_ref \
                         WHERE e.state IN ('ab_attempt_running','ab_attempt_unknown') \
                         AND json_extract(o.result_json,'$.attempt.delivery.send_id') IS NOT NULL \
                         AND json_extract(o.result_json,'$.attempt.plan.provider')=?1)",
                        [h.binding.provider.as_str()], |r| r.get(0))?;
                    if busy { return Err(BridgeError::new("RESOURCE_BUSY", "Provider already has an outstanding send.")); }
                    s.attempt.delivery = Some(RemoteDelivery {
                        send_id: new_id("rcpt"), session_sha256, checkpoint_id: latest_checkpoint(tx, &scope.mission_id)?, receipt_sha256: None,
                    });
                }
                if stop_requested() { return Err(err_stop()); }
                s.attempt.state = RemoteState::Running;
                s.attempt.committed_stage = Some(stage);
                Ok((true, Some(true), None))
            },
        )
    }

    pub fn recover_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
    ) -> Result<RemoteMutation> {
        self.run_remote(
            conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Recover", json!(null), false, None,
            |_, _, prior| Ok(replayed_mutation(prior, None, true)),
            |tx, ctx| {
                let s = &mut ctx.stored;
                let plan = s.attempt.plan.clone();
                if !is_owner(tx, &plan.mission_id, &ctx.hash)? && s.attempt.claimant_context_id.as_deref() != Some(ctx.actor.as_str()) {
                    return Err(denied("Only the mission owner or current claimant can recover."));
                }
                if s.attempt.revision != revision { return Err(conflict()); }
                require_mission_non_terminal(tx, &plan.mission_id)?;
                if s.attempt.state != RemoteState::Running || self.current_remote(tx, s)? { return Err(transition()); }
                let subtask_rev = read_subtask(tx, &plan.mission_id, &plan.subtask_id)?.map(|t| t.revision).or(s.attempt.subtask_revision).unwrap_or(0);
                let from = HandoffParty { context_id: s.responsible_context_id.clone(), claim_instance_id: s.responsible_claim_instance_id.clone() };
                self.release_remote(tx, s)?;
                s.attempt.state = RemoteState::Unknown;
                s.responsible_context_id = Some(ctx.actor.clone());
                s.responsible_claim_instance_id = None;
                let stage = s.attempt.committed_stage;
                Ok((true, None, Some(HandoffSpec {
                    from, to: HandoffParty::actor(&ctx.actor), subtask_revision: subtask_rev, stage,
                    effect_state: EffectState::Unknown, evidence_refs: Vec::new(),
                    decision: HandoffDecision::ObserveOnly, accepted_by: ctx.actor.clone(),
                })))
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn deposit_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64,
        key: &str, result_ref: &str, result_sha256: &str,
    ) -> Result<RemoteMutation> {
        if !valid_safe_ref(result_ref) || !super::hex(result_sha256, 64) {
            return Err(invalid("Invalid remote deposit reference or digest."));
        }
        self.change_remote(
            conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Deposit",
            json!({"result_ref": result_ref, "result_sha256": result_sha256}), false, true,
            |tx, s, actor| {
                let task = read_subtask(tx, &s.attempt.plan.mission_id, &s.attempt.plan.subtask_id)?.ok_or_else(subtask_missing)?;
                if task.status != "in_progress" || task.assignee_context_id.as_deref() != Some(actor) {
                    return Err(denied("Current in-progress assignment to the caller is required for deposit."));
                }
                let now = self.clock.utc_now();
                let deposit = RemoteDeposit {
                    receipt_id: new_id("rcpt"), depositor_context_id: actor.to_owned(),
                    result_ref: result_ref.to_owned(), result_sha256: result_sha256.to_owned(), deposited_at: now,
                };
                match s.attempt.state {
                    RemoteState::Running => {
                        if s.attempt.delivery.as_ref().is_some_and(|d| d.receipt_sha256.is_none()) {
                            return Err(uncertain());
                        }
                        if s.attempt.worker_context_id.as_deref() != Some(actor) {
                            return Err(denied("Current in-progress assignment to the caller is required for deposit."));
                        }
                        self.release_remote(tx, s)?;
                        s.attempt.deposit = Some(deposit);
                        s.attempt.state = RemoteState::AwaitingReview;
                        Ok((None, None))
                    }
                    RemoteState::Unknown => {
                        s.attempt.candidate_deposit = Some(deposit);
                        if s.attempt.worker_context_id.as_deref() != Some(actor) {
                            let (from_worker, stage) = (s.attempt.worker_context_id.clone(), s.attempt.committed_stage);
                            s.responsible_context_id = Some(actor.to_owned());
                            s.responsible_claim_instance_id = None;
                            Ok((None, Some(HandoffSpec {
                                from: HandoffParty { context_id: from_worker, claim_instance_id: None },
                                to: HandoffParty::actor(actor), subtask_revision: task.revision, stage,
                                effect_state: EffectState::Unknown, evidence_refs: vec![result_ref.to_owned()],
                                decision: HandoffDecision::ObserveOnly, accepted_by: actor.to_owned(),
                            })))
                        } else {
                            Ok((None, None))
                        }
                    }
                    _ => Err(transition()),
                }
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64,
        key: &str, decision: ReconcileDecision, evidence_ref: &str,
    ) -> Result<RemoteMutation> {
        if !valid_safe_ref(evidence_ref) { return Err(invalid("Invalid reconciliation evidence reference.")); }
        self.change_remote(
            conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Reconcile",
            json!({"decision": decision, "evidence_ref": evidence_ref}), true, true,
            |tx, s, actor| {
                if s.attempt.state != RemoteState::Unknown { return Err(transition()); }
                let subtask_rev = read_subtask(tx, &s.attempt.plan.mission_id, &s.attempt.plan.subtask_id)?
                    .map(|t| t.revision).or(s.attempt.subtask_revision).unwrap_or(0);
                let now = self.clock.utc_now();
                let from = HandoffParty { context_id: s.responsible_context_id.clone(), claim_instance_id: s.responsible_claim_instance_id.clone() };
                let mut evidence_refs = vec![evidence_ref.to_owned()];
                let (next_state, handoff_decision) = match decision {
                    ReconcileDecision::EffectConfirmed => {
                        let candidate = s.attempt.candidate_deposit.clone().ok_or_else(transition)?;
                        if candidate.result_ref != evidence_ref { evidence_refs.push(candidate.result_ref.clone()); }
                        s.attempt.deposit = Some(candidate);
                        (RemoteState::AwaitingReview, HandoffDecision::ObserveOnly)
                    }
                    ReconcileDecision::NoEffectConfirmed => (RemoteState::ReconciledNoEffect, HandoffDecision::Close),
                };
                s.attempt.reconciliation = Some(RemoteReconciliation {
                    reconciler_context_id: actor.to_owned(), decision,
                    evidence_ref: evidence_ref.to_owned(), reconciled_at: now,
                });
                s.attempt.state = next_state;
                s.responsible_context_id = Some(actor.to_owned());
                s.responsible_claim_instance_id = None;
                let stage = s.attempt.committed_stage;
                Ok((None, Some(HandoffSpec {
                    from, to: HandoffParty::actor(actor), subtask_revision: subtask_rev, stage,
                    effect_state: EffectState::Known, evidence_refs, decision: handoff_decision, accepted_by: actor.to_owned(),
                })))
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn review_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64,
        key: &str, receipt_id: &str, decision: ReviewDecision,
    ) -> Result<RemoteMutation> {
        require_id("rcpt", receipt_id)?;
        self.change_remote(
            conn, handle, scope, id, revision, key, "Mission.RemoteAttempt.Review",
            json!({"receipt_id": receipt_id, "decision": decision}), true, true,
            |tx, s, actor| {
                if s.attempt.state != RemoteState::AwaitingReview { return Err(transition()); }
                let deposit = s.attempt.deposit.as_ref().ok_or_else(corrupt)?;
                if deposit.receipt_id != receipt_id { return Err(denied("Exact receipt_id is required for review.")); }
                let task = read_subtask(tx, &s.attempt.plan.mission_id, &s.attempt.plan.subtask_id)?.ok_or_else(subtask_missing)?;
                if s.attempt.worker_context_id.as_deref() == Some(actor) || deposit.depositor_context_id == actor
                    || task.assignee_context_id.as_deref() == Some(actor)
                {
                    return Err(denied("Reviewer must differ from the subtask assignee."));
                }
                s.attempt.review = Some(Review { reviewer_context_id: actor.to_owned(), decision });
                s.attempt.state = if decision == ReviewDecision::Pass { RemoteState::ReviewedPass } else { RemoteState::ReviewedFailed };
                Ok((None, None))
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn change_remote(
        &self, conn: &mut Connection, handle: &str, scope: &RemoteScope, id: &str, revision: i64, key: &str,
        method: &str, extra: serde_json::Value, owner_only: bool, bump_mission: bool,
        change: impl FnOnce(&Transaction<'_>, &mut StoredRemote, &str) -> Result<(Option<bool>, Option<HandoffSpec>)>,
    ) -> Result<RemoteMutation> {
        self.run_remote(
            conn, handle, scope, id, revision, key, method, extra, owner_only, None,
            |_, _, prior| Ok(replayed_mutation(prior, None, true)),
            |tx, ctx| {
                if ctx.stored.attempt.revision != revision { return Err(conflict()); }
                require_mission_non_terminal(tx, &ctx.stored.attempt.plan.mission_id)?;
                let (send_authorized, handoff) = change(tx, &mut ctx.stored, &ctx.actor)?;
                Ok((bump_mission, send_authorized, handoff))
            },
        )
    }

    fn remote_observation(&self, conn: &Connection, s: StoredRemote) -> Result<RemoteObservation> {
        let lease_current = self.current_remote(conn, &s)?;
        let hold_active = s.attempt.state.is_unresolved_hold();
        let reconciliation_required = matches!(s.attempt.state, RemoteState::Running | RemoteState::Unknown);
        let handoff_receipts = recent_handoff_receipts(conn, &s.attempt.plan.mission_id, &s.attempt.attempt_id)?;
        Ok(RemoteObservation { attempt: s.attempt, lease_current, hold_active, reconciliation_required, handoff_receipts })
    }

    fn read_remote_tx<T>(
        conn: &Connection, handle: &str, scope: &RemoteScope, prefix: &str, target: &str,
        f: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        scope.validate()?;
        require_id(prefix, target)?;
        verify_schema(conn)?;
        let tx = conn.unchecked_transaction()?;
        let hash = require_context(&tx, handle)?;
        membership(&tx, &scope.mission_id, &hash, false)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn get_remote_by_subtask(
        &self, conn: &Connection, handle: &str, scope: &RemoteScope, subtask_id: &str,
    ) -> Result<Option<RemoteObservation>> {
        Self::read_remote_tx(conn, handle, scope, "sub", subtask_id, |tx| {
            find_remote_attempt(tx, &scope.mission_id, subtask_id)?
                .map(|id| {
                    let s = load_remote(tx, &scope.mission_id, &id)?;
                    scope.verify_plan(&s.attempt.plan)?;
                    self.remote_observation(tx, s)
                })
                .transpose()
        })
    }

    pub fn get_remote_by_id(
        &self, conn: &Connection, handle: &str, scope: &RemoteScope, attempt_id: &str,
    ) -> Result<RemoteObservation> {
        Self::read_remote_tx(conn, handle, scope, "att", attempt_id, |tx| {
            let s = load_remote(tx, &scope.mission_id, attempt_id)?;
            scope.verify_plan(&s.attempt.plan)?;
            self.remote_observation(tx, s)
        })
    }
}

pub(super) fn require_review_before_completion(conn: &Connection, mission: &str, subtask: &str) -> Result<()> {
    if let Some(id) = find_remote_attempt(conn, mission, subtask)? {
        if load_remote(conn, mission, &id)?.attempt.state != RemoteState::ReviewedPass {
            return Err(BridgeError::new("ATTEMPT_REVIEW_REQUIRED", "The approved attempt needs a passing independent review."));
        }
    }
    Ok(())
}

pub(super) fn require_cancellable(conn: &Connection, mission: &str, subtask: &str) -> Result<()> {
    if let Some(id) = find_remote_attempt(conn, mission, subtask)? {
        let stored = load_remote(conn, mission, &id)?;
        let state = stored.attempt.state;
        if state.is_unresolved_hold()
            || (state == RemoteState::Claimed && Coordinator::with_clock(agent_bridge_leases::SystemClock).current_remote(conn, &stored)?)
        {
            return Err(BridgeError::new("ATTEMPT_RECONCILIATION_REQUIRED", "Reconcile or resolve the remote attempt before cancelling its subtask."));
        }
    }
    Ok(())
}

pub(super) fn require_mission_closable(conn: &Connection, mission: &str) -> Result<()> {
    let unresolved: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM executions e JOIN operations o ON o.operation_id=e.operation_id \
         WHERE o.mission_id=?1 AND o.tool_name=?2 AND e.state IN ('ab_attempt_running','ab_attempt_unknown','ab_attempt_awaiting_review'))",
        params![mission, REMOTE_PREPARE], |r| r.get(0),
    )?;
    if unresolved {
        return Err(BridgeError::new("ATTEMPT_RECONCILIATION_REQUIRED", "Reconcile or review unresolved remote attempts before closing the mission."));
    }
    Ok(())
}
