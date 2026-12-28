//! Explicit, snapshot-bound worker briefs. The legacy renderer deliberately
//! stays separate: even its goal and next action can be derived from history.
use super::{goal_references, relay_progress, safe_note, MAX_HANDOFF_BYTES, NOTE_LIMIT, OMITTED};
use crate::automation::{AutomationError, HandoffProjector, RedactedHandoff};
use crate::mission::{get_mission_snapshot, observe_mission_snapshot};
use crate::store::{
    denied, invalid, require_context, require_id, verify_schema, BridgeError, Result,
};
use crate::subtask::read_subtask;
use rusqlite::{params, Connection};
use serde::{Deserialize, Deserializer};

enum Mode {
    Clean,
    Selected,
}

// Serde's default enum decoder also accepts externally tagged JSON objects.
impl<'de> Deserialize<'de> for Mode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "clean" => Ok(Self::Clean),
            "selected" => Ok(Self::Selected),
            _ => Err(serde::de::Error::custom("Unknown relay mode.")),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    subtask_id: String,
    if_revision: i64,
}

// An omitted selector and an explicitly invalid (including null) selector
// must never have the same meaning.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayOptions {
    mode: Mode,
    if_revision: i64,
    #[serde(default, deserialize_with = "present")]
    assignment: Option<Assignment>,
    #[serde(default, deserialize_with = "present")]
    checkpoint_revisions: Option<Vec<i64>>,
}

/// Keep the private handle in memory only. A revision change requires the
/// host to observe the mission again and construct a fresh projector.
pub struct RelayProjector {
    actor: String,
    mission_id: String,
    options: RelayOptions,
}

impl RelayProjector {
    pub fn new(actor: String, mission_id: String, options: RelayOptions) -> Self {
        Self {
            actor,
            mission_id,
            options,
        }
    }
}

impl HandoffProjector for RelayProjector {
    fn project(
        &self,
        conn: &Connection,
        mission_id: &str,
    ) -> std::result::Result<RedactedHandoff, AutomationError> {
        if self.mission_id != mission_id {
            return Err(denied("Relay bound to another mission.").into());
        }
        Ok(relay_handoff(conn, &self.actor, mission_id, &self.options)?)
    }
}

fn require_revision(expected: i64, current: i64) -> Result<()> {
    if !(1..=9_007_199_254_740_991).contains(&expected) {
        return Err(invalid("Relay requires a positive safe revision."));
    }
    if expected != current {
        return Err(BridgeError::new(
            "CONFLICT_REVISION",
            "Relay source changed since observation.",
        ));
    }
    Ok(())
}

fn append_assignment(
    text: &mut String,
    conn: &Connection,
    mission_id: &str,
    hash: &str,
    assignment: &Assignment,
) -> Result<()> {
    let id = &assignment.subtask_id;
    require_id("sub", id)?;
    let task = read_subtask(conn, mission_id, id)?
        .ok_or_else(|| denied("Relay assignment unavailable."))?;
    require_revision(assignment.if_revision, task.revision)?;
    if task.mission_id != mission_id
        || task.subtask_id != *id
        || !matches!(task.status.as_str(), "pending" | "in_progress" | "blocked")
        || !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agent_contexts WHERE handle_hash=?1 AND context_id=?2)",
            params![hash, task.assignee_context_id],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Err(denied("Relay requires a current assignment to the caller."));
    }
    text.push_str(&format!(
        "\nAssignment: {id} | revision {} | {}",
        task.revision, task.status
    ));
    Ok(())
}

fn append_notes(
    text: &mut String,
    conn: &Connection,
    mission_id: &str,
    goal: &str,
    current: i64,
    revisions: &[i64],
) -> Result<()> {
    if !(1..=NOTE_LIMIT as usize).contains(&revisions.len()) {
        return Err(invalid("Select one to three checkpoint revisions."));
    }
    let mut query = conn.prepare(
        "SELECT summary FROM mission_checkpoints WHERE mission_id=?1 AND revision=?2 LIMIT 2",
    )?;
    for (index, &revision) in revisions.iter().enumerate() {
        if !(1..=current).contains(&revision) || revisions[..index].contains(&revision) {
            return Err(invalid("Invalid or duplicate relay checkpoint."));
        }
        let mut rows = query.query(params![mission_id, revision])?;
        let raw: String = rows
            .next()?
            .ok_or_else(|| invalid("Missing relay checkpoint."))?
            .get(0)?;
        let note = safe_note(&raw, goal);
        // Restrict the legacy grammar to member reports with a known subject.
        // Never turn an instruction, goal override or copy grant into a fact.
        let report = raw
            .strip_prefix("handoff: complete ")
            .or_else(|| raw.strip_prefix("handoff: blocked "));
        if rows.next()?.is_some()
            || !report.is_some_and(|subject| !subject.starts_with('#'))
            || note == OMITTED
        {
            return Err(invalid(
                "Select a single redacted completion or blocker report.",
            ));
        }
        text.push_str(&format!(
            "\nMember report at revision {revision} (unverified): {note}"
        ));
    }
    Ok(())
}

pub(crate) fn relay_handoff(
    conn: &Connection,
    actor: &str,
    mission_id: &str,
    options: &RelayOptions,
) -> Result<RedactedHandoff> {
    verify_schema(conn)?;
    let tx = conn.unchecked_transaction()?;
    let result = relay_snapshot(&tx, actor, mission_id, options, None)?;
    tx.commit()?;
    Ok(result)
}

pub(crate) fn clean_snapshot(
    tx: &Connection,
    actor: &str,
    id: &str,
    revision: i64,
    progress: String,
) -> Result<RedactedHandoff> {
    relay_snapshot(
        tx,
        actor,
        id,
        &RelayOptions {
            mode: Mode::Clean,
            if_revision: revision,
            assignment: None,
            checkpoint_revisions: None,
        },
        Some(progress),
    )
}

fn relay_snapshot(
    tx: &Connection,
    actor: &str,
    mission_id: &str,
    options: &RelayOptions,
    reserved: Option<String>,
) -> Result<RedactedHandoff> {
    let hash = require_context(tx, actor)?;
    let mission = get_mission_snapshot(tx, &hash, mission_id)?;
    require_revision(options.if_revision, mission.revision)?;
    if mission.status != "active" {
        return Err(denied("Relay requires an active mission."));
    }
    let owner = observe_mission_snapshot(tx, &hash, mission_id)?.owner_context_id;
    require_id("ctx", &owner)?;
    let objective = Some(safe_note(&mission.goal, &mission.goal))
        .filter(|text| text != OMITTED && !mission.goal.ends_with("-copy"))
        .or_else(|| goal_references(&mission.goal))
        .unwrap_or_else(|| "Read the member-only objective with agent_bridge_mission_get.".into());
    let progress = match reserved {
        Some(s) => s,
        None => relay_progress(tx, mission_id)?,
    };
    let mut text = format!(
        "Mission {mission_id} | revision {} | owner {owner}\nObjective: {objective}\n\
         Constraints: follow required project rules and owner limits. Confirm authority before any effect.\n\
         {progress}\nOnly this brief is filtered. Workspace files and provider memory are not isolated.",
        mission.revision,
    );
    if let Some(assignment) = &options.assignment {
        append_assignment(&mut text, tx, mission_id, &hash, assignment)?;
    }
    match (&options.mode, options.checkpoint_revisions.as_deref()) {
        (Mode::Clean, None) => text.push_str("\nRelay: clean."),
        (Mode::Selected, Some(revisions)) => {
            text.push_str("\nRelay: selected.");
            append_notes(
                &mut text,
                tx,
                mission_id,
                &mission.goal,
                mission.revision,
                revisions,
            )?;
        }
        _ => {
            return Err(invalid(
                "Only selected relay requires checkpoint revisions.",
            ))
        }
    }
    let output = RedactedHandoff {
        handoff: text,
        truncated: false,
        max_bytes: MAX_HANDOFF_BYTES,
    };
    if serde_json::to_vec(&output)?.len() > MAX_HANDOFF_BYTES {
        return Err(invalid("Relay exceeds its serialized byte budget."));
    }
    Ok(output)
}
