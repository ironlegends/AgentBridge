//! Operator-only usage. Only daily provider totals outlive the request ring.
//! The existing history writer serializes updates across processes.
use super::{AuditHistoryError, AuditHistorySink, PersistedAuditRecord};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::Ordering;

const FILE: &str = "code-usage-v1.json";
const INCOMPLETE_FILE: &str = "code-usage-incomplete-v1.json";
const MAX_BYTES: u64 = 256 * 1024;
const DAY_MS: u64 = 86_400_000;
const DAYS: u64 = 60; // two adjacent 30-day windows

/// A completed program. No source, names, paths, arguments or results.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Program {
    pub reads: u64,
    pub read_us: u64,
    pub intermediate_bytes: u64,
    pub content_bytes: u64,
    pub reference_bytes: Option<u64>,
}

/// Present only on verified outer tools/call frames, never on internal reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Call {
    pub provider: &'static str,
    pub execute: bool,
    pub success: bool,
    pub duration_ms: u64,
    pub wire: Option<(u64, u64)>,
    pub program: Option<Program>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Totals {
    calls: u64,
    programs: u64,
    succeeded: u64,
    reads: u64,
    duration_ms: u64,
    read_us: u64,
    wire_calls: u64,
    request_bytes: u64,
    response_bytes: u64,
    measured: u64,
    intermediate_bytes: u64,
    content_bytes: u64,
    comparable: u64,
    reference_bytes: u64,
    compared_bytes: u64,
}

impl Totals {
    fn add(&mut self, call: Call) {
        self.calls = self.calls.saturating_add(1);
        if !call.execute { return; }
        self.programs = self.programs.saturating_add(1);
        if let Some((request, response)) = call.wire {
            self.wire_calls = self.wire_calls.saturating_add(1);
            self.request_bytes = self.request_bytes.saturating_add(request);
            self.response_bytes = self.response_bytes.saturating_add(response);
        }
        if !call.success { return; }
        self.succeeded = self.succeeded.saturating_add(1);
        let Some(p) = call.program else { return; };
        self.measured = self.measured.saturating_add(1);
        self.duration_ms = self.duration_ms.saturating_add(call.duration_ms);
        self.read_us = self.read_us.saturating_add(p.read_us);
        self.reads = self.reads.saturating_add(p.reads);
        self.intermediate_bytes = self.intermediate_bytes.saturating_add(p.intermediate_bytes);
        self.content_bytes = self.content_bytes.saturating_add(p.content_bytes);
        if let Some(bytes) = p.reference_bytes {
            self.comparable = self.comparable.saturating_add(1);
            self.reference_bytes = self.reference_bytes.saturating_add(bytes);
            self.compared_bytes = self.compared_bytes.saturating_add(p.content_bytes);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Day {
    day: u64,
    provider: String,
    totals: Totals,
}

fn add(rows: &mut Vec<Day>, day: u64, call: Call) {
    if let Some(row) = rows.iter_mut().rev().find(|row| row.day == day && row.provider == call.provider) {
        row.totals.add(call);
    } else {
        let mut totals = Totals::default();
        totals.add(call);
        rows.push(Day { day, provider: call.provider.into(), totals });
    }
}

fn load(dir: &Path) -> Result<Vec<Day>, AuditHistoryError> {
    let rows: Vec<Day> = super::read_private_json(dir, FILE, MAX_BYTES)?.unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    if rows.len() > 4 * DAYS as usize || rows.iter().any(|row|
        !super::is_valid_provider(&row.provider) || !seen.insert((row.day, &row.provider))) {
        return Err(AuditHistoryError::new("invalid usage counters"));
    }
    Ok(rows)
}

fn incomplete_day(dir: &Path) -> Result<Option<u64>, AuditHistoryError> {
    super::read_private_json(dir, INCOMPLETE_FILE, 64)
}

fn set_incomplete_day(dir: &Path, day: Option<u64>) -> Result<(), AuditHistoryError> {
    match day {
        Some(day) => super::write_private_json(dir, INCOMPLETE_FILE, &day),
        None => super::remove_verified_segment(&dir.join(INCOMPLETE_FILE)),
    }
}

pub(super) struct Pending(Option<u64>);

// Called under the history writer's exclusive lock, before any batch writes.
// An interrupted update leaves only its last UTC day, never a replayable payload.
pub(super) fn begin_update(dir: &Path, now_ms: u64, batch: &[PersistedAuditRecord])
    -> Result<Option<Pending>, AuditHistoryError> {
    let today = now_ms / DAY_MS;
    let Some(day) = batch.iter().filter(|r| r.usage.is_some())
        .map(|r| r.timestamp_unix_ms / DAY_MS)
        .filter(|day| *day <= today && today - *day < DAYS).max() else { return Ok(None); };
    let previous = incomplete_day(dir)?.filter(|day| today.saturating_sub(*day) < DAYS);
    if previous.is_some_and(|previous| previous >= day) { return Ok(None); }
    set_incomplete_day(dir, Some(day))?;
    Ok(Some(Pending(previous)))
}

pub(super) fn complete_update(dir: &Path, pending: Option<Pending>) -> Result<(), AuditHistoryError> {
    if let Some(Pending(previous)) = pending {
        // A healthy batch must preserve an earlier gap and its original expiry.
        set_incomplete_day(dir, previous)?;
    }
    Ok(())
}

pub(super) fn update(dir: &Path, now_ms: u64, batch: &[PersistedAuditRecord],
    last_day: &super::AtomicU64) -> Result<(), AuditHistoryError> {
    let today = now_ms / DAY_MS;
    // An unbroken stream of pings can keep the writer's idle timeout from firing.
    if last_day.load(Ordering::Relaxed) == today && batch.iter().all(|r| r.usage.is_none()) {
        return Ok(());
    }
    let mut rows = load(dir)?;
    let before = rows.len();
    rows.retain(|r| r.day <= today && today - r.day < DAYS);
    let mut changed = before != rows.len();
    for r in batch {
        if let Some(call) = r.usage {
            let day = r.timestamp_unix_ms / DAY_MS;
            if day <= today && today - day < DAYS {
                add(&mut rows, day, call);
                changed = true;
            }
        }
    }
    if changed { super::write_private_json(dir, FILE, &rows)?; }
    if incomplete_day(dir)?.is_some_and(|day| today.saturating_sub(day) >= DAYS) {
        set_incomplete_day(dir, None)?;
    }
    last_day.store(today, Ordering::Relaxed);
    Ok(())
}

#[derive(Debug, Serialize)]
pub(crate) struct Report {
    today: u64,
    days: Option<Vec<Day>>,
    live: Vec<Day>,
    incomplete: bool,
}

pub(crate) fn report(sink: Option<&AuditHistorySink>, calls: impl Iterator<Item = Call>) -> Report {
    let today = sink.map_or_else(super::system_unix_ms, |s| s.config.now_unix_ms()) / DAY_MS;
    let stored = sink.and_then(|s| s.dir()).and_then(|dir| {
        super::private_store::verify_private_dir(dir).ok()?;
        let _lock = super::private_store::lock_shared(&dir.join(super::LOCK_FILE_NAME)).ok()??;
        let mut rows = load(dir).ok()?;
        rows.retain(|r| r.day <= today && today - r.day < DAYS);
        let pending = incomplete_day(dir).map_or(true, |day|
            day.is_some_and(|day| today.saturating_sub(day) < DAYS));
        let lost = super::read_meta(dir).map_or(true, |meta| meta.is_some_and(|meta| meta.lost > 0));
        Some((rows, pending || lost))
    });
    let (days, disk_incomplete) = stored.map_or((None, true), |(rows, incomplete)| (Some(rows), incomplete));
    let incomplete = disk_incomplete || sink.is_some_and(|s| !s.available() || s.lost() > 0);
    let mut live = Vec::new();
    for call in calls { add(&mut live, today, call); }
    Report { today, days, live, incomplete }
}
