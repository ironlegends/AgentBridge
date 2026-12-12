//! Per-boot observations of admitted MCP clients. No request payload is retained.

use agent_bridge_missions::ActivityAttribution;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const MAX_SESSIONS: usize = 64;
const MAX_LINKS: usize = 16;
const MAX_CALLS: usize = 10;
const MAX_SEEN_CONTEXTS: usize = 4096;
const LIVE_WINDOW: Duration = Duration::from_secs(120);
// Leave space below the desktop operator HTTP client's 2 MiB response limit.
const MAX_SNAPSHOT_BYTES: usize = 1_900_000;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Client {
    // Only the label is displayed. The verified subject stays in memory.
    OAuth { provider: &'static str, label: String, subject: Arc<str> },
    Local(&'static str),
    Managed(String),
}

impl Client {
    fn display(&self) -> (&'static str, &'static str, &str) {
        match self {
            Self::OAuth { provider, label, .. } => (provider, "http", label),
            Self::Local(transport) => ("local", transport, "local"),
            Self::Managed(id) => ("local", "stdio", id.as_str()),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct ToolCall {
    tool_name: String,
    outcome: &'static str,
    time: String,
    #[serde(flatten)]
    activity: Option<ActivityAttribution>,
}

#[derive(Debug)]
struct Session {
    id: String,
    first_seen: String,
    last_seen: String,
    last_activity: Instant,
    request_count: u64,
    in_flight: usize,
    managed_closed: bool,
    tool_calls: VecDeque<ToolCall>,
    tool_calls_evicted: u64,
    links: Links,
}

impl Session {
    fn new(activity: Instant, wall_time: String) -> Self {
        Self {
            id: agent_bridge_missions::operator::random_token_hex(16),
            first_seen: wall_time.clone(),
            last_seen: wall_time,
            last_activity: activity,
            request_count: 0,
            in_flight: 0,
            managed_closed: false,
            tool_calls: VecDeque::new(),
            tool_calls_evicted: 0,
            links: Links::default(),
        }
    }

    fn live(&self, now: Instant) -> bool {
        !self.managed_closed
            && (self.in_flight > 0 || now.saturating_duration_since(self.last_activity) <= LIVE_WINDOW)
    }
}

#[derive(Debug, Default)]
struct Links {
    activity: Option<ActivityAttribution>,
    ambiguous_activity: bool,
    contexts: VecDeque<String>,
    commands: VecDeque<Arc<CommandRecord>>,
}

fn remember<T>(list: &mut VecDeque<T>, value: T, same: impl Fn(&T, &T) -> bool) {
    list.retain(|previous| !same(previous, &value));
    if list.len() == MAX_LINKS {
        list.pop_front();
    }
    list.push_back(value);
}

thread_local! {
    // The gateway dispatch and its tool handlers execute synchronously on one
    // worker. Keep nested scopes and unwind from a failed dispatch safely.
    static REQUEST_LINKS: RefCell<Option<Links>> = const { RefCell::new(None) };
}

/// Called only with the mission engine's typed authorization receipt.
pub(crate) fn link_activity(activity: ActivityAttribution) {
    REQUEST_LINKS.with_borrow_mut(|current| {
        if let Some(links) = current {
            if links.activity.as_ref().is_some_and(|prior| prior != &activity) {
                links.ambiguous_activity = true;
            }
            if !links.ambiguous_activity {
                remember(&mut links.contexts, activity.context_id().to_owned(), PartialEq::eq);
                links.activity = Some(activity);
            } else {
                links.activity = None;
                links.contexts.clear();
            }
        }
    });
}

// Raw IDs are used only by the existing synthetic session-boundary fixtures.
#[cfg(test)]
pub(crate) fn link_context(id: &str) {
    if id.len() > 64 {
        return;
    }
    REQUEST_LINKS.with_borrow_mut(|current| {
        if let Some(links) = current {
            remember(&mut links.contexts, id.to_owned(), PartialEq::eq);
        }
    });
}

pub(crate) fn link_command(command: Option<&Arc<CommandRecord>>) {
    let Some(command) = command else { return; };
    REQUEST_LINKS.with_borrow_mut(|current| {
        if let Some(links) = current {
            remember(&mut links.commands, Arc::clone(command), same_command);
        }
    });
}

fn same_command(left: &Arc<CommandRecord>, right: &Arc<CommandRecord>) -> bool {
    left.display_id == right.display_id
}

fn collect_links(dispatch: impl FnOnce() -> Option<String>) -> (Option<String>, Links) {
    struct Restore(Option<Links>);
    impl Drop for Restore {
        fn drop(&mut self) {
            REQUEST_LINKS.replace(self.0.take());
        }
    }
    let _restore = Restore(REQUEST_LINKS.replace(Some(Links::default())));
    let response = dispatch();
    (response, REQUEST_LINKS.take().unwrap_or_default())
}

#[derive(Debug)]
struct Registry {
    sessions: HashMap<Client, Session>,
    pending: HashMap<Client, (String, usize)>,
    // Exclude even contexts whose session or link was evicted this boot.
    // On overflow, omit earlier contexts rather than mislabel them.
    seen_contexts: Option<BTreeSet<String>>,
    sessions_evicted: u64,
    admissions_dropped: u64,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            pending: HashMap::new(),
            seen_contexts: Some(BTreeSet::new()),
            sessions_evicted: 0,
            admissions_dropped: 0,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct ClientSessions {
    registry: Mutex<Registry>,
    git_activity: Arc<crate::git_checkpoints::GitActivityTracker>,
}

struct Request<'a> {
    owner: &'a ClientSessions,
    client: Client,
    started: Instant,
    wall_time: String,
    registered: bool,
    checkpoint_session: Option<String>,
}

/// A response-admission receipt owned by its transport until the output boundary.
/// Dropping it does not admit activity; Request::drop releases in-flight accounting.
pub(crate) struct DispatchAdmission<'a> {
    request: Request<'a>,
    admitted: Option<(Links, Option<String>, Option<(String, Value)>)>,
}

impl DispatchAdmission<'_> {
    pub(crate) fn is_admitted(&self) -> bool { self.admitted.is_some() }

    pub(crate) fn finish(self, delivered: bool) -> (Option<String>, Option<ActivityAttribution>) {
        let Self { request, admitted } = self;
        if delivered {
            if let Some((links, tool, git_tool_args)) = admitted {
                let activity = links.activity.clone();
                return (request.finish(links, tool, git_tool_args, Instant::now()), activity);
            }
        }
        let session_id = request.owner.session_id(&request.client);
        drop(request);
        (session_id, None)
    }
}

impl ClientSessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn begin(&self, client: Client, started: Instant) -> Request<'_> {
        let wall_time = timestamp(SystemTime::now());
        let mut registry = self.lock();
        // A first request stays pending until the router accepts it. A
        // refusal cannot show a new client or displace an existing one.
        let pending_has_room = registry.pending.len() < MAX_SESSIONS
            || registry.pending.contains_key(&client);
        let checkpoint_session = if let Some(session) = registry.sessions.get_mut(&client) {
            session.in_flight += 1;
            Some(session.id.clone())
        } else if pending_has_room {
            let pending = registry.pending.entry(client.clone()).or_insert_with(||
                (agent_bridge_missions::operator::random_token_hex(16), 0));
            pending.1 += 1;
            Some(pending.0.clone())
        } else { None };
        let registered = checkpoint_session.is_some();
        Request { owner: self, client, started, wall_time, registered, checkpoint_session }
    }

    pub(crate) fn session_id(&self, client: &Client) -> Option<String> {
        self.lock().sessions.get(client).map(|session| session.id.clone())
    }

    pub(crate) fn git_activity(&self) -> &Arc<crate::git_checkpoints::GitActivityTracker> {
        &self.git_activity
    }

    #[cfg(test)]
    pub(crate) fn dispatch(
        &self,
        client: Client,
        router: &crate::runtime::Router,
        frame: &str,
        response_limit: usize,
        dispatch: impl FnOnce() -> Option<String>,
    ) -> Option<String> {
        self.dispatch_observed(client, router, frame, response_limit, dispatch).0
    }

    pub(crate) fn dispatch_observed(
        &self,
        client: Client,
        router: &crate::runtime::Router,
        frame: &str,
        response_limit: usize,
        dispatch: impl FnOnce() -> Option<String>,
    ) -> (Option<String>, Option<String>, Option<ActivityAttribution>) {
        let (response, admission) = self.prepare_dispatch(client, router, frame, response_limit, dispatch);
        let (session_id, activity) = admission.finish(true);
        (response, session_id, activity)
    }

    pub(crate) fn prepare_dispatch(
        &self,
        client: Client,
        router: &crate::runtime::Router,
        frame: &str,
        response_limit: usize,
        dispatch: impl FnOnce() -> Option<String>,
    ) -> (Option<String>, DispatchAdmission<'_>) {
        #[derive(Deserialize)]
        struct Frame<'a> {
            #[serde(borrow)]
            method: Option<Cow<'a, str>>,
        }
        #[derive(Deserialize)]
        struct Reply<'a> {
            jsonrpc: &'a str,
            result: ToolOutcome,
            error: Option<IgnoredAny>,
        }
        #[derive(Deserialize)]
        struct ToolOutcome {
            #[serde(default, rename = "isError")]
            is_error: bool,
        }

        let mut git_tool_args: Option<(String, Value)> = None;
        if let Ok(parsed) = serde_json::from_str::<Value>(frame) {
            if parsed.get("method").and_then(Value::as_str) == Some("tools/call") {
                if let Some(params) = parsed.get("params").and_then(Value::as_object) {
                    if let Some(name) = params.get("name").and_then(Value::as_str) {
                        if crate::git_checkpoints::is_mutating_workspace_tool(name) {
                            git_tool_args = Some((name.to_owned(), params.get("arguments").cloned().unwrap_or(Value::Null)));
                        }
                    }
                }
            }
        }

        let request = self.begin(client, Instant::now());
        let tracker = Arc::clone(&self.git_activity);
        let session = request.checkpoint_session.clone().unwrap_or_default();
        let tool_name = git_tool_args.as_ref().map(|(name, _)| name.clone()).unwrap_or_default();
        let (response, mut links) = if crate::git_checkpoints::is_mutating_workspace_tool(&tool_name) {
            agent_bridge_desktop::DesktopFiles::with_pre_git_effect(move |workspace| {
                tracker.maybe_pre_agent_checkpoint(&session, &tool_name, workspace)
                    .map_err(|error| error.to_string())
            }, || collect_links(dispatch))
        } else { collect_links(dispatch) };
        // Only a successful router reply within the transport limit admits
        // activity. A silent notification supplies no admission outcome.
        let admitted = response.as_deref().filter(|body| body.len() <= response_limit)
            .and_then(|body| serde_json::from_str::<Reply<'_>>(body).ok())
            .is_some_and(|reply| reply.jsonrpc == "2.0" && reply.error.is_none() && !reply.result.is_error);
        if !admitted {
            return (response, DispatchAdmission { request, admitted: None });
        }
        let tool = serde_json::from_str::<Frame<'_>>(frame).ok()
            .filter(|frame| frame.method.as_deref() == Some("tools/call"))
            .and_then(|_| crate::request_audit::requested_tool(frame))
            .and_then(|name| {
                router.published_tools().into_iter()
                    .find(|tool| tool.name == name)
                    .map(|tool| tool.name.chars().take(128).collect())
            });
        if !tool.as_deref().is_some_and(crate::audit_history::is_activity_tool) {
            links.activity = None;
            links.contexts.clear();
        }
        let tracked_git = if tool.is_some() { git_tool_args } else { None };
        (response, DispatchAdmission { request, admitted: Some((links, tool, tracked_git)) })
    }

    /// Internal fixed read whose result passed the same response-admission
    /// boundary as an ordinary call. A refusal only looks up an existing
    /// session; it cannot establish one or create mission attribution.
    pub(crate) fn observe_batch_read(
        &self,
        client: Client,
        router: &crate::runtime::Router,
        name: &'static str,
        started: Instant,
        accepted: bool,
    ) -> Option<String> {
        let request = self.begin(client, started);
        let admitted = (accepted && crate::read_batches::is_fixed_read(name)
            && router.has_published_tool(name))
            .then(|| (Links::default(), Some(name.to_owned()), None));
        DispatchAdmission { request, admitted }.finish(true).0
    }

    /// Accepted reply from a pinned provider's private stdio protocol.
    /// This is a real observed response, not a synthesized MCP tool call.
    #[cfg(windows)]
    pub(crate) fn note_managed_provider_reply(&self, run_id: &str, context_id: &str) {
        if !agent_bridge_missions::valid_id("ctx", context_id) {
            return;
        }
        let mut links = Links::default();
        links.contexts.push_back(context_id.to_owned());
        self.begin(Client::Managed(run_id.to_owned()), Instant::now())
            .finish(links, None, None, Instant::now());
    }

    #[cfg(windows)]
    pub(crate) fn managed_activity(&self, run_id: &str) -> Option<(String, usize, Duration)> {
        let registry = self.lock();
        let session = registry.sessions.get(&Client::Managed(run_id.to_owned()))?;
        Some((session.id.clone(), session.in_flight, session.last_activity.elapsed()))
    }

    #[cfg(windows)]
    pub(crate) fn close_managed(&self, run_id: &str) {
        if let Some(session) = self.lock().sessions.get_mut(&Client::Managed(run_id.to_owned())) {
            session.managed_closed = true;
        }
    }

    fn views(&self, now: Instant) -> (Vec<SessionView>, Option<BTreeSet<String>>) {
        let registry = self.lock();
        let mut views: Vec<_> = registry.sessions.iter().map(|(client, session)| {
            let (provider, transport, label) = client.display();
            (session.last_activity, SessionView {
                session_id: session.id.clone(),
                provider, transport, client_label: label.to_owned(),
                first_seen: session.first_seen.clone(), last_seen: session.last_seen.clone(),
                live: session.live(now), request_count: session.request_count,
                in_flight: session.in_flight,
                tool_calls: session.tool_calls.iter().rev().cloned().collect(),
                tool_calls_evicted: session.tool_calls_evicted,
                context_ids: session.links.contexts.iter().rev().cloned().collect(),
                terminal_session_ids: session.links.commands.iter().rev().map(|command| command.display_id.clone()).collect(),
                contexts: Vec::new(),
                commands: session.links.commands.iter().rev().map(|command| command.view()).collect(),
            })
        }).collect();
        views.sort_unstable_by(|(a_time, a), (b_time, b)| {
            b.live.cmp(&a.live).then_with(|| b_time.cmp(a_time))
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        (views.into_iter().map(|(_, view)| view).collect(), registry.seen_contexts.clone())
    }

    pub(crate) fn snapshot(
        &self, boot_id: &str, database: Option<&crate::runtime::SharedCoreDatabase>,
        database_path: Option<&std::path::Path>,
    ) -> Result<Value, crate::runtime::RuntimeError> {
        let (mut sessions, seen) = self.views(Instant::now());
        let linked: Vec<_> = sessions.iter().flat_map(|session| &session.context_ids).cloned().collect();
        let budget = MAX_SNAPSHOT_BYTES.saturating_sub(serde_json::to_vec(&sessions)?.len());
        let joined = if let Some(database) = database {
            database.lock().ok().and_then(|db| {
                agent_bridge_missions::operator::inspect_session_contexts(
                    db.connection(), &linked, seen.as_ref(), budget,
                ).ok()
            })
        } else if let (Some(path), Some(seen)) = (database_path.filter(|path| path.is_file()), seen.as_ref()) {
            earlier_from_database(path, seen, budget).ok().map(|earlier| (Vec::new(), earlier))
        } else {
            None
        };
        let mission_data_available = joined.is_some();
        let earlier = if let Some((contexts, earlier)) = joined {
            let mut contexts = contexts.into_iter();
            for session in &mut sessions {
                session.contexts = contexts.by_ref().take(session.context_ids.len()).flatten().collect();
            }
            earlier
        } else {
            Vec::new()
        };
        let (sessions_evicted, admissions_dropped) = {
            let registry = self.lock();
            (registry.sessions_evicted, registry.admissions_dropped)
        };
        Ok(json!({
            "losses": {"sessions_evicted": sessions_evicted, "admissions_dropped": admissions_dropped},
            "boot_id": boot_id,
            "generated_at": timestamp(SystemTime::now()),
            "live_window_seconds": LIVE_WINDOW.as_secs(),
            "mission_data_available": mission_data_available,
            "totals": {
                "live": sessions.iter().filter(|session| session.live).count(),
                "connected": sessions.len(),
            },
            "sessions": sessions,
            "earlier": earlier,
        }))
    }
}

pub(crate) fn earlier_from_database(
    path: &std::path::Path, seen: &BTreeSet<String>, budget: usize,
) -> Result<Vec<Value>, crate::runtime::RuntimeError> {
    let db = agent_bridge_core::CoreDatabase::open_existing_read_only(path)?;
    let (_, earlier) = agent_bridge_missions::operator::inspect_session_contexts(
        db.connection(), &[], Some(seen), budget,
    ).map_err(|error| error.message)?;
    Ok(earlier)
}

impl Request<'_> {
    fn finish(
        mut self,
        links: Links,
        tool: Option<String>,
        git_tool_args: Option<(String, Value)>,
        now: Instant,
    ) -> Option<String> {
        let (provider, _, _) = self.client.display();
        let mut registry = self.owner.lock();
        if let Some(seen) = &mut registry.seen_contexts {
            seen.extend(links.contexts.iter().cloned());
            if seen.len() > MAX_SEEN_CONTEXTS {
                registry.seen_contexts = None;
            }
        }
        if !registry.sessions.contains_key(&self.client) && registry.sessions.len() == MAX_SESSIONS {
            let Some(evict) = registry.sessions.iter()
                .filter(|(_, session)| session.in_flight == 0)
                .min_by_key(|(_, session)| (session.last_activity, &session.id))
                .map(|(client, _)| client.clone())
            else {
                registry.admissions_dropped = registry.admissions_dropped.saturating_add(1);
                return None;
            };
            if let Some(evicted) = registry.sessions.remove(&evict) {
                self.owner.git_activity.forget_session(&evicted.id);
            }
            registry.sessions_evicted = registry.sessions_evicted.saturating_add(1);
        }
        if !registry.sessions.contains_key(&self.client) {
            let mut session = Session::new(self.started, self.wall_time.clone());
            if let Some((id, in_flight)) = registry.pending.remove(&self.client) {
                session.id = id;
                session.in_flight = in_flight;
            }
            registry.sessions.insert(self.client.clone(), session);
        }
        let session = registry.sessions.get_mut(&self.client).expect("admitted session");
        let completed = timestamp(SystemTime::now());
        if now >= session.last_activity {
            session.last_seen.clone_from(&completed);
            session.last_activity = now;
        }
        session.request_count = session.request_count.saturating_add(1);
        if self.registered {
            session.in_flight -= 1;
            self.registered = false;
        }
        if let Some(tool_name) = tool {
            if session.tool_calls.len() == MAX_CALLS {
                session.tool_calls.pop_front();
                session.tool_calls_evicted = session.tool_calls_evicted.saturating_add(1);
            }
            session.tool_calls.push_back(ToolCall { tool_name, outcome: "success", time: completed, activity: links.activity });
        }
        for id in links.contexts {
            remember(&mut session.links.contexts, id, PartialEq::eq);
        }
        for command in links.commands {
            remember(&mut session.links.commands, command, same_command);
        }
        let session_id = session.id.clone();
        let recent_activity = session
            .tool_calls
            .iter()
            .rev()
            .find_map(|c| c.activity.clone());
        let recent_context = recent_activity
            .as_ref()
            .map(|a| a.context_id().to_owned())
            .or_else(|| session.links.contexts.back().cloned());
        let recent_mission = recent_activity
            .as_ref()
            .and_then(|a| a.mission_id().map(str::to_owned));
        drop(registry);
        if let Some((tracked_tool, args)) = git_tool_args {
            self.owner.git_activity.record_tool_success(
                &tracked_tool,
                &args,
                Some(&session_id),
                Some(provider),
                recent_context.as_deref(),
                recent_mission.as_deref(),
            );
        }
        Some(session_id)
    }
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        if self.registered {
            let mut registry = self.owner.lock();
            if let Some(session) = registry.sessions.get_mut(&self.client) {
                session.in_flight -= 1;
            } else if let Some(pending) = registry.pending.get_mut(&self.client) {
                pending.1 -= 1;
                if pending.1 == 0 && !self.owner.git_activity.has_checkpoint(&pending.0) {
                    registry.pending.remove(&self.client);
                }
            }
        }
    }
}

#[derive(Serialize)]
struct SessionView {
    session_id: String,
    provider: &'static str,
    transport: &'static str,
    client_label: String,
    first_seen: String,
    last_seen: String,
    request_count: u64,
    in_flight: usize,
    live: bool,
    tool_calls: Vec<ToolCall>,
    tool_calls_evicted: u64,
    context_ids: Vec<String>,
    terminal_session_ids: Vec<String>,
    contexts: Vec<Value>,
    commands: Vec<CommandView>,
}

#[derive(Serialize)]
struct CommandView {
    id: String,
    program: &'static str,
    started_at: String,
    ended_at: Option<String>,
    exit_code: Option<i32>,
    state: &'static str,
}

/// A projection shared with the terminal registry. A retained receipt owns
/// no process, registry, OS handle or output buffer.
#[derive(Debug)]
pub(crate) struct CommandRecord {
    display_id: String,
    label: &'static str,
    started_at: String,
    end: Mutex<Option<(String, Option<i32>)>>,
}

impl CommandRecord {
    pub(crate) fn for_request(label: &'static str) -> Option<Arc<Self>> {
        REQUEST_LINKS.with_borrow(|links| links.is_some()).then(|| Arc::new(Self {
            // This identifier is independent of the UUID used by process tools.
            display_id: format!("display-{}", agent_bridge_missions::operator::random_token_hex(16)),
            label,
            started_at: timestamp(SystemTime::now()),
            end: Mutex::new(None),
        }))
    }

    pub(crate) fn finish(&self, exit_code: Option<i32>) {
        let mut end = self.end.lock().unwrap_or_else(|error| error.into_inner());
        end.get_or_insert_with(|| (timestamp(SystemTime::now()), exit_code));
    }

    fn view(&self) -> CommandView {
        let end = self.end.lock().unwrap_or_else(|error| error.into_inner());
        CommandView {
            id: self.display_id.clone(),
            program: self.label,
            started_at: self.started_at.clone(),
            ended_at: end.as_ref().map(|(time, _)| time.clone()),
            exit_code: end.as_ref().and_then(|(_, code)| *code),
            state: if end.is_some() { "ended" } else { "running" },
        }
    }
}

fn timestamp(time: SystemTime) -> String {
    agent_bridge_missions::operator::utc_timestamp(time)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(index: usize) -> Client {
        Client::OAuth { provider: "chatgpt", label: format!("{index:08x}"), subject: index.to_string().into() }
    }

    fn accept(registry: &ClientSessions, client: Client, time: Instant) {
        registry.begin(client, time).finish(Links::default(), None, None, time);
    }

    #[test]
    fn connected_sessions_evicts_the_oldest_idle_session_only() {
        let registry = ClientSessions::default();
        let start = Instant::now();
        for index in 0..MAX_SESSIONS {
            accept(&registry, client(index), start + Duration::from_secs(index as u64));
        }
        let held = registry.begin(client(0), start);
        let refused = registry.begin(client(MAX_SESSIONS), start);
        assert_eq!(registry.views(start).0.len(), 64);
        drop(refused);
        assert!(registry.lock().sessions.contains_key(&client(1)));
        accept(&registry, client(MAX_SESSIONS), start + Duration::from_secs(64));
        let entries = registry.lock();
        assert_eq!(entries.sessions.len(), 64);
        assert_eq!(entries.sessions[&client(0)].in_flight, 1);
        assert!(!entries.sessions.contains_key(&client(1)));
        assert!(entries.sessions.contains_key(&client(MAX_SESSIONS)));
        assert_eq!(entries.sessions_evicted, 1);
        drop(entries);
        drop(held);
    }

    #[test]
    fn connected_sessions_drops_overflow_when_all_slots_have_in_flight_requests() {
        let registry = ClientSessions::default();
        let start = Instant::now();
        for index in 0..64 {
            accept(&registry, client(index), start);
        }
        let _held: Vec<_> = (0..64).map(|index| registry.begin(client(index), start)).collect();
        accept(&registry, client(64), start);
        let entries = registry.lock();
        assert_eq!(entries.sessions.len(), 64);
        assert!(entries.sessions.values().all(|session| session.in_flight == 1));
        assert!(!entries.sessions.contains_key(&client(64)));
        assert_eq!(entries.admissions_dropped, 1);
    }

    #[test]
    fn connected_sessions_live_window_counts_running_requests_after_expiry() {
        let registry = ClientSessions::default();
        let start = Instant::now() - LIVE_WINDOW - Duration::from_secs(3);
        accept(&registry, Client::Local("http"), start);
        accept(&registry, Client::Local("stdio"), start + Duration::from_secs(1));
        assert!(registry.views(start + Duration::from_secs(120)).0.iter().all(|s| s.live));
        let after = start + Duration::from_secs(122);
        assert!(registry.views(after).0.iter().all(|s| !s.live));
        let held = registry.begin(Client::Local("http"), after);
        let views = registry.views(after).0;
        assert_eq!(views[0].transport, "http");
        assert!(views[0].live);
        assert!(!views[1].live);
        let snapshot = registry.snapshot("example-boot", None, None).unwrap();
        assert_eq!(snapshot["totals"], json!({ "live": 1, "connected": 2 }));
        drop(held);
        assert!(registry.views(after).0.iter().all(|s| !s.live));
        let snapshot = registry.snapshot("example-boot", None, None).unwrap();
        assert_eq!(snapshot["totals"], json!({ "live": 0, "connected": 2 }));
    }

    #[test]
    fn connected_sessions_ignores_handler_refusals_and_silent_notifications() {
        use agent_bridge_gateway::{GatewayConfig, McpGateway, ToolCallResult, ToolDefinition, ToolMapHandler};

        let name = "example_refusal";
        let mut handlers = ToolMapHandler::new();
        handlers.register(name, |_| {
            link_context("example-discarded-context");
            let command = CommandRecord::for_request("git-version");
            link_command(command.as_ref());
            Ok(ToolCallResult::tool_error("WRITE_ACCESS_REQUIRED"))
        });
        let router = McpGateway::new(
            GatewayConfig::new("fixture", "1"),
            vec![ToolDefinition::new(name, None, json!({"type":"object"}))],
            handlers,
        );
        let registry = ClientSessions::default();
        let existing = Client::Local("stdio");
        let start = Instant::now() - LIVE_WINDOW - Duration::from_secs(1);
        accept(&registry, existing.clone(), start);
        let before = registry.lock().sessions[&existing].last_seen.clone();
        let call = json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
            "params":{"name":name,"arguments":{}}}).to_string();
        for caller in [existing.clone(), Client::Local("http")] {
            let response = registry.dispatch(caller, &router, &call, 1024, || router.handle_str(&call)).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&response).unwrap()["result"]["isError"], true);
        }
        let mut era = agent_bridge_gateway::modern::StdioEra::default();
        let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert!(registry.dispatch(client(1), &router, initialized, 1024,
            || era.dispatch(&router, initialized)).is_none());
        assert!(registry.dispatch(existing, &router, initialized, 1024,
            || router.handle_str(initialized)).is_none());

        let (sessions, seen) = registry.views(Instant::now());
        assert_eq!(sessions.len(), 1);
        let session = &sessions[0];
        assert_eq!(session.last_seen, before);
        assert_eq!(session.request_count, 1);
        assert_eq!(session.in_flight, 0);
        assert!(!session.live);
        assert!(session.tool_calls.is_empty());
        assert!(session.context_ids.is_empty());
        assert!(session.commands.is_empty());
        assert!(session.terminal_session_ids.is_empty());
        assert!(seen.unwrap().is_empty());
    }

    #[test]
    fn connected_sessions_exports_only_stable_display_command_ids() {
        let registry = ClientSessions::default();
        let now = Instant::now();
        let (_, links) = collect_links(|| {
            for _ in 0..2 {
                let record = CommandRecord::for_request("git-version");
                link_command(record.as_ref());
                link_command(record.as_ref());
            }
            None
        });
        registry.begin(Client::Local("stdio"), now).finish(links, None, None, now);
        let snapshot = registry.snapshot("example-boot", None, None).unwrap();
        let session = &snapshot["sessions"][0];
        let commands = session["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 2);
        let ids: Vec<_> = commands.iter().map(|command| command["id"].as_str().unwrap()).collect();
        assert_ne!(ids[0], ids[1]);
        assert_eq!(session["terminal_session_ids"], json!(ids));
        assert!(ids.iter().all(|id| id.starts_with("display-")));
        let refreshed = registry.snapshot("example-boot", None, None).unwrap();
        assert_eq!(refreshed["sessions"][0]["terminal_session_ids"], session["terminal_session_ids"]);
    }

    #[test]
    fn connected_sessions_caps_recent_links_and_tool_calls() {
        let registry = ClientSessions::default();
        let now = Instant::now();
        let client = Client::Local("stdio");
        let mut expected_oldest_command = None;
        for index in 0..18 {
            let (_, links) = collect_links(|| {
                link_context(&format!("example-context-{index}"));
                let command = CommandRecord::for_request("git-version").unwrap();
                if index == 2 {
                    expected_oldest_command = Some(command.display_id.clone());
                }
                link_command(Some(&command));
                None
            });
            registry.begin(client.clone(), now).finish(links, Some(format!("example-tool-{index}")), None, now);
        }
        let (views, seen) = registry.views(now);
        let session = &views[0];
        assert_eq!(session.context_ids.len(), 16);
        assert_eq!(session.terminal_session_ids.len(), 16);
        assert_eq!(session.tool_calls.len(), 10);
        assert_eq!(session.tool_calls_evicted, 8);
        assert_eq!(session.context_ids[15], "example-context-2");
        assert_eq!(session.terminal_session_ids[15], expected_oldest_command.unwrap());
        assert_eq!(session.tool_calls[9].tool_name, "example-tool-8");
        assert!(seen.unwrap().contains("example-context-0"));
    }
}
