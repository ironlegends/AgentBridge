use crate::{error, Result};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Url;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ClientCapabilities, ClientConfig, Implementation,
    PaginatedRequestParams, ProtocolVersion, RequestParamsMeta,
};
use rmcp::model::{ElicitRequestParams, ElicitationCapability, InputRequest, InputRequests, InputResponses,
    UpdateTaskParams, DEFAULT_MRTR_MAX_ROUNDS};
use rmcp::model::{CallToolResult, CancelTaskParams, GetTaskParams, Task, TaskPayload, TaskStatus, TASKS_EXTENSION_ID};
use crate::stdio::{self, StdioChild, StdioLaunch, StdioLauncher, StdioSpec, StderrTail};
use rmcp::service::{ClientLifecycleMode, ClientServiceExt, RoleClient, RunningService};
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::transport::common::client_side_sse::NeverRetry;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{IntoTransport, StreamableHttpClientTransport};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::future::Future;
use std::io::Read;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_INPUTS: usize = 16;
/// Bound on each discovery, listing or tool call, including the transport.
const REQUEST_DEADLINE: Duration = Duration::from_secs(12);
/// Bound on opening a session: one discovery and one legacy handshake. Over
/// HTTP an unanswered `server/discover` ends the single-request worker at the
/// request deadline, so the SDK's 10-second fallback never sends `initialize`.
const OPEN_DEADLINE: Duration = Duration::from_secs(24);
/// Attente totale d'une tâche (SEP-2663) créée par une extension. L'appelant
/// reçoit toujours un résultat final ou une erreur, jamais une tâche.
const TASK_DEADLINE: Duration = Duration::from_secs(60);
/// Délai de la seule demande d'annulation envoyée pour une tâche laissée ouverte.
const CANCEL_DEADLINE: Duration = Duration::from_secs(2);

/// The session runtime. Dropping it never waits for blocking work, such as a
/// system DNS lookup, so every close stays bounded.
struct Runtime(Option<tokio::runtime::Runtime>);

impl std::ops::Deref for Runtime {
    type Target = tokio::runtime::Runtime;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("the runtime lives until drop")
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() { runtime.shutdown_background(); }
    }
}

/// TLS for every outbound HTTPS client in this crate: ring and the bundled
/// webpki roots. The operating system certificate store is not trusted.
pub(crate) fn https_tls() -> Result<rustls::ClientConfig> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| error("Cannot initialize TLS"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// One extension connection through the official MCP SDK (rmcp). It probes
/// `server/discover` for 2026-07-28 first. Only a server the SDK classifies as
/// legacy gets the `initialize` handshake and a session. There is no retry.
pub(crate) struct Session {
    service: Option<RunningService<RoleClient, ClientConfig>>,
    runtime: Runtime,
    /// The contained child of a stdio session; shut down after the service.
    child: Option<StdioOwner>,
}

/// True when a descriptor asks the client to mirror arguments into
/// `Mcp-Param-*` headers. Such tools stay refused.
pub(crate) fn declares_parameter_headers(descriptor: &Value) -> bool {
    fn walk(value: &Value) -> bool {
        match value {
            Value::Object(map) => map.contains_key("x-mcp-header") || map.values().any(walk),
            Value::Array(items) => items.iter().any(walk),
            _ => false,
        }
    }
    walk(&descriptor["inputSchema"])
}

pub(crate) fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| error("Invalid extension address"))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some()
        || url.query().is_some() || url.host().is_none() {
        return Err(error("Extension address must have a fixed host and path"));
    }
    match (url.scheme(), url.host_str()) {
        ("https", _) | ("http", Some("127.0.0.1" | "[::1]")) => Ok(url),
        _ => Err(error("An extension requires HTTPS or literal loopback HTTP")),
    }
}

fn valid_tool_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// No user interaction or delegation. Decline every form without content,
/// and reject the whole batch if any input was not advertised.
fn input_responses(requests: InputRequests) -> Result<InputResponses> {
    if requests.is_empty() || requests.len() > MAX_INPUTS {
        return Err(error("Invalid extension input count"));
    }
    requests.into_iter().map(|(key, request)| match request {
        InputRequest::Elicitation(req) if !key.is_empty() && key.len() <= 1024
            && matches!(req.params, ElicitRequestParams::FormElicitationParams { .. }) =>
            Ok((key, serde_json::json!({"action":"decline"}))),
        _ => Err(error("Unsupported extension input request")),
    }).collect()
}

/// Cooperative cancellation token signalled on live revocation to abort
/// stalled or in-flight upstream extension calls immediately.
#[derive(Clone, Default)]
pub struct CancellationToken {
    state: Arc<Mutex<CancelState>>,
}

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    wakers: Vec<std::task::Waker>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cancelled
    }

    pub fn cancel(&self) {
        let wakers = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.cancelled {
                return;
            }
            guard.cancelled = true;
            std::mem::take(&mut guard.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    fn register_waker(&self, waker: &std::task::Waker) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.cancelled {
            return true;
        }
        if !guard.wakers.iter().any(|existing| existing.will_wake(waker)) {
            guard.wakers.push(waker.clone());
        }
        false
    }
}

struct CancelRace<'a, F> {
    token: &'a CancellationToken,
    future: Pin<&'a mut F>,
}

impl<T, F: Future<Output = T>> Future for CancelRace<'_, F> {
    type Output = Result<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.token.register_waker(cx.waker()) {
            return Poll::Ready(Err(error("Extension call cancelled due to revocation")));
        }
        self.future.as_mut().poll(cx).map(Ok)
    }
}

impl Session {
    pub fn open(address: &str, bearer_env: Option<&str>, header_env: &BTreeMap<String, String>) -> Result<Self> {
        Self::open_cancellable(address, bearer_env, header_env, None)
    }

    pub fn open_cancellable(
        address: &str,
        bearer_env: Option<&str>,
        header_env: &BTreeMap<String, String>,
        cancel: Option<&CancellationToken>,
    ) -> Result<Self> {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(error("Extension call cancelled due to revocation"));
        }
        let endpoint = endpoint(address)?;
        crate::validate_header_env(address, header_env, bearer_env.is_some())?;
        if bearer_env.is_some() && endpoint.scheme() != "https" {
            return Err(error("A credential requires an authenticated HTTPS endpoint"));
        }
        let bearer = bearer_env.map(|key| std::env::var(key)
            .map_err(|_| error("Configured extension credential is unavailable"))).transpose()?;
        let headers = resolve_headers(header_env, |name| std::env::var(name).ok())?;
        Self::connect(endpoint, bearer, headers, cancel)
    }

    fn connect(
        endpoint: Url,
        bearer: Option<String>,
        headers: HeaderMap,
        cancel: Option<&CancellationToken>,
    ) -> Result<Self> {
        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never()).no_proxy()
            .tls_backend_preconfigured(https_tls()?)
            .connect_timeout(Duration::from_secs(4)).timeout(REQUEST_DEADLINE).build()
            .map_err(|_| error("Cannot initialize the extension transport"))?;
        let mut config = StreamableHttpClientTransportConfig::with_uri(endpoint.as_str())
            .max_concurrent_requests(1)
            .reinit_on_expired_session(false)
            .max_json_response_size(MAX_BYTES)
            .max_sse_event_size(MAX_BYTES)
            .max_error_response_size(4096)
            .custom_headers(headers.into_iter()
                .filter_map(|(name, value)| Some((name?, value)))
                .collect::<HashMap<_, _>>());
        config.retry_config = Arc::new(NeverRetry::default());
        if let Some(secret) = bearer { config = config.auth_header(secret); }
        let mut this = Self { service: None, runtime: runtime()?, child: None };
        // The SDK transport spawns its worker, so it is built inside the runtime.
        this.serve(|| StreamableHttpClientTransport::with_client(client, config), cancel)?;
        Ok(this)
    }

    /// One contained child per session. The executable is hashed through a
    /// held handle and compared with the pin before launch, then re-checked
    /// after launch. At most four stdio sessions are live; a fifth is
    /// refused, never queued.
    #[allow(dead_code)]
    pub fn open_stdio(spec: &StdioSpec, launcher: &dyn StdioLauncher,
        resolve: &dyn Fn(&str) -> Option<OsString>) -> Result<Self> {
        Self::open_stdio_cancellable(spec, launcher, resolve, None)
    }

    pub fn open_stdio_cancellable(
        spec: &StdioSpec,
        launcher: &dyn StdioLauncher,
        resolve: &dyn Fn(&str) -> Option<OsString>,
        cancel: Option<&CancellationToken>,
    ) -> Result<Self> {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(error("Extension call cancelled due to revocation"));
        }
        spec.validate()?;
        let slot = stdio::SessionSlot::acquire()?;
        let environment = stdio::child_environment(spec, resolve)?;
        let executable = Path::new(&spec.executable);
        let cwd = match spec.cwd.as_deref() {
            Some(cwd) => Path::new(cwd),
            None => executable.parent().ok_or_else(|| error("Stdio extension executable has no directory"))?,
        };
        stdio::check_ancestors(cwd)?;
        let mut pin = stdio::PinnedExecutable::open(executable)?;
        if pin.sha256()? != spec.executable_sha256 {
            return Err(error("Stdio extension executable changed; local reapproval required"));
        }
        let launch = StdioLaunch { executable, arguments: &spec.args, cwd, environment: &environment };
        let child = launcher.launch(&launch).map_err(|_| error("Cannot start the stdio extension"))?;
        let owner = StdioOwner { child: Arc::new(Mutex::new(child)), stderr: Arc::default(), _slot: slot };
        // On failure the owner is dropped here, which stops the child.
        pin.verify_unchanged()?;
        drop(pin);
        let (reader, writer) = (owner.reader(), owner.writer());
        let mut this = Self { service: None, runtime: runtime()?, child: Some(owner) };
        this.serve(|| AsyncRwTransport::new_client(reader, writer).with_max_line_length(MAX_BYTES), cancel)?;
        Ok(this)
    }

    /// The shared handshake for every transport: discovery first, then one
    /// legacy `initialize` only for a server the SDK classifies as legacy.
    /// Discovery and initialization are read-only, so the fallback cannot
    /// repeat an effect.
    fn serve<T, E, A>(&mut self, transport: impl FnOnce() -> T, cancel: Option<&CancellationToken>) -> Result<()>
    where T: IntoTransport<RoleClient, E, A>, E: std::error::Error + Send + Sync + 'static {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(error("Extension call cancelled due to revocation"));
        }
        // Une extension peut répondre par une tâche : elle est attendue ici.
        let mut capabilities = ClientCapabilities::default();
        capabilities.elicitation = Some(ElicitationCapability::new().with_form(Default::default()));
        capabilities.extensions = Some([(TASKS_EXTENSION_ID.to_owned(), Default::default())].into());
        let identity = ClientConfig::new(capabilities,
            Implementation::new("agent-bridge", env!("CARGO_PKG_VERSION")))
            .with_protocol_version(ProtocolVersion::V_2026_07_28);
        let lifecycle = ClientLifecycleMode::Auto {
            preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            legacy_version: Some(ProtocolVersion::LATEST_WITH_INITIALIZE),
        };
        let service = self.runtime.block_on(async {
            let fut = tokio::time::timeout(OPEN_DEADLINE, identity.serve_with_lifecycle(transport(), lifecycle));
            match cancel {
                Some(token) => {
                    tokio::pin!(fut);
                    CancelRace { token, future: fut }.await
                }
                None => Ok(fut.await),
            }
        })?
            .map_err(|_| error("Extension did not complete the MCP handshake in time"))?
            .map_err(|_| error("Extension refused or failed the MCP handshake"))?;
        self.service = Some(service);
        let served = self.service()?.peer_info()
            .is_some_and(|info| ProtocolVersion::KNOWN_VERSIONS.contains(&info.protocol_version)
                && info.capabilities.tools.is_some());
        if !served {
            return Err(error("Extension protocol version or tool capability unsupported"));
        }
        Ok(())
    }

    /// Bytes the stdio child wrote to stderr so far; never their content.
    pub fn stderr_bytes(&self) -> Option<u64> {
        self.child.as_ref().map(|owner| lock(&owner.stderr).bytes)
    }

    /// The protocol version negotiated with the extension.
    pub fn protocol_version(&self) -> String {
        self.service.as_ref().and_then(|service| service.peer_info())
            .map(|info| info.protocol_version.to_string()).unwrap_or_default()
    }

    fn service(&self) -> Result<&RunningService<RoleClient, ClientConfig>> {
        self.service.as_ref().ok_or_else(|| error("Extension session closed"))
    }

    #[allow(dead_code)]
    fn run<T, F>(&self, future: F) -> Result<T>
    where F: Future<Output = std::result::Result<T, rmcp::ServiceError>> {
        self.run_cancellable(future, None)
    }

    fn run_cancellable<T, F>(&self, future: F, cancel: Option<&CancellationToken>) -> Result<T>
    where F: Future<Output = std::result::Result<T, rmcp::ServiceError>> {
        self.run_until(future, cancel, Instant::now() + REQUEST_DEADLINE)
    }

    fn run_until<T, F>(&self, future: F, cancel: Option<&CancellationToken>, deadline: Instant) -> Result<T>
    where F: Future<Output = std::result::Result<T, rmcp::ServiceError>> {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(error("Extension call cancelled due to revocation"));
        }
        let limit = deadline.saturating_duration_since(Instant::now()).min(REQUEST_DEADLINE);
        if limit.is_zero() { return Err(error("Extension did not finish in time")); }
        self.runtime.block_on(async {
            let fut = tokio::time::timeout(limit, future);
            match cancel {
                Some(token) => {
                    tokio::pin!(fut);
                    CancelRace { token, future: fut }.await
                }
                None => Ok(fut.await),
            }
        })?
            .map_err(|_| error("Extension did not return a confirmed response"))?
            .map_err(|_| error("Extension returned an error or an unconfirmed reply"))
    }

    /// Lists one page. Every descriptor is returned as JSON for pinning.
    fn page_cancellable(&self, cursor: Option<String>, cancel: Option<&CancellationToken>) -> Result<(Vec<Value>, Option<String>)> {
        let params = cursor.map(|c| PaginatedRequestParams::default().with_cursor(Some(c)));
        let listed = self.run_cancellable(self.service()?.list_tools(params), cancel)?;
        let tools = listed.tools.iter().map(serde_json::to_value).collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| error("Invalid remote MCP descriptor"))?;
        Ok((tools, listed.next_cursor.map(|cursor| cursor.to_string())))
    }

    #[allow(dead_code)]
    fn page(&self, cursor: Option<String>) -> Result<(Vec<Value>, Option<String>)> {
        self.page_cancellable(cursor, None)
    }

    /// One confirmed MCP tools/list traversal, without tool invocation or
    /// registry mutation. Bounded to 16 pages and 256 unique tool names.
    pub fn catalog(&mut self) -> Result<Vec<Value>> {
        self.catalog_cancellable(None)
    }

    pub fn catalog_cancellable(&mut self, cancel: Option<&CancellationToken>) -> Result<Vec<Value>> {
        use std::collections::BTreeSet;
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(error("Extension call cancelled due to revocation"));
        }
        let mut cursor = None;
        let mut seen_cursors = BTreeSet::<String>::new();
        let mut names = BTreeSet::<String>::new();
        let mut entries = Vec::new();
        for _ in 0..16 {
            let (tools, next) = self.page_cancellable(cursor, cancel)?;
            for tool in tools {
                let name = tool.get("name").and_then(Value::as_str)
                    .ok_or_else(|| error("Remote MCP tool has no name"))?;
                if !valid_tool_name(name) || !names.insert(name.to_owned()) || entries.len() >= 256 {
                    return Err(error("Remote MCP catalog is ambiguous or too large"));
                }
                if serde_json::to_vec(&tool).map_err(|_| error("Invalid remote MCP descriptor"))?.len() > 64 * 1024 {
                    return Err(error("Remote MCP descriptor exceeds bound"));
                }
                entries.push(tool);
            }
            match next {
                None => return Ok(entries),
                Some(next) if !next.is_empty() && next.len() <= 4096 && seen_cursors.insert(next.clone()) => {
                    cursor = Some(next);
                }
                Some(_) => return Err(error("Invalid or repeated MCP pagination cursor")),
            }
        }
        Err(error("Remote MCP tool catalog exceeds pagination limit"))
    }

    pub fn tool(&mut self, name: &str) -> Result<Value> {
        self.tool_cancellable(name, None)
    }

    pub fn tool_cancellable(&mut self, name: &str, cancel: Option<&CancellationToken>) -> Result<Value> {
        let mut cursor = None;
        let mut found = None;
        for _ in 0..16 {
            let (tools, next) = self.page_cancellable(cursor, cancel)?;
            for entry in tools {
                if entry["name"].as_str() == Some(name) && found.replace(entry).is_some() {
                    return Err(error("Ambiguous extension tool name"));
                }
            }
            match next {
                None => return found.ok_or_else(|| error("Extension tool not found")),
                Some(next) if !next.is_empty() && next.len() <= 4096 => cursor = Some(next),
                Some(_) => return Err(error("Invalid extension pagination")),
            }
        }
        Err(error("Extension catalog exceeds pagination limit"))
    }

    fn traced<P: RequestParamsMeta>(&self, trace: Option<TraceSource>, mut params: P) -> P {
        if let Some((parent, state)) = trace.and_then(|child| child()) {
            params.set_traceparent(&parent);
            // Only contained stdio children may receive opaque vendor state.
            // HTTP adapters are restricted to public documentation searches.
            if let Some(state) = state.filter(|_| self.child.is_some()) {
                params.set_tracestate(&state);
            }
        }
        params
    }

    /// Only an explicit modern MRTR result permits another `tools/call`.
    /// All rounds share one deadline and keep the original tool and arguments.
    #[allow(dead_code)]
    pub fn call_tool(&mut self, name: &str, arguments: Map<String, Value>) -> Result<Value> {
        self.call_tool_cancellable(name, arguments, None)
    }

    pub fn call_tool_cancellable(&mut self, name: &str, arguments: Map<String, Value>, cancel: Option<&CancellationToken>) -> Result<Value> {
        let deadline = Instant::now() + REQUEST_DEADLINE;
        let service = self.service()?;
        let original = service.peer_info().filter(|info| info.protocol_version == ProtocolVersion::V_2026_07_28)
            .map(|_| arguments.clone());
        if !valid_tool_name(name) { return Err(error("Extension request name cannot be routed")); }
        let trace = OUTBOUND_TRACE.take();
        let params = CallToolRequestParams::new(name.to_owned()).with_arguments(arguments);
        match self.run_cancellable(service.call_tool_once(self.traced(trace, params)), cancel)? {
            CallToolResponse::InputRequired(mut input) => {
                let args = original.ok_or_else(|| error("Unsupported legacy extension continuation"))?;
                let mut sent = std::collections::HashSet::new();
                for _ in 1..DEFAULT_MRTR_MAX_ROUNDS {
                    let responses = input.input_requests.map(input_responses).transpose()?;
                    if input.request_state.is_none() && responses.is_none()
                        || input.request_state.as_ref().is_some_and(|s| s.is_empty() || s.len() > 64 * 1024)
                        || !sent.insert((input.request_state.clone(), responses.clone())) {
                        return Err(error("Invalid or repeated extension continuation"));
                    }
                    if responses.is_none() {
                        self.run_until(async { tokio::time::sleep(Duration::from_millis(50)).await; Ok(()) }, cancel, deadline)?;
                    }
                    let mut next = CallToolRequestParams::new(name.to_owned()).with_arguments(args.clone());
                    next.request_state = input.request_state;
                    next.input_responses = responses;
                    match self.run_until(service.call_tool_once(self.traced(trace, next)), cancel, deadline)? {
                        CallToolResponse::InputRequired(more) => input = more,
                        result => return self.finish_call(result, cancel, trace),
                    }
                }
                Err(error("Extension exceeded the continuation limit"))
            }
            result => self.finish_call(result, cancel, trace),
        }
    }

    fn finish_call(&self, response: CallToolResponse, cancel: Option<&CancellationToken>, trace: Option<TraceSource>) -> Result<Value> {
        match response {
            CallToolResponse::Complete(result) => Self::encode_result(result),
            CallToolResponse::Task(created) => self.await_task(created.task, cancel, TASK_DEADLINE, trace),
            _ => Err(error("Unsupported extension reply")),
        }
    }

    fn encode_result(result: CallToolResult) -> Result<Value> {
        serde_json::to_value(result).map_err(|_| error("Invalid extension tool result"))
    }

    fn await_task(&self, mut task: Task, cancel: Option<&CancellationToken>, budget: Duration, trace: Option<TraceSource>) -> Result<Value> {
        // L'extension n'est définie qu'en 2026-07-28 et seulement si le serveur l'annonce.
        let service = self.service()?;
        let negotiated = service.peer_info().is_some_and(|info|
            info.protocol_version == ProtocolVersion::V_2026_07_28 && info.capabilities.supports_tasks());
        if !negotiated { return Err(error("Extension returned a task it did not negotiate")); }
        // The opaque ID must round-trip unchanged in Mcp-Name as well as JSON.
        let id = &task.task_id;
        if id.is_empty() || id.len() > 1024 || id.trim() != id || id.chars().any(char::is_control) {
            return Err(error("Extension returned an invalid task identifier"));
        }
        let outcome = self.poll_task(&mut task, cancel, Instant::now() + budget, trace);
        // Une tâche négociée encore ouverte après un échec reçoit au plus une
        // demande d'annulation. Une révocation interdit tout nouveau suivi.
        if !task.status.is_terminal() && !cancel.is_some_and(CancellationToken::is_cancelled) {
            let params = self.traced(trace, CancelTaskParams::new(task.task_id));
            let _ = self.run_until(service.cancel_task(params), cancel, Instant::now() + CANCEL_DEADLINE);
        }
        outcome
    }

    /// Interroge `tasks/get` au rythme proposé (borné) jusqu'à un état final.
    fn poll_task(&self, task: &mut Task, cancel: Option<&CancellationToken>, deadline: Instant, trace: Option<TraceSource>) -> Result<Value> {
        let mut answered = std::collections::BTreeSet::new();
        loop {
            match task.status {
                TaskStatus::Working | TaskStatus::InputRequired => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    let wait = Duration::from_millis(task.poll_interval_ms.unwrap_or(1000).clamp(250, 5000));
                    if !left.is_zero() {
                        self.run_cancellable(async { tokio::time::sleep(wait.min(left)).await; Ok(()) }, cancel)?;
                    }
                }
                // A completed seed has no result until the first tasks/get.
                TaskStatus::Completed => {}
                _ => return Err(error("Extension task failed or was cancelled")),
            }
            let params = self.traced(trace, GetTaskParams::new(task.task_id.clone()));
            let reply = self.run_until(self.service()?.get_task(params), cancel, deadline)?;
            if !reply.result_type.is_complete() {
                return Err(error("Extension returned an incomplete task poll"));
            }
            let polled = reply.task;
            if polled.task.task_id != task.task_id || task.status.is_terminal() && task.status != polled.task.status {
                return Err(error("Extension returned an inconsistent task"));
            }
            *task = polled.task;
            if let TaskPayload::InputRequired { input_requests } = polled.payload {
                // Updates are eventually consistent. Never resend an acknowledged key.
                let mut responses = input_responses(input_requests)?;
                responses.retain(|key, _| answered.insert(key.clone()));
                if answered.len() > MAX_INPUTS { return Err(error("Extension task exceeded the input limit")); }
                if !responses.is_empty() {
                    let update = UpdateTaskParams::new(task.task_id.clone(), responses);
                    self.run_until(self.service()?.update_task(self.traced(trace, update)), cancel, deadline)?;
                }
            } else if let TaskPayload::Completed { mut result } = polled.payload {
                // Comme pour une réponse directe, un résultat sans contenu reste valide.
                if !result.contains_key("content") && result.keys().all(|k| k == "_meta" || k == "resultType") {
                    result.insert("content".into(), Value::Array(Vec::new()));
                }
                return Self::encode_result(serde_json::from_value(Value::Object(result))
                    .map_err(|_| error("Invalid extension tool result"))?);
            }
        }
    }
}

type TraceSource = fn() -> Option<(String, Option<String>)>;
thread_local! {
    static OUTBOUND_TRACE: std::cell::Cell<Option<TraceSource>> = const { std::cell::Cell::new(None) };
}

/// Derive a fresh child per request within the next synchronous tool call only.
/// Restore the surrounding scope even when the call unwinds.
pub fn with_outbound_trace<T>(trace: Option<TraceSource>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<TraceSource>);
    impl Drop for Restore {
        fn drop(&mut self) { OUTBOUND_TRACE.set(self.0.take()); }
    }
    let _restore = Restore(OUTBOUND_TRACE.replace(trace));
    f()
}

/// Maps transport, pin, and protocol failures to fixed static error classes
/// so diagnostics and test reports never leak raw URLs, secrets, or paths.
pub(crate) fn classify_error(err: &std::io::Error) -> &'static str {
    let message = err.to_string();
    if message.contains("executable changed") || message.contains("executable pin") {
        return "executable_pin_mismatch";
    }
    if message.contains("executable is unavailable")
        || message.contains("not a regular file")
        || message.contains("not a native console image")
        || message.contains("link or reparse point")
        || message.contains("directory another user can replace")
        || message.contains("ownership or mode is unsafe")
        || message.contains("exceeds the size bound")
        || message.contains("no valid SystemRoot")
        || message.contains("no usable PATH")
        || message.contains("Cannot start the stdio extension")
        || message.contains("executable has no directory")
    {
        return "executable_unavailable";
    }
    if message.contains("credential is unavailable")
        || message.contains("credential exceeds")
        || message.contains("credential is invalid")
        || message.contains("variable is unavailable")
        || message.contains("variable exceeds")
    {
        return "credential_unavailable";
    }
    if message.contains("Too many stdio extensions") {
        return "concurrency_limit";
    }
    if message.contains("in time")
        || message.contains("did not return a confirmed response")
        || err.kind() == std::io::ErrorKind::TimedOut
    {
        return "timeout";
    }
    if message.contains("cancelled due to revocation")
        || err.kind() == std::io::ErrorKind::Interrupted
    {
        return "revoked_cancelled";
    }
    if message.contains("MCP handshake")
        || message.contains("protocol version or tool capability unsupported")
    {
        return "handshake_failed";
    }
    if message.contains("Remote MCP")
        || message.contains("pagination")
        || message.contains("descriptor")
    {
        return "catalog_failed";
    }
    "transport_error"
}

impl Drop for Session {
    fn drop(&mut self) {
        // A bounded close lets the SDK end a legacy session with DELETE.
        if let Some(mut service) = self.service.take() {
            self.runtime.block_on(async {
                let _ = service.close_with_timeout(Duration::from_secs(3)).await;
            });
        }
        // Then stdin is closed and the child gets a bounded grace period
        // before the contained tree is terminated.
        drop(self.child.take());
    }
}

fn runtime() -> Result<Runtime> {
    Ok(Runtime(Some(tokio::runtime::Builder::new_current_thread().enable_all().build()
        .map_err(|_| error("Cannot initialize the extension transport"))?)))
}

fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

type SharedChild = Arc<Mutex<Box<dyn StdioChild>>>;

/// Owns one launched child and its live-session slot.
struct StdioOwner {
    child: SharedChild,
    stderr: Arc<Mutex<StderrTail>>,
    _slot: stdio::SessionSlot,
}

impl StdioOwner {
    fn reader(&self) -> PipeReader {
        PipeReader { child: self.child.clone(), stderr: self.stderr.clone(), idle: Idle::default() }
    }

    fn writer(&self) -> PipeWriter { PipeWriter { child: self.child.clone(), idle: Idle::default() } }

    fn finished_within(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            {
                let mut child = lock(&self.child);
                drain_stderr(&mut **child, &self.stderr);
                if child.finish().unwrap_or(false) { return true; }
            }
            if Instant::now() >= deadline { return false; }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for StdioOwner {
    /// Close stdin, wait up to 2 s, terminate the contained tree, wait up to
    /// 2 s more. Termination also runs after a clean exit so that no
    /// descendant outlives the session.
    fn drop(&mut self) {
        lock(&self.child).close_stdin();
        let exited = self.finished_within(Duration::from_secs(2));
        let _ = lock(&self.child).terminate();
        if !exited { self.finished_within(Duration::from_secs(2)); }
    }
}

fn drain_stderr(child: &mut dyn StdioChild, tail: &Mutex<StderrTail>) {
    let mut buffer = [0u8; 4096];
    for _ in 0..16 {
        match child.read_stderr(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(read) => lock(tail).push(&buffer[..read]),
        }
    }
}

/// Polls an idle pipe again after a short timer: 1 ms, doubling to 10 ms.
#[derive(Default)]
struct Idle {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    backoff_ms: u64,
}

impl Idle {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(sleep) = self.sleep.as_mut() {
            ready!(sleep.as_mut().poll(cx));
            self.sleep = None;
        }
        Poll::Ready(())
    }

    fn arm(&mut self) {
        self.backoff_ms = (self.backoff_ms * 2).clamp(1, 10);
        self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(self.backoff_ms))));
    }

    fn reset(&mut self) { self.backoff_ms = 0; }
}

/// Child stdout as an async reader. `Ok(0)` from the child is end of file.
/// Each read also drains stderr into the bounded tail.
struct PipeReader {
    child: SharedChild,
    stderr: Arc<Mutex<StderrTail>>,
    idle: Idle,
}

impl AsyncRead for PipeReader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 { return Poll::Ready(Ok(())); }
        loop {
            ready!(self.idle.poll_ready(cx));
            let this = &mut *self;
            let result = {
                let mut child = lock(&this.child);
                drain_stderr(&mut **child, &this.stderr);
                child.read_stdout(buf.initialize_unfilled())
            };
            match result {
                Ok(read) => {
                    buf.advance(read);
                    this.idle.reset();
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => this.idle.arm(),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

/// Child stdin as an async writer; shutdown closes stdin.
struct PipeWriter {
    child: SharedChild,
    idle: Idle,
}

impl AsyncWrite for PipeWriter {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        loop {
            ready!(self.idle.poll_ready(cx));
            let this = &mut *self;
            let result = lock(&this.child).write_stdin(buf);
            match result {
                Ok(0) => this.idle.arm(),
                Ok(written) => {
                    this.idle.reset();
                    return Poll::Ready(Ok(written));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => this.idle.arm(),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> { Poll::Ready(Ok(())) }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        lock(&self.child).close_stdin();
        Poll::Ready(Ok(()))
    }
}

fn resolve_headers(references: &BTreeMap<String, String>, mut resolve: impl FnMut(&str) -> Option<String>) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    let mut total = 0usize;
    for (name, variable) in references {
        let secret = resolve(variable).ok_or_else(|| error("Configured extension header credential is unavailable"))?;
        total = total.saturating_add(name.len()).saturating_add(secret.len());
        if secret.is_empty() || secret.len() > 8192 || total > 16 * 1024 {
            return Err(error("Configured extension header credential exceeds its byte budget"));
        }
        let mut value = HeaderValue::from_str(&secret).map_err(|_| error("Configured extension header credential is invalid"))?;
        value.set_sensitive(true);
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| error("Invalid extension header name"))?;
        headers.insert(name, value);
    }
    Ok(headers)
}

#[cfg(test)]
mod header_tests {
    use super::*;

    #[test]
    fn header_env_values_are_sensitive_and_redacted_from_debug() {
        let references = BTreeMap::from([("X-Api-Key".into(), "AGENT_BRIDGE_EXTENSION_TEST_KEY".into())]);
        crate::validate_header_env("https://example.invalid/mcp", &references, false).unwrap();
        let headers = resolve_headers(&references, |name| {
            assert_eq!(name, "AGENT_BRIDGE_EXTENSION_TEST_KEY"); Some("fixture-only-key".into())
        }).unwrap();
        assert_eq!(headers["x-api-key"], "fixture-only-key");
        assert!(headers["x-api-key"].is_sensitive());
        assert!(!format!("{headers:?}").contains("fixture-only-key"));
        // This fixture never sends a request or reads a real environment secret.
    }

    #[test]
    fn silent_extension_server_fails_within_the_request_deadline() {
        // The listener accepts the connection and never answers.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://127.0.0.1:{}/mcp", listener.local_addr().unwrap().port());
        let holder = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(20));
            drop(stream);
        });
        let started = std::time::Instant::now();
        let error = Session::open(&address, None, &BTreeMap::new()).err().expect("a silent server must fail");
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_secs(11), "the deadline must bound the wait, not skip it: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(18), "the request deadline was not enforced: {elapsed:?}");
        assert!(!error.to_string().contains("127.0.0.1"), "{error}");
        drop(holder);
    }

    #[test]
    fn header_env_missing_injected_and_oversized_values_fail_before_network() {
        let references = BTreeMap::from([("X-Api-Key".into(), "AGENT_BRIDGE_EXTENSION_TEST_KEY".into())]);
        assert!(resolve_headers(&references, |_| None).is_err());
        for value in ["".to_owned(), "key\r\nX-Injected: value".into(), "x".repeat(8193)] {
            let error = resolve_headers(&references, |_| Some(value.clone())).unwrap_err();
            assert!(!error.to_string().contains(&value) || value.is_empty());
        }
        let too_many_bytes = BTreeMap::from([
            ("X-Key-One".into(), "AGENT_BRIDGE_EXTENSION_TEST_ONE".into()),
            ("X-Key-Two".into(), "AGENT_BRIDGE_EXTENSION_TEST_TWO".into()),
            ("X-Key-Three".into(), "AGENT_BRIDGE_EXTENSION_TEST_THREE".into()),
        ]);
        assert!(resolve_headers(&too_many_bytes, |_| Some("x".repeat(6000))).is_err());
    }
}

/// Bounded, redirect-free, proxy-free HTTPS GET reader for explicitly
/// allowlisted documentary archives (e.g. remote Agent Skills ZIPs).
pub fn fetch_https_bytes(raw_url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    fetch_https(clean_https_url(raw_url)?, max_bytes, None, Duration::from_secs(20))
        .map(|(bytes, _)| bytes)
}

static CIMD_DNS_BUSY: AtomicBool = AtomicBool::new(false);
struct CimdDnsPermit;
impl CimdDnsPermit {
    fn try_acquire() -> Option<Self> {
        CIMD_DNS_BUSY.compare_exchange(false,true,Ordering::Acquire,Ordering::Relaxed).ok().map(|_|Self)
    }
}
impl Drop for CimdDnsPermit {
    fn drop(&mut self) { CIMD_DNS_BUSY.store(false,Ordering::Release); }
}

/// Fetch CIMD over HTTPS only after all DNS answers are public. Pin the
/// connection to a checked address rather than resolving the host again.
/// The optional deadline permits only short, in-memory reuse.
pub fn fetch_public_https_bytes(raw_url: &str, max_bytes: usize) -> Result<(Vec<u8>, Option<Instant>)> {
    use std::net::ToSocketAddrs;
    let url = clean_https_url(raw_url)?;
    let host = url.domain().ok_or_else(|| error("Remote HTTPS URL requires a domain name"))?.to_owned();
    let target = (host.clone(), url.port_or_known_default().unwrap_or(443));
    let permit = CimdDnsPermit::try_acquire().ok_or_else(|| error("CIMD DNS resolver is busy"))?;
    let (sender, receiver) = std::sync::mpsc::channel();
    // A caller timeout does not cancel the OS resolver. The worker owns the slot.
    std::thread::Builder::new().spawn(move || {
        let _permit = permit;
        let _ = sender.send(target.to_socket_addrs().map(Vec::from_iter));
    })?;
    let addrs = receiver.recv_timeout(Duration::from_secs(2)).ok().and_then(|r| r.ok())
        .ok_or_else(|| error("Remote HTTPS host does not resolve"))?;
    if addrs.is_empty() {
        return Err(error("Remote HTTPS host does not resolve"));
    }
    if !addrs.iter().all(|a| public_ip(a.ip())) {
        return Err(error("Remote HTTPS host resolves to a non-public address"));
    }
    fetch_https(url, max_bytes, Some((host, addrs)), Duration::from_secs(5))
}

/// Reject local, private and special-use addresses, including embedded IPv4.
pub(crate) fn public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    match ip {
        IpAddr::V4(a) => {
            let [o0, o1, o2, _] = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_broadcast()
                || a.is_documentation() || a.is_unspecified() || a.is_multicast()
                || o0 == 0 || o0 >= 240 || (o0 == 100 && o1 & 0xc0 == 64)
                || (o0 == 198 && o1 & 0xfe == 18) || (o0 == 192 && o1 == 0 && o2 == 0)
                || (o0 == 192 && o1 == 88 && o2 == 99))
        }
        IpAddr::V6(a) => {
            let seg = a.segments();
            let embedded = |hi: u16, lo: u16| IpAddr::V4(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
            if let Some(v4) = a.to_ipv4_mapped() { return public_ip(IpAddr::V4(v4)); }
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] { return public_ip(embedded(seg[6], seg[7])); }
            if seg[0] == 0x2002 { return public_ip(embedded(seg[1], seg[2])); }
            // Reject special-use ranges within the global-unicast prefix.
            seg[0] & 0xe000 == 0x2000
                && !(seg[0] == 0x2001 && (seg[1] < 0x200 || seg[1] == 0xdb8))
        }
    }
}

fn clean_https_url(raw_url: &str) -> Result<Url> {
    let url = Url::parse(raw_url).map_err(|_| error("Invalid remote HTTPS URL"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return Err(error("Remote download requires a clean HTTPS URL without credentials or fragment"));
    }
    Ok(url)
}

fn fetch_https(url: Url, max_bytes: usize, pin: Option<(String, Vec<std::net::SocketAddr>)>,
    timeout: Duration) -> Result<(Vec<u8>, Option<Instant>)> {
    if max_bytes == 0 || max_bytes > 32 * 1024 * 1024 {
        return Err(error("Invalid maximum remote archive byte limit"));
    }
    let started = Instant::now();
    let deadline = started + timeout;
    let pinned = pin.is_some();
    let mut builder = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .tls_backend_preconfigured(https_tls()?)
        .connect_timeout(Duration::from_secs(5).min(timeout))
        .timeout(timeout);
    if let Some((host, addrs)) = pin { builder = builder.resolve_to_addrs(&host, &addrs); }
    let client = builder.build()
        .map_err(|_| error("Cannot initialize HTTPS download client"))?;
    let request = client.get(url);
    let request = if pinned {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Err(error("Remote HTTPS download timed out")); }
        request.header(reqwest::header::CACHE_CONTROL, "no-cache")
            .header(reqwest::header::ACCEPT, "application/json").timeout(remaining)
    } else { request };
    let response = request.send()
        .map_err(|_| error("Remote HTTPS archive request failed"))?;
    if response.status().is_redirection() {
        return Err(error("Remote HTTPS redirects are forbidden"));
    }
    if !response.status().is_success() || pinned && response.status()!=reqwest::StatusCode::OK {
        return Err(error("Remote HTTPS server returned non-success status"));
    }
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Remote HTTPS archive exceeds maximum byte limit",
            ));
        }
    }
    let reuse_until = if pinned { cimd_cache_until(response.headers(), started) } else { None };
    Ok((read_https_body(response, max_bytes, pinned.then_some(deadline))?, reuse_until))
}

fn cimd_cache_until(headers: &HeaderMap, started: Instant) -> Option<Instant> {
    use reqwest::header::{AGE, CACHE_CONTROL, VARY};
    if headers.contains_key(VARY) { return None; }
    let delta = |value: &str| -> Option<u64> {
        value.bytes().all(|b|b.is_ascii_digit()).then(|| value.parse().ok()).flatten()
    };
    let mut ages = headers.get_all(AGE).iter();
    let age = delta(ages.next()?.to_str().ok()?)?;
    if ages.next().is_some() { return None; }
    let mut max_age = None;
    for value in headers.get_all(CACHE_CONTROL).iter() {
        for part in value.to_str().ok()?.split(',').map(str::trim) {
            if let Some((key,value))=part.split_once('=') {
                if !key.eq_ignore_ascii_case("max-age") || max_age.replace(delta(value)?).is_some() {
                    return None;
                }
            } else if !["public","immutable","must-revalidate"].iter().any(|d|part.eq_ignore_ascii_case(d)) {
                return None;
            }
        }
    }
    // Measuring from the request start charges all transit and lock wait.
    let remaining = max_age?.checked_sub(age)?.min(60);
    (remaining>0).then(|| started+Duration::from_secs(remaining))
}

fn read_https_body(body: impl Read, max_bytes: usize, deadline: Option<Instant>) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut body = body.take((max_bytes as u64).saturating_add(1));
    let incomplete = |_| error("Incomplete remote HTTPS archive download");
    if let Some(deadline)=deadline {
        let mut chunk=[0u8;8192];
        loop {
            let read=body.read(&mut chunk).map_err(incomplete)?;
            if Instant::now()>=deadline { return Err(error("Remote HTTPS download timed out")); }
            if read==0 { break; }
            bytes.extend_from_slice(&chunk[..read]);
        }
    } else {
        body.read_to_end(&mut bytes).map_err(incomplete)?;
    }
    if bytes.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Remote HTTPS archive exceeds maximum byte limit",
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod modern_tests {
    use super::*;

    #[test]
    fn cimd_fetch_accepts_only_public_addresses() {
        for (ip, public) in [("93.184.215.14", true), ("2606:4700::1111", true),
            ("127.0.0.1", false), ("10.1.2.3", false), ("172.16.0.1", false), ("192.168.1.1", false),
            ("169.254.169.254", false), ("100.64.0.1", false), ("0.0.0.0", false), ("198.18.0.1", false),
            ("::1", false), ("fd00::1", false), ("fe80::1", false), ("::ffff:10.0.0.1", false),
            ("64:ff9b::a9fe:a9fe", false), ("2002:7f00:1::", false), ("::7f00:1", false),
            ("64:ff9b::808:808", true), ("64:ff9b:1:7f00:0:100:808:808", false), ("::ffff:0:7f00:1", false),
            ("fec0::1", false), ("100::1", false), ("4000::1", false), ("2001::1", false),
            ("2001:2::1", false), ("192.88.99.1", false)] {
            assert_eq!(public_ip(ip.parse().unwrap()), public, "{ip}");
        }
        assert!(fetch_public_https_bytes("https://127.0.0.1/client.json", 1024).is_err());
        assert!(fetch_public_https_bytes("http://example.com/client.json", 1024).is_err());
        let permit=CimdDnsPermit::try_acquire().unwrap();
        assert!(CimdDnsPermit::try_acquire().is_none());
        drop(permit);
        assert!(CimdDnsPermit::try_acquire().is_some());
    }

    #[test]
    fn https_body_budget_includes_end_of_stream() {
        let now = Instant::now();
        let future=Some(now+Duration::from_secs(60));
        assert_eq!(read_https_body(&b"{}"[..], 2, future).unwrap(), b"{}");
        assert!(read_https_body(&b"{}"[..], 1, future).is_err());
        assert!(read_https_body(&b""[..], 2, Some(now)).is_err());
    }

    #[test]
    fn cimd_cache_reuses_only_bounded_fresh_responses() {
        let sent=Instant::now();
        for (control,age,vary,seconds) in [
            ("public, max-age=300",Some("10"),false,Some(60)),
            ("MAX-AGE=30",Some("12"),false,Some(18)),
            ("max-age=30",Some("30"),false,None),
            ("max-age=30",None,false,None),
            ("max-age=30",Some("?"),false,None),
            ("max-age=30",Some("0"),true,None),
            ("max-age=30, no-store",Some("0"),false,None),
            ("max-age=30, no-cache",Some("0"),false,None),
            ("max-age=30, private",Some("0"),false,None),
            ("max-age=30, max-age=20",Some("0"),false,None),
            ("max-age=+30",Some("0"),false,None),
        ] {
            let mut headers=HeaderMap::new();
            headers.insert("cache-control",HeaderValue::from_static(control));
            if let Some(age)=age {headers.insert("age",HeaderValue::from_static(age));}
            if vary {headers.insert("vary",HeaderValue::from_static("Accept"));}
            assert_eq!(cimd_cache_until(&headers,sent),seconds.map(|s|sent+Duration::from_secs(s)),"{control}, {age:?}");
        }
    }
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::thread;
    use std::time::Instant;

    const VERSION: &str = "2026-07-28";

    struct Incoming {
        headers: String,
        body: Value,
    }

    fn receive(stream: &mut TcpStream) -> Incoming {
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(stream);
        let mut headers = String::new();
        let mut length = None;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            assert!(headers.len() + line.len() < 16384);
            if line == "\r\n" { break; }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            headers.push_str(&line);
        }
        // GET and DELETE carry no body; the request line starts `headers`.
        let length = length.unwrap_or(0);
        assert!(length < 16384);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let body = if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap() };
        Incoming { headers: headers.to_ascii_lowercase(), body }
    }

    fn reply(stream: &mut TcpStream, status: &str, body: &str, content_type: &str) {
        reply_with(stream, status, body, content_type, "");
    }

    fn reply_with(stream: &mut TcpStream, status: &str, body: &str, content_type: &str, extra: &str) {
        write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}", body.len()).unwrap();
        stream.flush().unwrap();
    }

    fn accept_before(listener: &TcpListener, deadline: Instant) -> Option<TcpStream> {
        loop {
            match listener.accept() {
                Ok((stream, _)) => { stream.set_nonblocking(false).unwrap(); return Some(stream); }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    thread::sleep(Duration::from_millis(5)),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return None,
                Err(e) => panic!("Fixture accept failed: {e}"),
            }
        }
    }

    /// Serves one legacy server and returns each request as (method or HTTP
    /// verb, lowercase headers, body). It stops after the session DELETE.
    fn legacy_server(listener: TcpListener, refusal: &'static str) -> Vec<(String, String, Value)> {
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        while let Some(mut stream) = accept_before(&listener, deadline) {
            // A connection the closing client opened but never used is not a request.
            if matches!(stream.peek(&mut [0u8; 1]), Ok(0)) { continue; }
            let incoming = receive(&mut stream);
            let verb = incoming.headers.split(' ').next().unwrap_or_default().to_ascii_uppercase();
            let method = incoming.body["method"].as_str().map(str::to_owned).unwrap_or(verb.clone());
            let id = incoming.body["id"].clone();
            match method.as_str() {
                "server/discover" => match refusal {
                    "400" => reply(&mut stream, "400 Bad Request", "", "text/plain"),
                    "404" => reply(&mut stream, "404 Not Found", "", "text/plain"),
                    _ => {
                        let body = json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Method is not available."}});
                        reply(&mut stream, "200 OK", &format!("event: message\ndata: {body}\n\n"), "text/event-stream");
                    }
                },
                "initialize" => reply_with(&mut stream, "200 OK", &success(&id, json!({"protocolVersion":"2025-11-25",
                    "capabilities": if refusal == "no-tools" { json!({}) } else { json!({"tools":{}}) },
                    "serverInfo":{"name":"legacy-fixture","version":"0"}})),
                    "application/json", "Mcp-Session-Id: legacy-session\r\n"),
                "notifications/initialized" => reply(&mut stream, "202 Accepted", "", "text/plain"),
                "tools/list" => reply(&mut stream, "200 OK", &success(&id, json!({"tools":[
                    {"name":"echo","inputSchema":{"type":"object"}}]})), "application/json"),
                "tools/call" if refusal == "mrtr" => reply(&mut stream, "200 OK",
                    &success(&id, json!({"resultType":"input_required","requestState":"legacy"})), "application/json"),
                "tools/call" => reply(&mut stream, "200 OK", &success(&id, json!({"content":[
                    {"type":"text","text":"legacy"}]})), "application/json"),
                "GET" => reply(&mut stream, "405 Method Not Allowed", "", "text/plain"),
                "DELETE" if refusal == "silent-delete" => thread::sleep(Duration::from_secs(8)),
                "DELETE" => reply(&mut stream, "200 OK", "", "text/plain"),
                other => panic!("Unexpected legacy request: {other}"),
            }
            let done = method == "DELETE";
            seen.push((method, incoming.headers, incoming.body));
            if done {
                expect_silence(&listener, "Unexpected request after the session DELETE");
                break;
            }
        }
        seen
    }

    fn accept(listener: &TcpListener) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match listener.accept() {
                Ok((stream, _)) => { stream.set_nonblocking(false).unwrap(); return stream; }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    thread::sleep(Duration::from_millis(5)),
                Err(e) => panic!("Fixture accept failed: {e}"),
            }
        }
    }

    /// Fails the fixture if the client opens any further connection.
    fn expect_silence(listener: &TcpListener, why: &str) {
        let deadline = Instant::now() + Duration::from_millis(350);
        while Instant::now() < deadline {
            match listener.accept() {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                _ => panic!("{why}"),
            }
        }
    }

    fn fixture() -> (TcpListener, String) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://127.0.0.1:{}/mcp", listener.local_addr().unwrap().port());
        (listener, address)
    }

    fn success(id: &Value, result: Value) -> String {
        json!({"jsonrpc":"2.0","id":id,"result":result}).to_string()
    }

    fn discovered(id: &Value) -> String {
        success(id, json!({"resultType":"complete","supportedVersions":[VERSION],"capabilities":{"tools":{}},
            "ttlMs":0,"cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"fixture","version":"0"}}}))
    }

    fn open(address: &str) -> Result<Session> { Session::open(address, None, &BTreeMap::new()) }

    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn modern_probe_and_call_use_metadata_without_legacy_session() {
        let (listener, address) = fixture();
        let server = thread::spawn(move || {
            for method in ["server/discover", "tools/list", "tools/call"] {
                let mut stream = accept(&listener);
                let incoming = receive(&mut stream);
                assert_eq!(incoming.body["method"], method);
                assert!(incoming.headers.contains("mcp-protocol-version: 2026-07-28"), "{}", incoming.headers);
                assert!(incoming.headers.contains(&format!("mcp-method: {method}")), "{}", incoming.headers);
                assert!(incoming.headers.contains("x-api-key: fixture-only-key"));
                assert!(!incoming.headers.contains("mcp-session-id:"));
                assert!(!incoming.headers.contains("authorization:"));
                assert_eq!(incoming.body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"], VERSION);
                assert!(incoming.body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"].is_object());
                if method != "tools/call" { assert!(incoming.body["params"]["_meta"].get("traceparent").is_none()); }
                let response = match method {
                    "server/discover" => discovered(&incoming.body["id"]),
                    "tools/list" => success(&incoming.body["id"], json!({"resultType":"complete","ttlMs":0,"cacheScope":"private",
                        "tools":[{"name":"echo","inputSchema":{"type":"object"}}]})),
                    _ => {
                        assert!(incoming.headers.contains("mcp-name: echo"));
                        assert_eq!(incoming.body["params"]["arguments"], json!({"value":1}));
                        assert_eq!(incoming.body["params"]["_meta"]["traceparent"], TRACEPARENT);
                        assert!(incoming.body["params"]["_meta"].get("tracestate").is_none());
                        assert!(incoming.body["params"]["_meta"].get("baggage").is_none());
                        success(&incoming.body["id"], json!({"resultType":"complete","content":[{"type":"text","text":"fixture"}]}))
                    }
                };
                if method == "tools/call" {
                    let note = json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t","progress":1}});
                    reply(&mut stream, "200 OK", &format!(": keepalive\n\ndata: {note}\n\ndata: {response}\n\n"), "text/event-stream");
                } else {
                    reply(&mut stream, "200 OK", &response, "application/json");
                }
            }
            expect_silence(&listener, "Unexpected request after the tool call");
        });
        let mut headers = HeaderMap::new();
        let mut key = HeaderValue::from_static("fixture-only-key");
        key.set_sensitive(true);
        headers.insert("x-api-key", key);
        let mut session = Session::connect(endpoint(&address).unwrap(), None, headers, None).unwrap();
        assert_eq!(session.catalog().unwrap()[0]["name"], "echo");
        let arguments = json!({"value":1}).as_object().unwrap().clone();
        let trace = || Some((TRACEPARENT.to_owned(), Some("rojo=1".to_owned())));
        let called = with_outbound_trace(Some(trace), || session.call_tool("echo", arguments)).unwrap();
        assert_eq!(called["content"][0]["text"], "fixture");
        server.join().unwrap();
    }

    /// Legacy servers answer `server/discover` with an empty 400 or 404 (a
    /// session server) or a 200 SSE "method not available" (a public legacy
    /// server). Each one gets exactly one `initialize`, then the session id
    /// on every later request, one tool call without replay and a closing
    /// DELETE.
    #[test]
    fn legacy_extensions_fall_back_to_one_initialize_and_keep_their_session() {
        for refusal in ["400", "404", "sse", "mrtr"] {
            let (listener, address) = fixture();
            let server = thread::spawn(move || legacy_server(listener, refusal));
            let mut session = open(&address).unwrap_or_else(|e| panic!("{refusal}: {e}"));
            assert_eq!(session.protocol_version(), "2025-11-25");
            assert_eq!(session.catalog().unwrap()[0]["name"], "echo");
            let called = session.call_tool("echo", Map::new());
            if refusal == "mrtr" { assert!(called.is_err()); }
            else { assert_eq!(called.unwrap()["content"][0]["text"], "legacy"); }
            drop(session);
            let seen = server.join().unwrap();
            let methods: Vec<&str> = seen.iter().map(|(m, _, _)| m.as_str()).filter(|m| *m != "GET").collect();
            assert_eq!(methods, ["server/discover", "initialize", "notifications/initialized",
                "tools/list", "tools/call", "DELETE"], "{refusal}");
            let initialize = &seen.iter().find(|(m, _, _)| m == "initialize").unwrap().2;
            assert_eq!(initialize["params"]["protocolVersion"], "2025-11-25");
            for (method, headers, _) in seen.iter().skip_while(|(m, _, _)| m != "notifications/initialized") {
                assert!(headers.contains("mcp-session-id: legacy-session"), "{refusal} {method}: {headers}");
            }
        }
    }

    #[test]
    fn legacy_child_trace_is_consumed_once_even_after_a_nested_unwind() {
        let (listener, address) = fixture();
        let server = thread::spawn(move || legacy_server(listener, "404"));
        let mut session = open(&address).unwrap();
        let trace = || Some((TRACEPARENT.to_owned(), Some("rojo=1".to_owned())));
        with_outbound_trace(Some(trace), || {
            let nested = std::panic::catch_unwind(|| with_outbound_trace(None, || panic!("unwind")));
            assert!(nested.is_err());
            session.call_tool("echo", Map::new()).unwrap();
            session.call_tool("echo", Map::new()).unwrap();
        });
        drop(session);
        let seen = server.join().unwrap();
        let mut calls = seen.iter().filter(|(method, _, _)| method == "tools/call");
        let first = &calls.next().unwrap().2["params"]["_meta"];
        assert_eq!(first["traceparent"], TRACEPARENT);
        let next = &calls.next().unwrap().2["params"]["_meta"];
        assert!(next.get("traceparent").is_none());
        assert!(first.get("tracestate").is_none() && next.get("tracestate").is_none());
    }

    /// A legacy server that never answers the closing DELETE cannot hold the
    /// client past the close bound, and a legacy server without a `tools`
    /// capability is refused before any listing or call.
    #[test]
    fn legacy_close_is_bounded_and_toolless_legacy_servers_are_refused() {
        let (listener, address) = fixture();
        let server = thread::spawn(move || legacy_server(listener, "silent-delete"));
        let session = open(&address).unwrap();
        let started = Instant::now();
        drop(session);
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(4500), "the close bound was not enforced: {elapsed:?}");
        assert_eq!(server.join().unwrap().last().unwrap().0, "DELETE");

        let (listener, address) = fixture();
        let server = thread::spawn(move || legacy_server(listener, "no-tools"));
        assert!(open(&address).is_err());
        let seen = server.join().unwrap();
        assert!(seen.iter().all(|(method, _, _)| !method.starts_with("tools/")), "{seen:?}");
    }

    #[test]
    fn discovery_refusals_and_unserved_versions_fail_closed() {
        let refusals: Vec<(&str, Box<dyn Fn(&Value) -> String + Send>)> = vec![
            ("401 Unauthorized", Box::new(|_| String::new())),
            ("403 Forbidden", Box::new(|_| String::new())),
            ("429 Too Many Requests", Box::new(|_| String::new())),
            ("500 Internal Server Error", Box::new(|_| String::new())),
            ("307 Temporary Redirect", Box::new(|_| String::new())),
            ("400 Bad Request", Box::new(|id| json!({"jsonrpc":"2.0","id":id,
                "error":{"code":-32022,"message":"unsupported","data":{"supported":["2099-01-01"]}}}).to_string())),
            ("200 OK", Box::new(|id| json!({"jsonrpc":"2.0","id":id,
                "error":{"code":-32022,"message":"unsupported","data":{"supported":["2099-01-01"]}}}).to_string())),
            ("200 OK", Box::new(|id| success(&json!(id.as_u64().unwrap_or(0) + 7), json!({"resultType":"complete",
                "supportedVersions":[VERSION],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"})))),
            ("200 OK", Box::new(|id| success(id, json!({"resultType":"complete",
                "supportedVersions":["2099-01-01"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"})))),
            ("200 OK", Box::new(|id| success(id, json!({"resultType":"complete",
                "supportedVersions":[VERSION],"capabilities":{},"ttlMs":0,"cacheScope":"private"})))),
        ];
        for (index, (status, body)) in refusals.into_iter().enumerate() {
            let (listener, address) = fixture();
            let server = thread::spawn(move || {
                let mut stream = accept(&listener);
                let incoming = receive(&mut stream);
                assert_eq!(incoming.body["method"], "server/discover");
                let text = body(&incoming.body["id"]);
                let kind = if text.is_empty() { "text/plain" } else { "application/json" };
                reply(&mut stream, status, &text, kind);
                drop(stream);
                expect_silence(&listener, "Unexpected request after a refused discovery");
            });
            assert!(open(&address).is_err(), "case {index}: {status}");
            server.join().unwrap();
        }
        // Refused addresses are never probed.
        assert!(open("http://example.com/mcp").is_err());
    }

    #[test]
    fn ambiguous_tool_failure_is_not_replayed_or_downgraded() {
        for truncated_sse in [false, true] {
            let (listener, address) = fixture();
            let server = thread::spawn(move || {
                let mut discover = accept(&listener);
                let incoming = receive(&mut discover);
                reply(&mut discover, "200 OK", &discovered(&incoming.body["id"]), "application/json");
                drop(discover);
                let mut call = accept(&listener);
                let incoming = receive(&mut call);
                assert_eq!(incoming.body["method"], "tools/call");
                // Simulate a tool that may have executed but whose reply was lost.
                if truncated_sse {
                    // An interrupted SSE reply must not cause a resume GET either.
                    write!(call, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 128\r\n\r\nid: 1\ndata: \n\n").unwrap();
                }
                drop(call);
                expect_silence(&listener, "Unexpected replay or legacy fallback");
            });
            let mut session = open(&address).unwrap();
            assert!(session.call_tool("echo", Map::new()).is_err());
            server.join().unwrap();
        }
    }

    fn discover_tasks(listener: &TcpListener, negotiated: bool) {
        let mut discover = accept(listener);
        let incoming = receive(&mut discover);
        let extensions = if negotiated { json!({"io.modelcontextprotocol/tasks":{}}) } else { json!({}) };
        reply(&mut discover, "200 OK", &success(&incoming.body["id"], json!({"resultType":"complete",
            "supportedVersions":[VERSION],"capabilities":{"tools":{},"extensions":extensions},"ttlMs":0,
            "cacheScope":"private","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"fixture","version":"0"}}})),
            "application/json");
        drop(discover);
    }

    #[test]
    fn task_timeout_cancels_once_and_live_revocation_stops_task_requests() {
        for revoked in [false, true] {
            let (listener, address) = fixture();
            let token = CancellationToken::new();
            let revoke = token.clone();
            let server = thread::spawn(move || {
                discover_tasks(&listener, true);
                let mut stream = accept(&listener);
                let req = receive(&mut stream);
                assert_eq!(req.body["params"]["taskId"], "fixture-task");
                if revoked {
                    assert_eq!(req.body["method"], "tasks/get");
                    revoke.cancel();
                } else {
                    assert_eq!(req.body["method"], "tasks/cancel");
                    reply(&mut stream, "200 OK", &success(&req.body["id"], json!({"resultType":"complete"})), "application/json");
                }
                expect_silence(&listener, "Unexpected request after timeout or revocation");
            });
            let session = open(&address).unwrap();
            let task = Task::new("fixture-task", TaskStatus::Working, "2026-11-25T00:00:00Z", "2026-11-25T00:00:00Z")
                .with_poll_interval_ms(250);
            let budget = if revoked { TASK_DEADLINE } else { Duration::from_millis(40) };
            let err = session.await_task(task, Some(&token), budget, None).unwrap_err();
            assert!(err.to_string().contains(if revoked { "revocation" } else { "in time" }), "{err}");
            drop(session);
            server.join().unwrap();
        }
    }

    /// Seul un résultat MRTR explicite autorise une continuation. Une tâche
    /// ouverte est annulée une fois en cas d'échec. Un `null` simule une erreur HTTP.
    #[test]
    fn mrtr_continuations_and_task_updates_are_bounded_and_never_approve_input() {
        let task = |status: &str, extra: Value| {
            let mut task = json!({"taskId":"fixture-task","status":status,"createdAt":"2026-11-25T00:00:00Z",
                "lastUpdatedAt":"2026-11-25T00:00:00Z","ttlMs":null,"pollIntervalMs":250});
            task.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            task
        };
        let mut created = task("working", json!({}));
        created["resultType"] = json!("task");
        let done = json!({"result":{"content":[{"type":"text","text":"done"}],"isError":false}});
        let input = json!({"inputRequests":{"confirm":{"method":"elicitation/create",
            "params":{"mode":"form","message":"Confirm?","requestedSchema":{"type":"object","properties":{}}}}}});
        let direct = json!({"resultType":"input_required","requestState":" opaque/é= ",
            "inputRequests":input["inputRequests"]});
        let state = |n| json!({"resultType":"input_required","requestState":format!("step-{n}")});
        let url = json!({"inputRequests":{"confirm":{"method":"elicitation/create",
            "params":{"mode":"url","url":"https://example.invalid","message":"Confirm?","elicitationId":"1"}}}});
        let cancel = ("tasks/cancel", json!({}));
        let cases = vec![
            ("direct", false, direct.clone(), vec![("tools/call", state(1)), ("tools/call", done["result"].clone())], true),
            ("lost continuation", true, direct, vec![("tools/call", Value::Null)], false),
            ("repeated", true, state(0), vec![("tools/call", state(0))], false),
            ("cycle", true, state(0), vec![("tools/call", state(1)), ("tools/call", state(0))], false),
            ("empty continuation", true, state(0), vec![("tools/call", json!({"resultType":"input_required"}))], false),
            ("round limit", true, state(0), (1..10).map(|n| ("tools/call", state(n))).collect(), false),
            ("missing", true, json!({"resultType":"input_required"}), vec![], false),
            ("empty", true, json!({"resultType":"input_required","inputRequests":{}}), vec![], false),
            ("roots", true, json!({"resultType":"input_required","inputRequests":{"r":{"method":"roots/list"}}}), vec![], false),
            ("mixed", true, json!({"resultType":"input_required","inputRequests":{"confirm":input["inputRequests"]["confirm"],
                "s":{"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1}}}}), vec![], false),
            ("completed", true, created.clone(),
                vec![("tasks/get", task("working", json!({}))), ("tasks/get", task("completed", done.clone()))], true),
            ("contentless", true, created.clone(),
                vec![("tasks/get", task("completed", json!({"result":{"_meta":{}}})))], true),
            ("input in task", true, state(0),
                vec![("tools/call", created.clone()), ("tasks/get", task("input_required", input.clone())), ("tasks/update", json!({})),
                     ("tasks/get", task("input_required", input.clone())), ("tasks/get", task("completed", done.clone()))], true),
            ("lost update", true, created.clone(),
                vec![("tasks/get", task("input_required", input.clone())), ("tasks/update", Value::Null), cancel.clone()], false),
            ("failed", true, created.clone(),
                vec![("tasks/get", task("failed", json!({"error":{"code":-32603,"message":"boom"}})))], false),
            ("other task", true, created.clone(),
                vec![("tasks/get", task("completed", json!({"taskId":"other-task","result":{"content":[]}}))), cancel.clone()], false),
            ("nonfinal poll", true, created.clone(),
                vec![("tasks/get", task("completed", json!({"resultType":"input_required","requestState":"fixture-state",
                    "inputRequests":input["inputRequests"],"result":{"content":[]}}))), cancel.clone()], false),
            ("poll error", true, created.clone(), vec![("tasks/get", Value::Null), cancel.clone()], false),
            ("tool error", true, created.clone(),
                vec![("tasks/get", task("completed", json!({"result":{"isError":true,"content":[]}})))], true),
            ("cancelled", true, created.clone(), vec![("tasks/get", task("cancelled", json!({})))], false),
            ("not negotiated", false, created.clone(), vec![], false),
            ("empty id", true, task("working", json!({"resultType":"task","taskId":""})), vec![], false),
            ("oversized id", true, task("working", json!({"resultType":"task","taskId":"x".repeat(1025)})), vec![], false),
            ("input seed", true, task("input_required", json!({"resultType":"task"})),
                vec![("tasks/get", task("input_required", url)), cancel], false),
            ("failed seed", true, task("failed", json!({"resultType":"task"})), vec![], false),
            ("completed seed", true, task("completed", json!({"resultType":"task"})),
                vec![("tasks/get", task("completed", done))], true),
            ("terminal regression", true, task("completed", json!({"resultType":"task"})),
                vec![("tasks/get", task("working", json!({})))], false),
            ("terminal seed", true, task("completed", json!({"resultType":"task"})),
                vec![("tasks/get", Value::Null)], false),
        ];
        for (label, negotiated, first, script, ok) in cases {
            let (listener, address) = fixture();
            let server = thread::spawn(move || {
                discover_tasks(&listener, negotiated);
                let mut call = accept(&listener);
                let incoming = receive(&mut call);
                assert_eq!(incoming.body["method"], "tools/call");
                let caps = &incoming.body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"];
                assert!(caps["extensions"]["io.modelcontextprotocol/tasks"].is_object());
                assert_eq!(caps["elicitation"], json!({"form":{}}));
                let mut spans = std::collections::HashSet::new();
                let mut check_trace = |meta: &Value| {
                    let parent = meta["traceparent"].as_str().expect("missing child trace");
                    assert!(parent.starts_with(&TRACEPARENT[..36]) && parent.ends_with("-01"), "{label}");
                    assert!(spans.insert(parent.to_owned()), "reused span in {label}");
                    assert!(meta.get("tracestate").is_none() && meta.get("baggage").is_none());
                };
                check_trace(&incoming.body["params"]["_meta"]);
                let mut previous_id = incoming.body["id"].clone();
                let mut previous = first;
                reply(&mut call, "200 OK", &success(&previous_id, previous.clone()), "application/json");
                drop(call);
                for (method, result) in script {
                    let mut next = accept(&listener);
                    let incoming = receive(&mut next);
                    assert_eq!(incoming.body["method"], method, "{label}");
                    let params = &incoming.body["params"];
                    check_trace(&params["_meta"]);
                    assert_ne!(incoming.body["id"], previous_id);
                    previous_id = incoming.body["id"].clone();
                    if method == "tools/call" {
                        assert_eq!(params["name"], "echo");
                        assert_eq!(params["arguments"], json!({"value":1}));
                        assert_eq!(params["requestState"], previous["requestState"]);
                    } else {
                        assert_eq!(params["taskId"], "fixture-task");
                        assert!(incoming.headers.contains("mcp-name: fixture-task"), "{label}");
                        assert!(params.get("requestState").is_none() && params.get("arguments").is_none());
                    }
                    if matches!(method, "tasks/update" | "tools/call") && previous["inputRequests"].is_object() {
                        assert_eq!(params["inputResponses"], json!({"confirm":{"action":"decline"}}));
                    } else { assert!(params.get("inputResponses").is_none()); }
                    assert!(incoming.headers.contains(&format!("mcp-method: {method}")), "{label}");
                    if result.is_null() { reply(&mut next, "500 Internal Server Error", "", "text/plain"); continue; }
                    previous = result;
                    previous.as_object_mut().unwrap().entry("resultType").or_insert(json!("complete"));
                    reply(&mut next, "200 OK", &success(&previous_id, previous.clone()), "application/json");
                }
                expect_silence(&listener, "Unexpected continuation, poll or replay");
            });
            let mut session = open(&address).unwrap();
            let trace = || {
                use std::sync::atomic::AtomicU64;
                static SPAN: AtomicU64 = AtomicU64::new(1);
                let span = SPAN.fetch_add(1, Ordering::Relaxed);
                Some((format!("{}{span:016x}-01", &TRACEPARENT[..36]), Some("rojo=1".to_owned())))
            };
            let outcome = with_outbound_trace(Some(trace), || session.call_tool("echo", json!({"value":1}).as_object().unwrap().clone()));
            assert_eq!(outcome.is_ok(), ok, "{label}");
            if matches!(label, "completed" | "direct" | "input in task") {
                assert_eq!(outcome.as_ref().unwrap()["content"][0]["text"], "done");
            }
            if label == "tool error" { assert_eq!(outcome.unwrap()["isError"], true); }
            server.join().unwrap();
        }
    }

    #[test]
    fn unroutable_names_and_parameter_headers_are_refused() {
        let annotated = json!({"inputSchema":{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}}});
        assert!(declares_parameter_headers(&annotated));
        assert!(!declares_parameter_headers(&json!({"inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}})));
        assert!(!valid_tool_name("echo\r\nx"));
        assert!(!valid_tool_name(""));
        assert!(valid_tool_name("search_model_context_protocol"));
    }
}
