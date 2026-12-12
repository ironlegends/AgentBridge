// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

//! Stateless MCP 2026-07-28 routing alongside the legacy `initialize` era.
//!
//! A request selects the modern era only through explicit markers: the
//! `server/discover` method or reserved `io.modelcontextprotocol/*` keys in
//! `params._meta`. A request with modern markers is never served under legacy
//! semantics, even when its metadata is malformed. Self-reported client
//! metadata is never an authenticated identity or an authorization input;
//! transports keep their own authentication in front of this router.
//!
//! Every modern router supports discovery and tools. Optional event and
//! resource methods depend on the capabilities of the published view.
//! Unsupported continuations are refused before dispatch.

use super::{parse_request_id, JsonRpcError, JsonRpcId, JsonRpcResponse, McpGateway, ToolContent,
    ToolDefinition, ToolDispatchError, ToolHandler};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The only modern protocol revision served per request.
pub const VERSION: &str = "2026-07-28";
/// Modern revisions accepted in `params._meta`, newest first.
pub const MODERN_VERSIONS: &[&str] = &[VERSION];

pub const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
pub const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
pub const CLIENT_INFO_KEY: &str = "io.modelcontextprotocol/clientInfo";
pub const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";
/// SHA-256 of the listed catalog, returned in discovery and listing `_meta`.
/// It changes whenever a tool name, description or schema changes, so a
/// client can tell that a cached listing no longer matches this server.
pub const CATALOG_REVISION_KEY: &str = "io.github.ironlegends/catalogRevision";

/// Header and body disagree, or a required routing header is missing.
pub const HEADER_MISMATCH: i64 = -32020;
/// A request needs a client capability that it did not declare.
pub const MISSING_REQUIRED_CLIENT_CAPABILITY: i64 = -32021;
/// The requested protocol revision is not served.
pub const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

/// Events extension (SEP-3415).
pub const EVENTS_EXTENSION: &str = "io.modelcontextprotocol/events";
/// The event type or subscription does not exist.
pub const EVENT_NOT_FOUND: i64 = -32023;
/// The principal cannot read this event source.
pub const EVENT_FORBIDDEN: i64 = -32024;
/// The event exists but does not offer the requested delivery mode.
pub const EVENT_UNSUPPORTED: i64 = -32026;
/// Suggested delay between polls.
const NEXT_POLL_MS: u64 = 5_000;
const MAX_REPLAY_AGE_MS: u64 = 315_360_000_000;

/// A poll source uses the same [`ToolHandler`] without becoming a listed tool.
/// It receives the event arguments plus `cursor`, `max_age_ms` and `max_events`,
/// and returns a JSON page as text. A tool error maps to `Forbidden`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub payload_schema: Value,
    pub handler: String,
    /// Handler of `events/subscribe` and `events/unsubscribe` in webhook mode,
    /// or `None` for a poll-only event. It receives `op`, `arguments`, `url`,
    /// and for a subscription `secret`, `cursor`, `max_age_ms` and `ttl_ms`, and returns a
    /// JSON result as text.
    pub webhook: Option<String>,
}

/// Callback verification or delivery failed (`data.reason` classifies it).
pub const CALLBACK_ENDPOINT_ERROR: i64 = -32027;

/// Continuation and task fields belong to extensions this server does not
/// advertise. They are refused so that a forged state never reaches a tool.
const UNSUPPORTED_CONTINUATIONS: &[&str] = &["inputResponses", "requestState", "inputRequestState", "task"];

fn validate_metadata(params: &Map<String, Value>) -> Result<(), JsonRpcError> {
    let meta = params
        .get("_meta")
        .and_then(Value::as_object)
        .ok_or_else(|| JsonRpcError::invalid_params("missing or invalid params._meta"))?;
    let requested = meta
        .get(VERSION_KEY)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| JsonRpcError::invalid_params("missing or invalid protocolVersion"))?;
    if !MODERN_VERSIONS.contains(&requested) {
        return Err(JsonRpcError::new(
            UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
            Some(json!({"supported": MODERN_VERSIONS, "requested": crate::echoed_version(requested)})),
        ));
    }
    if !meta.get(CAPABILITIES_KEY).is_some_and(Value::is_object) {
        return Err(JsonRpcError::invalid_params(
            "missing or invalid clientCapabilities",
        ));
    }
    if let Some(info) = meta.get(CLIENT_INFO_KEY) {
        if !info.is_object()
            || !info.get("name").is_some_and(Value::is_string)
            || !info.get("version").is_some_and(Value::is_string)
        {
            return Err(JsonRpcError::invalid_params("invalid clientInfo"));
        }
    }
    Ok(())
}

/// Remove `x-mcp-header` annotations from a published schema. This server
/// designates no parameter headers, so a modern HTTP client never mirrors
/// arguments into headers that the transport would have to trust. A schema
/// forwarded from an extension keeps its other keywords unchanged.
fn strip_parameter_headers(schema: &mut Value) {
    match schema {
        Value::Object(map) => {
            map.remove("x-mcp-header");
            map.values_mut().for_each(strip_parameter_headers);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_parameter_headers),
        _ => {}
    }
}

impl<H: ToolHandler> McpGateway<H> {
    /// Serve one request under the stateless 2026-07-28 rules. Notifications
    /// never dispatch and never produce a response.
    pub fn handle_modern(&self, message: Value) -> Option<JsonRpcResponse> {
        let Some(obj) = message.as_object() else {
            return Some(JsonRpcResponse::error(
                JsonRpcId::Null,
                JsonRpcError::invalid_request("JSON-RPC payload must be an object"),
            ));
        };
        let id = match obj.get("id") {
            Some(id) => match parse_request_id(id) {
                Ok(id) => id,
                Err(error) => return Some(JsonRpcResponse::error(JsonRpcId::Null, error)),
            },
            None => return None,
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_request("jsonrpc must be 2.0"),
            ));
        }
        let Some(method) = obj.get("method").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_request("method must be a non-empty string"),
            ));
        };
        let Some(params) = obj.get("params").and_then(Value::as_object) else {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params("modern requests require params._meta"),
            ));
        };
        if let Err(error) = validate_metadata(params) {
            return Some(JsonRpcResponse::error(id, error));
        }
        if UNSUPPORTED_CONTINUATIONS.iter().any(|key| params.contains_key(*key)) {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params("continuations and tasks are not supported by this server"),
            ));
        }
        let allowed: &[&str] = match method {
            "server/discover" => &["_meta"],
            "tools/list" => &["_meta", "cursor"],
            "tools/call" => &["_meta", "name", "arguments"],
            "events/list" | "events/subscribe" | "events/unsubscribe" => self.event_keys(method),
            "events/poll" if !self.config.events.is_empty() =>
                &["_meta", "name", "arguments", "cursor", "maxAgeMs", "maxEvents"],
            _ => &[],
        };
        if !allowed.is_empty() && params.keys().any(|key| !allowed.contains(&key.as_str())) {
            return Some(JsonRpcResponse::error(
                id,
                JsonRpcError::invalid_params("unexpected modern request parameter"),
            ));
        }
        let mut response = match method {
            "server/discover" => {
                let mut result = json!({
                    "supportedVersions": MODERN_VERSIONS,
                    "capabilities": {"tools": {}},
                });
                // Some webhook clients also look for the legacy capability.
                if self.config.webhooks() { result["capabilities"]["events"] = json!({}); }
                if !self.config.events.is_empty() {
                    result["capabilities"]["extensions"] = json!({EVENTS_EXTENSION: {}});
                }
                if let Some(instructions) = &self.config.instructions {
                    result["instructions"] = json!(instructions);
                }
                JsonRpcResponse::success(id, result)
            }
            "tools/list" => {
                // The whole authorized catalog is returned at once, so no
                // cursor is ever issued and any presented cursor is unknown.
                if params.get("cursor").is_some_and(|v| !v.is_null()) {
                    return Some(JsonRpcResponse::error(
                        id, JsonRpcError::invalid_params("unknown catalog cursor"),
                    ));
                }
                JsonRpcResponse::success(id, json!({"tools": self.modern_catalog.tools}))
            }
            "tools/call" => self.handle_tools_call(id, Some(Value::Object(params.clone()))),
            "events/list" | "events/poll" | "events/stream" | "events/subscribe" | "events/unsubscribe"
                if !self.config.events.is_empty() => match self.dispatch_event(method, params, false) {
                Ok(result) => JsonRpcResponse::success(id, result),
                Err(error) => JsonRpcResponse::error(id, error),
            },
            _ => JsonRpcResponse::error(
                id,
                JsonRpcError::method_not_found(format!("method not found: {method}")),
            ),
        };
        if let Some(Value::Object(result)) = &mut response.result {
            result.insert("resultType".into(), json!("complete"));
            let catalog_result = matches!(method, "server/discover" | "tools/list");
            if catalog_result {
                // Each router serves one authorization view, so its catalog
                // may differ per access token: never shareable across callers.
                result.insert("ttlMs".into(), json!(self.config.catalog_ttl_ms));
                result.insert("cacheScope".into(), json!("private"));
            }
            // A tool result may carry its own _meta; add identity beside it.
            let meta = result.entry("_meta").or_insert_with(|| json!({}));
            if let Some(meta) = meta.as_object_mut() {
                meta.insert(SERVER_INFO_KEY.into(), json!(self.config.server_info));
                if catalog_result {
                    meta.insert(CATALOG_REVISION_KEY.into(), json!(self.modern_catalog.revision));
                }
            }
        }
        Some(response)
    }

    /// Resolve the event name before distinguishing unavailable delivery modes.
    /// A legacy session has no `events/poll`, so its list offers webhooks only.
    pub(crate) fn dispatch_event(&self, method: &str, params: &Map<String, Value>, legacy: bool) -> Result<Value, JsonRpcError> {
        if method == "events/list" {
            if params.get("cursor").is_some_and(|v| !v.is_null()) {
                return Err(JsonRpcError::invalid_params("unknown events cursor"));
            }
            let events: Vec<Value> = self.config.events.iter().filter(|e| !legacy || e.webhook.is_some()).map(|e| json!({
                "name": e.name, "description": e.description,
                "delivery": match (legacy, e.webhook.is_some()) {
                    (true, _) => json!(["webhook"]), (false, true) => json!(["poll", "webhook"]), _ => json!(["poll"]),
                },
                "inputSchema": e.input_schema, "payloadSchema": e.payload_schema,
            })).collect();
            return Ok(json!({"events": events}));
        }
        let Some(Value::String(name)) = params.get("name") else {
            return Err(JsonRpcError::invalid_params("event name must be a string"));
        };
        let event = self.config.events.iter().find(|e| &e.name == name && (!legacy || e.webhook.is_some())).ok_or_else(|| {
            JsonRpcError::new(EVENT_NOT_FOUND, "NotFound", Some(json!({"kind": "event"})))
        })?;
        if let (Some(handler), "events/subscribe" | "events/unsubscribe") = (&event.webhook, method) {
            return self.webhook_event(handler, method == "events/subscribe", params);
        }
        if method == "events/unsubscribe" {
            return Err(JsonRpcError::new(EVENT_NOT_FOUND, "NotFound", Some(json!({"kind":"subscription"}))));
        }
        if method != "events/poll" {
            let mode = if method == "events/stream" { "push" } else { "webhook" };
            return Err(JsonRpcError::new(EVENT_UNSUPPORTED, "Unsupported",
                Some(json!({"feature":"deliveryMode","value":mode}))));
        }
        let mut arguments = match params.get("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(args)) => args.clone(),
            Some(_) => return Err(JsonRpcError::invalid_params("events/poll arguments must be an object")),
        };
        let reserved = ["cursor", "max_age_ms", "max_events"];
        if reserved.iter().any(|key| arguments.contains_key(*key)) {
            return Err(JsonRpcError::invalid_params("unexpected event argument"));
        }
        let number = |key: &str, range: std::ops::RangeInclusive<u64>| match params.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().filter(|n| range.contains(n)).map(Some)
                .ok_or_else(|| JsonRpcError::invalid_params(format!("invalid {key}"))),
        };
        match params.get("cursor") {
            None | Some(Value::Null) => {}
            Some(Value::String(cursor)) => { arguments.insert("cursor".into(), json!(cursor)); }
            Some(_) => return Err(JsonRpcError::invalid_params("invalid cursor")),
        }
        // Fresh polls start at the current watermark. Only replay has an age limit.
        let replay = arguments.contains_key("cursor");
        let max_age = if replay { MAX_REPLAY_AGE_MS } else { u64::MAX };
        if let Some(age) = number("maxAgeMs", 0..=max_age)?.filter(|_| replay) {
            arguments.insert("max_age_ms".into(), json!(age));
        }
        if let Some(max) = number("maxEvents", 1..=u64::MAX)? { arguments.insert("max_events".into(), json!(max.min(100))); }
        let mut page = self.event_source(&event.handler, arguments)?;
        let Some(events) = page.get_mut("events").and_then(Value::as_array_mut) else {
            return Err(JsonRpcError::internal_error("invalid event source result"));
        };
        events.iter_mut().filter_map(Value::as_object_mut)
            .for_each(|e| { e.insert("name".into(), json!(event.name)); });
        page["nextPollMs"] = json!(NEXT_POLL_MS);
        Ok(page)
    }

    /// Let the listener decide whether to capture a grant handle before it
    /// locks OAuth state. Dispatch still validates the complete request.
    pub fn needs_webhook_principal(&self, frame: &[u8]) -> bool {
        #[derive(serde::Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow)]
            method: std::borrow::Cow<'a, str>,
        }
        self.config.webhooks() && serde_json::from_slice::<Envelope<'_>>(frame)
            .is_ok_and(|request| matches!(request.method.as_ref(), "events/subscribe" | "events/unsubscribe"))
    }

    /// Validates a webhook delivery and forwards it. The handler checks the
    /// principal, the callback and the subscription limits.
    fn webhook_event(&self, handler: &str, subscribe: bool, params: &Map<String, Value>) -> Result<Value, JsonRpcError> {
        let delivery = params.get("delivery").and_then(Value::as_object)
            .ok_or_else(|| JsonRpcError::invalid_params("delivery must be an object"))?;
        match delivery.get("mode").and_then(Value::as_str) {
            Some("webhook") => {}
            None if !subscribe && !delivery.contains_key("mode") => {}
            Some(mode @ ("poll" | "push")) => return Err(JsonRpcError::new(EVENT_UNSUPPORTED, "Unsupported",
                Some(json!({"feature":"deliveryMode","value":mode})))),
            _ => return Err(JsonRpcError::invalid_params("invalid delivery mode")),
        }
        // Unsubscribe only requires the URL. Never forward a repeated secret.
        let fields: &[&str] = if subscribe { &["mode", "url", "secret"] } else { &["url"] };
        if delivery.keys().any(|key| !["mode", "url", "secret"].contains(&key.as_str()))
            || delivery.values().any(|value| !value.is_string())
            || fields.iter().any(|key| !delivery.contains_key(*key)) {
            return Err(JsonRpcError::invalid_params("invalid delivery"));
        }
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(args @ Value::Object(_)) => args.clone(),
            Some(_) => return Err(JsonRpcError::invalid_params("event arguments must be an object")),
        };
        let mut forwarded = Map::from_iter([
            ("op".to_owned(), json!(if subscribe { "subscribe" } else { "unsubscribe" })),
            ("arguments".to_owned(), arguments), ("url".to_owned(), delivery["url"].clone()),
        ]);
        if subscribe {
            forwarded.insert("secret".into(), delivery["secret"].clone());
            match params.get("cursor") {
                None | Some(Value::Null | Value::String(_)) => forwarded.insert("cursor".into(), params.get("cursor").cloned().unwrap_or_default()),
                Some(_) => return Err(JsonRpcError::invalid_params("invalid cursor")),
            };
            if let Some(age) = params.get("maxAgeMs").filter(|v| !v.is_null()) {
                let age = age.as_u64().ok_or_else(|| JsonRpcError::invalid_params("invalid maxAgeMs"))?;
                if forwarded["cursor"].is_string() {
                    if age > MAX_REPLAY_AGE_MS { return Err(JsonRpcError::invalid_params("invalid maxAgeMs")); }
                    forwarded.insert("max_age_ms".into(), json!(age));
                }
            }
            // An explicit null requests no expiry. This host grants a finite TTL.
            match params.get("ttlMs") {
                None | Some(Value::Null) => None,
                Some(ttl) if ttl.as_u64().is_some() => forwarded.insert("ttl_ms".into(), ttl.clone()),
                Some(_) => return Err(JsonRpcError::invalid_params("invalid ttlMs")),
            };
        }
        self.event_source(handler, forwarded)
    }

    /// Parameters shared by modern and legacy event routes.
    pub(crate) fn event_keys(&self, method: &str) -> &'static [&'static str] {
        match method {
            "events/list" if !self.config.events.is_empty() => &["_meta", "cursor"],
            "events/subscribe" if self.config.webhooks() => &["_meta", "name", "arguments", "delivery", "cursor", "maxAgeMs", "ttlMs"],
            "events/unsubscribe" if self.config.webhooks() => &["_meta", "name", "arguments", "delivery"],
            _ => &[],
        }
    }

    /// Calls an event handler and reads its JSON object. A tool error maps to `Forbidden`.
    fn event_source(&self, handler: &str, arguments: Map<String, Value>) -> Result<Value, JsonRpcError> {
        let result = match self.handler.call(handler, arguments) {
            Ok(result) => result,
            Err(ToolDispatchError::Protocol(error)) => return Err(error),
            Err(ToolDispatchError::ToolError { message, .. }) => return Err(
                JsonRpcError::new(EVENT_FORBIDDEN, "Forbidden", Some(json!({"reason": message})))),
        };
        let text = match result.content.first() { Some(ToolContent::Text { text }) => text.as_str(), _ => "" };
        if result.is_error {
            return Err(JsonRpcError::new(EVENT_FORBIDDEN, "Forbidden", Some(json!({"reason": text}))));
        }
        serde_json::from_str::<Value>(text).ok().filter(Value::is_object)
            .ok_or_else(|| JsonRpcError::internal_error("invalid event source result"))
    }

    /// Route one parsed message to the era its markers select. This is the
    /// stateless per-request rule used by HTTP: both eras share an endpoint.
    pub fn handle_dual_era(&self, message: Value) -> Option<JsonRpcResponse> {
        if has_modern_marker(&message) {
            self.handle_modern(message)
        } else {
            self.handle_value(message)
        }
    }
}

/// The modern listing of a router's published catalog, sorted by name with
/// parameter-header annotations removed, and its revision digest.
#[derive(Debug, Clone)]
pub(crate) struct Catalog {
    tools: Value,
    revision: String,
}

impl Catalog {
    pub(crate) fn new(published: &[ToolDefinition], partition: Option<&str>) -> Self {
        let mut tools: Vec<Value> = published.iter()
            .map(|tool| serde_json::to_value(tool).unwrap_or(Value::Null))
            .collect();
        tools.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        for tool in tools.iter_mut() {
            for key in ["inputSchema", "outputSchema"] {
                if let Some(schema) = tool.get_mut(key) {
                    strip_parameter_headers(schema);
                }
            }
        }
        let tools = Value::Array(tools);
        // Preserve the historical revision exactly when no partition was
        // explicitly selected. The narrow view also binds its local seal,
        // even when two selections happen to expose identical definitions.
        let encoded = match partition {
            Some(partition) => json!({"partition":partition,"tools":&tools}).to_string(),
            None => tools.to_string(),
        };
        let digest = Sha256::digest(encoded.as_bytes());
        let revision = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        Self { tools, revision }
    }
}

/// Recognize an explicit modern request even when its metadata is malformed.
/// A transport must not silently downgrade a request with modern markers.
pub fn has_modern_marker(message: &Value) -> bool {
    message.get("method").and_then(Value::as_str) == Some("server/discover")
        || message
            .get("params")
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object)
            .is_some_and(|meta| {
                [VERSION_KEY, CAPABILITIES_KEY, CLIENT_INFO_KEY]
                    .iter()
                    .any(|key| meta.contains_key(*key))
            })
}

/// Parse one frame and report whether it selects the modern era. No frame
/// may contain duplicate object keys: the ordinary parser keeps the last
/// duplicate, so a later key could hide a modern marker and downgrade the
/// frame, and intermediaries could read a different method, version, name
/// or arguments from the same bytes.
pub fn classify(raw: &str) -> Result<(Value, bool), serde_json::Error> {
    let message = parse_unique(raw)?;
    let modern = has_modern_marker(&message);
    Ok((message, modern))
}

/// The stdio era is fixed by the first successful `server/discover` or
/// modern request, or by a successful `initialize`. Afterwards a frame from
/// the other era is refused. Before either, a legacy frame other than
/// `initialize` is refused, so a malformed first frame never enables tools.
/// This is a framing guard, not an authorization or conversation identity.
#[derive(Default)]
pub struct StdioEra {
    modern: Option<bool>,
}

impl StdioEra {
    pub fn dispatch<H: ToolHandler>(
        &mut self,
        gateway: &McpGateway<H>,
        raw: &str,
    ) -> Option<String> {
        let (message, modern) = match classify(raw) {
            Ok(classified) => classified,
            Err(_) => return parse_failure(),
        };
        let method = message.get("method").and_then(Value::as_str);
        let response = match self.modern {
            Some(true) if modern => gateway.handle_modern(message),
            Some(false) if !modern => gateway.handle_value(message),
            None if modern => {
                let response = gateway.handle_modern(message);
                if response.as_ref().is_some_and(|r| r.result.is_some()) {
                    self.modern = Some(true);
                }
                response
            }
            None if method == Some("initialize") => {
                let response = gateway.handle_value(message);
                if response.as_ref().is_some_and(|r| r.result.is_some()) {
                    self.modern = Some(false);
                }
                response
            }
            _ => {
                let id = match message.get("id") {
                    None => return None,
                    Some(id) => match parse_request_id(id) {
                        Ok(id) => id,
                        Err(error) => return serde_json::to_string(
                            &JsonRpcResponse::error(JsonRpcId::Null, error),
                        ).ok(),
                    },
                };
                Some(JsonRpcResponse::error(
                    id,
                    JsonRpcError::invalid_params("protocol era not established or mixed"),
                ))
            }
        };
        response.and_then(|r| serde_json::to_string(&r).ok())
    }
}

/// Reject duplicate JSON object keys before the ordinary Value parser can
/// discard them.
pub fn parse_unique(raw: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str::<UniqueKeys>(raw)?;
    serde_json::from_str(raw)
}

struct UniqueKeys;

impl<'de> serde::Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Check;
        impl<'de> serde::de::Visitor<'de> for Check {
            type Value = UniqueKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON with unique object keys")
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> { Ok(UniqueKeys) }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> { Ok(UniqueKeys) }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> { Ok(UniqueKeys) }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> { Ok(UniqueKeys) }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> { Ok(UniqueKeys) }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> { Ok(UniqueKeys) }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<UniqueKeys>()?.is_some() {}
                Ok(UniqueKeys)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut keys = std::collections::HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key) {
                        return Err(serde::de::Error::custom("duplicate JSON object key"));
                    }
                    map.next_value::<UniqueKeys>()?;
                }
                Ok(UniqueKeys)
            }
        }
        d.deserialize_any(Check)
    }
}

pub(crate) fn ambiguous_json() -> JsonRpcResponse {
    JsonRpcResponse::error(
        JsonRpcId::Null,
        JsonRpcError::new(-32700, "invalid or ambiguous JSON request", None),
    )
}

fn parse_failure() -> Option<String> {
    serde_json::to_string(&ambiguous_json()).ok()
}
