//! Synthetic-state OAuth boundary checks. No installed state or tokens are read.
use super::*;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
const ORIGIN: &str = "https://capability-test.example.invalid";
const RESOURCE: &str = "https://capability-test.example.invalid/mcp";

pub(super) struct TemporaryState(pub(super) PathBuf);
impl TemporaryState {
    pub(super) fn new() -> Self {
        // Unix state ancestors must not be group or world writable, which
        // excludes /tmp; the test binary's own directory satisfies the check.
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::current_exe().unwrap().parent().unwrap()).unwrap();
        #[cfg(not(unix))]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let base = base.to_str().and_then(|path| path.strip_prefix(r"\\?\"))
            .map(PathBuf::from).unwrap_or(base);
        let root = base.join(format!("oauth-capability-test-{}-{}",
            std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        assert!(!root.exists(), "synthetic state must be fresh");
        platform::create_requests(&root).unwrap();
        Self(root)
    }
}
impl Drop for TemporaryState {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

struct Fixture {
    // Server ownership is dropped before the temporary state directory.
    server: OAuthServer,
    _root: TemporaryState,
    client: String,
    secret: String,
    access: String,
    refresh: String,
    grant: String,
}
impl Fixture {
    fn legacy() -> Self { Self::with_capability(CapabilityIdentity::Legacy) }

    fn with_capability(capability: CapabilityIdentity) -> Self {
        Self::for_audience(capability, Audience::Workstation)
    }

    fn for_audience(capability: CapabilityIdentity, audience: Audience) -> Self {
        let root = TemporaryState::new();
        let mut server = OAuthServer::open_with_capability(OAuthConfig {
            state_dir: root.0.clone(),
            public_origin: ORIGIN.into(),
            audience,
        }, capability).unwrap();
        let client = format!("gemini_{}", "C".repeat(43));
        let secret = "S".repeat(43);
        let access = "A".repeat(43);
        let refresh = "R".repeat(43);
        let grant = "G".repeat(43);
        let now = now_ms().unwrap();
        server.persist(|data| {
            collection_mut(data, "clients")?.insert(client.clone(), json!({
                "redirects": ["https://oauth-redirect.googleusercontent.com/r/capability-test"],
                "provider": "gemini",
                "method": "client_secret_post",
                "secretHash": digest(&secret),
                "created": now,
                "expires": now + APPROVAL_TTL_MS
            }));
            collection_mut(data, "grants")?.insert(grant.clone(), json!({
                "clientId": client,
                "resource": RESOURCE,
                "scope": "mcp",
                "audience": if audience == Audience::Missions { "missions" } else { "workstation" },
                "refreshHash": digest(&refresh),
                "expires": now + GRANT_TTL_MS
            }));
            collection_mut(data, "access")?.insert(digest(&access), json!({
                "grant": grant,
                "expires": now + ACCESS_TTL_MS
            }));
            Ok(())
        }).unwrap();
        Self { server, _root: root, client, secret, access, refresh, grant }
    }

    fn access_action(&mut self, access: &str) -> HttpAction {
        let authorization = format!("Bearer {access}");
        self.server.handle_http(HttpRequest {
            method: "POST", target: "/mcp", origin: None,
            authorization: Some(&authorization),
            content_type: Some("application/json"),
            body: br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        })
    }

    fn refresh_reply(&mut self) -> HttpResponse {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", &self.client)
            .append_pair("client_secret", &self.secret)
            .append_pair("refresh_token", &self.refresh)
            .finish();
        match self.server.handle_http(HttpRequest {
            method: "POST", target: "/oauth/token", origin: None,
            authorization: None,
            content_type: Some("application/x-www-form-urlencoded"),
            body: body.as_bytes(),
        }) {
            HttpAction::Reply(reply) => reply,
            HttpAction::McpAuthorized(_) => panic!("token route must not dispatch MCP"),
        }
    }

    fn set_grant_capability(&mut self, capability: Value) {
        let id = self.grant.clone();
        self.server.persist(|data| {
            collection_mut(data, "grants")?.get_mut(&id).unwrap()
                .as_object_mut().unwrap().insert("capability".into(), capability);
            Ok(())
        }).unwrap();
    }
}

fn invalid_capabilities() -> Vec<Value> {
    vec![
        Value::Null,
        json!({}),
        json!({"kind":"future-v2"}),
        json!({"kind":"unified-v1","manifest_sha256":"ab".repeat(32),
            "catalogue_sha256":"cd".repeat(32),"policy_version":1}),
        json!({"kind":"unified-v1","manifest_sha256":"bad",
            "catalogue_sha256":"00".repeat(32),"policy_version":1}),
        json!({"kind":"unified-v1","manifest_sha256":"ab".repeat(32),
            "catalogue_sha256":"cd".repeat(32),"policy_version":2}),
        json!({"kind":"legacy","unexpected":true}),
    ]
}

#[test]
fn capability_http_rejects_present_unknown_or_malformed_access_identity() {
    for (case, capability) in invalid_capabilities().into_iter().enumerate() {
        let mut fixture = Fixture::legacy();
        let access = fixture.access.clone();
        assert!(matches!(fixture.access_action(&access), HttpAction::McpAuthorized(_)),
            "synthetic legacy control must authenticate");
        fixture.set_grant_capability(capability);
        match fixture.access_action(&access) {
            HttpAction::Reply(reply) => assert_eq!(reply.status, 401),
            HttpAction::McpAuthorized(_) =>
                panic!("present malformed capability must not fall back to legacy authority: case {case}"),
        }
    }
}

#[test]
fn capability_http_rejects_present_unknown_or_malformed_refresh_identity() {
    for (case, capability) in invalid_capabilities().into_iter().enumerate() {
        let mut fixture = Fixture::legacy();
        fixture.set_grant_capability(capability);
        let reply = fixture.refresh_reply();
        assert_eq!(reply.status, 400,
            "refresh must reject malformed capability before issuing any token: case {case}");
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["error"], "invalid_grant");
    }
}

#[test]
fn capability_http_legacy_refresh_keeps_historical_record_and_token_behavior() {
    let mut fixture = Fixture::legacy();
    let old_access = fixture.access.clone();
    let reply = fixture.refresh_reply();
    assert_eq!(reply.status, 200);
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["refresh_token"].as_str(), Some(fixture.refresh.as_str()),
        "legacy refresh tokens retain their nonrotating protocol");
    assert_eq!(body["scope"], "mcp");
    let new_access = body["access_token"].as_str().unwrap();
    assert!(matches!(fixture.access_action(new_access), HttpAction::McpAuthorized(_)));
    assert!(matches!(fixture.access_action(&old_access), HttpAction::McpAuthorized(_)));
    assert!(fixture.server.data["grants"][&fixture.grant].get("capability").is_none(),
        "refresh must not silently add or promote a legacy capability marker");
}

fn unified_identity() -> CapabilityIdentity {
    CapabilityIdentity::UnifiedV1 {
        manifest_sha256: "ab".repeat(32),
        catalogue_sha256: "cd".repeat(32),
        policy_version: 1,
    }
}

impl Fixture {
    fn owner(&self) -> LocalOwner {
        LocalOwner::open(OAuthConfig { state_dir: self._root.0.clone(),
            public_origin: ORIGIN.into(), audience: Audience::Workstation }).unwrap()
    }

    fn authorize_reply(&mut self) -> HttpResponse {
        let challenge = digest(&"V".repeat(43));
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client)
            .append_pair("redirect_uri", "https://oauth-redirect.googleusercontent.com/r/capability-test")
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge)
            .append_pair("state", "synthetic-state")
            .append_pair("scope", "mcp")
            .append_pair("resource", RESOURCE)
            // A remote client cannot choose the internal contract.
            .append_pair("capability", "unified-v1")
            .finish();
        let target = format!("/oauth/authorize?{query}");
        match self.server.handle_http(HttpRequest {
            method: "GET", target: &target, origin: None, authorization: None,
            content_type: None, body: b"",
        }) {
            HttpAction::Reply(reply) => reply,
            HttpAction::McpAuthorized(_) => panic!("authorize route must not dispatch MCP"),
        }
    }

    fn exchange_code_reply(&mut self, code: &str) -> HttpResponse {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", &self.client)
            .append_pair("client_secret", &self.secret)
            .append_pair("redirect_uri", "https://oauth-redirect.googleusercontent.com/r/capability-test")
            .append_pair("code", code)
            .append_pair("code_verifier", &"V".repeat(43)).finish();
        match self.server.handle_http(HttpRequest {
            method: "POST", target: "/oauth/token", origin: None, authorization: None,
            content_type: Some("application/x-www-form-urlencoded"), body: body.as_bytes(),
        }) {
            HttpAction::Reply(reply) => reply,
            HttpAction::McpAuthorized(_) => panic!("token route must not dispatch MCP"),
        }
    }

    fn approved_code(&mut self) -> String {
        let request = self.owner().pending_requests().unwrap().pop().unwrap();
        self.owner().approve_request(&request.id, |_| true).unwrap();
        let reply = self.authorize_reply();
        assert_eq!(reply.status, 302);
        let location = reply.headers.iter().find(|(name, _)| name == "location").unwrap();
        let url = url::Url::parse(&location.1).unwrap();
        assert_eq!(url.host_str(), Some("oauth-redirect.googleusercontent.com"));
        assert!(url.query_pairs().any(|(key,value)| key == "iss" && value == ORIGIN));
        url.query_pairs().find(|(key, _)| key == "code").unwrap().1.into_owned()
    }
}

#[test]
fn capability_http_new_authorization_binds_exact_local_identity_through_refresh() {
    let identity = unified_identity();
    let marker = serde_json::to_value(&identity).unwrap();
    let mut fixture = Fixture::with_capability(identity.clone());
    let reply = fixture.authorize_reply();
    assert_eq!(reply.status, 200);
    let pending = fixture.server.pending.values().next().unwrap();
    let request_path = fixture._root.0.join("requests-workstation").join(format!("{}.json", pending.id));
    let request: Value = serde_json::from_slice(&fs::read(request_path).unwrap()).unwrap();
    assert_eq!(request.get("capability"), Some(&marker),
        "owner review must bind the locally selected contract, not a client parameter");
    let code = fixture.approved_code();
    let reply = fixture.exchange_code_reply(&code);
    assert_eq!(reply.status, 200);
    let tokens: Value = serde_json::from_slice(&reply.body).unwrap();
    let access = tokens["access_token"].as_str().unwrap();
    let HttpAction::McpAuthorized(admitted) = fixture.access_action(access) else {
        panic!("approved unified token must authenticate to its exact contract");
    };
    assert_eq!(admitted.capability, identity);
    let owner = fixture.server.mcp_subject(Some(&format!("Bearer {access}")), &admitted).unwrap();
    let grant_id = fixture.server.data["access"][digest(access)]["grant"].as_str().unwrap().to_owned();
    let expires = fixture.server.data["access"][digest(access)]["expires"].as_i64().unwrap();
    let presented = format!("Bearer {access}");
    assert!(fixture.server.authorize_mcp_at(Some(&presented), expires - 1).is_ok());
    assert!(fixture.server.authorize_mcp_at(Some(&presented), expires).is_err());
    assert_eq!(fixture.server.data["grants"][&grant_id]["capability"], marker);
    fixture.refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    let refreshed = fixture.refresh_reply();
    assert_eq!(refreshed.status, 200);
    let tokens: Value = serde_json::from_slice(&refreshed.body).unwrap();
    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    assert_eq!(fixture.server.mcp_subject(Some(&bearer), &admitted).unwrap(), owner);
    assert_eq!(fixture.server.data["grants"][&grant_id]["capability"], marker,
        "refresh must preserve the contract identity byte-for-value");
    assert!(fixture.server.data["grants"][&fixture.grant].get("capability").is_none(),
        "new unified consent must not rewrite the existing legacy grant");
}

#[test]
fn capability_http_active_unified_does_not_promote_legacy_refresh() {
    let mut fixture = Fixture::with_capability(unified_identity());
    let reply = fixture.refresh_reply();
    assert_eq!(reply.status, 200);
    let tokens: Value = serde_json::from_slice(&reply.body).unwrap();
    match fixture.access_action(tokens["access_token"].as_str().unwrap()) {
        HttpAction::McpAuthorized(identity) => assert_eq!(identity.capability, CapabilityIdentity::Legacy),
        _ => panic!("legacy refresh remains valid while unified is selected"),
    }
    assert!(fixture.server.data["grants"][&fixture.grant].get("capability").is_none());
}

#[test]
fn capability_http_remote_selection_cannot_elevate_legacy_authorization() {
    let mut fixture = Fixture::legacy();
    assert_eq!(fixture.authorize_reply().status, 200);
    let pending = fixture.server.pending.values().next().unwrap();
    let expected_binding = json!({
        "clientId": fixture.client,
        "redirect": "https://oauth-redirect.googleusercontent.com/r/capability-test",
        "challenge": digest(&"V".repeat(43)), "state": "synthetic-state",
        "resource": RESOURCE, "scope": "mcp"
    });
    assert_eq!(pending.binding.hash().unwrap(), digest(&expected_binding.to_string()),
        "legacy binding serialization must remain exact");
    let code = fixture.approved_code();
    let reply = fixture.exchange_code_reply(&code);
    assert_eq!(reply.status, 200);
    let tokens: Value = serde_json::from_slice(&reply.body).unwrap();
    match fixture.access_action(tokens["access_token"].as_str().unwrap()) {
        HttpAction::McpAuthorized(identity) => assert_eq!(identity.capability, CapabilityIdentity::Legacy),
        _ => panic!("legacy approval must issue a legacy token"),
    }
}

impl Fixture {
    fn reopen(self, capability: CapabilityIdentity) -> Self {
        let Self { server, _root, client, secret, access, refresh, grant } = self;
        drop(server);
        let server = OAuthServer::open_with_capability(OAuthConfig {
            state_dir: _root.0.clone(), public_origin: ORIGIN.into(), audience: Audience::Workstation,
        }, capability).unwrap();
        Self { server, _root, client, secret, access, refresh, grant }
    }
}

#[test]
fn capability_owner_review_rechecks_exact_identity_before_approving() {
    let mut fixture = Fixture::with_capability(unified_identity());
    assert_eq!(fixture.authorize_reply().status, 200);
    let request = fixture.owner().pending_requests().unwrap().pop().unwrap();
    assert_eq!(request.capability, unified_identity());
    let request_path = fixture._root.0.join("requests-workstation").join(format!("{}.json", request.id));
    let owner = fixture.owner();
    let result = owner.approve_request(&request.id, |reviewed| {
        assert_eq!(reviewed.capability, unified_identity());
        let mut changed: Value = serde_json::from_slice(&fs::read(&request_path).unwrap()).unwrap();
        changed["capability"]["catalogue_sha256"] = json!("ef".repeat(32));
        fs::write(&request_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        true
    });
    assert!(result.is_err(), "raced contract replacement must not receive approval");
    assert!(fixture.server.codes.is_empty());
}

#[test]
fn capability_http_rejects_changed_approval_without_spending_a_code() {
    let mut fixture = Fixture::with_capability(unified_identity());
    assert_eq!(fixture.authorize_reply().status, 200);
    let request = fixture.owner().pending_requests().unwrap().pop().unwrap();
    fixture.owner().approve_request(&request.id, |_| true).unwrap();
    let approval_path = fixture._root.0.join("requests-workstation").join(format!("{}.approved", request.id));
    let mut approval: Value = serde_json::from_slice(&fs::read(&approval_path).unwrap()).unwrap();
    approval["capability"]["manifest_sha256"] = json!("ef".repeat(32));
    fs::write(&approval_path, serde_json::to_vec(&approval).unwrap()).unwrap();
    assert_eq!(fixture.authorize_reply().status, 403);
    assert!(fixture.server.codes.is_empty());
    assert_eq!(fixture.server.data["grants"].as_object().unwrap().len(), 1);
}

#[test]
fn capability_http_restart_preserves_grant_identity_and_refuses_other_contract() {
    let mut fixture = Fixture::with_capability(unified_identity());
    assert_eq!(fixture.authorize_reply().status, 200);
    let code = fixture.approved_code();
    let reply = fixture.exchange_code_reply(&code);
    let tokens: Value = serde_json::from_slice(&reply.body).unwrap();
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    fixture.refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    let mut fixture = fixture.reopen(unified_identity());
    assert!(matches!(fixture.access_action(&access), HttpAction::McpAuthorized(_)));
    assert_eq!(fixture.refresh_reply().status, 200);
    let changed = CapabilityIdentity::UnifiedV1 {
        manifest_sha256: "ef".repeat(32), catalogue_sha256: "cd".repeat(32), policy_version: 1,
    };
    let mut fixture = fixture.reopen(changed);
    assert!(matches!(fixture.access_action(&access), HttpAction::Reply(HttpResponse { status: 401, .. })));
    assert_eq!(fixture.refresh_reply().status, 400);
    let legacy_access = fixture.access.clone();
    assert!(matches!(fixture.access_action(&legacy_access), HttpAction::McpAuthorized(_)),
        "unsupported unified identity must not invalidate independent legacy grants");
}

#[test]
fn capability_http_old_pending_approval_cannot_promote_after_restart() {
    let mut fixture = Fixture::legacy();
    assert_eq!(fixture.authorize_reply().status, 200);
    let old_request = fixture.owner().pending_requests().unwrap().pop().unwrap();
    assert_eq!(old_request.capability, CapabilityIdentity::Legacy);
    let mut fixture = fixture.reopen(unified_identity());
    fixture.owner().approve_request(&old_request.id, |_| true).unwrap();
    assert_eq!(fixture.authorize_reply().status, 200,
        "an old approval cannot complete a newly selected contract");
    let pending = fixture.server.pending.values().next().unwrap();
    assert_ne!(pending.id, old_request.id);
    assert_eq!(pending.binding.capability, unified_identity());
    assert!(fixture.server.codes.is_empty());
}


#[test]
fn capability_owner_refuses_ambiguous_nested_identity_keys() {
    let mut fixture = Fixture::with_capability(unified_identity());
    assert_eq!(fixture.authorize_reply().status, 200);
    let request = fixture.owner().pending_requests().unwrap().pop().unwrap();
    let path = fixture._root.0.join("requests-workstation").join(format!("{}.json", request.id));
    let source = fs::read_to_string(&path).unwrap();
    let ambiguous = source.replace("\"kind\":\"unified-v1\"", "\"kind\":\"legacy\",\"kind\":\"unified-v1\"");
    assert_ne!(source, ambiguous);
    fs::write(path, ambiguous).unwrap();
    assert!(fixture.owner().pending_requests().is_err(),
        "duplicate nested identity keys must not produce an approvable request");
}

#[test]
fn capability_manifest_seal_is_separate_immutable_private_and_matches_selected_identity() {
    use sha2::{Digest, Sha256};
    let root=TemporaryState::new();
    let config=OAuthConfig{state_dir:root.0.clone(),public_origin:ORIGIN.into(),audience:Audience::Workstation};
    let legacy=OAuthServer::open(config.clone()).unwrap();
    let bytes=format!(r#"{{"catalogue_sha256":"{}","policy_version":1,"selection":"fixture"}}"#,"a".repeat(64)).into_bytes();
    assert!(legacy.bind_capability_manifest(&bytes).is_err());
    drop(legacy);
    let hash:String=Sha256::digest(&bytes).iter().map(|byte|format!("{byte:02x}")).collect();
    let identity=CapabilityIdentity::UnifiedV1{manifest_sha256:hash.clone(),
        catalogue_sha256:"a".repeat(64),policy_version:1};
    let server=OAuthServer::open_with_capability(config,identity).unwrap();
    let legacy_marker=root.0.join(".agent-bridge-workstation-scope-v2.json");
    fs::write(&legacy_marker,b"synthetic unchanged legacy marker").unwrap();
    server.bind_capability_manifest(&bytes).expect("a matching local seal must be persisted separately");
    server.bind_capability_manifest(&bytes).unwrap();
    assert_eq!(fs::read(&legacy_marker).unwrap(),b"synthetic unchanged legacy marker");
    let seal=root.0.join(format!("unified-v1-{hash}.json"));
    assert_eq!(fs::read(&seal).unwrap(),bytes);
    assert!(server.bind_capability_manifest(b"changed").is_err());
    fs::write(&seal,b"tampered").unwrap();
    assert!(server.bind_capability_manifest(&bytes).is_err(),"an existing seal is never replaced");
    assert_eq!(fs::read(&seal).unwrap(),b"tampered");
}

fn send_http(server: &mut OAuthServer, request: HttpRequest<'_>) -> HttpResponse {
    match server.handle_http(request) {
        HttpAction::Reply(reply) => reply,
        HttpAction::McpAuthorized(_) => panic!("unexpected MCP authorization"),
    }
}

fn register_client(server: &mut OAuthServer, payload: Value) -> HttpResponse {
    server.last_registration = None;
    let body = serde_json::to_vec(&payload).unwrap();
    send_http(server, HttpRequest {
        method: "POST",
        target: "/oauth/register",
        origin: None,
        authorization: None,
        content_type: Some("application/json"),
        body: &body,
    })
}

fn authorize_target(
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    scope: &str,
    resource: &str,
) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", challenge)
        .append_pair("state", "test-state-123")
        .append_pair("scope", scope)
        .append_pair("resource", resource)
        .finish();
    format!("/oauth/authorize?{query}")
}

fn authorize_get(
    server: &mut OAuthServer, client_id: &str, redirect_uri: &str, challenge: &str,
    scope: &str, resource: &str,
) -> HttpResponse {
    let target = authorize_target(client_id,redirect_uri,challenge,scope,resource);
    send_http(server, HttpRequest {
        method: "GET",
        target: &target,
        origin: None,
        authorization: None,
        content_type: None,
        body: b"",
    })
}

fn form_post(
    server: &mut OAuthServer,
    target: &str,
    authorization: Option<&str>,
    pairs: &[(&str, &str)],
) -> HttpResponse {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    let body = serializer.finish();
    send_http(server, HttpRequest {
        method: "POST",
        target,
        origin: None,
        authorization,
        content_type: Some("application/x-www-form-urlencoded"),
        body: body.as_bytes(),
    })
}

fn header_value<'a>(reply: &'a HttpResponse, name: &str) -> Option<&'a str> {
    reply.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

#[track_caller]
fn approve_and_get_code(
    server: &mut OAuthServer,
    owner: &LocalOwner,
    client_id: &str,
    redirect_uri: &str,
    verifier: &str,
) -> String {
    let challenge = digest(verifier);
    let waiting = authorize_get(server, client_id, redirect_uri, &challenge, "mcp", RESOURCE);
    assert_eq!(waiting.status, 200);
    assert_eq!(header_value(&waiting, "cache-control"), Some("no-store"));
    assert_eq!(header_value(&waiting, "referrer-policy"), Some("no-referrer"));
    let req = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.client_id == client_id && r.redirect_uri == redirect_uri)
        .unwrap();
    owner.approve_request(&req.id, |_| true).unwrap();
    redirect_code(authorize_get(server, client_id, redirect_uri, &challenge, "mcp", RESOURCE))
}

#[track_caller]
fn redirect_code(redirect:HttpResponse)->String {
    assert_eq!(redirect.status, 302);
    assert_eq!(header_value(&redirect, "cache-control"), Some("no-store"));
    assert_eq!(header_value(&redirect, "referrer-policy"), Some("no-referrer"));
    let location = header_value(&redirect, "location").unwrap();
    let parsed = url::Url::parse(location).unwrap();
    assert!(parsed.query_pairs().any(|(k, v)| k == "iss" && v == ORIGIN));
    assert!(parsed.query_pairs().any(|(k, v)| k == "state" && v == "test-state-123"));
    parsed.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned()
}

fn mcp_call(server: &mut OAuthServer, access: &str) -> HttpAction {
    let auth = format!("Bearer {access}");
    server.handle_http(HttpRequest {
        method: "POST",
        target: "/mcp",
        origin: None,
        authorization: Some(&auth),
        content_type: Some("application/json"),
        body: br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    })
}

#[test]
fn webhook_subject_stays_active_only_while_its_grant_does() {
    let workstation = Fixture::legacy();
    let authorization = format!("Bearer {}", workstation.access);
    let identity = workstation.server.authorize_mcp(Some(&authorization)).unwrap();
    assert!(workstation.server.webhook_subject(Some(&authorization), &identity).is_err());
    let mut fixture = Fixture::for_audience(CapabilityIdentity::Legacy, Audience::Missions);
    let authorization = format!("Bearer {}", fixture.access);
    let identity = fixture.server.authorize_mcp(Some(&authorization)).unwrap();
    let mut other = identity.clone();
    other.resource.push_str("/other");
    assert!(fixture.server.mcp_subject(Some(&authorization), &other).is_err());
    assert!(fixture.server.webhook_subject(Some(&authorization), &other).is_err());
    let subject = fixture.server.webhook_subject(Some(&authorization), &identity).unwrap();
    assert!(fixture.server.webhook_subject_active(&subject));
    assert!(fixture.server.webhook_subject(Some("Bearer nope"), &identity).is_err());
    let refreshed = fixture.refresh_reply();
    assert_eq!(refreshed.status, 200);
    assert!(fixture.server.webhook_subject_active(&subject));
    let id = fixture.grant.clone();
    let expires = fixture.server.data["grants"][&id]["expires"].clone();
    fixture.server.data["grants"][&id]["expires"] = json!(0);
    assert!(!fixture.server.webhook_subject_active(&subject));
    fixture.server.data["grants"][&id]["expires"] = expires;
    assert!(fixture.server.webhook_subject_active(&subject));
    fixture.server.persist(|data| {
        collection_mut(data, "grants")?.get_mut(&id).unwrap().as_object_mut().unwrap().insert("revoked".into(), json!(true));
        Ok(())
    }).unwrap();
    assert!(!fixture.server.webhook_subject_active(&subject));
}

#[test]
fn public_generic_loopback_rotation_restart_replay_and_revocation() {
    let root = TemporaryState::new();
    let config = OAuthConfig {
        state_dir: root.0.clone(),
        public_origin: ORIGIN.into(),
        audience: Audience::Workstation,
    };
    let mut server = OAuthServer::open(config.clone()).unwrap();
    let owner = LocalOwner::open(config.clone()).unwrap();

    let meta_reply = send_http(&mut server, HttpRequest {
        method: "GET",
        target: "/.well-known/oauth-authorization-server",
        origin: None,
        authorization: None,
        content_type: None,
        body: b"",
    });
    assert_eq!(meta_reply.status, 200);
    let meta: Value = serde_json::from_slice(&meta_reply.body).unwrap();
    assert_eq!(
        meta["token_endpoint_auth_methods_supported"],
        json!(["client_secret_post", "client_secret_basic"])
    );

    owner.enable_enrollment(|| true).unwrap();
    let reg_reply = register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4100/cb"],
        "token_endpoint_auth_method": "none",
        "client_name": "  Claude Code (agent-bridge)  "
    }));
    assert_eq!(reg_reply.status, 201);
    let reg: Value = serde_json::from_slice(&reg_reply.body).unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_owned();
    assert!(client_id.starts_with("client_"));
    assert_eq!(reg["token_endpoint_auth_method"], "none");
    assert!(reg.get("client_secret").is_none());
    assert!(reg.get("client_secret_expires_at").is_none());

    let other_reg: Value = serde_json::from_slice(&register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4101/cb"],
        "token_endpoint_auth_method": "none"
    })).body).unwrap();
    let other_client_id = other_reg["client_id"].as_str().unwrap().to_owned();

    let verifier = "V".repeat(43);
    let challenge = digest(&verifier);
    for bad_redirect in [
        "http://localhost:4200/cb",
        "http://[::1]:4200/cb",
        "http://127.0.0.1:4200/cb/",
        "https://127.0.0.1:4200/cb",
        "http://127.0.0.1:4200/other",
    ] {
        let reply = authorize_get(&mut server, &client_id, bad_redirect, &challenge, "mcp", RESOURCE);
        assert_eq!(reply.status, 400, "unexpected acceptance of {bad_redirect}");
    }

    let bound_redirect = "http://127.0.0.1:4200/cb";
    let waiting = authorize_get(&mut server, &client_id, bound_redirect, &challenge, "mcp", RESOURCE);
    assert_eq!(waiting.status, 200);
    let pending = owner.pending_requests().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].client_name.as_deref(), Some("Claude Code (agent-bridge)"));
    assert_eq!(pending[0].provider, ConnectorClient::Generic);
    assert_eq!(pending[0].provider.name(), "client");
    assert_eq!(pending[0].provider.display_label(), "AI client");
    assert_eq!(pending[0].redirect_uri, bound_redirect);

    owner.approve_request(&pending[0].id, |_| true).unwrap();
    let redirect = authorize_get(&mut server, &client_id, bound_redirect, &challenge, "mcp", RESOURCE);
    assert_eq!(redirect.status, 302);
    let location = url::Url::parse(header_value(&redirect, "location").unwrap()).unwrap();
    assert_eq!(location.host_str(), Some("127.0.0.1"));
    assert_eq!(location.port(), Some(4200));
    assert_eq!(location.path(), "/cb");
    assert!(location.query_pairs().any(|(k, v)| k == "iss" && v == ORIGIN));
    let code = location.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();

    assert_eq!(server.data["clients"][&client_id]["provider"], "client");
    assert_eq!(server.data["clients"][&client_id]["method"], "none");
    assert_eq!(server.data["clients"][&client_id]["clientName"], "Claude Code (agent-bridge)");
    assert!(server.data["clients"][&client_id].get("secretHash").is_none());

    let too_long_reg = register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4102/cb"],
        "token_endpoint_auth_method": "none",
        "client_name": "a".repeat(65)
    }));
    assert_eq!(too_long_reg.status, 201);
    let too_long_id = serde_json::from_slice::<Value>(&too_long_reg.body).unwrap()["client_id"]
        .as_str().unwrap().to_owned();
    assert_eq!(
        authorize_get(&mut server, &too_long_id, "http://127.0.0.1:4102/cb", &challenge, "mcp", RESOURCE).status,
        200
    );
    let too_long_req = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.client_id == too_long_id).unwrap();
    assert_eq!(too_long_req.client_name, None);

    let ctrl_reg = register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4103/cb"],
        "token_endpoint_auth_method": "none",
        "client_name": "Bad\nClient"
    }));
    assert_eq!(ctrl_reg.status, 201);
    let ctrl_id = serde_json::from_slice::<Value>(&ctrl_reg.body).unwrap()["client_id"]
        .as_str().unwrap().to_owned();
    assert_eq!(
        authorize_get(&mut server, &ctrl_id, "http://127.0.0.1:4103/cb", &challenge, "mcp", RESOURCE).status,
        200
    );
    let ctrl_req = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.client_id == ctrl_id).unwrap();
    assert_eq!(ctrl_req.client_name, None);

    let bidi_reg = register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4104/cb"],
        "token_endpoint_auth_method": "none",
        "client_name": "Claude\u{202E}Code"
    }));
    assert_eq!(bidi_reg.status, 201);
    let bidi_id = serde_json::from_slice::<Value>(&bidi_reg.body).unwrap()["client_id"]
        .as_str().unwrap().to_owned();
    assert_eq!(
        authorize_get(&mut server, &bidi_id, "http://127.0.0.1:4104/cb", &challenge, "mcp", RESOURCE).status,
        200
    );
    let bidi_req = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.client_id == bidi_id).unwrap();
    assert_eq!(bidi_req.client_name, None);

    let mut invalid_persisted = server.data["clients"][&client_id].clone();
    invalid_persisted["clientName"] = json!("bad\nname");
    assert_eq!(model::Client::from_json("", &invalid_persisted).unwrap().client_name, None);
    let mut too_long_persisted = server.data["clients"][&client_id].clone();
    too_long_persisted["clientName"] = json!("x".repeat(65));
    assert_eq!(model::Client::from_json("", &too_long_persisted).unwrap().client_name, None);
    let mut bidi_persisted = server.data["clients"][&client_id].clone();
    bidi_persisted["clientName"] = json!("Claude\u{202E}Code");
    assert_eq!(model::Client::from_json("", &bidi_persisted).unwrap().client_name, None);

    let nbsp_reg = register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4105/cb"],
        "token_endpoint_auth_method": "none",
        "client_name": "\u{00A0}Claude Code\u{00A0}"
    }));
    assert_eq!(nbsp_reg.status, 201);
    let nbsp_id = serde_json::from_slice::<Value>(&nbsp_reg.body).unwrap()["client_id"]
        .as_str().unwrap().to_owned();
    assert_eq!(
        authorize_get(&mut server, &nbsp_id, "http://127.0.0.1:4105/cb", &challenge, "mcp", RESOURCE).status,
        200
    );
    let nbsp_req = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.client_id == nbsp_id).unwrap();
    assert_eq!(nbsp_req.client_name, None);
    let mut nbsp_persisted = server.data["clients"][&client_id].clone();
    nbsp_persisted["clientName"] = json!("\u{00A0}Claude Code\u{00A0}");
    assert_eq!(model::Client::from_json("", &nbsp_persisted).unwrap().client_name, None);

    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", "http://127.0.0.1:4100/cb"),
        ("code", &code),
        ("code_verifier", &verifier),
    ]).status, 400);
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", bound_redirect),
        ("code", &code),
        ("code_verifier", &"W".repeat(43)),
    ]).status, 400);
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &other_client_id),
        ("redirect_uri", bound_redirect),
        ("code", &code),
        ("code_verifier", &verifier),
    ]).status, 401);
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", bound_redirect),
        ("code", &code),
        ("code_verifier", &verifier),
        ("resource", "https://wrong.example/mcp"),
    ]).status, 400);
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", bound_redirect),
        ("code", &code),
        ("code_verifier", &verifier),
        ("scope", "admin"),
    ]).status, 400);
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("client_secret", ""),
        ("redirect_uri", bound_redirect),
        ("code", &code),
        ("code_verifier", &verifier),
    ]).status, 401);
    assert_eq!(form_post(&mut server, "/oauth/token", Some("Basic Y2xpZW50Og=="), &[
        ("grant_type", "authorization_code"),
        ("redirect_uri", bound_redirect),
        ("code", &code),
        ("code_verifier", &verifier),
    ]).status, 401);

    let exchange = form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", bound_redirect),
        ("code", &code),
        ("code_verifier", &verifier),
    ]);
    assert_eq!(exchange.status, 200);
    let tokens1: Value = serde_json::from_slice(&exchange.body).unwrap();
    let access1 = tokens1["access_token"].as_str().unwrap().to_owned();
    let refresh1 = tokens1["refresh_token"].as_str().unwrap().to_owned();

    match mcp_call(&mut server, &access1) {
        HttpAction::McpAuthorized(id) => {
            assert_eq!(id.provider, ConnectorClient::Generic);
            assert_eq!(id.client_id, client_id);
        }
        HttpAction::Reply(_) => panic!("public generic token must authorize MCP"),
    }

    let rotated1 = form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "refresh_token"),
        ("client_id", &client_id),
        ("refresh_token", &refresh1),
    ]);
    assert_eq!(rotated1.status, 200);
    let tokens2: Value = serde_json::from_slice(&rotated1.body).unwrap();
    let access2 = tokens2["access_token"].as_str().unwrap().to_owned();
    let refresh2 = tokens2["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(refresh2, refresh1);

    let orphan_name = root.0.join("requests-workstation").join(format!("{}.name", "O".repeat(43)));
    fs::write(&orphan_name, br#"{"clientId":"client_orphan","clientName":"Orphan"}"#).unwrap();
    assert!(orphan_name.is_file());

    drop(server);
    let mut server = OAuthServer::open(config.clone()).unwrap();
    assert!(!orphan_name.exists(), "orphan .name companion must be cleaned on Store::open");
    assert_eq!(
        server.persisted_client(&client_id).unwrap().client_name.as_deref(),
        Some("Claude Code (agent-bridge)")
    );
    assert!(matches!(mcp_call(&mut server, &access2), HttpAction::McpAuthorized(_)));

    let rotated2 = form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "refresh_token"),
        ("client_id", &client_id),
        ("refresh_token", &refresh2),
    ]);
    assert_eq!(rotated2.status, 200);
    let tokens3: Value = serde_json::from_slice(&rotated2.body).unwrap();
    let access3 = tokens3["access_token"].as_str().unwrap().to_owned();
    let refresh3 = tokens3["refresh_token"].as_str().unwrap().to_owned();

    let replay = form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "refresh_token"),
        ("client_id", &client_id),
        ("refresh_token", &refresh1),
    ]);
    assert_eq!(replay.status, 400);
    let replay_body: Value = serde_json::from_slice(&replay.body).unwrap();
    assert_eq!(replay_body["error"], "invalid_grant");

    assert!(matches!(mcp_call(&mut server, &access1), HttpAction::Reply(HttpResponse { status: 401, .. })));
    assert!(matches!(mcp_call(&mut server, &access2), HttpAction::Reply(HttpResponse { status: 401, .. })));
    assert!(matches!(mcp_call(&mut server, &access3), HttpAction::Reply(HttpResponse { status: 401, .. })));
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "refresh_token"),
        ("client_id", &client_id),
        ("refresh_token", &refresh3),
    ]).status, 400);
    assert!(server.data["grants"].as_object().unwrap().is_empty());
    assert!(server.data["access"].as_object().unwrap().is_empty());

    assert_eq!(
        authorize_get(&mut server, &client_id, "http://127.0.0.1:4100/cb", &challenge, "mcp", RESOURCE).status,
        200
    );
    let reloaded_req = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.client_id == client_id && r.redirect_uri == "http://127.0.0.1:4100/cb")
        .unwrap();
    assert_eq!(reloaded_req.client_name.as_deref(), Some("Claude Code (agent-bridge)"));

    let code_a = approve_and_get_code(&mut server, &owner, &client_id, "http://127.0.0.1:4100/cb", &verifier);
    let tok_a: Value = serde_json::from_slice(&form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", "http://127.0.0.1:4100/cb"),
        ("code", &code_a),
        ("code_verifier", &verifier),
    ]).body).unwrap();
    let access_a = tok_a["access_token"].as_str().unwrap().to_owned();
    let refresh_a = tok_a["refresh_token"].as_str().unwrap().to_owned();

    let dir_redirect = "http://127.0.0.1:4199/cb";
    assert_eq!(authorize_get(&mut server, &client_id, dir_redirect, &challenge, "mcp", RESOURCE).status, 200);
    let dir_req = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.client_id == client_id && r.redirect_uri == dir_redirect)
        .unwrap();
    assert_eq!(dir_req.client_name.as_deref(), Some("Claude Code (agent-bridge)"));
    let dir_name_path = root.0.join("requests-workstation").join(format!("{}.name", dir_req.id));
    assert!(dir_name_path.is_file());
    fs::remove_file(&dir_name_path).unwrap();
    fs::create_dir(&dir_name_path).unwrap();
    let dir_listed = owner.pending_requests().unwrap().into_iter()
        .find(|r| r.id == dir_req.id)
        .expect("pending request must remain listable when companion is unreadable");
    assert_eq!(dir_listed.client_name, None);
    owner.approve_request(&dir_req.id, |r| {
        assert_eq!(r.client_name, None);
        true
    }).unwrap();
    let dir_redirect_reply = authorize_get(&mut server, &client_id, dir_redirect, &challenge, "mcp", RESOURCE);
    assert_eq!(dir_redirect_reply.status, 302);
    assert!(dir_name_path.is_dir(), "companion deletion failure must not fail approval consumption");
    let dir_code = url::Url::parse(header_value(&dir_redirect_reply, "location").unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", dir_redirect),
        ("code", &dir_code),
        ("code_verifier", &verifier),
    ]).status, 200);
    assert!(matches!(mcp_call(&mut server, &access_a), HttpAction::McpAuthorized(_)));

    let second_reg: Value = serde_json::from_slice(&register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4101/cb"],
        "token_endpoint_auth_method": "none"
    })).body).unwrap();
    let second_client_id = second_reg["client_id"].as_str().unwrap().to_owned();

    let code_b = approve_and_get_code(&mut server, &owner, &second_client_id, "http://127.0.0.1:4101/cb", &verifier);
    assert!(server.data["clients"][&second_client_id].get("clientName").is_none());
    let tok_b: Value = serde_json::from_slice(&form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &second_client_id),
        ("redirect_uri", "http://127.0.0.1:4101/cb"),
        ("code", &code_b),
        ("code_verifier", &verifier),
    ]).body).unwrap();
    let access_b = tok_b["access_token"].as_str().unwrap().to_owned();
    let refresh_b = tok_b["refresh_token"].as_str().unwrap().to_owned();

    assert_eq!(form_post(&mut server, "/oauth/revoke", None, &[
        ("client_id", &second_client_id),
        ("token", &access_a),
    ]).status, 200);
    assert!(matches!(mcp_call(&mut server, &access_a), HttpAction::McpAuthorized(_)));

    let stolen_code = approve_and_get_code(&mut server, &owner, &second_client_id, "http://127.0.0.1:4101/cb", &verifier);
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("redirect_uri", "http://127.0.0.1:4101/cb"),
        ("code", &stolen_code),
        ("code_verifier", &verifier),
    ]).status, 400);

    assert_eq!(form_post(&mut server, "/oauth/revoke", None, &[
        ("client_id", &client_id),
        ("client_secret", "forbidden"),
        ("token", &access_a),
    ]).status, 401);
    assert_eq!(form_post(&mut server, "/oauth/revoke", Some("Basic Y2xpZW50Og=="), &[
        ("token", &access_a),
    ]).status, 401);
    assert_eq!(form_post(&mut server, "/oauth/revoke", None, &[
        ("client_id", &client_id),
        ("token", &access_a),
    ]).status, 200);
    assert!(matches!(mcp_call(&mut server, &access_a), HttpAction::Reply(HttpResponse { status: 401, .. })));
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "refresh_token"),
        ("client_id", &client_id),
        ("refresh_token", &refresh_a),
    ]).status, 400);

    let grant_b = server.data["access"][digest(&access_b)]["grant"].as_str().unwrap().to_owned();
    let max_spent: Vec<Value> = (0..model::PUBLIC_ROTATION_MAX)
        .map(|i| json!(digest(&format!("spent-{i}"))))
        .collect();
    server.persist(|data| {
        collection_mut(data, "grants")?.get_mut(&grant_b).unwrap()
            .as_object_mut().unwrap()
            .insert("spentRefreshHashes".into(), Value::Array(max_spent));
        Ok(())
    }).unwrap();
    let overflow = form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "refresh_token"),
        ("client_id", &second_client_id),
        ("refresh_token", &refresh_b),
    ]);
    assert_eq!(overflow.status, 400);
    assert!(matches!(mcp_call(&mut server, &access_b), HttpAction::Reply(HttpResponse { status: 401, .. })));
    assert!(server.data["grants"].get(&grant_b).is_none());
}

#[test]
fn generic_redirect_classification_mixed_families_and_confidential_behavior() {
    let root = TemporaryState::new();
    let config = OAuthConfig {
        state_dir: root.0.clone(),
        public_origin: ORIGIN.into(),
        audience: Audience::Workstation,
    };
    let mut server = OAuthServer::open(config.clone()).unwrap();
    let owner = LocalOwner::open(config).unwrap();
    owner.enable_enrollment(|| true).unwrap();

    for accepted in [
        "com.example.app:/oauth/cb",
        "com.example.app:/",
        "http://127.0.0.1:4100/",
        "http://[::1]:4100/cb",
        "http://localhost:4100/cb",
        "https://example.com/cb",
    ] {
        let reply = register_client(&mut server, json!({
            "redirect_uris": [accepted],
            "token_endpoint_auth_method": "none"
        }));
        assert_eq!(reply.status, 201, "expected generic redirect acceptance for {accepted}");
    }

    let verifier = "V".repeat(43);
    let priv_reg: Value = serde_json::from_slice(&register_client(&mut server, json!({
        "redirect_uris": ["com.example.app:/oauth/cb"],
        "token_endpoint_auth_method": "none"
    })).body).unwrap();
    let priv_id = priv_reg["client_id"].as_str().unwrap();
    assert_eq!(authorize_get(&mut server, priv_id, "com.example.app:/oauth/other", &digest(&verifier), "mcp", RESOURCE).status, 400);
    let priv_code = approve_and_get_code(&mut server, &owner, priv_id, "com.example.app:/oauth/cb", &verifier);
    assert_eq!(form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", priv_id),
        ("redirect_uri", "com.example.app:/oauth/cb"),
        ("code", &priv_code),
        ("code_verifier", &verifier),
    ]).status, 200);

    for rejected in [
        "cursor://anysphere/cb",
        "vscode://publisher.ext/cb",
        "com.example.app://oauth/cb",
        "com.+:/callback",
        "com.-example.app:/cb",
        "myapp:/cb",
        "COM.example.app:/cb",
        "javascript:alert(1)",
        "data:text/plain,hi",
        "file:///etc/passwd",
        "http://example.com/cb",
        "http://127.0.0.1/cb",
        "http://127.0.0.1:0/cb",
        "http://127.0.0.1:8080",
        "http://user@127.0.0.1:8080/cb",
        "http://127.0.0.1:8080/cb?x=1",
        "http://127.0.0.1:8080/cb#frag",
        "https://chatgpt.com/other",
        "https://oauth-redirect.googleusercontent.com/other",
        "https://oauth-redirect-sandbox.googleusercontent.com/other",
        "https://oauth-redirect-test.googleusercontent.com/other",
        "https://user@example.com/cb",
        "https://example.com/cb?x=1",
        "https://example.com/cb#f",
        "https://example.com/approved/../other",
        "https://example.com/a/%2e%2e/b",
        "https://EXAMPLE.com/cb",
        "https://example.com:443/cb",
    ] {
        let reply = register_client(&mut server, json!({
            "redirect_uris": [rejected],
            "token_endpoint_auth_method": "none"
        }));
        assert_eq!(reply.status, 400, "expected rejection for {rejected}");
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["error"], "invalid_redirect_uri", "wrong error for {rejected}");
    }

    for mixed in [
        json!(["https://chatgpt.com/connector_platform_oauth_redirect", "https://example.com/cb"]),
        json!(["https://oauth-redirect.googleusercontent.com/r/app", "http://127.0.0.1:4100/cb"]),
    ] {
        let reply = register_client(&mut server, json!({
            "redirect_uris": mixed,
            "token_endpoint_auth_method": "client_secret_post"
        }));
        assert_eq!(reply.status, 400);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["error"], "invalid_redirect_uri");
    }

    for official in [
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://oauth-redirect.googleusercontent.com/r/app",
    ] {
        let reply = register_client(&mut server, json!({
            "redirect_uris": [official],
            "token_endpoint_auth_method": "none"
        }));
        assert_eq!(reply.status, 400);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["error"], "confidential_client_required");
    }

    let conf_reply = register_client(&mut server, json!({
        "redirect_uris": ["https://example.com/cb"],
        "token_endpoint_auth_method": "client_secret_post"
    }));
    assert_eq!(conf_reply.status, 201);
    let conf: Value = serde_json::from_slice(&conf_reply.body).unwrap();
    let conf_id = conf["client_id"].as_str().unwrap();
    let conf_secret = conf["client_secret"].as_str().unwrap();
    let conf_code = approve_and_get_code(&mut server, &owner, conf_id, "https://example.com/cb", &verifier);
    let conf_tokens: Value = serde_json::from_slice(&form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "authorization_code"),
        ("client_id", conf_id),
        ("client_secret", conf_secret),
        ("redirect_uri", "https://example.com/cb"),
        ("code", &conf_code),
        ("code_verifier", &verifier),
    ]).body).unwrap();
    let conf_refresh = conf_tokens["refresh_token"].as_str().unwrap();
    let refreshed: Value = serde_json::from_slice(&form_post(&mut server, "/oauth/token", None, &[
        ("grant_type", "refresh_token"),
        ("client_id", conf_id),
        ("client_secret", conf_secret),
        ("refresh_token", conf_refresh),
    ]).body).unwrap();
    assert_eq!(refreshed["refresh_token"].as_str(), Some(conf_refresh));
}

#[test]
fn public_client_rate_and_audit_attribution_only_after_proof() {
    let root = TemporaryState::new();
    let config = OAuthConfig {
        state_dir: root.0.clone(),
        public_origin: ORIGIN.into(),
        audience: Audience::Workstation,
    };
    let mut server = OAuthServer::open(config.clone()).unwrap();
    let owner = LocalOwner::open(config.clone()).unwrap();
    owner.enable_enrollment(|| true).unwrap();

    let pub_reg: Value = serde_json::from_slice(&register_client(&mut server, json!({
        "redirect_uris": ["http://127.0.0.1:4100/cb"],
        "token_endpoint_auth_method": "none"
    })).body).unwrap();
    let pub_id = pub_reg["client_id"].as_str().unwrap().to_owned();

    let conf_reg: Value = serde_json::from_slice(&register_client(&mut server, json!({
        "redirect_uris": ["https://example.com/cb"],
        "token_endpoint_auth_method": "client_secret_post"
    })).body).unwrap();
    let conf_id = conf_reg["client_id"].as_str().unwrap().to_owned();
    let conf_secret = conf_reg["client_secret"].as_str().unwrap().to_owned();

    let verifier = "V".repeat(43);
    let code = approve_and_get_code(&mut server, &owner, &pub_id, "http://127.0.0.1:4100/cb", &verifier);

    fn observed_post(
        server: &mut OAuthServer,
        target: &str,
        pairs: &[(&str, &str)],
    ) -> (HttpResponse, Vec<(ConnectorClient, String)>) {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            ser.append_pair(k, v);
        }
        let body = ser.finish();
        let mut seen = Vec::new();
        let action = server.handle_http_observed(HttpRequest {
            method: "POST",
            target,
            origin: None,
            authorization: None,
            content_type: Some("application/x-www-form-urlencoded"),
            body: body.as_bytes(),
        }, |client| seen.push((client.provider(), client.client_id_sha256().to_owned())));
        let HttpAction::Reply(reply) = action else { panic!("token/revoke must not dispatch MCP") };
        (reply, seen)
    }

    let base = server.public_requests;
    let base_private = server.private_requests;
    let (bad_code, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "authorization_code"),
        ("client_id", &pub_id),
        ("redirect_uri", "http://127.0.0.1:4100/cb"),
        ("code", &code),
        ("code_verifier", &"W".repeat(43)),
    ]);
    assert_eq!(bad_code.status, 400);
    assert!(seen.is_empty());
    assert_eq!(server.public_requests, base + 1);
    assert_eq!(server.private_requests, base_private);

    let (good_code, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "authorization_code"),
        ("client_id", &pub_id),
        ("redirect_uri", "http://127.0.0.1:4100/cb"),
        ("code", &code),
        ("code_verifier", &verifier),
    ]);
    assert_eq!(good_code.status, 200);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, ConnectorClient::Generic);
    assert_eq!(server.public_requests, base + 1);
    assert_eq!(server.private_requests, base_private + 1);
    let tokens: Value = serde_json::from_slice(&good_code.body).unwrap();
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let refresh1 = tokens["refresh_token"].as_str().unwrap().to_owned();

    let (bad_refresh, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &"Z".repeat(43)),
    ]);
    assert_eq!(bad_refresh.status, 400);
    assert!(seen.is_empty());
    assert_eq!(server.public_requests, base + 2);
    assert_eq!(server.private_requests, base_private + 1);

    let (good_refresh, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &refresh1),
    ]);
    assert_eq!(good_refresh.status, 200);
    assert_eq!(seen.len(), 1);
    assert_eq!(server.public_requests, base + 2);
    assert_eq!(server.private_requests, base_private + 2);

    let (replay, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &refresh1),
    ]);
    assert_eq!(replay.status, 400);
    assert!(seen.is_empty());
    assert_eq!(server.public_requests, base + 3);
    assert_eq!(server.private_requests, base_private + 2);

    let code2 = approve_and_get_code(&mut server, &owner, &pub_id, "http://127.0.0.1:4100/cb", &verifier);
    let pub_after_code2 = server.public_requests;
    let (tok2, seen2) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "authorization_code"),
        ("client_id", &pub_id),
        ("redirect_uri", "http://127.0.0.1:4100/cb"),
        ("code", &code2),
        ("code_verifier", &verifier),
    ]);
    assert_eq!(tok2.status, 200);
    assert_eq!(seen2.len(), 1);
    assert_eq!(server.public_requests, pub_after_code2);
    assert_eq!(server.private_requests, base_private + 3);
    let access2 = serde_json::from_slice::<Value>(&tok2.body).unwrap()["access_token"].as_str().unwrap().to_owned();

    let (unknown_revoke, seen) = observed_post(&mut server, "/oauth/revoke", &[
        ("client_id", &pub_id),
        ("token", &access),
    ]);
    assert_eq!(unknown_revoke.status, 200);
    assert!(seen.is_empty());
    assert_eq!(server.public_requests, pub_after_code2 + 1);
    assert_eq!(server.private_requests, base_private + 3);

    let (own_revoke, seen) = observed_post(&mut server, "/oauth/revoke", &[
        ("client_id", &pub_id),
        ("token", &access2),
    ]);
    assert_eq!(own_revoke.status, 200);
    assert_eq!(seen.len(), 1);
    assert_eq!(server.public_requests, pub_after_code2 + 1);
    assert_eq!(server.private_requests, base_private + 4);

    // Local approval persists the confidential client before token requests.
    approve_and_get_code(&mut server, &owner, &conf_id, "https://example.com/cb", &verifier);
    let (conf_bad, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "authorization_code"),
        ("client_id", &conf_id),
        ("client_secret", &conf_secret),
        ("redirect_uri", "https://example.com/cb"),
        ("code", &"N".repeat(43)),
        ("code_verifier", &verifier),
    ]);
    assert_eq!(conf_bad.status, 400);
    assert_eq!(seen.len(), 1);
    assert_eq!(server.private_requests, base_private + 5);

    let code3 = approve_and_get_code(&mut server, &owner, &pub_id, "http://127.0.0.1:4100/cb", &verifier);
    let (tok3, _) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "authorization_code"),
        ("client_id", &pub_id),
        ("redirect_uri", "http://127.0.0.1:4100/cb"),
        ("code", &code3),
        ("code_verifier", &verifier),
    ]);
    assert_eq!(tok3.status, 200);
    let refresh3 = serde_json::from_slice::<Value>(&tok3.body).unwrap()["refresh_token"].as_str().unwrap().to_owned();

    server.public_requests = 240;
    let priv_before_full = server.private_requests;
    let (full_ok, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &refresh3),
    ]);
    assert_eq!(full_ok.status, 200);
    assert_eq!(seen.len(), 1);
    assert_eq!(server.private_requests, priv_before_full + 1);

    let (full_bad, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &"Z".repeat(43)),
    ]);
    assert_eq!(full_bad.status, 429);
    assert!(seen.is_empty());
    assert_eq!(server.private_requests, priv_before_full + 1);

    server.public_requests = 0;
    let code_r = approve_and_get_code(&mut server, &owner, &pub_id, "http://127.0.0.1:4100/cb", &verifier);
    let (tok_r0, _) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "authorization_code"),
        ("client_id", &pub_id),
        ("redirect_uri", "http://127.0.0.1:4100/cb"),
        ("code", &code_r),
        ("code_verifier", &verifier),
    ]);
    assert_eq!(tok_r0.status, 200);
    let tok_r0_json: Value = serde_json::from_slice(&tok_r0.body).unwrap();
    let access_r0 = tok_r0_json["access_token"].as_str().unwrap().to_owned();
    let refresh_r0 = tok_r0_json["refresh_token"].as_str().unwrap().to_owned();
    let grant_r = server.data["access"][digest(&access_r0)]["grant"].as_str().unwrap().to_owned();

    let (rot_r1, _) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &refresh_r0),
    ]);
    assert_eq!(rot_r1.status, 200);
    let rot_r1_json: Value = serde_json::from_slice(&rot_r1.body).unwrap();
    let access_r1 = rot_r1_json["access_token"].as_str().unwrap().to_owned();
    let refresh_r1 = rot_r1_json["refresh_token"].as_str().unwrap().to_owned();

    server.public_requests = 240;
    let priv_before_replay = server.private_requests;
    let (replay_full, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &refresh_r0),
    ]);
    assert_eq!(replay_full.status, 429);
    assert!(seen.is_empty());
    assert_eq!(server.private_requests, priv_before_replay);

    drop(server);
    let mut server = OAuthServer::open(config).unwrap();
    assert!(server.data["grants"].get(&grant_r).is_none());
    assert!(matches!(mcp_call(&mut server, &access_r0), HttpAction::Reply(HttpResponse { status: 401, .. })));
    assert!(matches!(mcp_call(&mut server, &access_r1), HttpAction::Reply(HttpResponse { status: 401, .. })));
    let (r1_after, seen) = observed_post(&mut server, "/oauth/token", &[
        ("grant_type", "refresh_token"),
        ("client_id", &pub_id),
        ("refresh_token", &refresh_r1),
    ]);
    assert_eq!(r1_after.status, 400);
    assert!(seen.is_empty());
    assert_eq!(server.private_requests, 0);
}

#[test]
fn persisted_state_validator_rejects_invalid_public_and_confidential_records() {
    let write_state = |root: &PathBuf, doc: Value| {
        let path = root.join("oauth-workstation.json");
        fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    };

    let now = now_ms().unwrap();
    let pub_id = format!("client_{}", "P".repeat(43));
    let conf_id = format!("client_{}", "C".repeat(43));
    let grant_id = "G".repeat(43);
    let access_hash = digest(&"A".repeat(43));
    let base_pub = json!({"redirects":["http://127.0.0.1:4100/cb"],"provider":"client","method":"none","created":now,"expires":now + APPROVAL_TTL_MS});
    let base_conf = json!({"redirects":["https://example.com/cb"],"provider":"client","method":"client_secret_post","secretHash":digest(&"S".repeat(43)),"created":now,"expires":now + APPROVAL_TTL_MS});

    let valid_root = TemporaryState::new();
    let valid_cfg = OAuthConfig { state_dir: valid_root.0.clone(), public_origin: ORIGIN.into(), audience: Audience::Workstation };
    drop(OAuthServer::open(valid_cfg.clone()).unwrap());
    write_state(&valid_root.0, json!({
        "schema": 1,
        "audience": "workstation",
        "clients": { pub_id.clone(): base_pub.clone() },
        "grants": {
            grant_id.clone(): {
                "clientId": pub_id.clone(),
                "resource": RESOURCE,
                "scope": "mcp",
                "audience": "workstation",
                "refreshHash": digest(&"R".repeat(43)),
                "spentRefreshHashes": [digest(&"Q".repeat(43))],
                "expires": now + GRANT_TTL_MS
            }
        },
        "access": { access_hash: { "grant": grant_id.clone(), "expires": now + ACCESS_TTL_MS } }
    }));
    assert!(OAuthServer::open(valid_cfg).is_ok());

    let invalid_docs = [
        json!({"schema":1,"audience":"workstation","clients":{format!("chatgpt_{}", "A".repeat(43)):{"redirects":["https://chatgpt.com/connector_platform_oauth_redirect"],"provider":"chatgpt","method":"none"}},"grants":{},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{format!("gemini_{}", "A".repeat(43)):{"redirects":["https://oauth-redirect.googleusercontent.com/r/app"],"provider":"gemini","method":"none"}},"grants":{},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{pub_id.clone():{"redirects":["http://127.0.0.1:4100/cb"],"provider":"client","method":"none","secretHash":digest(&"S".repeat(43))}},"grants":{},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{conf_id.clone():{"redirects":["https://example.com/cb"],"provider":"client","method":"client_secret_post"}},"grants":{},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{pub_id.clone():base_pub.clone()},"grants":{grant_id.clone():{"clientId":pub_id.clone(),"resource":RESOURCE,"scope":"mcp","audience":"workstation","refreshHash":digest(&"R".repeat(43)),"expires":now + GRANT_TTL_MS}},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{pub_id.clone():base_pub.clone()},"grants":{grant_id.clone():{"clientId":pub_id.clone(),"resource":RESOURCE,"scope":"mcp","audience":"workstation","refreshHash":digest(&"R".repeat(43)),"spentRefreshHashes":["bad"],"expires":now + GRANT_TTL_MS}},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{pub_id.clone():base_pub.clone()},"grants":{grant_id.clone():{"clientId":pub_id.clone(),"resource":RESOURCE,"scope":"mcp","audience":"workstation","refreshHash":"bad","spentRefreshHashes":[],"expires":now + GRANT_TTL_MS}},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{pub_id.clone():base_pub},"grants":{grant_id.clone():{"clientId":pub_id.clone(),"resource":RESOURCE,"scope":"mcp","audience":"workstation","refreshHash":digest(&"R".repeat(43)),"spentRefreshHashes":vec![json!(digest(&"Q".repeat(43))); model::PUBLIC_ROTATION_MAX + 1],"expires":now + GRANT_TTL_MS}},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{conf_id.clone():base_conf},"grants":{grant_id.clone():{"clientId":conf_id,"resource":RESOURCE,"scope":"mcp","audience":"workstation","refreshHash":digest(&"R".repeat(43)),"spentRefreshHashes":[],"expires":now + GRANT_TTL_MS}},"access":{}}),
        json!({"schema":1,"audience":"workstation","clients":{},"grants":{grant_id:{"clientId":pub_id,"resource":RESOURCE,"scope":"mcp","audience":"workstation","refreshHash":digest(&"R".repeat(43)),"spentRefreshHashes":[],"expires":now + GRANT_TTL_MS}},"access":{}}),
    ];

    for (idx, doc) in invalid_docs.into_iter().enumerate() {
        let root = TemporaryState::new();
        let cfg = OAuthConfig { state_dir: root.0.clone(), public_origin: ORIGIN.into(), audience: Audience::Workstation };
        drop(OAuthServer::open(cfg.clone()).unwrap());
        write_state(&root.0, doc);
        assert!(OAuthServer::open(cfg).is_err(), "invalid persisted state case {idx} must fail closed");
    }
}

#[test]
fn protocol_matrix_advertised_metadata_confidential_and_public_flows() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    fn basic_header(id: &str, secret: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
    }

    let root = TemporaryState::new();
    let config = OAuthConfig {
        state_dir: root.0.clone(),
        public_origin: ORIGIN.into(),
        audience: Audience::Workstation,
    };
    let mut server = OAuthServer::open(config.clone()).unwrap();
    let owner = LocalOwner::open(config).unwrap();
    owner.enable_enrollment(|| true).unwrap();

    let meta_reply = send_http(&mut server, HttpRequest {
        method: "GET",
        target: "/.well-known/oauth-authorization-server",
        origin: None,
        authorization: None,
        content_type: None,
        body: b"",
    });
    assert_eq!(meta_reply.status, 200);
    let meta: Value = serde_json::from_slice(&meta_reply.body).unwrap();
    assert_eq!(
        meta["token_endpoint_auth_methods_supported"],
        json!(["client_secret_post", "client_secret_basic"])
    );
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(meta["authorization_response_iss_parameter_supported"], json!(true));
    assert!(meta.get("client_id_metadata_document_supported").is_none());
    assert_eq!(meta["registration_endpoint"], format!("{ORIGIN}/oauth/register"));

    let verifier = "V".repeat(43);

    for (redirect_uri, prefix) in [
        ("https://chatgpt.com/connector_platform_oauth_redirect", "chatgpt_"),
        ("https://oauth-redirect.googleusercontent.com/r/protocol-matrix", "gemini_"),
    ] {
        let none_reply = register_client(&mut server, json!({
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none"
        }));
        assert_eq!(none_reply.status, 400);
        let none_err: Value = serde_json::from_slice(&none_reply.body).unwrap();
        assert_eq!(none_err["error"], "confidential_client_required");

        let post_reg_reply = register_client(&mut server, json!({
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "client_secret_post"
        }));
        assert_eq!(post_reg_reply.status, 201);
        let post_reg: Value = serde_json::from_slice(&post_reg_reply.body).unwrap();
        let post_id = post_reg["client_id"].as_str().unwrap().to_owned();
        let post_secret = post_reg["client_secret"].as_str().unwrap().to_owned();
        assert!(post_id.starts_with(prefix));
        assert_eq!(post_reg["token_endpoint_auth_method"], "client_secret_post");

        let post_code = approve_and_get_code(&mut server, &owner, &post_id, redirect_uri, &verifier);
        let post_basic = basic_header(&post_id, &post_secret);
        let cross_basic = form_post(&mut server, "/oauth/token", Some(&post_basic), &[
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect_uri),
            ("code", &post_code),
            ("code_verifier", &verifier),
        ]);
        assert_eq!(cross_basic.status, 401);
        assert_eq!(serde_json::from_slice::<Value>(&cross_basic.body).unwrap()["error"], "invalid_client");

        let post_token_reply = form_post(&mut server, "/oauth/token", None, &[
            ("grant_type", "authorization_code"),
            ("client_id", &post_id),
            ("client_secret", &post_secret),
            ("redirect_uri", redirect_uri),
            ("code", &post_code),
            ("code_verifier", &verifier),
        ]);
        assert_eq!(post_token_reply.status, 200);
        let post_tokens: Value = serde_json::from_slice(&post_token_reply.body).unwrap();
        assert!(matches!(
            mcp_call(&mut server, post_tokens["access_token"].as_str().unwrap()),
            HttpAction::McpAuthorized(_)
        ));
        let post_refresh_reply = form_post(&mut server, "/oauth/token", None, &[
            ("grant_type", "refresh_token"),
            ("client_id", &post_id),
            ("client_secret", &post_secret),
            ("refresh_token", post_tokens["refresh_token"].as_str().unwrap()),
        ]);
        assert_eq!(post_refresh_reply.status, 200);

        let basic_payload = if prefix == "chatgpt_" {
            json!({ "redirect_uris": [redirect_uri] })
        } else {
            json!({
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "client_secret_basic"
            })
        };
        let basic_reg_reply = register_client(&mut server, basic_payload);
        assert_eq!(basic_reg_reply.status, 201);
        let basic_reg: Value = serde_json::from_slice(&basic_reg_reply.body).unwrap();
        let basic_id = basic_reg["client_id"].as_str().unwrap().to_owned();
        let basic_secret = basic_reg["client_secret"].as_str().unwrap().to_owned();
        assert!(basic_id.starts_with(prefix));
        assert_eq!(basic_reg["token_endpoint_auth_method"], "client_secret_basic");

        let basic_code = approve_and_get_code(&mut server, &owner, &basic_id, redirect_uri, &verifier);
        let basic_auth = basic_header(&basic_id, &basic_secret);
        if prefix == "chatgpt_" {
            let cross_post = form_post(&mut server, "/oauth/token", None, &[
                ("grant_type", "authorization_code"),
                ("client_id", &basic_id),
                ("client_secret", &basic_secret),
                ("redirect_uri", redirect_uri),
                ("code", &basic_code),
                ("code_verifier", &verifier),
            ]);
            assert_eq!(cross_post.status, 401);
            assert_eq!(serde_json::from_slice::<Value>(&cross_post.body).unwrap()["error"], "invalid_client");

            let mixed_auth = form_post(&mut server, "/oauth/token", Some(&basic_auth), &[
                ("grant_type", "authorization_code"),
                ("client_id", &basic_id),
                ("redirect_uri", redirect_uri),
                ("code", &basic_code),
                ("code_verifier", &verifier),
            ]);
            assert_eq!(mixed_auth.status, 401);
            assert_eq!(serde_json::from_slice::<Value>(&mixed_auth.body).unwrap()["error"], "invalid_client");
        }

        let basic_token_reply = form_post(&mut server, "/oauth/token", Some(&basic_auth), &[
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect_uri),
            ("code", &basic_code),
            ("code_verifier", &verifier),
        ]);
        assert_eq!(basic_token_reply.status, 200);
        let basic_tokens: Value = serde_json::from_slice(&basic_token_reply.body).unwrap();
        assert!(matches!(
            mcp_call(&mut server, basic_tokens["access_token"].as_str().unwrap()),
            HttpAction::McpAuthorized(_)
        ));
        let basic_refresh_reply = form_post(&mut server, "/oauth/token", Some(&basic_auth), &[
            ("grant_type", "refresh_token"),
            ("refresh_token", basic_tokens["refresh_token"].as_str().unwrap()),
        ]);
        assert_eq!(basic_refresh_reply.status, 200);
    }

    for (registered_redirect, authorized_redirect) in [
        ("http://127.0.0.1:4100/cb", "http://127.0.0.1:4255/cb"),
        ("http://[::1]:4100/cb", "http://[::1]:4255/cb"),
    ] {
        let reg_reply = register_client(&mut server, json!({
            "redirect_uris": [registered_redirect],
            "token_endpoint_auth_method": "none"
        }));
        assert_eq!(reg_reply.status, 201);
        let reg: Value = serde_json::from_slice(&reg_reply.body).unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_owned();
        assert!(client_id.starts_with("client_"));
        assert_eq!(reg["token_endpoint_auth_method"], "none");
        assert!(reg.get("client_secret").is_none());

        let code = approve_and_get_code(&mut server, &owner, &client_id, authorized_redirect, &verifier);
        let rejected_secret = form_post(&mut server, "/oauth/token", None, &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("client_secret", "unexpected-secret"),
            ("redirect_uri", authorized_redirect),
            ("code", &code),
            ("code_verifier", &verifier),
        ]);
        assert_eq!(rejected_secret.status, 401);
        assert_eq!(serde_json::from_slice::<Value>(&rejected_secret.body).unwrap()["error"], "invalid_client");

        let token_reply = form_post(&mut server, "/oauth/token", None, &[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("redirect_uri", authorized_redirect),
            ("code", &code),
            ("code_verifier", &verifier),
        ]);
        assert_eq!(token_reply.status, 200);
        let tokens: Value = serde_json::from_slice(&token_reply.body).unwrap();
        let access = tokens["access_token"].as_str().unwrap();
        let refresh = tokens["refresh_token"].as_str().unwrap();
        assert!(matches!(mcp_call(&mut server, access), HttpAction::McpAuthorized(_)));

        let refresh_reply = form_post(&mut server, "/oauth/token", None, &[
            ("grant_type", "refresh_token"),
            ("client_id", &client_id),
            ("refresh_token", refresh),
        ]);
        assert_eq!(refresh_reply.status, 200);
        let rotated: Value = serde_json::from_slice(&refresh_reply.body).unwrap();
        assert_ne!(rotated["refresh_token"].as_str().unwrap(), refresh);
    }
}

fn chatgpt_cimd_fixture()->Value {
    json!({"client_id": CIMD_CLIENT_ID, "client_name": "ChatGPT", "redirect_uris": [CIMD_CALLBACK],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
        "response_types": ["code"], "jwks_uri": "https://chatgpt.com/oauth/jwks.json"})
}

#[test]
fn cimd_rejects_unpinned_callbacks_and_incompatible_documents() {
    for provider in [ConnectorClient::ChatGpt,ConnectorClient::Gemini,ConnectorClient::Generic] {
        assert_eq!(provider.matches_id(CIMD_CLIENT_ID,CIMD_CALLBACK),provider==ConnectorClient::ChatGpt);
    }
    const CALLBACK: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
    for (id,cb) in [
        ("https://example.test/client",CALLBACK),
        ("https://chatgpt.com/other",CALLBACK),
        ("https://claude.ai/other","https://claude.ai/api/mcp/auth_callback"),
        ("https://gemini.google.com/doc","https://oauth-redirect-test.googleusercontent.com/r/fixture"),
        ("https://example.test/doc","https://oauth-redirect.googleusercontent.com/r/fixture"),
        ("https://example.test/doc","https://another.example.test/cb"),
    ] { assert!(CimdClient::new(id,cb).is_err()); }
    for id in ["http://example.test/client","https://example.test/","https://user@example.test/doc",
        "https://example.test/doc#fragment","https://example.test:443/doc","https://example.test/a/../doc",
        "https://example.test/doc?q=x","https://127.0.0.1/doc"] {
        assert!(CimdClient::new(id,"http://127.0.0.1:4477/return").is_err(),"{id}");
    }
    let valid = chatgpt_cimd_fixture();
    let root = TemporaryState::new();
    let unified=OAuthServer::open_with_capability(OAuthConfig {state_dir:root.0.clone(),
        public_origin:ORIGIN.into(),audience:Audience::Workstation},unified_identity()).unwrap();
    let loopback=CimdClient::new("https://tools.example.test/client.json","http://127.0.0.1:4477/return").unwrap();
    assert!(unified.with_cimd(loopback).is_err());
    let server = OAuthServer::open(OAuthConfig { state_dir: root.0.clone(),
        public_origin: ORIGIN.into(), audience: Audience::Workstation }).unwrap().with_cimd(CimdClient::default()).unwrap();
    let patched = |key: &str, value: Value| {
        let mut doc = valid.clone();
        if value.is_null() { doc.as_object_mut().unwrap().remove(key); } else { doc[key] = value; }
        server.validate_client_metadata(&serde_json::to_vec(&doc).unwrap(),1).err()
            .map(|e| match e { OAuthError::Bad { code, .. } => code, _ => "other" })
    };
    for (key, value, refused) in [
        ("client_name", json!("ChatGPT"), None),
        ("client_name", json!("  "), Some("invalid_client_metadata")),
        ("client_id", json!("https://chatgpt.com/oauth/other.json"), Some("invalid_client_metadata")),
        ("client_name", Value::Null, Some("invalid_client_metadata")),
        ("redirect_uris", json!(["http://evil.example/cb"]), Some("invalid_redirect_uri")),
        ("redirect_uris", json!([CALLBACK, "http://127.0.0.1:9/cb"]), Some("invalid_redirect_uri")),
        ("token_endpoint_auth_methods_supported", json!(["private_key_jwt"]), Some("unsupported_client_auth")),
        ("grant_types", json!(["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"]), None),
        ("grant_types", json!([]), Some("invalid_client_metadata")),
        ("grant_types", json!(["client_credentials"]), Some("invalid_client_metadata")),
        ("response_types", json!([]), Some("invalid_client_metadata")),
        ("client_secret", json!("s"), Some("invalid_client_metadata")),
        ("token_endpoint_auth_method", json!("client_secret_basic"), Some("invalid_client_metadata")),
    ] {
        assert_eq!(patched(key, value), refused, "{key}");
    }
    let mut preferred = valid;
    preferred["token_endpoint_auth_method"] = json!("none");
    preferred["token_endpoint_auth_methods_supported"] = json!(["private_key_jwt"]);
    assert!(matches!(server.validate_client_metadata(&serde_json::to_vec(&preferred).unwrap(),1),
        Err(OAuthError::Bad { code: "unsupported_client_auth", .. })));
    assert!(server.validate_client_metadata(b"{\"client_id\":1,\"client_id\":2}",1).is_err());
}

#[test]
fn pinned_cimd_clients_require_enrollment_and_survive_restart() {
    for (id, callback, provider, name) in [
        (CIMD_CLIENT_ID,CIMD_CALLBACK,ConnectorClient::ChatGpt,"ChatGPT"),
        ("https://claude.ai/oauth/mcp-oauth-client-metadata","https://claude.ai/api/mcp/auth_callback",ConnectorClient::Generic,"Claude"),
        ("https://antigravity.google/oauth/client-metadata.json","https://antigravity.google/oauth-callback",ConnectorClient::Generic,"Google Antigravity"),
        ("https://gemini.google.com/fixture.json","https://oauth-redirect.googleusercontent.com/r/fixture",ConnectorClient::Gemini,"Test Google"),
        ("https://tools.example.test/client.json","https://tools.example.test/return",ConnectorClient::Generic,"Example"),
        ("https://tools.example.test/client.json","http://127.0.0.1:4477/return",ConnectorClient::Generic,"Loopback"),
    ] {
        exercise_cimd(id,callback,provider,name,false);
        if callback.starts_with("https://") {
            exercise_cimd(id,callback,provider,name,true);
        }
    }
}

fn exercise_cimd(id:&str,callback_uri:&str,provider:ConnectorClient,name:&str,unified:bool) {
    use sha2::{Digest,Sha256};
    let pin=CimdClient::new(id,callback_uri).unwrap();
    let root = TemporaryState::new();
    let config = OAuthConfig { state_dir: root.0.clone(), public_origin: ORIGIN.into(),
        audience: Audience::Workstation };
    let catalogue="cd".repeat(32);
    let seal=serde_json::to_vec(&json!({
        "purpose":"agent-bridge.unified-v1.exact-authority","policy_version":1,
        "catalogue_sha256":catalogue,"selection":{"file_scope":{"kind":"os-user"}},
        "legacy_physical_authority":{"profile":"fully-unlocked","oauth_resource":RESOURCE,
            "oauth_client_registration":{"cimd":id,"callback":callback_uri,"mode":"unified-v1"}}
    })).unwrap();
    let hash=hex::encode(Sha256::digest(&seal));
    let capability=if unified {
        CapabilityIdentity::UnifiedV1{manifest_sha256:hash.clone(),catalogue_sha256:catalogue,policy_version:1}
    } else {CapabilityIdentity::Legacy};
    let open=||OAuthServer::open_with_capability(config.clone(),capability.clone()).unwrap()
        .with_cimd(pin.clone()).unwrap();
    let mut server=open();
    if unified {
        server.bind_capability_manifest(&seal).unwrap();
        assert!(pin.review_access(&serde_json::from_slice(&seal).unwrap(),"https://other.example.test/mcp").is_err());
        if name=="Claude" {
            assert!(CimdClient::default().review_access(&serde_json::from_slice(&seal).unwrap(),RESOURCE).is_err());
        }
    }
    let owner = LocalOwner::open(config.clone()).unwrap();
    let metadata=|server:&mut OAuthServer,target|serde_json::from_slice::<Value>(
        &send_http(server,HttpRequest {method:"GET",target,origin:None,authorization:None,
            content_type:None,body:b""}).body).unwrap();
    let meta=metadata(&mut server,"/.well-known/oauth-authorization-server");
    let resource=metadata(&mut server,"/.well-known/oauth-protected-resource/mcp");
    assert_eq!(meta["issuer"],ORIGIN);
    assert_eq!(meta["authorization_response_iss_parameter_supported"],true);
    assert_eq!(resource["authorization_servers"],json!([ORIGIN]));
    assert_eq!(resource["resource"],RESOURCE);
    assert_eq!(meta["client_id_metadata_document_supported"], json!(true));
    assert_eq!(meta["token_endpoint_auth_methods_supported"], json!(["none"]));
    assert!(meta.get("registration_endpoint").is_none());

    let verifier = "V".repeat(43);
    let challenge = digest(&verifier);
    let target = authorize_target(id,callback_uri,&challenge,"mcp",RESOURCE);
    let request = |origin| HttpRequest { method:"GET", target:&target, origin,
        authorization:None, content_type:None, body:b"" };
    let admit = |server:&mut OAuthServer| server.admit_http_request(request(None))
        .unwrap_or_else(|reply| panic!("admission returned {}", reply.status));
    let finish = |server:&mut OAuthServer,admitted| {
        let HttpAction::Reply(reply) = server.handle_admitted_http_observed(admitted, |_| {})
            else { panic!("unexpected authorization") };
        reply
    };
    let mut admitted = admit(&mut server);
    assert_eq!(server.client_metadata_to_fetch(&mut admitted), None, "enrollment closed");
    let closed = finish(&mut server,admitted);
    assert_eq!(closed.status, 403);
    assert!(header_value(&closed,"location").is_none());

    owner.enable_enrollment(|| true).unwrap();
    let bad_target = authorize_target(id, "https://chatgpt.com/connector/oauth/fixture", &challenge, "mcp", RESOURCE);
    let mut bad_cb = server.admit_http_request(HttpRequest {
        method: "GET", target: &bad_target, origin: None, authorization: None, content_type: None, body: b"",
    }).unwrap_or_else(|reply| panic!("admission returned {}", reply.status));
    assert_eq!(server.client_metadata_to_fetch(&mut bad_cb), None, "invalid callback skips fetch");
    let rejected = finish(&mut server, bad_cb);
    assert_eq!(rejected.status, 400, "the pinned callback is known even with an empty cache");
    assert!(header_value(&rejected, "location").is_none());
    assert!(owner.pending_requests().unwrap().is_empty());
    assert_eq!(register_client(&mut server,json!({"redirect_uris":[callback_uri]})).status,404);
    assert_eq!(server.admit_http_request(request(Some("https://other.example.test"))).err().unwrap().status, 403);
    server.uncertain = true;
    assert_eq!(server.admit_http_request(request(None)).err().unwrap().status, 503);
    server.uncertain = false;
    server.public_requests = 240;
    assert_eq!(server.admit_http_request(request(None)).err().unwrap().status, 429);
    server.public_requests -= 1;
    let mut admitted = admit(&mut server);
    assert_eq!(server.client_metadata_to_fetch(&mut admitted), Some(id));
    assert_eq!(server.client_metadata_to_fetch(&mut admitted), None, "one fetch per request");
    assert!(server.accept_client_metadata(&mut admitted, None).is_err());
    assert_eq!(finish(&mut server,admitted).status,503);
    assert_eq!(server.public_requests, 240, "resumption does not charge the request again");
    server.public_requests = 0;

    let document=if id==CIMD_CLIENT_ID { chatgpt_cimd_fixture() } else {
        json!({"client_id":id,"redirect_uris":[callback_uri],"client_name":name,"token_endpoint_auth_method":"none"})
    };
    let mut jwt_only=document.clone();
    jwt_only.as_object_mut().unwrap().remove("token_endpoint_auth_methods_supported");
    jwt_only["token_endpoint_auth_method"]=json!("private_key_jwt");
    assert!(matches!(server.validate_client_metadata(&serde_json::to_vec(&jwt_only).unwrap(),1),
        Err(OAuthError::Bad {code:"unsupported_client_auth",..})));
    let bytes = serde_json::to_vec(&document).unwrap();
    let mut admitted = admit(&mut server);
    assert_eq!(server.client_metadata_to_fetch(&mut admitted), Some(id));
    let mut busy = admit(&mut server);
    assert_eq!(server.client_metadata_to_fetch(&mut busy), None, "one fetch at a time");
    assert_eq!(finish(&mut server,busy).status,503);
    server.accept_client_metadata(&mut admitted,Some((&bytes,None))).unwrap();
    let waiting=finish(&mut server,admitted);
    assert_eq!(waiting.status,200,"a no-store response can serve its own request");
    let notice=String::from_utf8(waiting.body).unwrap();
    assert!(notice.contains(name) && notice.contains(url::Url::parse(callback_uri).unwrap().host_str().unwrap()));
    let pending=owner.pending_requests().unwrap();
    assert_eq!(pending.len(),1);
    assert_eq!(pending[0].capability,capability);
    assert_eq!(pending[0].cimd_access.as_deref(),unified.then_some(
        "CIMD · Maximum profile: fully-unlocked · Files: os-user (your Windows account when fully unlocked)"));
    assert_eq!(pending[0].client_name.as_deref(),Some(name));
    assert_eq!(pending[0].redirect_uri,callback_uri);
    let expiry=pending[0].expires_epoch_ms;
    if unified {
        let requests=root.0.join("requests-workstation");
        let original=requests.join(format!("{}.json",pending[0].id));
        let other=random_token().unwrap();
        let mismatched=requests.join(format!("{other}.json"));
        fs::rename(&original,&mismatched).unwrap();
        assert!(owner.pending_requests().unwrap().is_empty(),"request ID must match its file");
        assert!(owner.approve_request(&other,|_|panic!("wrong request ID")).is_err());
        fs::rename(&mismatched,&original).unwrap();
        let path=root.0.join(format!("unified-v1-{hash}.json"));
        fs::write(&path,b"{}").unwrap();
        assert!(owner.pending_requests().unwrap().is_empty());
        assert!(owner.approve_request(&pending[0].id,|_|panic!("unsealed approval")).is_err());
        fs::write(&path,&seal).unwrap();
    }

    let mut admitted = admit(&mut server);
    assert_eq!(server.client_metadata_to_fetch(&mut admitted),Some(id),"no-store requires a new read");
    let until=Instant::now()+std::time::Duration::from_secs(60);
    server.accept_client_metadata(&mut admitted,Some((&bytes,Some(until)))).unwrap();
    assert_eq!(finish(&mut server,admitted).status,200);
    assert_eq!(owner.pending_requests().unwrap()[0].expires_epoch_ms,expiry);
    let mut admitted = admit(&mut server);
    assert_eq!(server.client_metadata_to_fetch(&mut admitted),None,"unexpired cache is reused");

    const OTHER_RESOURCE: &str = "https://other.example.test/mcp";
    let bad_redirect=if name=="Loopback" {"http://127.0.0.1:4478/return"} else {"https://chatgpt.com/connector/oauth/fixture"};
    let early_refusal=authorize_get(&mut server,id,bad_redirect,&challenge,"mcp",RESOURCE);
    assert_eq!(early_refusal.status,400);
    assert!(header_value(&early_refusal,"location").is_none());
    let refusal=authorize_get(&mut server,id,callback_uri,&challenge,"mcp",OTHER_RESOURCE);
    assert_eq!(refusal.status,302);
    let mut callback=url::Url::parse(header_value(&refusal,"location").unwrap()).unwrap();
    let query=callback.query_pairs().into_owned().collect::<BTreeMap<_,_>>();
    callback.set_query(None);
    assert_eq!(callback.as_str(),callback_uri);
    assert_eq!(query,BTreeMap::from([("error".into(),"invalid_target".into()),
        ("iss".into(),ORIGIN.into()),("state".into(),"test-state-123".into())]));

    // The exact name the operator saw is part of the approval.
    owner.approve_request(&pending[0].id, |_|true).unwrap();
    server.cached_metadata.as_mut().unwrap().0.client_name=Some("Changed".into());
    assert_eq!(authorize_get(&mut server,id,callback_uri,&challenge,"mcp",RESOURCE).status,200);
    server.cached_metadata.as_mut().unwrap().0.client_name=Some(name.into());
    let code=redirect_code(authorize_get(&mut server,id,callback_uri,&challenge,"mcp",RESOURCE));
    assert_eq!(form_post(&mut server,"/oauth/token",None,&[("grant_type","authorization_code"),
        ("client_id","https://wrong.example.test/client"),("code",&code),("redirect_uri",callback_uri),
        ("code_verifier",&verifier)]).status,401);
    for field in [("client_assertion","unsupported"),("client_secret","unsupported"),
        ("client_assertion_type","urn:ietf:params:oauth:client-assertion-type:jwt-bearer")] {
        assert_eq!(form_post(&mut server,"/oauth/token",None,&[("grant_type","authorization_code"),
            ("client_id",id),("code",&code),("redirect_uri",callback_uri),("code_verifier",&verifier),
            field]).status,401,"{name} {}",field.0);
    }
    let exchange=|server:&mut OAuthServer,resource|form_post(server,"/oauth/token",None,&[("grant_type","authorization_code"),
        ("client_id",id),("code",&code),("redirect_uri",callback_uri),("code_verifier",&verifier),("resource",resource)]);
    let wrong=exchange(&mut server,OTHER_RESOURCE);
    assert_eq!(wrong.status,400);
    assert_eq!(serde_json::from_slice::<Value>(&wrong.body).unwrap()["error"],"invalid_target");
    let token=exchange(&mut server,RESOURCE);
    assert_eq!(token.status, 200);
    let token: Value = serde_json::from_slice(&token.body).unwrap();
    let access = token["access_token"].as_str().unwrap().to_owned();
    server.cached_metadata.as_mut().unwrap().1=Instant::now();
    let mut expired=admit(&mut server);
    assert_eq!(server.client_metadata_to_fetch(&mut expired),Some(id),"expired metadata requires a new read");
    assert!(server.accept_client_metadata(&mut expired,None).is_err());
    assert_eq!(finish(&mut server,expired).status,503,"never reuse expired metadata on fetch failure");
    // A new authorization for a shared ID needs local enrollment.
    owner.files.enroll(1).unwrap();
    let again = authorize_get(&mut server, id, callback_uri, &digest(&"W".repeat(43)), "mcp", RESOURCE);
    assert_eq!(again.status, 403);

    drop(server);
    let mut dcr=OAuthServer::open(config.clone()).unwrap();
    assert!(!matches!(mcp_call(&mut dcr, &access),HttpAction::McpAuthorized(_)));
    drop(dcr);
    if name=="Example" {
        let changed=CimdClient::new(id,"https://tools.example.test/new").unwrap();
        assert!(OAuthServer::open_with_capability(config.clone(),capability.clone()).unwrap().with_cimd(changed).is_err());
    }
    if unified {
        assert!(OAuthServer::open(config.clone()).unwrap().with_cimd(pin.clone()).is_err(),
            "a unified grant cannot reopen as a pilot");
        assert!(OAuthServer::open_with_capability(config.clone(),unified_identity()).unwrap()
            .with_cimd(pin.clone()).is_err(),"a different manifest requires fresh state");
    } else {
        assert!(OAuthServer::open_with_capability(config.clone(),unified_identity()).unwrap()
            .with_cimd(pin.clone()).is_err(),"never carry a pilot grant into unified CIMD");
    }
    let mut server=open();
    let HttpAction::McpAuthorized(identity) = mcp_call(&mut server, &access) else { panic!("bearer refused") };
    assert_eq!(identity.capability,capability);
    assert_eq!((identity.client_id.as_str(), identity.provider), (id, provider));
    assert_eq!(identity.resource,RESOURCE);
    let refreshed = form_post(&mut server, "/oauth/token", None, &[("grant_type", "refresh_token"),
        ("client_id", id), ("refresh_token", token["refresh_token"].as_str().unwrap())]);
    assert_eq!(refreshed.status, 200);
    let rotated:Value=serde_json::from_slice(&refreshed.body).unwrap();
    let rotated_access=rotated["access_token"].as_str().unwrap();
    let HttpAction::McpAuthorized(after) = mcp_call(&mut server,rotated_access) else { panic!("refresh refused") };
    assert_eq!(after,identity);
    if unified && name=="Claude" {
        assert_eq!(form_post(&mut server,"/oauth/revoke",None,&[("client_id",id),
            ("token",rotated["refresh_token"].as_str().unwrap())]).status,200);
        assert!(!matches!(mcp_call(&mut server,&access),HttpAction::McpAuthorized(_)));
        assert!(!matches!(mcp_call(&mut server,rotated_access),HttpAction::McpAuthorized(_)));
    }
    let replay=form_post(&mut server, "/oauth/token", None, &[("grant_type", "refresh_token"),
        ("client_id", id), ("refresh_token", token["refresh_token"].as_str().unwrap())]);
    assert_eq!(replay.status,400);
    assert!(!matches!(mcp_call(&mut server,rotated["access_token"].as_str().unwrap()),HttpAction::McpAuthorized(_)));

    owner.enable_enrollment(|| true).unwrap();
    assert_eq!(authorize_get(&mut server, id, callback_uri, &digest(&"X".repeat(43)), "mcp", RESOURCE).status,
        503, "a new authorization after restart needs a fresh document");
}
