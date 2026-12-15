// Copyright 2026 Agent Bridge contributors. Licensed under Apache-2.0.
//! The existing Agent Bridge / Gemini OAuth 2.1 protocol, with no listener,
//! process execution, proxy, remote owner-approval endpoint or credential import.
//!
//! Integrate OAuthServer::handle_http with an orchestrator-owned public route.
//! An authorized MCP route yields a verified AuthorizedIdentity, NOT an HTTP
//! forwarding operation or an Agent Bridge actor-context capability.
//!
//! The local CLI alone may open LocalOwner and present an exact pending request
//! to its human operator. Neither local enrollment nor owner approval exists
//! among the public OAuth HTTP routes. Never expose LocalOwner via the network.

mod model;
mod platform;
mod store;
mod http;

#[cfg(test)]
mod capability_tests;

pub use agent_bridge_oauth_compat::{Audience, CapabilityIdentity};
pub use http::{AdmittedHttpRequest, HttpAction, HttpRequest, HttpResponse, VerifiedOAuthClient};
pub use model::{CimdClient, ConnectorClient};
#[cfg(test)]
use model::{CIMD_CALLBACK, CIMD_CLIENT_ID};

use model::{
    Binding, Client, Code, Pending, Policy, ACCESS_TTL_MS, APPROVAL_TTL_MS,
    CLIENT_MAX, CODE_TTL_MS, GRANT_TTL_MS, PENDING_MAX, PROVISIONAL_MAX,
    PUBLIC_ROTATION_MAX, SCOPE, callback_family, digest, equal, expiry_ms,
    normalize_client_name, now_ms, params, random_token,
    redirect_matches, request_json, supported_cimd_flows, token_shape,
    valid_grant_rotation, verifier_shape,
};
use serde_json::{json, Map, Value};
use std::{collections::{BTreeMap, HashMap}, path::PathBuf, time::Instant};

#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    #[error("invalid OAuth configuration: {0}")]
    Invalid(&'static str),
    #[error("incompatible historical OAuth data: {0}")]
    Incompatible(&'static str),
    #[error("private OAuth filesystem refused: {0}")]
    PrivateState(&'static str),
    #[error("OAuth state is owned by another or uncertain instance")]
    Busy,
    #[error("OAuth result uncertain: {0}")]
    Uncertain(&'static str),
    #[error("OAuth request rejected: {code}")]
    Bad { code: &'static str, status: u16 },
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
impl OAuthError {
    pub(crate) fn bad(code:&'static str,status:u16)->Self{Self::Bad{code,status}}
}
pub type Result<T>=std::result::Result<T,OAuthError>;

#[derive(Clone)]
pub struct OAuthConfig {
    pub state_dir:PathBuf,
    /// HTTPS origin independently qualified by the orchestrator. Never trust
    /// a resource URL supplied in a token, a stored grant or a remote request.
    pub public_origin:String,
    pub audience:Audience,
}
impl std::fmt::Debug for OAuthConfig {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("OAuthConfig").field("audience",&self.audience)
            .field("state_dir",&"[redacted]").field("public_origin",&"[redacted]").finish()
    }
}

/// This is a verified local ChatGPT/Gemini MCP OAuth client identity. It is not a mission
/// membership, workspace permission, agent_context_handle, or login session.
#[derive(Clone,PartialEq,Eq)]
pub struct AuthorizedIdentity{
    pub client_id:String,
    pub provider:ConnectorClient,
    pub audience:Audience,
    pub scope:String,
    pub resource:String,
    pub capability:CapabilityIdentity,
}
impl std::fmt::Debug for AuthorizedIdentity{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("AuthorizedIdentity").field("audience",&self.audience)
            .field("scope",&self.scope).finish_non_exhaustive()
    }
}

/// Opaque, in-memory grant reference. No bearer, serializable grant ID or debug output.
pub struct WebhookSubject {
    grant: String,
    identity: AuthorizedIdentity,
}

impl WebhookSubject {
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(json!(["agent-bridge.webhook.subject.v1", self.grant,
            self.identity.client_id, self.identity.resource]).to_string()))
    }
}

#[derive(Clone)]
pub(crate) enum AuthorizationFlow{
    PendingLocalApproval(String,Option<String>),
    RedirectToGoogle(String),
}

/// Authoritative single-writer OAuth core. It never reads config.json or a
/// control credential: public origin and audience arrive via OAuthConfig.
/// It never infers workstation authority from a missions grant.
pub struct OAuthServer{
    pub(crate) policy:Policy,
    // Locally qualified router identity, immutable for this service lifetime.
    capability:CapabilityIdentity,
    pub(crate) store:store::Store,
    pub(crate) data:Value,
    pub(crate) pending:HashMap<String,Pending>,
    pub(crate) codes:HashMap<String,Code>,
    pub(crate) provisional:HashMap<String,Client>,
    pub(crate) last_registration:Option<i64>,
    // One CIMD fetch at a time; timestamp in milliseconds.
    pub(crate) metadata_fetch:Option<i64>,
    cached_metadata:Option<(Client,Instant)>,
    pub(crate) uncertain:bool,
    pub(crate) rate_window_start:i64,
    pub(crate) public_requests:u32,
    pub(crate) private_requests:u32,
}
impl OAuthServer {
    /// Opens only a pre-existing, owner-private state directory; refuses a
    /// concurrent Node running.lock, a second Rust owner, unknown schema,
    /// ambiguous JSON, resource drift or revocation extensions.
    pub fn open(options:OAuthConfig)->Result<Self>{
        Self::open_with_capability(options,CapabilityIdentity::Legacy)
    }

    /// Only the local orchestrator may supply an identity whose exact router
    /// and physical manifest have already been qualified. Remote input cannot
    /// select or replace it. Historical grants remain Legacy in this instance.
    pub fn open_with_capability(options:OAuthConfig,capability:CapabilityIdentity)->Result<Self>{
        if !capability.validate() || (options.audience!=Audience::Workstation && !capability.is_legacy()) {
            return Err(OAuthError::Invalid("invalid_local_capability"));
        }
        let policy=Policy::new(&options.public_origin,options.audience)?;
        let now=now_ms()?;
        let (store,data)=store::Store::open(&options.state_dir,&policy,now)?;
        Ok(Self{policy,capability,store,data,pending:HashMap::new(),codes:HashMap::new(),
            provisional:HashMap::new(),last_registration:None,metadata_fetch:None,cached_metadata:None,uncertain:false,
            rate_window_start:now,public_requests:0,private_requests:0})
    }

    /// Bind a fresh server to one client, on a dedicated Workstation issuer.
    pub fn with_cimd(mut self,pin:CimdClient)->Result<Self>{
        if self.policy.audience!=Audience::Workstation
            || (!self.capability.is_legacy() && !pin.callback().starts_with("https://"))
            || self.policy.cimd.is_some() || !self.provisional.is_empty() || !self.pending.is_empty() || !self.codes.is_empty()
            || collection(&self.data,"clients")?.iter().any(|(id,value)|id!=pin.id()
                || Client::from_json(id,value).is_none_or(|c|c.redirects!=[pin.callback()]))
            || collection(&self.data,"grants")?.values().any(|grant|
                grant["clientId"]!=pin.id() ||
                CapabilityIdentity::from_marker(grant.get("capability")).as_ref()!=Ok(&self.capability))
        {return Err(OAuthError::Invalid("cimd_requires_dedicated_workstation"));}
        self.policy.cimd=Some(pin);
        Ok(self)
    }

    fn accepts_capability(&self,identity:&CapabilityIdentity)->bool{
        // Only DCR supports a retained legacy router alongside a unified one.
        *identity==self.capability || (self.policy.cimd.is_none() && identity.is_legacy())
    }

    fn grant_capability(&self,grant:&Value)->Option<CapabilityIdentity>{
        let identity=CapabilityIdentity::from_marker(grant.get("capability")).ok()?;
        self.accepts_capability(&identity).then_some(identity)
    }

    fn ensure_healthy(&self)->Result<()>{
        if self.uncertain{
            return Err(OAuthError::Uncertain("oauth_write_outcome_requires_reconciliation"));
        }
        Ok(())
    }

    pub(crate) fn count_request(&mut self,is_private:bool,now:i64)->Result<()>{
        self.ensure_healthy()?;
        if now<self.rate_window_start{
            return Err(OAuthError::Uncertain("system_clock_moved_backwards"));
        }
        if now-self.rate_window_start>=60_000{
            self.rate_window_start=now;
            self.public_requests=0;
            self.private_requests=0;
        }
        let (counter,limit)=if is_private{
            (&mut self.private_requests,1000)
        }else{
            (&mut self.public_requests,240)
        };
        if *counter>=limit{
            return Err(OAuthError::bad("request_limit",429));
        }
        *counter+=1;
        Ok(())
    }

    /// Audience-specific bearer validation, to be called again by the
    /// orchestrator immediately before dispatching each accepted MCP request.
    /// No mutations, no replay, no forwarding and no cached authorization.
    /// Seal locally qualified public authority metadata under this exclusive
    /// OAuth owner. This never changes registrations, tokens or legacy scope.
    pub fn bind_capability_manifest(&self, canonical_manifest: &[u8]) -> Result<()> {
        let (hash,manifest)=Self::verified_manifest(&self.capability,canonical_manifest)?;
        if let Some(pin)=&self.policy.cimd {
            pin.review_access(&manifest,&self.policy.resource)?;
        }
        self.store.bind_manifest(hash,canonical_manifest)
    }

    fn verified_manifest<'a>(identity:&'a CapabilityIdentity,canonical_manifest:&[u8])->Result<(&'a str,Value)> {
        use sha2::{Digest,Sha256};
        let CapabilityIdentity::UnifiedV1 {manifest_sha256,catalogue_sha256,policy_version}=identity
            else {return Err(OAuthError::Invalid("legacy_has_no_unified_manifest"));};
        if canonical_manifest.len()>256*1024 {
            return Err(OAuthError::PrivateState("unified_manifest_size_limit"));
        }
        let actual:String=Sha256::digest(canonical_manifest).iter().map(|byte|format!("{byte:02x}")).collect();
        if &actual!=manifest_sha256 {return Err(OAuthError::Invalid("unified_manifest_digest_mismatch"));}
        let manifest:Value=serde_json::from_slice(canonical_manifest)?;
        if !manifest.is_object() || manifest.get("policy_version").and_then(Value::as_u64)!=Some(*policy_version as u64)
            || manifest.get("catalogue_sha256").and_then(Value::as_str)!=Some(catalogue_sha256.as_str())
            || serde_json::to_vec(&manifest)?!=canonical_manifest
        {return Err(OAuthError::Invalid("unified_manifest_contract_mismatch"));}
        Ok((manifest_sha256,manifest))
    }

    pub fn authorize_mcp(&self,authorization:Option<&str>)->Result<AuthorizedIdentity>{
        self.authorize_mcp_at(authorization,now_ms()?).map(|(identity, _)| identity)
    }

    /// Charge one explicitly admitted item of an authenticated read batch.
    /// The outer HTTP request is charged normally as well. Recheck the exact
    /// bearer and its capability before using the existing private limiter.
    pub fn admit_mcp_read_item(&mut self, authorization: Option<&str>, expected: &AuthorizedIdentity) -> Result<()> {
        let now = now_ms()?;
        self.matching_grant(authorization, expected, now)?;
        self.count_request(true, now)
    }

    fn authorize_mcp_at(&self, authorization: Option<&str>, now: i64) -> Result<(AuthorizedIdentity, &str)> {
        self.ensure_healthy()?;
        let bearer=authorization.and_then(|s|s.strip_prefix("Bearer "))
            .filter(|s|token_shape(s)).ok_or(OAuthError::bad("invalid_token",401))?;
        let hash=digest(bearer);
        let access=collection(&self.data,"access")?.get(&hash)
            .ok_or(OAuthError::bad("invalid_token",401))?;
        if model::revoked_extension(access)
            || access.get("expires").and_then(Value::as_i64).is_none_or(|until|until<=now)
        {return Err(OAuthError::bad("invalid_token",401));}
        let grant_id=access.get("grant").and_then(Value::as_str)
            .ok_or(OAuthError::bad("invalid_token",401))?;
        Ok((self.authorize_grant_at(grant_id, now)?, grant_id))
    }

    fn matching_grant(&self, authorization: Option<&str>, expected: &AuthorizedIdentity, now: i64) -> Result<&str> {
        let (identity, grant) = self.authorize_mcp_at(authorization, now)?;
        (identity == *expected).then_some(grant).ok_or(OAuthError::bad("invalid_token", 401))
    }

    fn authorize_grant_at(&self, grant_id: &str, now: i64) -> Result<AuthorizedIdentity> {
        let grant=collection(&self.data,"grants")?.get(grant_id)
            .ok_or(OAuthError::bad("invalid_token",401))?;
        if model::revoked_extension(grant)
            || grant.get("expires").and_then(Value::as_i64).is_none_or(|until|until<=now)
            || grant.get("resource").and_then(Value::as_str)!=Some(self.policy.resource.as_str())
            || grant.get("scope").and_then(Value::as_str)!=Some(SCOPE)
            || !self.policy.audience_valid(grant.get("audience"))
        {return Err(OAuthError::bad("invalid_token",401));}
        let capability=self.grant_capability(grant)
            .ok_or(OAuthError::bad("invalid_token",401))?;
        let client_id=grant.get("clientId").and_then(Value::as_str)
            .ok_or(OAuthError::bad("invalid_token",401))?;
        // This is an issued-client check, NOT a provisional or request ID.
        let client=self.persisted_client(client_id)
            .ok_or(OAuthError::bad("invalid_token",401))?;
        if !valid_grant_rotation(grant,client.is_public()) {
            return Err(OAuthError::bad("invalid_token",401));
        }
        Ok(AuthorizedIdentity{client_id:client_id.to_owned(),provider:client.provider,
            audience:self.policy.audience,scope:SCOPE.into(),
            resource:self.policy.resource.clone(),capability})
    }

    /// Stable, non-bearer fingerprint of the exact authorized grant. It
    /// survives refresh of this grant, but not revocation or a new grant
    /// issued to the same OAuth client. Never return the raw grant ID.
    /// Call under the existing OAuth owner mutex through the bounded
    /// mission actor admission; client metadata is not an identity.
    pub fn mission_actor_subject(&self, authorization: Option<&str>,
        expected: &AuthorizedIdentity) -> Result<String> {
        if expected.audience != Audience::Workstation || expected.capability.is_legacy() {
            return Err(OAuthError::bad("invalid_token",401));
        }
        self.mcp_subject(authorization, expected)
    }

    /// Bind a continuation to one verified grant, including its resource and capability.
    pub fn mcp_subject(&self, authorization: Option<&str>, expected: &AuthorizedIdentity) -> Result<String> {
        let grant = self.matching_grant(authorization, expected, now_ms()?)?;
        use sha2::{Digest,Sha256};
        let material=serde_json::to_vec(&json!(["agent-bridge.documentary-task.subject.v1",
            grant,expected.client_id,expected.resource,expected.capability]))?;
        Ok(hex::encode(Sha256::digest(material)))
    }

    /// Only the dedicated Missions audience may authorize a callback.
    pub fn webhook_subject(&self, authorization: Option<&str>, expected: &AuthorizedIdentity) -> Result<WebhookSubject> {
        if expected.audience != Audience::Missions || !expected.capability.is_legacy() {
            return Err(OAuthError::bad("invalid_token",401));
        }
        let grant = self.matching_grant(authorization, expected, now_ms()?)?;
        Ok(WebhookSubject { grant: grant.to_owned(), identity: expected.clone() })
    }

    /// Reuse the bearer path's grant checks across token refreshes. Only the
    /// original grant may keep a subscription alive.
    pub fn webhook_subject_active(&self, subject: &WebhookSubject) -> bool {
        self.ensure_healthy().is_ok() && now_ms().and_then(|now| self.authorize_grant_at(&subject.grant, now))
            .is_ok_and(|identity| identity == subject.identity)
    }

    pub(crate) fn persisted_client(&self,id:&str)->Option<Client>{
        if self.policy.cimd.as_ref().map(CimdClient::id)!=id.starts_with("https://").then_some(id){
            return None;
        }
        collection(&self.data,"clients").ok()?.get(id).and_then(|v|Client::from_json(id,v))
            .filter(|client|self.policy.cimd.is_some() || client.provider.matches_id(id,&client.redirects[0]))
    }
    fn fresh_provisional(&self,id:&str,now:i64)->Option<Client>{
        self.provisional.get(id).filter(|c|c.expires>now).cloned()
    }

    fn reserve_client_metadata(&mut self,query:&str,now:i64)->Option<&str>{
        let pin=self.policy.cimd.as_ref()?;
        let query=params(query,16_384).ok()?;
        if query.get("client_id").map(String::as_str)!=Some(pin.id())
            || query.get("redirect_uri").map(String::as_str)!=Some(pin.callback())
            || self.cached_metadata.as_ref().is_some_and(|(_,until)|*until>Instant::now())
            || self.metadata_fetch.is_some_and(|t|now-t<15_000)
            || !self.store.enabled_enrollment(now).ok()?
        {return None;}
        self.cached_metadata=None;
        self.metadata_fetch=Some(now);
        Some(pin.id())
    }

    fn validate_client_metadata(&self,document:&[u8],now:i64)->Result<Client>{
        let doc=request_json(document)?;
        let obj=doc.as_object().ok_or(OAuthError::bad("invalid_client_metadata",400))?;
        let client_name=normalize_client_name(obj.get("client_name"))
            .ok_or(OAuthError::bad("invalid_client_metadata",400))?;
        let pin=self.policy.cimd.as_ref().ok_or(OAuthError::bad("invalid_client_metadata",400))?;
        if obj.get("client_id").and_then(Value::as_str)!=Some(pin.id())
            || !supported_cimd_flows(obj)
            || obj.contains_key("client_secret") || obj.contains_key("client_secret_expires_at")
            || obj.get("token_endpoint_auth_method").is_some_and(|m|
                !matches!(m.as_str(),Some("none" | "private_key_jwt")))
        {return Err(OAuthError::bad("invalid_client_metadata",400));}
        if !matches!(obj.get("redirect_uris").and_then(Value::as_array).map(Vec::as_slice),
            Some([redirect]) if redirect.as_str()==Some(pin.callback())){
            return Err(OAuthError::bad("invalid_redirect_uri",400));
        }
        let public=match obj.get("token_endpoint_auth_methods_supported"){
            Some(methods)=>methods.as_array().is_some_and(|methods|
                methods.iter().all(|m|m.as_str().is_some_and(|m|!m.is_empty()))
                    && methods.iter().any(|m|m.as_str()==Some("none"))),
            None=>obj.get("token_endpoint_auth_method").and_then(Value::as_str)==Some("none"),
        };
        if !public {return Err(OAuthError::bad("unsupported_client_auth",400));}
        Ok(Client{redirects:vec![pin.callback.clone()],
            provider:pin.provider,method:"none".into(),
            secret_hash:None,client_name:Some(client_name),
            created:now,expires:now})
    }
    fn resolve_client(&self,auth:Option<&str>,input:&BTreeMap<String,String>)
        ->Result<ResolvedClient>
    {
        if let Some(header)=auth{
            if input.contains_key("client_id") || input.contains_key("client_secret"){
                return Err(OAuthError::bad("invalid_client",401));
            }
            let (id,secret)=model::basic_client(header)
                .ok_or(OAuthError::bad("invalid_client",401))?;
            if id.is_empty()||secret.is_empty()||secret.len()>4096{
                return Err(OAuthError::bad("invalid_client",401));
            }
            let client=self.persisted_client(&id)
                .ok_or(OAuthError::bad("invalid_client",401))?;
            let Some(secret_hash)=client.secret_hash.as_deref() else{
                return Err(OAuthError::bad("invalid_client",401));
            };
            if client.method!="client_secret_basic" || !equal(&digest(&secret),secret_hash){
                return Err(OAuthError::bad("invalid_client",401));
            }
            return Ok(ResolvedClient::Confidential{id});
        }
        let id=input.get("client_id").cloned().unwrap_or_default();
        if id.is_empty(){
            return Err(OAuthError::bad("invalid_client",401));
        }
        let client=self.persisted_client(&id)
            .ok_or(OAuthError::bad("invalid_client",401))?;
        match client.method.as_str(){
            "none"=>{
                if input.contains_key("client_secret") || client.secret_hash.is_some()
                    || self.policy.cimd.is_some() && (input.contains_key("client_assertion")
                        || input.contains_key("client_assertion_type"))
                {
                    return Err(OAuthError::bad("invalid_client",401));
                }
                Ok(ResolvedClient::Public{id,provider:client.provider})
            }
            "client_secret_post"=>{
                let secret=input.get("client_secret").map(String::as_str).unwrap_or("");
                if secret.is_empty()||secret.len()>4096{
                    return Err(OAuthError::bad("invalid_client",401));
                }
                let Some(secret_hash)=client.secret_hash.as_deref() else{
                    return Err(OAuthError::bad("invalid_client",401));
                };
                if !equal(&digest(secret),secret_hash){
                    return Err(OAuthError::bad("invalid_client",401));
                }
                Ok(ResolvedClient::Confidential{id})
            }
            _=>Err(OAuthError::bad("invalid_client",401)),
        }
    }
    pub(crate) fn authenticate_client(&self,auth:Option<&str>,input:&BTreeMap<String,String>)
        ->Result<String>
    {
        match self.resolve_client(auth,input)?{
            ResolvedClient::Confidential{id}=>Ok(id),
            ResolvedClient::Public{..}=>Err(OAuthError::bad("invalid_client",401)),
        }
    }
    pub(crate) fn public_proof_valid(
        &self,
        authorization: Option<&str>,
        input: &BTreeMap<String, String>,
        now: i64,
        revoke: bool,
    ) -> bool {
        let Ok(ResolvedClient::Public { id, .. }) = self.resolve_client(authorization, input) else {
            return false;
        };
        if revoke {
            let digest_value = digest(input.get("token").map(String::as_str).unwrap_or(""));
            let access_grant = collection(&self.data, "access")
                .ok()
                .and_then(|access| access.get(&digest_value))
                .and_then(|v| v.get("grant"))
                .and_then(Value::as_str);
            return collection(&self.data, "grants").ok().is_some_and(|grants| {
                grants.iter().any(|(gid, g)| {
                    g.get("clientId").and_then(Value::as_str) == Some(id.as_str())
                        && (g.get("refreshHash").and_then(Value::as_str)
                            .is_some_and(|h| equal(h, &digest_value))
                            || access_grant == Some(gid.as_str()))
                })
            });
        }
        match input.get("grant_type").map(String::as_str) {
            Some("authorization_code") => {
                let code = input.get("code").map(String::as_str).unwrap_or("");
                let verifier = input.get("code_verifier").map(String::as_str).unwrap_or("");
                self.codes.get(&digest(code)).is_some_and(|saved| {
                    saved.expires > now
                        && saved.binding.client_id == id
                        && input.get("redirect_uri").is_some_and(|v| v == &saved.binding.redirect)
                        && verifier_shape(verifier)
                        && equal(&digest(verifier), &saved.binding.challenge)
                })
            }
            Some("refresh_token") => {
                let refresh = input.get("refresh_token").map(String::as_str).unwrap_or("");
                if !token_shape(refresh) {
                    return false;
                }
                let refresh_digest = digest(refresh);
                collection(&self.data, "grants").ok().is_some_and(|grants| {
                    grants.values().any(|g| {
                        g.get("clientId").and_then(Value::as_str) == Some(id.as_str())
                            && g.get("resource").and_then(Value::as_str)
                                == Some(self.policy.resource.as_str())
                            && g.get("scope").and_then(Value::as_str) == Some(SCOPE)
                            && self.policy.audience_valid(g.get("audience"))
                            && !model::revoked_extension(g)
                            && self.grant_capability(g).is_some()
                            && valid_grant_rotation(g, true)
                            && g.get("expires").and_then(Value::as_i64)
                                .is_some_and(|expires| expires > now)
                            && g.get("refreshHash").and_then(Value::as_str)
                                .is_some_and(|v| equal(v, &refresh_digest))
                    })
                })
            }
            _ => false,
        }
    }
    pub(crate) fn revoke_public_refresh_replay(
        &mut self,
        authorization: Option<&str>,
        input: &BTreeMap<String, String>,
        now: i64,
    ) -> std::result::Result<bool, OAuthError> {
        if input.get("grant_type").map(String::as_str) != Some("refresh_token") {
            return Ok(false);
        }
        let Ok(ResolvedClient::Public { id, .. }) = self.resolve_client(authorization, input) else {
            return Ok(false);
        };
        let refresh = input.get("refresh_token").map(String::as_str).unwrap_or("");
        if !token_shape(refresh) {
            return Ok(false);
        }
        let refresh_digest = digest(refresh);
        let replayed = collection(&self.data, "grants")?.iter().find_map(|(grant_id, g)| {
            (g.get("clientId").and_then(Value::as_str) == Some(id.as_str())
                && g.get("resource").and_then(Value::as_str)
                    == Some(self.policy.resource.as_str())
                && g.get("scope").and_then(Value::as_str) == Some(SCOPE)
                && self.policy.audience_valid(g.get("audience"))
                && !model::revoked_extension(g)
                && self.grant_capability(g).is_some()
                && valid_grant_rotation(g, true)
                && g.get("expires").and_then(Value::as_i64)
                    .is_some_and(|expires| expires > now)
                && g.get("spentRefreshHashes").and_then(Value::as_array)
                    .is_some_and(|spent| spent.iter().any(|item|
                        item.as_str().is_some_and(|h| equal(h, &refresh_digest)))))
                .then(|| grant_id.clone())
        });
        let Some(grant_id) = replayed else {
            return Ok(false);
        };
        self.persist(|data| {
            collection_mut(data, "grants")?.remove(&grant_id);
            collection_mut(data, "access")?.retain(|_, a| {
                a.get("grant").and_then(Value::as_str) != Some(grant_id.as_str())
            });
            Ok(())
        })?;
        Ok(true)
    }

    fn persist<F,T>(&mut self,change:F)->Result<T>
    where F:FnOnce(&mut Value)->Result<T>{
        self.ensure_healthy()?;
        let mut next=self.data.clone();
        let result=change(&mut next)?;
        // A failed fsync/rename may have committed to disk already.
        // A poisoned instance can no longer admit any bearer or grant action.
        self.uncertain=true;
        self.store.save(&next)?;
        self.data=next;
        self.uncertain=false;
        Ok(result)
    }

    // In-memory codes and pending authorizations are never recovered from a
    // prior process incarnation. Persisted legacy grants/access are retained.
    fn prune(&mut self,now:i64)->Result<()>{
        self.codes.retain(|_,v|v.expires>now);
        self.provisional.retain(|_,v|v.expires>now);
        let expired=self.pending.iter()
            .filter(|(_,v)|v.expires<=now)
            .map(|(hash,p)|(hash.clone(),p.id.clone())).collect::<Vec<_>>();
        for (hash,id) in expired{
            self.uncertain=true;
            self.store.remove_request(&id)?;
            self.pending.remove(&hash);
            self.uncertain=false;
        }
        let mut next=self.data.clone();
        let grants=collection_mut(&mut next,"grants")?;
        let before=grants.len();
        grants.retain(|_,g|g.get("expires").and_then(Value::as_i64).is_some_and(|v|v>now));
        let grants_changed=grants.len()!=before;
        let grant_ids:std::collections::HashSet<String>=grants.keys().cloned().collect();
        let access=collection_mut(&mut next,"access")?;
        let before=access.len();
        access.retain(|_,a|a.get("expires").and_then(Value::as_i64).is_some_and(|v|v>now)
            && a.get("grant").and_then(Value::as_str)
                .is_some_and(|g|grant_ids.contains(g)));
        if grants_changed||access.len()!=before{
            self.uncertain=true;
            self.store.save(&next)?;
            self.data=next;
            self.uncertain=false;
        }
        Ok(())
    }

    pub(crate) fn register(&mut self,input:Value,now:i64)->Result<Value>{
        if !self.store.enabled_enrollment(now)?{
            return Err(OAuthError::bad("local_enrollment_required",403))
        }
        if self.last_registration.is_some_and(|t|now-t<1000){
            return Err(OAuthError::bad("registration_limit",429));
        }
        let obj=input.as_object().ok_or(OAuthError::bad("invalid_client_metadata",400))?;
        let redirects=obj.get("redirect_uris")
            .and_then(Value::as_array).ok_or(OAuthError::bad("invalid_redirect_uri",400))?;
        if redirects.is_empty()||redirects.len()>6 {
            return Err(OAuthError::bad("invalid_redirect_uri",400));
        }
        // DCR is allowed only during local enrollment. One registration cannot
        // mix callback families. The exact redirect URI (or loopback host/path
        // pattern) is stored under its generated client ID, and the exact
        // requested URI is bound at authorize and verified at token exchange.
        let first=redirects[0].as_str()
            .and_then(|url|callback_family(url,true))
            .ok_or(OAuthError::bad("invalid_redirect_uri",400))?;
        if redirects.iter().any(|v|v.as_str()
            .and_then(|url|callback_family(url,true))!=Some(first))
        {return Err(OAuthError::bad("invalid_redirect_uri",400));}
        let method=match obj.get("token_endpoint_auth_method"){
            None=>"client_secret_basic",
            Some(Value::String(s)) if s=="client_secret_basic"||s=="client_secret_post"=>s.as_str(),
            Some(Value::String(s)) if s=="none" && first==ConnectorClient::Generic=>"none",
            _=>return Err(OAuthError::bad("confidential_client_required",400)),
        };
        if let Some(types)=obj.get("grant_types"){
            if types.as_array().is_none_or(|v|v.iter().any(|x|
                !matches!(x.as_str(),Some("authorization_code"|"refresh_token"))))
            {return Err(OAuthError::bad("invalid_client_metadata",400));}
        }
        if let Some(types)=obj.get("response_types"){
            if types.as_array().is_none_or(|v|v.iter().any(|x|x.as_str()!=Some("code"))){
                return Err(OAuthError::bad("invalid_client_metadata",400));
            }
        }
        if self.provisional.len()>=PROVISIONAL_MAX
            || collection(&self.data,"clients")?.len()>=CLIENT_MAX
        {return Err(OAuthError::bad("registration_limit",429));}
        let client_id=format!("{}{}",first.id_prefix(),random_token()?);
        let (client_secret,secret_hash)=if method=="none"{
            (None,None)
        }else{
            let secret=random_token()?;
            let hash=digest(&secret);
            (Some(secret),Some(hash))
        };
        let redirects:Vec<String>=redirects.iter()
            .filter_map(|v|v.as_str().map(str::to_owned)).collect();
        let client_name=normalize_client_name(obj.get("client_name"));
        let client=Client{
            redirects:redirects.clone(),provider:first,method:method.to_owned(),
            secret_hash,client_name,created:now,expires:expiry_ms(now,APPROVAL_TTL_MS)?,
        };
        self.provisional.insert(client_id.clone(),client);
        self.last_registration=Some(now);
        let mut response=json!({
            "client_id":client_id,
            "client_id_issued_at":now/1000,
            "redirect_uris":redirects,
            "token_endpoint_auth_method":method,
            "grant_types":["authorization_code","refresh_token"],
            "response_types":["code"],"scope":SCOPE
        });
        if let Some(secret)=client_secret{
            let map=response.as_object_mut()
                .ok_or(OAuthError::Uncertain("registration_shape_invalid"))?;
            map.insert("client_secret".into(),json!(secret));
            map.insert("client_secret_expires_at".into(),json!(0));
        }
        Ok(response)
    }

    pub(crate) fn authorize(&mut self,input:&BTreeMap<String,String>,now:i64,fetched:Option<Client>)
        ->Result<AuthorizationFlow>
    {
        let required=|key:&str|input.get(key).map(String::as_str).unwrap_or("");
        let client_id=required("client_id");
        let redirect=required("redirect_uri");
        // Shared client IDs always require local enrollment and fresh metadata.
        let pinned=self.policy.cimd.as_ref().filter(|pin|pin.id()==client_id);
        let metadata=pinned.is_some();
        let client=if let Some(pin)=pinned{
            if !self.store.enabled_enrollment(now)?{
                return Err(OAuthError::bad("local_enrollment_required",403));
            }
            if redirect!=pin.callback(){
                return Err(OAuthError::bad("invalid_client_or_redirect",400));
            }
            fetched.or_else(||self.cached_metadata.as_ref()
                .filter(|(_,until)|*until>Instant::now()).map(|(client,_)|client.clone()))
                .ok_or(OAuthError::bad("client_metadata_unavailable",503))?
        }else{
            self.persisted_client(client_id).or_else(||self.fresh_provisional(client_id,now))
                .ok_or(OAuthError::bad("invalid_client_or_redirect",400))?
        };
        if !client.provider.matches_id(client_id,redirect)
            || !client.redirects.iter().any(|s|if metadata{s==redirect}else{redirect_matches(s,redirect)})
            || !client.provider.callback(redirect,false)
        {
            return Err(OAuthError::bad("invalid_client_or_redirect",400))
        }
        let state=required("state");
        let valid_state=!state.is_empty() && state.len()<=2048;
        // Only the pilot returns protocol errors to an already verified callback.
        let request_error=|legacy,code|if metadata && valid_state{
            self.authorization_redirect(redirect,state,"error",code)
        }else{Err(OAuthError::bad(legacy,400))};
        let response_type=required("response_type");
        let challenge=required("code_challenge");
        if response_type!="code" || required("code_challenge_method")!="S256"
            || !token_shape(challenge)
        {
            let code=if !response_type.is_empty() && response_type!="code"{"unsupported_response_type"}else{"invalid_request"};
            return request_error("pkce_required",code);
        }
        if !valid_state{return Err(OAuthError::bad("state_required",400))}
        if input.get("scope").is_some_and(|s|s!=SCOPE){
            return request_error("invalid_scope","invalid_scope")
        }
        if input.get("resource").is_some_and(|s|s!=&self.policy.resource){
            return request_error("invalid_target","invalid_target")
        }
        let binding=Binding{
            client_id:client_id.to_owned(),redirect:redirect.to_owned(),
            challenge:challenge.to_owned(),state:state.to_owned(),
            cimd_name:if metadata {client.client_name.clone()} else {None},
            resource:self.policy.resource.clone(),scope:SCOPE.into(),
            capability:self.capability.clone(),
        };
        let key=binding.hash()?;
        let pending=match self.pending.get(&key){
            Some(existing)=>existing.clone(),
            None=>{
                if self.pending.len()>=PENDING_MAX{
                    return Err(OAuthError::bad("authorization_limit",429))
                }
                let pending=Pending{binding:binding.clone(),id:random_token()?,
                    expires:expiry_ms(now,APPROVAL_TTL_MS)?};
                self.store.requested(&store::ApprovalRequest{
                    id:pending.id.clone(),client_id:client_id.to_owned(),
                    redirect:redirect.to_owned(),scope:SCOPE.into(),
                    resource:self.policy.resource.clone(),expires:pending.expires,
                    binding_hash:key.clone(),audience:self.policy.audience_str().into(),
                    capability:pending.binding.capability.clone(),
                },client.client_name.as_deref())?;
                self.pending.insert(key.clone(),pending.clone());
                pending
            }
        };
        let expected=self.store.request(&pending.id)?
            .ok_or(OAuthError::Uncertain("pending_request_disappeared"))?;
        if expected.id!=pending.id || expected.binding_hash!=key
            || expected.expires!=pending.expires
            || expected.client_id!=client_id || expected.redirect!=redirect
            || expected.resource!=self.policy.resource || expected.scope!=SCOPE
            || expected.audience!=self.policy.audience_str()
            || expected.capability!=pending.binding.capability
        {return Err(OAuthError::Uncertain("pending_request_changed"));}
        let Some(approval)=self.store.approved(&pending.id)? else{
            return Ok(AuthorizationFlow::PendingLocalApproval(pending.id,binding.cimd_name))
        };
        if approval.binding_hash!=key || approval.expires!=pending.expires
            || approval.expires<=now || approval.audience!=self.policy.audience_str()
            || approval.capability!=pending.binding.capability
        {return Err(OAuthError::bad("approval_invalid",403));}
        // Update a known CIMD client only after approval of a fresh document.
        let known=self.persisted_client(client_id).is_some();
        if !known || metadata{
            if !known && collection(&self.data,"clients")?.len()>=CLIENT_MAX{
                return Err(OAuthError::bad("registration_limit",429))
            }
            let client_data=client.json();
            let id=client_id.to_owned();
            self.persist(|data|{
                collection_mut(data,"clients")?.insert(id,client_data);
                Ok(())
            })?;
            self.provisional.remove(client_id);
        }
        // The local approval is consumed once. A lost reply must be resolved
        // by a NEW approval; a previous code or request is never resurrected.
        self.uncertain=true;
        self.store.remove_request(&pending.id)?;
        self.pending.remove(&key);
        self.uncertain=false;
        let code=random_token()?;
        self.codes.insert(digest(&code),Code{
            binding:pending.binding,expires:expiry_ms(now,CODE_TTL_MS)?
        });
        self.authorization_redirect(redirect,state,"code",&code)
    }

    fn authorization_redirect(&self,redirect:&str,state:&str,parameter:&str,value:&str)
        ->Result<AuthorizationFlow>{
        let mut callback=url::Url::parse(redirect)
            .map_err(|_|OAuthError::Uncertain("client_callback_changed"))?;
        callback.query_pairs_mut()
            .append_pair(parameter,value)
            .append_pair("state",state)
            .append_pair("iss",&self.policy.base);
        Ok(AuthorizationFlow::RedirectToGoogle(callback.to_string()))
    }

    pub(crate) fn exchange_observed(
        &mut self,input:&BTreeMap<String,String>,authorization:Option<&str>,now:i64,
        observe:&mut impl FnMut(VerifiedOAuthClient),
    )->Result<Value>{
        let resolved=self.resolve_client(authorization,input)?;
        let client_id=resolved.client_id().to_owned();
        if input.get("resource").is_some_and(|s|s!=&self.policy.resource){
            return Err(OAuthError::bad("invalid_target",400));
        }
        if input.get("scope").is_some_and(|s|s!=SCOPE){
            return Err(OAuthError::bad("invalid_scope",400));
        }
        match input.get("grant_type").map(String::as_str){
            Some("authorization_code")=>{
                let code=input.get("code").map(String::as_str).unwrap_or("");
                let verifier=input.get("code_verifier").map(String::as_str).unwrap_or("");
                let saved=self.codes.get(&digest(code))
                    .filter(|code|code.expires>now
                        && code.binding.client_id==client_id
                        && input.get("redirect_uri").is_some_and(|v|v==&code.binding.redirect)
                        && verifier_shape(verifier)
                        && equal(&digest(verifier),&code.binding.challenge))
                    .cloned().ok_or(OAuthError::bad("invalid_grant",400))?;
                // The code is spent BEFORE any uncertain disk mutation.
                self.codes.remove(&digest(code));
                if saved.binding.resource!=self.policy.resource||saved.binding.scope!=SCOPE
                    || !self.accepts_capability(&saved.binding.capability) {
                    return Err(OAuthError::bad("invalid_grant",400))
                }
                let grant_id=random_token()?;
                let refresh=random_token()?;
                let access=random_token()?;
                let grant_expires=expiry_ms(now,GRANT_TTL_MS)?;
                let access_expires=expiry_ms(now,ACCESS_TTL_MS)?;
                let mut grant=match self.policy.audience{
                    Audience::Missions=>json!({
                        "clientId":client_id,"resource":self.policy.resource,
                        "scope":SCOPE,"refreshHash":digest(&refresh),"expires":grant_expires
                    }),
                    Audience::Workstation=>json!({
                        "clientId":client_id,"resource":self.policy.resource,
                        "scope":SCOPE,"audience":"workstation",
                        "refreshHash":digest(&refresh),"expires":grant_expires
                    })
                };
                if let ResolvedClient::Public{id,provider}=&resolved {
                    grant.as_object_mut().ok_or(OAuthError::Uncertain("grant_shape_invalid"))?
                        .insert("spentRefreshHashes".into(),json!([]));
                    observe(VerifiedOAuthClient::new(*provider,id));
                }
                if !saved.binding.capability.is_legacy() {
                    grant.as_object_mut().ok_or(OAuthError::Uncertain("grant_shape_invalid"))?
                        .insert("capability".into(),serde_json::to_value(&saved.binding.capability)?);
                }
                self.persist(|data|{
                    collection_mut(data,"grants")?.insert(grant_id.clone(),grant);
                    collection_mut(data,"access")?.insert(digest(&access),
                        json!({"grant":grant_id,"expires":access_expires}));
                    Ok(())
                })?;
                Ok(token_response(access,refresh))
            }
            Some("refresh_token")=>{
                let refresh=input.get("refresh_token").map(String::as_str).unwrap_or("");
                if !token_shape(refresh){return Err(OAuthError::bad("invalid_grant",400));}
                let refresh_digest=digest(refresh);
                match resolved {
                    ResolvedClient::Confidential{..}=>{
                        let pair=collection(&self.data,"grants")?.iter().find_map(|(id,g)|{
                            (g.get("clientId").and_then(Value::as_str)==Some(client_id.as_str())
                                && g.get("resource").and_then(Value::as_str)
                                    ==Some(self.policy.resource.as_str())
                                && g.get("scope").and_then(Value::as_str)==Some(SCOPE)
                                && self.policy.audience_valid(g.get("audience"))
                                && !model::revoked_extension(g)
                                && self.grant_capability(g).is_some()
                                && valid_grant_rotation(g,false)
                                && g.get("expires").and_then(Value::as_i64)
                                    .is_some_and(|expires|expires>now)
                                && g.get("refreshHash").and_then(Value::as_str)
                                    .is_some_and(|v|equal(v,&refresh_digest)))
                                .then(||id.clone())
                        }).ok_or(OAuthError::bad("invalid_grant",400))?;
                        let access=random_token()?;
                        let grant_expires=expiry_ms(now,GRANT_TTL_MS)?;
                        let access_expires=expiry_ms(now,ACCESS_TTL_MS)?;
                        self.persist(|data|{
                            let grant=collection_mut(data,"grants")?.get_mut(&pair)
                                .ok_or(OAuthError::Uncertain("refresh_grant_disappeared"))?;
                            grant.as_object_mut()
                                .ok_or(OAuthError::Incompatible("malformed_grant"))?
                                .insert("expires".into(),json!(grant_expires));
                            collection_mut(data,"access")?.insert(digest(&access),
                                json!({"grant":pair,"expires":access_expires}));
                            Ok(())
                        })?;
                        // Confidential refresh tokens do NOT rotate.
                        Ok(token_response(access,refresh.to_owned()))
                    }
                    ResolvedClient::Public{id,provider}=>{
                        if self.revoke_public_refresh_replay(authorization,input,now)?{
                            return Err(OAuthError::bad("invalid_grant",400));
                        }
                        let (pair,spent_len)=collection(&self.data,"grants")?.iter().find_map(|(grant_id,g)|{
                            (g.get("clientId").and_then(Value::as_str)==Some(id.as_str())
                                && g.get("resource").and_then(Value::as_str)
                                    ==Some(self.policy.resource.as_str())
                                && g.get("scope").and_then(Value::as_str)==Some(SCOPE)
                                && self.policy.audience_valid(g.get("audience"))
                                && !model::revoked_extension(g)
                                && self.grant_capability(g).is_some()
                                && valid_grant_rotation(g,true)
                                && g.get("expires").and_then(Value::as_i64)
                                    .is_some_and(|expires|expires>now)
                                && g.get("refreshHash").and_then(Value::as_str)
                                    .is_some_and(|v|equal(v,&refresh_digest)))
                                .then(||(
                                    grant_id.clone(),
                                    g.get("spentRefreshHashes").and_then(Value::as_array).map_or(0,Vec::len),
                                ))
                        }).ok_or(OAuthError::bad("invalid_grant",400))?;
                        observe(VerifiedOAuthClient::new(provider,&id));
                        if spent_len>=PUBLIC_ROTATION_MAX{
                            self.persist(|data|{
                                collection_mut(data,"grants")?.remove(&pair);
                                collection_mut(data,"access")?.retain(|_,a|
                                    a.get("grant").and_then(Value::as_str)!=Some(pair.as_str()));
                                Ok(())
                            })?;
                            return Err(OAuthError::bad("invalid_grant",400));
                        }
                        let access=random_token()?;
                        let new_refresh=random_token()?;
                        let new_refresh_hash=digest(&new_refresh);
                        let grant_expires=expiry_ms(now,GRANT_TTL_MS)?;
                        let access_expires=expiry_ms(now,ACCESS_TTL_MS)?;
                        self.persist(|data|{
                            let grant=collection_mut(data,"grants")?.get_mut(&pair)
                                .ok_or(OAuthError::Uncertain("refresh_grant_disappeared"))?;
                            let obj=grant.as_object_mut()
                                .ok_or(OAuthError::Incompatible("malformed_grant"))?;
                            let spent=obj.get_mut("spentRefreshHashes")
                                .and_then(Value::as_array_mut)
                                .ok_or(OAuthError::Incompatible("malformed_grant"))?;
                            spent.push(json!(refresh_digest));
                            obj.insert("refreshHash".into(),json!(new_refresh_hash));
                            obj.insert("expires".into(),json!(grant_expires));
                            collection_mut(data,"access")?.insert(digest(&access),
                                json!({"grant":pair,"expires":access_expires}));
                            Ok(())
                        })?;
                        Ok(token_response(access,new_refresh))
                    }
                }
            }
            _=>Err(OAuthError::bad("unsupported_grant_type",400)),
        }
    }

    pub(crate) fn revoke_observed(
        &mut self,input:&BTreeMap<String,String>,authorization:Option<&str>,now:i64,
        observe:&mut impl FnMut(VerifiedOAuthClient),
    )->Result<Value>{
        let resolved=self.resolve_client(authorization,input)?;
        let client_id=resolved.client_id().to_owned();
        if input.get("resource").is_some_and(|s|s!=&self.policy.resource){
            return Err(OAuthError::bad("invalid_target",400));
        }
        if input.get("scope").is_some_and(|s|s!=SCOPE){
            return Err(OAuthError::bad("invalid_scope",400));
        }
        let digest_value=digest(input.get("token").map(String::as_str).unwrap_or(""));
        let access_grant=collection(&self.data,"access")?.get(&digest_value)
            .and_then(|v|v.get("grant")).and_then(Value::as_str).map(str::to_owned);
        let revoked=collection(&self.data,"grants")?.iter().filter_map(|(id,g)|{
            if g.get("clientId").and_then(Value::as_str)!=Some(client_id.as_str()){return None}
            let refresh_match=g.get("refreshHash").and_then(Value::as_str)
                .is_some_and(|h|equal(h,&digest_value));
            (refresh_match||access_grant.as_deref()==Some(id)).then(||id.clone())
        }).collect::<Vec<_>>();
        if !revoked.is_empty(){
            if let ResolvedClient::Public{id,provider}=&resolved{
                observe(VerifiedOAuthClient::new(*provider,id));
            }
            let set=revoked.into_iter().collect::<std::collections::HashSet<_>>();
            self.persist(|data|{
                collection_mut(data,"grants")?.retain(|id,_|!set.contains(id));
                collection_mut(data,"access")?.retain(|_,a|
                    a.get("grant").and_then(Value::as_str).is_none_or(|id|!set.contains(id)));
                Ok(())
            })?;
        }
        self.prune(now)?;
        Ok(json!({}))
    }
}
enum ResolvedClient{
    Confidential{id:String},
    Public{id:String,provider:ConnectorClient},
}
impl ResolvedClient{
    fn client_id(&self)->&str{
        match self{
            Self::Confidential{id}|Self::Public{id,..}=>id,
        }
    }
}
fn token_response(access:String,refresh:String)->Value{
    json!({"access_token":access,"token_type":"Bearer","expires_in":3600,
        "refresh_token":refresh,"scope":SCOPE})
}
fn collection<'a>(source:&'a Value,key:&str)->Result<&'a Map<String,Value>>{
    source.get(key).and_then(Value::as_object)
        .ok_or(OAuthError::Incompatible("historical_collection_missing"))
}
fn collection_mut<'a>(source:&'a mut Value,key:&str)->Result<&'a mut Map<String,Value>>{
    source.get_mut(key).and_then(Value::as_object_mut)
        .ok_or(OAuthError::Incompatible("historical_collection_missing"))
}

/// Information the local operator is explicitly approving. Contract digests
/// are public review data; no bearer, refresh or client secret is included.
#[derive(Clone)]
pub struct LocalApprovalRequest{
    pub id:String,
    pub client_id:String,
    pub client_name:Option<String>,
    /// Human-readable scope from the local seal, never the remote client.
    pub cimd_access:Option<String>,
    pub provider:ConnectorClient,
    pub redirect_uri:String,
    pub resource:String,
    pub scope:String,
    pub expires_epoch_ms:i64,
    pub audience:Audience,
    pub capability:CapabilityIdentity,
}
impl std::fmt::Debug for LocalApprovalRequest{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.debug_struct("LocalApprovalRequest")
            .field("audience",&self.audience).field("expires_epoch_ms",&self.expires_epoch_ms)
            .finish_non_exhaustive()
    }
}

/// File-based owner controller for an explicitly LOCAL CLI. This has no public
/// HTTP entry point and never opens OAuth token storage or credentials.
pub struct LocalOwner{
    files:store::LocalFiles,
    policy:Policy,
}
impl LocalOwner{
    pub fn open(config:OAuthConfig)->Result<Self>{
        let policy=Policy::new(&config.public_origin,config.audience)?;
        let files=store::LocalFiles::open(&config.state_dir,&policy)?;
        Ok(Self{files,policy})
    }
    /// A new remote DCR window is NOT consent to an authorization grant.
    /// The CLI must obtain affirmative local human permission before passing
    /// a confirmation closure that returns true.
    pub fn enable_enrollment(
        &self,confirm_local_owner:impl FnOnce()->bool
    )->Result<i64>{
        if !confirm_local_owner(){
            return Err(OAuthError::bad("local_owner_consent_required",403));
        }
        let until=expiry_ms(now_ms()?,APPROVAL_TTL_MS)?;
        self.files.enroll(until)?;
        Ok(until)
    }
    pub fn pending_requests(&self)->Result<Vec<LocalApprovalRequest>>{
        let now=now_ms()?;
        let mut out=Vec::new();
        for id in self.files.request_list()?{
            if let Some(doc)=self.files.request(&id)?{
                if let Ok(details)=self.validate_local_request(&doc,now){
                    out.push(details);
                }
            }
        }
        Ok(out)
    }
    /// Each exact request must be displayed and approved locally. Never pass
    /// a blanket auto-approval closure from a network request handler.
    pub fn approve_request(
        &self,id:&str,confirm_local_owner:impl FnOnce(&LocalApprovalRequest)->bool
    )->Result<()>{
        let now=now_ms()?;
        let doc=self.files.request(id)?
            .ok_or(OAuthError::bad("expired_or_invalid_request",400))?;
        let request=self.validate_local_request(&doc,now)?;
        if !confirm_local_owner(&request){
            return Err(OAuthError::bad("local_owner_consent_required",403));
        }
        self.files.approve(&doc)
    }
    fn validate_local_request(
        &self,doc:&store::ApprovalRequest,now:i64
    )->Result<LocalApprovalRequest>{
        let Some(provider)=callback_family(&doc.redirect,false)
            .filter(|kind|kind.matches_id(&doc.client_id,&doc.redirect))
        else{
            return Err(OAuthError::bad("expired_or_invalid_request",400));
        };
        if !token_shape(&doc.id)||!token_shape(&doc.binding_hash)
            || doc.client_id.starts_with("https://") && self.policy.audience!=Audience::Workstation
            || doc.expires<=now || doc.expires>expiry_ms(now,APPROVAL_TTL_MS)?
            || doc.scope!=SCOPE||doc.resource!=self.policy.resource
            || doc.audience!=self.policy.audience_str()
            || !doc.capability.validate()
            || (self.policy.audience!=Audience::Workstation && !doc.capability.is_legacy())
        {
            return Err(OAuthError::bad("expired_or_invalid_request",400));
        }
        let client_name=self.files.request_client_name(&doc.id,&doc.client_id);
        if doc.client_id.starts_with("https://") && client_name.is_none(){
            return Err(OAuthError::bad("expired_or_invalid_request",400));
        }
        let cimd_access=if doc.client_id.starts_with("https://") && !doc.capability.is_legacy() {
            let pin=CimdClient::new(&doc.client_id,&doc.redirect)?;
            let bytes=self.files.manifest(&doc.capability)?;
            let (_,manifest)=OAuthServer::verified_manifest(&doc.capability,&bytes)?;
            Some(pin.review_access(&manifest,&self.policy.resource)?)
        } else {None};
        Ok(LocalApprovalRequest{
            id:doc.id.clone(),client_id:doc.client_id.clone(),client_name,cimd_access,provider,
            redirect_uri:doc.redirect.clone(),resource:doc.resource.clone(),
            scope:doc.scope.clone(),expires_epoch_ms:doc.expires,
            audience:self.policy.audience,capability:doc.capability.clone(),
        })
    }
}
