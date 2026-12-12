//! Deterministic OAuth HTTP protocol adapter, intentionally without a listener.
//! The orchestrator owns TLS/Host validation, bind and admission, port selection,
//! bounded MCP request bodies, and the actual mission routing. No generic
//! proxying or workstation routing is performed here.
use crate::{
    AuthorizedIdentity, AuthorizationFlow, OAuthError, OAuthServer, Result,
};
use crate::model::{params, request_json, now_ms, Client};
use crate::ConnectorClient;
use sha2::{Digest, Sha256};
use std::time::Instant;

/// Audit metadata produced after client authentication (confidential clients)
/// or proof of possession of a valid code, refresh token, or token being revoked
/// (public clients). No raw client ID, credential, request parameter, or grant
/// is exposed.
pub struct VerifiedOAuthClient {
    provider: ConnectorClient,
    client_id_sha256: String,
}

impl VerifiedOAuthClient {
    pub(crate) fn new(provider: ConnectorClient, client_id: &str) -> Self {
        Self {
            provider,
            client_id_sha256: hex::encode(Sha256::digest(client_id.as_bytes())),
        }
    }
    pub fn provider(&self) -> ConnectorClient { self.provider }
    pub fn client_id_sha256(&self) -> &str { &self.client_id_sha256 }
}
use serde_json::{json, Value};

/// Borrowed, already-framed HTTP request. The caller must validate Host,
/// forwarded-authority trust, TLS termination, body length, and method framing
/// before invoking the library. Do not construct from an unbounded body.
pub struct HttpRequest<'a>{
    pub method:&'a str,
    /// A relative request target (path and optional query), not an absolute URI.
    pub target:&'a str,
    pub origin:Option<&'a str>,
    pub authorization:Option<&'a str>,
    pub content_type:Option<&'a str>,
    pub body:&'a [u8],
}
/// A framed request checked and charged against its HTTP request budget once.
pub struct AdmittedHttpRequest<'a>{
    request:HttpRequest<'a>,
    path:&'a str,
    query:&'a str,
    now:i64,
    fetching_metadata:bool,
    fetched:Option<Client>,
}
/// Never derive Debug for OAuth HTTP bodies: these can carry credentials.
pub struct HttpResponse{
    pub status:u16,
    pub headers:Vec<(String,String)>,
    pub body:Vec<u8>,
}
impl HttpResponse{
    pub fn json(status:u16,body:Value)->Self{
        let data=serde_json::to_vec(&body)
            .unwrap_or_else(|_|b"{\"error\":\"server_error\"}".to_vec());
        Self::plain(status,"application/json",data)
    }
    pub fn text(status:u16,value:String)->Self{
        Self::plain(status,"text/plain; charset=utf-8",value.into_bytes())
    }
    fn plain(status:u16,content_type:&str,body:Vec<u8>)->Self{
        Self{status,headers:vec![
            ("content-type".into(),content_type.into()),
            ("cache-control".into(),"no-store".into()),
            ("x-content-type-options".into(),"nosniff".into()),
            ("referrer-policy".into(),"no-referrer".into()),
        ],body}
    }
    fn redirect(location:String)->Self{
        let mut result=Self::text(302,String::new());
        result.headers.push(("location".into(),location));
        result
    }
    fn unauthorized(metadata:&str)->Self{
        let mut reply=Self::json(401,json!({"error":"invalid_token"}));
        reply.headers.push(("www-authenticate".into(),
            format!("Bearer resource_metadata=\"{metadata}\", scope=\"mcp\"")));
        reply
    }
}
pub enum HttpAction {
    Reply(HttpResponse),
    /// Authenticated client identity to pass to the *mission* MCP router only.
    /// This never forwards an HTTP payload to an arbitrary upstream URL.
    McpAuthorized(AuthorizedIdentity),
}
impl OAuthServer {
    /// Public-only routes. No enrollment, local approval, local stop,
    /// management, process execution or proxy endpoint exists here.
    ///
    /// Invariant for the integrating host: if McpAuthorized is returned,
    /// immediately before processing an MCP request call authorize_mcp again,
    /// after completely reading its bounded body and checking the current
    /// audience and the target service. Never turn this decision into a
    /// persistent session, capability, or implicit workstation permission.
    pub fn handle_http(&mut self,request:HttpRequest<'_>)->HttpAction{
        self.handle_http_observed(request, |_| {})
    }

    /// The local audit observer receives verified client metadata from
    /// token/revoke: immediately after confidential client authentication, or
    /// for public clients only after proof of possession of a valid code,
    /// current refresh token, or owned token being revoked.
    pub fn handle_http_observed(&mut self, request: HttpRequest<'_>,
        observe: impl FnMut(VerifiedOAuthClient)) -> HttpAction
    {
        match self.admit_http_request(request){
            Ok(admitted)=>self.handle_admitted_http_observed(admitted,observe),
            Err(reply)=>HttpAction::Reply(reply),
        }
    }

    /// Validate health, target and origin, then apply the HTTP request budget.
    pub fn admit_http_request<'a>(&mut self,request:HttpRequest<'a>)
        ->std::result::Result<AdmittedHttpRequest<'a>,HttpResponse>
    {
        self.admit_checked(request).map_err(failure)
    }

    /// Reserve a CIMD fetch only for an admitted authorization request.
    /// Fetch outside the OAuth lock, then pass the result to the same server.
    pub fn client_metadata_to_fetch(&mut self,admitted:&mut AdmittedHttpRequest<'_>)->Option<&str>{
        if admitted.fetching_metadata || admitted.request.method!="GET" || admitted.path!="/oauth/authorize"{
            return None;
        }
        let url=self.reserve_client_metadata(admitted.query,admitted.now)?;
        admitted.fetching_metadata=true;
        Some(url)
    }

    /// Complete only the admitted fetch. A response without a reusable
    /// lifetime is retained in this request, not cached for another one.
    pub fn accept_client_metadata(&mut self,admitted:&mut AdmittedHttpRequest<'_>,
        document:Option<(&[u8],Option<Instant>)>)->Result<()>{
        if !admitted.fetching_metadata || self.metadata_fetch!=Some(admitted.now){
            return Err(OAuthError::bad("client_metadata_unavailable",503));
        }
        self.metadata_fetch=None;
        self.ensure_healthy()?;
        let (bytes,until)=document.ok_or(OAuthError::bad("client_metadata_unavailable",503))?;
        let client=self.validate_client_metadata(bytes,now_ms()?)?;
        if let Some(until)=until.filter(|until|*until>Instant::now()){
            self.cached_metadata=Some((client.clone(),until));
        }
        admitted.fetched=Some(client);
        Ok(())
    }

    /// Complete an admission on the same server. Keep the lock except during
    /// a reserved metadata fetch; the resumed request checks fresh state.
    pub fn handle_admitted_http_observed(&mut self, admitted:AdmittedHttpRequest<'_>,
        mut observe:impl FnMut(VerifiedOAuthClient))->HttpAction
    {
        match self.handle_checked(admitted,&mut observe){
            Ok(answer)=>answer,
            Err(error)=>HttpAction::Reply(failure(error)),
        }
    }

    fn observe_authenticated_client(&self, authorization: Option<&str>,
        input: &std::collections::BTreeMap<String, String>,
        observe: &mut impl FnMut(VerifiedOAuthClient)) -> bool
    {
        let Ok(id) = self.authenticate_client(authorization, input) else { return false; };
        if let Some(client) = self.persisted_client(&id) {
            observe(VerifiedOAuthClient::new(client.provider, &id));
        }
        true
    }

    fn admit_checked<'a>(&mut self,request:HttpRequest<'a>)->Result<AdmittedHttpRequest<'a>>{
        let now=now_ms()?;
        self.ensure_healthy()?;
        if request.target.len()>16_384 || !request.target.starts_with('/')
            || request.target.contains('#') || request.target.contains('\\')
        {return Err(OAuthError::bad("invalid_request",400));}
        if request.origin.is_some_and(|origin|origin!=self.policy.base.as_str()){
            return Err(OAuthError::bad("origin_refused",403));
        }
        let (path,query)=match request.target.split_once('?'){
            Some((p,q))=>(p,q),None=>(request.target,""),
        };
        self.prune(now)?;
        let exchange=request.method=="POST"
            && matches!(path,"/oauth/token"|"/oauth/revoke");
        if !exchange{
            let private=self.authorize_mcp_at(request.authorization,now).is_ok();
            self.count_request(private,now)?;
        }
        Ok(AdmittedHttpRequest{request,path,query,now,fetching_metadata:false,fetched:None})
    }

    fn handle_checked(&mut self,admitted:AdmittedHttpRequest<'_>,
        observe: &mut impl FnMut(VerifiedOAuthClient))->Result<HttpAction>{
        let AdmittedHttpRequest{request,path,query,now,fetching_metadata,fetched}=admitted;
        let now=if fetching_metadata{
            self.ensure_healthy()?;
            let current=now_ms()?;
            if current<now{return Err(OAuthError::Uncertain("system_clock_moved_backwards"));}
            self.prune(current)?;
            current
        }else{now};
        match (request.method,path){
            ("GET","/.well-known/oauth-authorization-server" |
                "/.well-known/openid-configuration")=>
            {
                Ok(HttpAction::Reply(HttpResponse::json(200,
                    self.policy.authorization_server_metadata())))
            }
            ("GET","/.well-known/oauth-protected-resource" |
                "/.well-known/oauth-protected-resource/mcp")=>
            {
                Ok(HttpAction::Reply(HttpResponse::json(200,
                    self.policy.protected_resource_metadata())))
            }
            ("GET","/health")=>
                Ok(HttpAction::Reply(HttpResponse::json(200,
                    json!({"ok":true,"name":"agent-bridge-gemini-access"})))),
            ("POST","/oauth/register") if self.policy.cimd.is_none()=>{
                require_content_type(request.content_type,"application/json")?;
                let payload=request_json(request.body)?;
                let reply=self.register(payload,now)?;
                Ok(HttpAction::Reply(HttpResponse::json(201,reply)))
            }
            ("GET","/oauth/authorize")=>{
                let input=params(query,16_384)?;
                match self.authorize(&input,now,fetched)?{
                    AuthorizationFlow::PendingLocalApproval(id,name)=>{
                        let client=name.zip(self.policy.cimd.as_ref()).map(|(name,pin)|
                            format!("Nom déclaré : {name}\nRetour : {}\n",pin.callback())).unwrap_or_default();
                        let scope=if self.policy.audience_str()=="workstation"{
                            "missions et outils de poste de travail de cet ordinateur"
                        }else{
                            "outils MCP de mission autorisés localement"
                        };
                        Ok(HttpAction::Reply(HttpResponse::text(200,format!(
                            "Agent Bridge : approbation locale requise.\n\nDemande : {id}\n{client}Accès : {scope}.\n\nLe propriétaire doit approuver cette demande localement. Actualisez ensuite cette page. Aucun accès n’est accordé en attendant.\n"
                        ))))
                    }
                    AuthorizationFlow::RedirectToGoogle(url)=>
                        Ok(HttpAction::Reply(HttpResponse::redirect(url)))
                }
            }
            ("POST","/oauth/token")=>{
                require_content_type(request.content_type,
                    "application/x-www-form-urlencoded")?;
                let input=params(std::str::from_utf8(request.body)
                    .map_err(|_|OAuthError::bad("invalid_request",400))?,16_384)?;
                // Confidential clients after authentication and public clients
                // after a non-mutating proof of possession use the authenticated
                // budget (1000/min); a spent public refresh token still revokes
                // its grant even when the 240/min bucket is full.
                let authenticated=self.observe_authenticated_client(request.authorization,&input,observe)
                    || self.public_proof_valid(request.authorization,&input,now,false);
                if !authenticated && self.revoke_public_refresh_replay(request.authorization,&input,now)? {
                    self.count_request(false,now)?;
                    return Err(OAuthError::bad("invalid_grant",400));
                }
                self.count_request(authenticated,now)?;
                let response=self.exchange_observed(&input,request.authorization,now,observe)?;
                Ok(HttpAction::Reply(HttpResponse::json(200,response)))
            }
            ("POST","/oauth/revoke")=>{
                require_content_type(request.content_type,
                    "application/x-www-form-urlencoded")?;
                let input=params(std::str::from_utf8(request.body)
                    .map_err(|_|OAuthError::bad("invalid_request",400))?,16_384)?;
                // Confidential clients after authentication and public clients
                // after a non-mutating proof of possession use the authenticated
                // budget (1000/min); invalid proofs and replays stay in 240/min.
                let authenticated=self.observe_authenticated_client(request.authorization,&input,observe)
                    || self.public_proof_valid(request.authorization,&input,now,true);
                self.count_request(authenticated,now)?;
                let response=self.revoke_observed(&input,request.authorization,now,observe)?;
                Ok(HttpAction::Reply(HttpResponse::json(200,response)))
            }
            ("GET"|"POST"|"DELETE","/mcp")=>{
                // This does not inspect or forward the MCP body: validation
                // before ACTUAL dispatch is a distinct mandatory call.
                match self.authorize_mcp_at(request.authorization,now){
                    Ok((identity, _))=>Ok(HttpAction::McpAuthorized(identity)),
                    Err(OAuthError::Bad{code:"invalid_token",..})=>{
                        Ok(HttpAction::Reply(HttpResponse::unauthorized(&format!(
                            "{}/.well-known/oauth-protected-resource",self.policy.base
                        ))))
                    },
                    Err(error)=>Err(error),
                }
            }
            _=>Ok(HttpAction::Reply(HttpResponse::json(404,json!({"error":"not_found"})))),
        }
    }
}
fn require_content_type(actual:Option<&str>,expected:&str)->Result<()>{
    let header=actual.unwrap_or("");
    let mut pieces=header.split(';');
    if !pieces.next().unwrap_or("").trim().eq_ignore_ascii_case(expected){
        return Err(OAuthError::bad("unsupported_content_type",415));
    }
    for parameter in pieces{
        let Some((key,value))=parameter.trim().split_once('=')else{
            return Err(OAuthError::bad("unsupported_content_type",415))
        };
        if !key.trim().eq_ignore_ascii_case("charset")
            || !value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        {return Err(OAuthError::bad("unsupported_content_type",415));}
    }
    Ok(())
}
fn failure(error:OAuthError)->HttpResponse{
    // Do not leak filesystem paths, confidential request contents, hashes,
    // private grants or errors from the local host through the public API.
    match error {
        OAuthError::Bad{code,status}=>HttpResponse::json(status,json!({"error":code})),
        OAuthError::Busy=>HttpResponse::json(503,json!({"error":"connector_busy"})),
        _=>HttpResponse::json(503,json!({"error":"oauth_state_uncertain"})),
    }
}
