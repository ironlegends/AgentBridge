use super::*;
use agent_bridge_core::CoreDatabase;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;
const ORIGIN: &str = "https://embedded-workstation.example.invalid";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
static BACKEND_TEST_OWNER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Fixture { root: PathBuf, port: u16, ui_reservation: TcpListener }
impl Fixture {
    fn new() -> Self {
        #[cfg(unix)]
        let base = {
            use std::os::unix::fs::PermissionsExt;
            let base = PathBuf::from(std::env::var_os("HOME").unwrap()).join(".ab-embedded-tests");
            fs::create_dir_all(&base).unwrap();
            fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
            base
        };
        #[cfg(not(unix))]
        let base = {
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            base.to_str().and_then(|s| s.strip_prefix("\\\\?\\"))
                .map(PathBuf::from).unwrap_or(base)
        };
        let root = base.join(format!("embedded-{}-{}", std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir_all(&root).unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir(root.join("project")).unwrap();
        fs::create_dir(root.join("db")).unwrap();
        drop(CoreDatabase::initialize_new(&root.join("db/missions.sqlite")).unwrap());
        agent_bridge_lifecycle::initialize_operator_settings(&root.join("settings")).unwrap();
        for name in ["oauth-workstation", "oauth-missions", "lifecycle"] {
            let path = root.join(name);
            agent_bridge_lifecycle::initialize_operator_settings(&path).unwrap();
            for entry in fs::read_dir(&path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() { fs::remove_file(path).unwrap(); }
            }
        }
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let ui_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        Self { root, port, ui_reservation }
    }
    fn args(&self) -> Vec<String> {
        vec![
            "gemini".into(), "workstation".into(),
            self.root.join("db/missions.sqlite").display().to_string(),
            self.root.join("oauth-workstation").display().to_string(),
            ORIGIN.into(), self.port.to_string(),
            "--project".into(), self.root.join("project").display().to_string(),
            "--profile".into(), "workspace-write".into(),
            "--missions-state".into(), self.root.join("oauth-missions").display().to_string(),
            "--missions-origin".into(), "https://embedded-missions.example.invalid".into(),
            "--settings-dir".into(), self.root.join("settings").display().to_string(),
            "--lifecycle-dir".into(), self.root.join("lifecycle").display().to_string(),
            "--enable-task-rooms".into(),
            "--ui-port".into(), self.ui_reservation.local_addr().unwrap().port().to_string(),
        ]
    }
    fn config(&self) -> WorkstationConfig { WorkstationConfig::from_cli_args(&self.args()).unwrap() }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); } }


#[tokio::test(flavor="multi_thread", worker_threads=2)]
async fn disconnected_http_worker_must_drain_before_shutdown_releases_ownership() {
    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture=Fixture::new();
    let mut runtime=start_backend(fixture.config()).await.unwrap();
    let oauth=Arc::clone(&runtime.owner.as_ref().unwrap()._oauth);
    let requests=Arc::clone(&runtime.owner.as_ref().unwrap().requests);
    let effects=runtime.owner.as_ref().unwrap().effects.clone();
    let guard=oauth.lock().unwrap();
    let mut stream=TcpStream::connect((Ipv4Addr::LOCALHOST,fixture.port)).unwrap();
    write!(stream,"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}",fixture.port).unwrap();
    // The blocking worker acquires its effect before waiting on the OAuth lock.
    tokio::time::timeout(Duration::from_secs(5),async {
        while effects.is_drained() { tokio::time::sleep(Duration::from_millis(5)).await; }
    }).await.expect("gateway worker entered the blocking section");
    drop(stream);
    runtime.request_shutdown().unwrap();
    tokio::time::timeout(Duration::from_secs(2),async {
        while !runtime.is_finished() { tokio::time::sleep(Duration::from_millis(5)).await; }
    }).await.unwrap();
    assert_eq!(requests.available_permits(),31,"detached blocking worker still owns admission");
    let result=tokio::time::timeout(Duration::from_millis(50),runtime.shutdown()).await;
    drop(guard);
    let premature=result.is_ok();
    runtime.join().await.unwrap();
    drop(oauth);
    assert!(!premature,"Stop reported clean while the disconnected gateway worker was blocked");
    let mut next=start_backend(fixture.config()).await.unwrap();
    assert!(next.shutdown().await.unwrap().clean);
}

#[test]
fn capability_local_unified_flag_is_explicit_and_preserves_legacy_arguments() {
    let fixture = Fixture::new();
    assert!(WorkstationConfig::from_cli_args(&fixture.args()).is_ok());
    let mut args = fixture.args();
    args.push("--unified-v1".into());
    assert!(WorkstationConfig::from_cli_args(&args).is_ok(),
        "the native local configuration must be able to select unified-v1 explicitly");
    args.push("--unified-v1".into());
    assert!(WorkstationConfig::from_cli_args(&args).is_err(), "duplicate local selection is ambiguous");
}

#[tokio::test]
async fn cimd_issuer_requires_distinct_state_and_an_explicit_unified_client() {
    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture = Fixture::new();
    let mut legacy = fixture.args();
    legacy[9] = "read-only".into();
    legacy.truncate(18);
    let mut pilot = legacy.clone();
    pilot.extend(["--cimd-separate-from".into(),ORIGIN.into()]);
    assert!(WorkstationConfig::from_cli_args(&pilot).is_err());
    pilot[19] = "https://dcr.example.invalid".into();
    pilot[9] = "workspace-write".into();
    assert!(WorkstationConfig::from_cli_args(&pilot).is_err());
    pilot[9] = "read-only".into();
    pilot.push("--unified-v1".into());
    assert!(WorkstationConfig::from_cli_args(&pilot).is_err());
    let _=pilot.pop();

    let pin = ["--cimd-client", "https://claude.ai/oauth/mcp-oauth-client-metadata",
        "https://claude.ai/api/mcp/auth_callback"].map(str::to_owned);
    let mut selected=legacy.clone();
    selected.extend(pin.clone());
    assert!(WorkstationConfig::from_cli_args(&selected).is_err(), "never enable CIMD on the DCR issuer");
    selected=pilot.clone();
    selected.extend(pin.clone());
    assert!(WorkstationConfig::from_cli_args(&selected).is_ok(), "accept a pinned Claude client");
    let mut unified=selected.clone();
    unified.push("--unified-v1".into());
    for profile in ["read-only","workspace-write","full-control","fully-unlocked"] {
        unified[9]=profile.into();
        let parsed=WorkstationConfig::from_cli_args(&unified).expect("explicit unified CIMD");
        assert_eq!(parsed.permitted.profile,profile.parse().unwrap());
        assert!(parsed.unified_v1);
        assert!(parse_app_config(&serde_json::to_vec(&serde_json::json!({
            "version":1,"arguments":unified
        })).unwrap()).is_ok());
    }
    unified[19]=ORIGIN.into();
    assert!(WorkstationConfig::from_cli_args(&unified).is_err(),"never share the DCR origin");
    unified[19]=pilot[19].clone();
    unified[21]="https://tools.example.test/client.json".into();
    unified[22]="http://127.0.0.1:4477/return".into();
    assert!(WorkstationConfig::from_cli_args(&unified).is_err(),"no loopback for unified CIMD");
    unified.pop();
    assert!(WorkstationConfig::from_cli_args(&unified).is_err(),"no expanded legacy CIMD");
    unified[9]="read-only".into();
    assert!(WorkstationConfig::from_cli_args(&unified).is_ok(),"preserve legacy loopback");
    selected.extend(pin.clone());
    assert!(WorkstationConfig::from_cli_args(&selected).is_err(), "ambiguous client");

    let mut running = start_backend(WorkstationConfig::from_cli_args(&legacy).unwrap()).await.unwrap();
    assert!(running.shutdown().await.unwrap().clean);
    let refusal = start_backend(WorkstationConfig::from_cli_args(&pilot).unwrap()).await.err().unwrap();
    assert!(refusal.to_string().contains("Workstation authority changed"));
    let mut running = start_backend(WorkstationConfig::from_cli_args(&legacy).unwrap()).await.unwrap();
    assert!(running.shutdown().await.unwrap().clean);

    let dedicated = Fixture::new();
    let mut separate = dedicated.args();
    separate[4] = "https://cimd.example.invalid".into();
    separate[9] = "read-only".into();
    separate.truncate(18);
    separate.extend(["--cimd-separate-from".into(),ORIGIN.into()]);
    let mut running = start_backend(WorkstationConfig::from_cli_args(&separate).unwrap()).await.unwrap();
    let port=dedicated.port;
    let response=tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let mut socket=TcpStream::connect((Ipv4Addr::LOCALHOST,port)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(socket,"GET /.well-known/oauth-authorization-server HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").unwrap();
        let mut response=String::new();
        socket.take(8192).read_to_string(&mut response).unwrap();
        response
    }).await.unwrap();
    let (prefix,body)=response.split_once("\r\n\r\n").unwrap();
    assert!(prefix.starts_with("HTTP/1.1 200 "));
    let discovery:Value=serde_json::from_str(body).unwrap();
    assert_eq!(discovery["issuer"],separate[4]);
    assert_eq!(discovery["token_endpoint_auth_methods_supported"],serde_json::json!(["none"]));
    assert!(running.shutdown().await.unwrap().clean);
    separate.extend(pin);
    let refusal = start_backend(WorkstationConfig::from_cli_args(&separate).unwrap()).await.err().unwrap();
    assert!(refusal.to_string().contains("Workstation authority changed"));
    separate.truncate(18);
    let refusal = start_backend(WorkstationConfig::from_cli_args(&separate).unwrap()).await.err().unwrap();
    assert!(refusal.to_string().contains("Workstation authority changed"));
}

#[test]
fn capability_selection_uses_private_operator_setting_reader() {
    let fixture = Fixture::new();
    let settings = fixture.root.join("settings");
    let expected = b"{\"version\":1,\"policy_version\":1}";
    crate::write_private(settings.join("unified-v1.json"), expected);
    let actual = agent_bridge_lifecycle::read_operator_setting(&settings, "unified-v1.json")
        .expect("unified selection must use the existing private handle/ACL reader");
    assert_eq!(actual, expected);
    assert!(agent_bridge_lifecycle::read_operator_setting(&settings, "../unified-v1.json").is_err());
}

#[test]
fn capability_dropped_owner_remains_reconcilable_without_executor_or_ui_wait() {
    let _serial = BACKEND_TEST_OWNER.blocking_lock();
    crate::provider_owner::ProviderOwner::reconcile_rollbacks().unwrap();
    let fixture = Fixture::new();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(start_backend(fixture.config())).unwrap();
    let oauth = Arc::downgrade(&running.owner.as_ref().unwrap()._oauth);
    let requests = running.owner.as_ref().unwrap().requests.clone();
    // Represents an already-admitted blocking operation retained after its
    // caller/runtime disappears; the existing regression covers real HTTP.
    let admitted = requests.try_acquire_owned().unwrap();
    drop(runtime);
    let before = std::time::Instant::now();
    drop(running);
    assert!(before.elapsed() < Duration::from_millis(250), "abandoning ownership must not block the UI");
    assert!(crate::provider_owner::ProviderOwner::rollback_status().unwrap().pending > 0,
        "the last owner must remain reachable after the host executor disappears");
    assert!(oauth.upgrade().is_some(), "exclusive OAuth gate was released before the admitted operation");
    assert!(crate::provider_owner::ProviderOwner::reconcile_rollbacks().is_err());
    let next_runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let refused = next_runtime.block_on(start_backend(fixture.config())).err()
        .expect("a pending rollback must prevent any new generation");
    assert!(refused.to_string().contains("PROVIDER_ROLLBACK_PENDING"));
    drop(admitted);
    crate::provider_owner::ProviderOwner::reconcile_rollbacks().unwrap();
    assert!(oauth.upgrade().is_none(), "reconciliation did not release the confirmed owner");
    let mut next = next_runtime.block_on(start_backend(fixture.config())).unwrap();
    assert!(next_runtime.block_on(next.shutdown()).unwrap().clean);
}


#[tokio::test]
async fn capability_selected_unified_requires_local_qualification_before_oauth_or_listener() {
    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture=Fixture::new();
    let mut args=fixture.args(); args.push("--unified-v1".into());
    let config=WorkstationConfig::from_cli_args(&args).unwrap();
    match start_backend(config).await {
        Err(_)=>{},
        Ok(mut running)=>{
            running.shutdown().await.unwrap();
            panic!("selected unified-v1 must not silently start a legacy runtime without qualification");
        }
    }
    let entries:Vec<_>=fs::read_dir(fixture.root.join("oauth-workstation")).unwrap().collect();
    assert!(entries.is_empty(),"failed local selection must not open the OAuth owner or create state");
    let reservation=TcpListener::bind((Ipv4Addr::LOCALHOST,fixture.port)).unwrap();
    drop(reservation);
}
fn fixed_unlock(fixture: &Fixture) -> WorkstationConfig {
    let mut config=fixture.config();
    config.permitted.profile=DesktopProfile::FullyUnlocked;
    config
}

struct BlockedProfile {
    release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    entered: std::sync::mpsc::Receiver<()>,
}
impl BlockedProfile {
    fn install(profile:&crate::session_profile::ProfileControl)->Self {
        let release=Arc::new((std::sync::Mutex::new(false),std::sync::Condvar::new()));
        let waiting=Arc::clone(&release);
        let (sent,entered)=std::sync::mpsc::sync_channel(1);
        profile.register_revoker(DesktopProfile::FullControl,Arc::new(move || {
            let _=sent.try_send(());
            let (lock,changed)=&*waiting;
            let released=lock.lock().unwrap();
            let (released,timeout)=changed.wait_timeout_while(released,Duration::from_secs(10),|value|!*value).unwrap();
            if timeout.timed_out() && !*released {return Err("synthetic worker wait timed out".into());}
            Ok(())
        })).unwrap();
        Self {release,entered}
    }
    fn release(&self) {
        let (lock,changed)=&*self.release;
        *lock.lock().unwrap()=true;
        changed.notify_all();
    }
}
impl Drop for BlockedProfile {fn drop(&mut self){self.release();}}

fn reconcile_until_released(owner:&std::sync::Weak<std::sync::Mutex<agent_bridge_oauth_server::OAuthServer>>) {
    let deadline=std::time::Instant::now()+Duration::from_secs(3);
    while owner.upgrade().is_some() && std::time::Instant::now()<deadline {
        let _=crate::provider_owner::ProviderOwner::reconcile_rollbacks();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(owner.upgrade().is_none(),"confirmed worker completion must eventually release its owner");
}

#[test]
fn capability_fix_live_executor_drop_is_registered_before_another_generation() {
    let _serial = BACKEND_TEST_OWNER.blocking_lock();
    crate::provider_owner::ProviderOwner::reconcile_rollbacks().unwrap();
    let fixture=Fixture::new(); let other=Fixture::new();
    let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running=runtime.block_on(start_backend(fixed_unlock(&fixture))).unwrap();
    let oauth=Arc::downgrade(&running.owner.as_ref().unwrap()._oauth);
    let blocked=BlockedProfile::install(&running.owner.as_ref().unwrap().profile);
    let operator=running.operator();
    let pending=runtime.spawn(async move {operator.post(OperatorWrite::SetProfile,serde_json::json!({"profile":"read-only"})).await});
    blocked.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    {
        let _entered=runtime.enter();
        drop(running);
    }
    let visible=crate::provider_owner::ProviderOwner::rollback_status().unwrap().pending>0;
    let replacement=runtime.block_on(start_backend(other.config()));
    let refused=replacement.as_ref().err().is_some_and(|error|error.to_string().contains("PROVIDER_ROLLBACK_PENDING"));
    blocked.release();
    let _=runtime.block_on(pending);
    if let Ok(mut replacement)=replacement {runtime.block_on(replacement.shutdown()).unwrap();}
    reconcile_until_released(&oauth);
    assert!(visible,"a live executor must not hide the abandoned generation outside the registry");
    assert!(refused,"a different private OAuth directory must not bypass pending generation cleanup");
}

#[test]
fn capability_fix_executor_loss_retains_real_blocking_ipc_worker() {
    let _serial = BACKEND_TEST_OWNER.blocking_lock();
    crate::provider_owner::ProviderOwner::reconcile_rollbacks().unwrap();
    let fixture=Fixture::new();
    let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running=runtime.block_on(start_backend(fixed_unlock(&fixture))).unwrap();
    let oauth=Arc::downgrade(&running.owner.as_ref().unwrap()._oauth);
    let blocked=BlockedProfile::install(&running.owner.as_ref().unwrap().profile);
    let operator=running.operator();
    runtime.spawn(async move {operator.post(OperatorWrite::SetProfile,serde_json::json!({"profile":"read-only"})).await});
    // This signal comes from inside the real profile effect invoked by
    // ui::handle_set_profile's spawn_blocking worker, not its waiting task.
    blocked.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    runtime.shutdown_background();
    // Wait until both detached async containers are demonstrably gone.
    // The profile revoker still blocks the actual worker at this point.
    let deadline=std::time::Instant::now()+Duration::from_secs(2);
    loop {
        let server_finished=running.server.as_ref().unwrap().is_finished();
        let ipc_task_gone=running.operator.shared.state.try_write().is_ok();
        if server_finished && ipc_task_gone {break;}
        assert!(std::time::Instant::now()<deadline,"executor did not cancel async containers");
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(running);
    let refused=crate::provider_owner::ProviderOwner::reconcile_rollbacks().is_err();
    let retained=oauth.upgrade().is_some();
    let reopened=agent_bridge_oauth_server::OAuthServer::open(agent_bridge_oauth_server::OAuthConfig {
        state_dir:fixture.root.join("oauth-workstation"),public_origin:ORIGIN.into(),
        audience:agent_bridge_oauth_server::Audience::Workstation,
    });
    let exclusive=reopened.is_err(); drop(reopened);
    blocked.release();
    reconcile_until_released(&oauth);
    assert!(refused,"the still-running blocking IPC effect must prevent reconciliation");
    assert!(retained && exclusive,"runtime cancellation must not release OAuth while the actual IPC worker runs");
}

#[tokio::test]
async fn capability_fix_cli_failed_cleanup_retains_collective_authority() {
    let _serial = BACKEND_TEST_OWNER.lock().await;
    crate::provider_owner::ProviderOwner::reconcile_rollbacks().unwrap();
    let fixture=Fixture::new(); let mut config=fixture.config();
    let mut prepared=gemini::prepare_workstation(config.take_start(), None).await.unwrap();
    prepared.listener.take();
    let oauth=Arc::downgrade(&prepared._oauth);
    let audit = prepared.ui_config.request_audit.as_ref().unwrap().clone();
    let release=Arc::new(AtomicBool::new(false)); let gate=Arc::clone(&release);
    prepared.providers.push(crate::provider_owner::ProviderOwner::new(Arc::new(||Ok(())),Arc::new(move || {
        if gate.load(Ordering::Acquire){Ok(())}else{Err("synthetic retryable CLI cleanup failure".into())}
    })));
    assert!(prepared.cleanup().is_err());
    // This is the lifetime edge reached by the compatibility CLI's cleanup()?.
    drop(prepared);
    let retained=oauth.upgrade().is_some();
    let pending=crate::provider_owner::ProviderOwner::reconcile_rollbacks().is_err();
    let reopened=agent_bridge_oauth_server::OAuthServer::open(agent_bridge_oauth_server::OAuthConfig {
        state_dir:fixture.root.join("oauth-workstation"),public_origin:ORIGIN.into(),
        audience:agent_bridge_oauth_server::Audience::Workstation,
    });
    let exclusive=reopened.is_err(); drop(reopened);
    release.store(true,Ordering::Release);
    crate::provider_owner::ProviderOwner::reconcile_rollbacks().unwrap();
    assert!(oauth.upgrade().is_none());
    assert!(pending && retained && exclusive,"CLI cleanup failure must retain providers and exclusive OAuth together");
    let snapshot = serde_json::to_value(audit.snapshot()).unwrap();
    let records = snapshot["records"].as_array().unwrap();
    assert_eq!(records[0]["method"], "service/start");
    assert_eq!(records[0]["outcome"], "success");
    assert!(records.iter().any(|record| record["method"] == "service/stop"
        && record["error_code"] == "service_stop_failed"));
    let last = records.last().unwrap();
    assert_eq!(last["method"], "service/stop");
    assert_eq!(last["outcome"], "success");
    assert!(last["http_status"].is_null());
    assert!(!snapshot.to_string().contains("synthetic retryable CLI cleanup failure"));
}

fn backend_access(server:&mut agent_bridge_oauth_server::OAuthServer,state:&std::path::Path)->String {
    backend_access_for(server,state,None)
}

fn backend_access_for(server:&mut agent_bridge_oauth_server::OAuthServer,state:&std::path::Path,
    cimd:Option<(&str,&str)>)->String {
    use agent_bridge_oauth_server::{Audience,OAuthConfig,LocalOwner,HttpAction,HttpRequest};
    use sha2::{Digest,Sha256};
    let owner=LocalOwner::open(OAuthConfig{state_dir:state.into(),public_origin:ORIGIN.into(),audience:Audience::Workstation}).unwrap();
    owner.enable_enrollment(||true).unwrap();
    let callback=cimd.map_or("https://oauth-redirect.googleusercontent.com/r/backend-stop-fixture",|(_,cb)|cb);
    let invoke=|server:&mut agent_bridge_oauth_server::OAuthServer,method:&str,target:&str,body:&[u8],content_type:Option<&str>| {
        let request=HttpRequest{method,target,body,content_type,origin:None,authorization:None};
        let action=if let Some((id,_))=cimd.filter(|_|method=="GET") {
            let mut admitted=server.admit_http_request(request).unwrap_or_else(|r|panic!("admission {}",r.status));
            assert_eq!(server.client_metadata_to_fetch(&mut admitted),Some(id));
            let doc=serde_json::to_vec(&serde_json::json!({"client_id":id,"client_name":"Fixture",
                "redirect_uris":[callback],"token_endpoint_auth_method":"none"})).unwrap();
            server.accept_client_metadata(&mut admitted,Some((&doc,None))).unwrap();
            server.handle_admitted_http_observed(admitted,|_|{})
        } else {server.handle_http(request)};
        match action {
            HttpAction::Reply(reply)=>reply,_=>panic!("synthetic OAuth request unexpectedly dispatched")
        }
    };
    let client=if let Some((id,_))=cimd {
        serde_json::json!({"client_id":id})
    }else{
        let registration=serde_json::json!({"redirect_uris":[callback],"token_endpoint_auth_method":"client_secret_post"}).to_string();
        serde_json::from_slice(&invoke(server,"POST","/oauth/register",registration.as_bytes(),Some("application/json")).body).unwrap()
    };
    let id=client["client_id"].as_str().unwrap();
    let secret=client["client_secret"].as_str().map(|v|format!("&client_secret={v}")).unwrap_or_default();
    let verifier="V".repeat(43);
    let alphabet=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut challenge=String::new();
    for chunk in Sha256::digest(verifier.as_bytes()).chunks(3) {
        let a=chunk[0] as usize;let b=chunk.get(1).copied().unwrap_or(0) as usize;let c=chunk.get(2).copied().unwrap_or(0) as usize;
        challenge.push(alphabet[a>>2] as char);challenge.push(alphabet[((a&3)<<4)|(b>>4)] as char);
        if chunk.len()>1{challenge.push(alphabet[((b&15)<<2)|(c>>6)] as char);}
        if chunk.len()>2{challenge.push(alphabet[c&63] as char);}
    }
    let target=format!("/oauth/authorize?response_type=code&client_id={id}&redirect_uri={callback}&code_challenge_method=S256&code_challenge={challenge}&state=late-body");
    assert_eq!(invoke(server,"GET",&target,b"",None).status,200);
    let pending=owner.pending_requests().unwrap().into_iter().find(|request|request.client_id==id).unwrap();
    owner.approve_request(&pending.id,|r|r.id==pending.id && r.client_id==id && r.redirect_uri==callback
        && (cimd.is_none() || r.cimd_access.as_ref().is_some_and(|s|s.contains("fully-unlocked") && s.contains("os-user")))).unwrap();
    let accepted=invoke(server,"GET",&target,b"",None);
    let location=&accepted.headers.iter().find(|(name,_)|name=="location").unwrap().1;
    let code=location.split_once('?').unwrap().1.split('&').find_map(|part|part.strip_prefix("code=")).unwrap();
    let form=format!("grant_type=authorization_code&client_id={id}{secret}&redirect_uri={callback}&code={code}&code_verifier={verifier}");
    let tokens:Value=serde_json::from_slice(&invoke(server,"POST","/oauth/token",form.as_bytes(),Some("application/x-www-form-urlencoded")).body).unwrap();
    tokens["access_token"].as_str().unwrap().to_owned()
}

const CIMD_CLIENT: (&str, &str) = (
    "https://claude.ai/oauth/mcp-oauth-client-metadata",
    "https://claude.ai/api/mcp/auth_callback",
);

#[tokio::test]
async fn portable_unified_bearers_obey_file_scope_and_live_downgrade() {
    for (pin, on_demand) in [(Some(CIMD_CLIENT), false), (None, false), (Some(CIMD_CLIENT), true)] {
        check_unified_bearer(pin, |private| serde_json::json!({
            "version": 1, "policy_version": 1, "private_root": private,
            "catalogue": "portable",
            "catalogue_sha256": crate::capability_manifest::PORTABLE_CODE_SHA256,
            "file_scope": {"kind":"os-user"}, "allow_import": false,
            "read_batches": true, "code_mode": true, "on_demand": on_demand
        })).await;
    }
}

#[cfg(all(windows,feature="qualification"))]
#[tokio::test]
async fn cimd_unified_bearer_obeys_local_file_scope_and_live_downgrade() {
    use serde_json::json;
    check_unified_bearer(Some(CIMD_CLIENT), |private| {
        for p in ["browser","windows","desktops"] { fs::create_dir(private.join(p)).unwrap(); }
        let env=|name:&str|std::env::var(name).unwrap();
        let native=env("AGENT_BRIDGE_NATIVE_TEST_BUNDLE");
        let seal=env("AGENT_BRIDGE_NATIVE_TEST_MANIFEST_SHA256");
        json!({"version":1,"policy_version":1,"private_root":private,
            "catalogue_sha256":crate::capability_manifest::CODE_MODE_CATALOGUE_SHA256,
            "file_scope":{"kind":"os-user"},"allow_import":false,"read_batches":true,"code_mode":true,
            "browser":{"bundle_root":env("AGENT_BRIDGE_BROWSER_BUNDLE"),"manifest_sha256":env("AGENT_BRIDGE_BROWSER_MANIFEST_SHA256"),
                "state_root":private.join("browser")},
            "windows":{"bundle_root":native,"manifest_sha256":seal,"state_root":private.join("windows")},
            "agent_desktop":{"bundle_root":native,"manifest_sha256":seal,"state_root":private.join("desktops"),"desktops":[]}})
    }).await;
}

async fn check_unified_bearer(
    pin: Option<(&str, &str)>,
    select: impl FnOnce(&std::path::Path) -> Value,
) {
    use serde_json::json;
    use std::io::Read;
    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture=Fixture::new();
    let private=fixture.root.join("private");
    agent_bridge_lifecycle::initialize_operator_settings(&private).unwrap();
    let mut selection = select(&private);
    let on_demand = selection["on_demand"] == true;
    let manifest=fixture.root.join("settings/unified-v1.json");
    crate::write_private(&manifest,selection.to_string());
    let external=fixture.root.join("marker.txt");
    fs::write(&external,"initial").unwrap();
    let mut args=fixture.args();
    args[9]="fully-unlocked".into();
    args.truncate(19);
    args.extend(["--enable-settings-tools","--enable-processes","--unified-v1"].map(str::to_owned));
    if let Some((id, callback)) = pin {
        args.extend(["--cimd-separate-from","https://dcr.example.invalid","--cimd-client",id,callback].map(str::to_owned));
    }
    let config=||WorkstationConfig::from_cli_args(&args).unwrap();
    let mut running=start_backend(config()).await.unwrap();
    let owner=running.owner.as_ref().unwrap();
    let token=backend_access_for(&mut owner._oauth.lock().unwrap(),&fixture.root.join("oauth-workstation"),pin);
    let port=fixture.port;
    let call=|name:&str,arguments:Value| {
        let mut params=json!({"name":name,"arguments":arguments});
        if on_demand && !crate::catalogue_selection::ON_DEMAND.contains(&name) {
            params=json!({"name":agent_bridge_gateway::on_demand::CALL,"arguments":{"tool":name,"arguments":params["arguments"]}});
        }
        let body=json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":params}).to_string();
        let request=format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\
            Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
        tokio::task::spawn_blocking(move || {
            let mut socket=TcpStream::connect((Ipv4Addr::LOCALHOST,port)).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            socket.write_all(request.as_bytes()).unwrap();
            let mut response=String::new();
            socket.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200 "));
            let rpc:Value=serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert!(rpc.get("error").is_none(),"{rpc}");
            rpc["result"].clone()
        })
    };
    let read=call("desktop_read_file",json!({"path":external})).await.unwrap();
    let observed:Value=serde_json::from_str(read["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(observed["content"],"initial");
    let write=call("desktop_write_file",json!({"path":external,"content":"updated","mode":"rewrite",
        "observation_id":observed["observation_id"]})).await.unwrap();
    assert_ne!(write["isError"],true);
    assert_eq!(fs::read_to_string(&external).unwrap(),"updated");
    assert_eq!(call("desktop_read_file",json!({"path":manifest})).await.unwrap()["isError"],true);
    owner.profile.set(DesktopProfile::FullControl).unwrap();
    assert_eq!(call("desktop_read_file",json!({"path":external})).await.unwrap()["isError"],true);
    assert!(running.shutdown().await.unwrap().clean);
    let mut running=start_backend(config()).await.unwrap();
    assert!(call("desktop_read_file",json!({"path":external})).await.unwrap().to_string().contains("updated"));
    assert!(running.shutdown().await.unwrap().clean);
    selection["file_scope"]=json!({"kind":"workspace"});
    fs::write(&manifest,selection.to_string()).unwrap();
    if pin.is_some() {
        let refusal=start_backend(config()).await.err().unwrap();
        assert!(refusal.to_string().contains("cimd_requires_dedicated_workstation"));
    } else {
        let mut changed=start_backend(config()).await.unwrap();
        let bearer = format!("Bearer {token}");
        assert!(changed.owner.as_ref().unwrap()._oauth.lock().unwrap()
            .authorize_mcp(Some(&bearer)).is_err(), "a DCR grant cannot follow a new capability");
        assert!(changed.shutdown().await.unwrap().clean);
    }
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST,port)).is_ok());
}

#[tokio::test]
async fn request_audit_public_listener_refuses_diagnostics_with_valid_mcp_bearer() {
    use std::io::Read;

    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture = Fixture::new();
    let mut running = start_backend(fixture.config()).await.unwrap();
    let token = backend_access(&mut running.owner.as_ref().unwrap()._oauth.lock().unwrap(),
        &fixture.root.join("oauth-workstation"));
    let operator = running.operator();
    let port = fixture.port;
    let host = ORIGIN.strip_prefix("https://").unwrap();
    let send = |method: &str, path: &str, body: &str| {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\n\
            Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tokio::task::spawn_blocking(move || {
            let timeout = Duration::from_secs(3);
            let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), timeout).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            stream.set_write_timeout(Some(timeout)).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        })
    };

    let ping = send("POST", "/mcp", r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).await.unwrap();
    let before = operator.get(OperatorRead::Diagnostics).await.unwrap();
    let public = send("GET", "/api/diagnostics", "").await.unwrap();
    let public_sessions = send("GET", "/api/sessions", "").await.unwrap();
    let sessions = operator.get(OperatorRead::Sessions).await.unwrap();
    let after = operator.get(OperatorRead::Diagnostics).await.unwrap();
    assert!(running.shutdown().await.unwrap().clean);

    assert!(ping.starts_with("HTTP/1.1 200 "));
    let (_, ping_body) = ping.split_once("\r\n\r\n").unwrap();
    let ping_body: serde_json::Value = serde_json::from_str(ping_body).unwrap();
    assert_eq!(ping_body["result"], serde_json::json!({}));
    assert_eq!(before.status, 200);
    let audit = &before.body["mcp_request_audit"];
    assert_eq!(audit["records"].as_array().unwrap().len(), 2);
    assert_eq!(audit["records"][0]["method"], "service/start");
    assert_eq!(audit["records"][0]["outcome"], "success");
    assert!(audit["records"][0]["http_status"].is_null());
    assert!(audit["records"][0]["provider"].is_null());
    assert_eq!(audit["records"][1]["method"], "ping");
    assert_eq!(audit["records"][1]["provider"], "gemini");

    assert!(public.starts_with("HTTP/1.1 404 "));
    let (_, body) = public.split_once("\r\n\r\n").unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({"error":"not_found"}));
    assert!(public_sessions.starts_with("HTTP/1.1 404 "));
    let (_, body) = public_sessions.split_once("\r\n\r\n").unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({"error":"not_found"}));
    assert_eq!(sessions.status, 200);
    assert_eq!(sessions.body["totals"], serde_json::json!({"live":1,"connected":1}));
    assert_eq!(sessions.body["sessions"][0]["provider"], "gemini");
    assert!(!sessions.body.to_string().contains(&token));
    assert_eq!(after.status, 200);
    assert_eq!(after.body["mcp_request_audit"], *audit);
}

#[tokio::test]
async fn audit_history_persists_across_workstation_restart_with_opaque_session_id() {
    use std::io::Read;

    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture = Fixture::new();
    let (first_boot_id, first_session_id, token) = {
        let mut running = start_backend(fixture.config()).await.unwrap();
        let token = backend_access(
            &mut running.owner.as_ref().unwrap()._oauth.lock().unwrap(),
            &fixture.root.join("oauth-workstation"),
        );
        let operator = running.operator();
        let port = fixture.port;
        let host = ORIGIN.strip_prefix("https://").unwrap();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let request = format!(
            "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\n\
            Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let reply = tokio::task::spawn_blocking(move || {
            let timeout = Duration::from_secs(3);
            let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), timeout).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            stream.set_write_timeout(Some(timeout)).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        }).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 "));

        let sessions = operator.get(OperatorRead::Sessions).await.unwrap();
        let session_id = sessions.body["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        assert!(crate::audit_history::is_valid_session_id(&session_id));

        assert!(running.owner.as_ref().unwrap().ui_config.request_audit.as_ref().unwrap()
            .flush_history(Duration::from_secs(2)));
        let diagnostics = operator.get(OperatorRead::Diagnostics).await.unwrap();
        let history = &diagnostics.body["audit_history"];
        assert_eq!(history["available"], true);
        assert_eq!(history["lost"], 0);
        let records = history["records"].as_array().unwrap();
        assert_eq!(records.iter().filter(|row| row["method"] == "service/start").count(), 1);
        let pings: Vec<_> = records.iter().filter(|row| row["method"] == "ping").collect();
        assert_eq!(pings.len(), 1);
        assert_eq!(pings[0]["provider"], "gemini");
        assert_eq!(pings[0]["session_id"], session_id);
        let boot_id = pings[0]["boot_id"].as_str().unwrap().to_owned();
        assert!(OperatorRead::session_history(&boot_id, "invalid").is_none());
        for (boot, session, count) in [
            (boot_id.clone(), session_id.clone(), 1),
            ("e".repeat(32), session_id.clone(), 0),
            (boot_id.clone(), "f".repeat(32), 0),
        ] {
            let operation = OperatorRead::session_history(&boot, &session).unwrap();
            let selected = operator.get(operation).await.unwrap();
            assert_eq!(selected.status, 200);
            assert_eq!(selected.body["records"].as_array().unwrap().len(), count);
        }
        assert!(running.shutdown().await.unwrap().clean);
        (boot_id, session_id, token)
    };

    let mut restarted = start_backend(fixture.config()).await.unwrap();
    assert!(restarted.owner.as_ref().unwrap().ui_config.request_audit.as_ref().unwrap()
        .flush_history(Duration::from_secs(2)));
    let operator2 = restarted.operator();
    let diagnostics2 = operator2.get(OperatorRead::Diagnostics).await.unwrap();
    let history2 = &diagnostics2.body["audit_history"];
    assert_eq!(history2["available"], true);
    assert_eq!(history2["lost"], 0);
    let records2 = history2["records"].as_array().unwrap();
    let pings: Vec<_> = records2.iter().filter(|row| row["method"] == "ping").collect();
    assert_eq!(pings.len(), 1);
    assert_eq!(pings[0]["boot_id"], first_boot_id);
    assert_eq!(pings[0]["session_id"], first_session_id);
    assert!(records2.iter().any(|row| row["method"] == "service/stop" && row["boot_id"] == first_boot_id));
    assert!(records2.iter().any(|row| row["method"] == "service/start" && row["boot_id"] != first_boot_id));
    assert!(!diagnostics2.body.to_string().contains(&token));
    assert!(restarted.shutdown().await.unwrap().clean);
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
async fn capability_fix_stop_refuses_post_body_completed_after_stop() {
    use std::io::Read;
    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture=Fixture::new();
    let mut running=start_backend(fixture.config()).await.unwrap();
    let database=running.owner.as_ref().unwrap().database.clone().unwrap();
    let requests=Arc::clone(&running.owner.as_ref().unwrap().requests);
    let token=backend_access(&mut running.owner.as_ref().unwrap()._oauth.lock().unwrap(),&fixture.root.join("oauth-workstation"));
    let frame=serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"desktop_task_manage","arguments":{"action":"context_create","context_label":"must not run after Stop"}}}).to_string();
    let mut stream=TcpStream::connect((Ipv4Addr::LOCALHOST,fixture.port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(stream,"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        fixture.port,token,frame.len()).unwrap();
    stream.write_all(&frame.as_bytes()[..frame.len()-1]).unwrap();
    tokio::time::timeout(Duration::from_secs(2),async {
        while requests.available_permits()==32 {tokio::time::sleep(Duration::from_millis(5)).await;}
    }).await.unwrap();
    running.request_shutdown().unwrap();
    stream.write_all(&frame.as_bytes()[frame.len()-1..]).unwrap();
    let response=tokio::task::spawn_blocking(move || {
        let mut bytes=Vec::new();stream.read_to_end(&mut bytes).unwrap();String::from_utf8(bytes).unwrap()
    });
    tokio::time::timeout(Duration::from_secs(3),running.join()).await.unwrap().unwrap();
    let response=response.await.unwrap();
    let effects:i64=database.lock().unwrap().connection().query_row("SELECT COUNT(*) FROM task_room_contexts",[],|row|row.get(0)).unwrap();
    assert_eq!(effects,0,"request admission before Stop is not permission to begin an effect after Stop");
    assert!(response.starts_with("HTTP/1.1 503"),"{response}");
}

#[cfg(windows)]
#[tokio::test]
async fn managed_core_pin_rejects_a_different_physical_database_before_scope_mutation() {
    let _serial = BACKEND_TEST_OWNER.lock().await;
    let fixture=Fixture::new();
    let other=fixture.root.join("db/other.sqlite");
    drop(CoreDatabase::initialize_new(&other).unwrap());
    let pin=fs::File::open(&other).unwrap();
    let error=start_backend_with_core_pin(fixture.config(), &pin).await.err()
        .expect("a different physical Core database must refuse startup");
    let scope=fixture.root.join("oauth-workstation/.agent-bridge-workstation-scope-v2.json");
    assert!(
        error.to_string().contains("DATABASE_AUTHORITY_CHANGED") && !scope.exists(),
        "{error}"
    );
    drop(pin);
    let caller=fs::File::open(&other).unwrap();
    let binding=crate::database_binding::DatabaseBinding::guard_configured_pin(&other,&caller).unwrap();
    drop(caller);
    let owner=binding.acquire(&other,None).unwrap();
    drop(binding);
    assert!(
        fs::rename(&other,fixture.root.join("db/other-held.sqlite")).is_err(),
        "the proven SQLite owner must retain the no-delete pin"
    );
    drop(owner);
    assert!(!scope.exists(),"matching SQLite proof must not write workstation scope");
}
