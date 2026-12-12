//! In-memory SEP-3415 subscriptions for the opt-in OAuth Missions listener.

use agent_bridge_extensions::webhook;
use agent_bridge_gateway::modern::{CALLBACK_ENDPOINT_ERROR, EVENT_FORBIDDEN, EVENT_NOT_FOUND};
use agent_bridge_gateway::{JsonRpcError, ToolCallResult, ToolDispatchError};
use agent_bridge_missions::mission::EventReplay;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use subtle::ConstantTimeEq;

use crate::runtime::SharedCoreDatabase;

const EVENT: &str = "mission.event";
const TTL_MS: u64 = 3_600_000;
const MIN_TTL_MS: u64 = 60_000;
const PER_SUBJECT: usize = 16;
const TOTAL: usize = 64;
const TICK: Duration = Duration::from_secs(5);
const ATTEMPTS: u32 = 3;

type Post<'a> = dyn Fn(&webhook::Message<'_>, &dyn Fn() -> bool) -> webhook::Reply + 'a;

#[derive(Clone)]
pub(crate) struct Principal {
    pub(crate) subject: String,
    pub(crate) active: Arc<dyn Fn() -> bool + Send + Sync>,
}

thread_local! { static PRINCIPAL: RefCell<Option<Principal>> = const { RefCell::new(None) }; }

pub(crate) struct Guard(Option<Principal>);

pub(crate) fn enter(principal: Option<Principal>) -> Guard {
    Guard(PRINCIPAL.with(|slot| slot.replace(principal)))
}

impl Drop for Guard {
    fn drop(&mut self) { PRINCIPAL.with(|slot| slot.replace(self.0.take())); }
}

// Fixed fields give the subscription key a canonical order and bound retained data.
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    actor_context_handle: String,
    mission_id: String,
}

#[derive(Clone)]
struct Subscription {
    principal: Principal,
    source: Source,
    url: String,
    key: Vec<u8>,
    replay: EventReplay,
    // Keep the message ID and attempts already spent across a key rotation.
    retry: Option<(String, u32)>,
    expires: Instant,
    generation: u64,
    renewal: u64,
    verified: bool,
}

pub(crate) struct Registry {
    database: SharedCoreDatabase,
    entries: Mutex<BTreeMap<String, Subscription>>,
    generation: AtomicU64,
    workers: Arc<tokio::sync::Semaphore>,
}

fn invalid(message: &str) -> ToolDispatchError { ToolDispatchError::invalid_params(message) }

fn forbidden() -> ToolDispatchError {
    ToolDispatchError::Protocol(JsonRpcError::new(EVENT_FORBIDDEN, "Forbidden", None))
}

fn nonce() -> Result<String, ToolDispatchError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| ToolDispatchError::internal("randomness unavailable"))?;
    Ok(hex::encode(bytes))
}

fn verify(sub: &Subscription, id: &str, post: &Post<'_>, allowed: &dyn Fn() -> bool) -> Result<(), ToolDispatchError> {
    let challenge = nonce()?;
    let body = json!({"type":"verification", "challenge":challenge}).to_string();
    let message = webhook::Message { url:&sub.url, key:&sub.key, id:&format!("msg_verification_{}",nonce()?),
        subscription:id, body:body.as_bytes(), verification:true };
    let reason = match post(&message, allowed) {
        Ok((200..=299, reply)) => {
            let echoed = serde_json::from_slice::<Value>(&reply).ok();
            if echoed.as_ref().and_then(|value| value["challenge"].as_str())
                .is_some_and(|value| bool::from(value.as_bytes().ct_eq(challenge.as_bytes()))) { return Ok(()); }
            "challenge_failed"
        }
        Ok(_) | Err("challenge_failed") => "challenge_failed",
        Err("cancelled") => return Err(forbidden()),
        Err(reason @ ("timeout" | "tls_error")) => reason,
        // Never expose DNS answers, addresses or raw response details to the caller.
        Err(_) => "connection_refused",
    };
    Err(ToolDispatchError::Protocol(JsonRpcError::new(CALLBACK_ENDPOINT_ERROR, "CallbackEndpointError",
        Some(json!({"reason":reason})))))
}

impl Registry {
    pub(crate) fn new(database: SharedCoreDatabase) -> Arc<Self> {
        Arc::new(Self { database, entries:Mutex::new(BTreeMap::new()), generation:AtomicU64::new(0),
            workers:Arc::new(tokio::sync::Semaphore::new(TOTAL)) })
    }

    fn entries(&self) -> MutexGuard<'_, BTreeMap<String, Subscription>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn handle(self: &Arc<Self>, args: Map<String, Value>) -> Result<ToolCallResult, ToolDispatchError> {
        self.process(&args, &|message, allowed| message.post(allowed), |id, generation| self.start(id, generation))
            .map(|result| ToolCallResult::text(result.to_string()))
    }

    fn process(&self, args: &Map<String, Value>, post: &Post<'_>,
        start: impl FnOnce(&str, u64) -> Result<(), ToolDispatchError>) -> Result<Value, ToolDispatchError> {
        let principal = PRINCIPAL.with_borrow(Clone::clone).ok_or_else(forbidden)?;
        if !(principal.active)() { return Err(forbidden()); }
        let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or_default();
        let url = text("url").to_owned();
        if !webhook::callback_url(&url) { return Err(invalid("callback url must be a public https URL")); }
        let source: Source = serde_json::from_value(args.get("arguments").cloned().unwrap_or_default())
            .map_err(|_| invalid("invalid event arguments"))?;
        let id = hex::encode(Sha256::digest(json!([principal.subject, url, EVENT, source]).to_string()));
        if text("op") == "unsubscribe" {
            let removed = self.entries().remove(&id);
            if removed.is_none_or(|sub| sub.expires <= Instant::now()) {
                return Err(ToolDispatchError::Protocol(JsonRpcError::new(EVENT_NOT_FOUND, "NotFound",
                    Some(json!({"kind":"subscription"})))));
            }
            return Ok(json!({}));
        }
        let key = webhook::secret_key(text("secret")).ok_or_else(|| invalid("secret must be whsec_ with a 24 to 64 byte key"))?;
        let ttl = Duration::from_millis(args.get("ttl_ms").and_then(Value::as_u64).unwrap_or(TTL_MS).clamp(MIN_TTL_MS, TTL_MS));
        let requested = args.get("cursor").and_then(Value::as_str);
        let age = args.get("max_age_ms").and_then(Value::as_i64);
        let replay = self.read(|db| EventReplay::start(db.connection(), &source.actor_context_handle,
            &source.mission_id, requested, age))?;
        if !(principal.active)() { return Err(forbidden()); }
        let response = |cursor: &str, truncated: bool| {
            let refresh = agent_bridge_missions::operator::utc_timestamp(SystemTime::now() + ttl);
            json!({"id":id,"refreshBefore":refresh,"cursor":cursor,"truncated":truncated})
        };
        let mut entries = self.entries();
        entries.retain(|_, sub| sub.expires > Instant::now());
        if let Some(current) = entries.get_mut(&id).filter(|s| s.verified) {
            current.key = key;
            current.expires = Instant::now() + ttl;
            current.renewal += 1;
            return Ok(response(&current.replay.cursor, false));
        }
        if entries.len() >= TOTAL || entries.values().filter(|s| s.principal.subject == principal.subject).count() >= PER_SUBJECT {
            return Err(invalid("webhook subscription limit reached"));
        }
        // Reserve before sending. Concurrent challenges cannot multiply a
        // single grant's traffic to one URL. Unsubscribe cancels the reservation.
        let known = entries.values().find(|s| s.principal.subject == principal.subject && s.url == url);
        if known.is_some_and(|s| !s.verified) { return Err(invalid("callback verification in progress")); }
        let verified = known.is_some();
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let sub = Subscription { principal, source, url, key, replay, retry:None,
            expires:Instant::now()+ttl, generation, renewal:0, verified:false };
        entries.insert(id.clone(), sub.clone());
        drop(entries);
        let allowed = || self.allowed(&id, &sub, &sub.key);
        let verification = if verified { Ok(()) } else { verify(&sub, &id, post, &allowed) };
        let admitted = verification.and_then(|_| allowed().then_some(()).ok_or_else(forbidden));
        let mut entries = self.entries();
        let current = entries.get_mut(&id).filter(|s| s.generation == generation).ok_or_else(forbidden)?;
        current.verified = true;
        current.expires = Instant::now() + ttl;
        if let Err(error) = admitted.and_then(|_| start(&id, generation)) {
            entries.remove(&id);
            return Err(error);
        }
        Ok(response(&sub.replay.cursor, sub.replay.truncated))
    }

    fn allowed(&self, id: &str, sub: &Subscription, key: &[u8]) -> bool {
        // Core can be busy. Check the grant after the read, outside the Core lock.
        self.read(|db| agent_bridge_missions::mission::require_event_member(
            db.connection(), &sub.source.actor_context_handle, &sub.source.mission_id)).is_ok()
            && (sub.principal.active)()
            && self.entries().get(id).is_some_and(|s| s.generation == sub.generation
                && s.expires > Instant::now() && s.key == key)
    }

    // Read without attributing background work to the actor or updating last_seen.
    fn read<T>(&self, read: impl FnOnce(&agent_bridge_core::CoreDatabase) -> agent_bridge_missions::Result<T>)
        -> Result<T, ToolDispatchError> {
        let unavailable = || ToolDispatchError::internal("Core unavailable");
        let db = self.database.lock().map_err(|_| unavailable())?;
        let conn = db.connection();
        agent_bridge_missions::verify_schema(conn).map_err(|_| unavailable())?;
        read(&db)
            .map_err(|error| match error.code {
                "SECURITY_DENIED" => forbidden(),
                "INVALID_PAYLOAD" => invalid(&error.message),
                _ => unavailable(),
            })
    }

    fn start(self: &Arc<Self>, id: &str, generation: u64) -> Result<(), ToolDispatchError> {
        let unavailable = || ToolDispatchError::internal("webhook delivery unavailable");
        let permit = Arc::clone(&self.workers).try_acquire_owned().map_err(|_| unavailable())?;
        let weak = Arc::downgrade(self);
        let id = id.to_owned();
        std::thread::Builder::new().name("mcp-webhook".into()).spawn(move || {
            let _permit = permit;
            loop {
                std::thread::sleep(TICK);
                let Some(registry) = weak.upgrade() else { break };
                if !registry.tick(&id, generation, &|message, allowed| message.post(allowed), std::thread::sleep) { break; }
            }
        }).map_err(|_| unavailable())?;
        Ok(())
    }

    fn tick(&self, id: &str, generation: u64, post: &Post<'_>, sleep: fn(Duration)) -> bool {
        let mut entries = self.entries();
        let Some(current) = entries.get(id).filter(|s| s.generation == generation) else { return false };
        if current.expires <= Instant::now() {
            entries.remove(id);
            return false;
        }
        let snapshot = current.clone();
        drop(entries);
        self.run_page(id, snapshot, post, sleep)
    }

    fn run_page(&self, id: &str, snapshot: Subscription, post: &Post<'_>, sleep: fn(Duration)) -> bool {
        let (generation, renewal) = (snapshot.generation, snapshot.renewal);
        if self.deliver(id, snapshot, post, sleep) { return true; }
        let mut entries = self.entries();
        if let Some(current) = entries.get(id).filter(|s| s.generation == generation) {
            // A live refresh keeps the worker. Only a failure from the same
            // lease may retire it.
            if current.renewal != renewal { return true; }
            entries.remove(id);
        }
        false
    }

    fn deliver(&self, id: &str, mut sub: Subscription, post: &Post<'_>, sleep: fn(Duration)) -> bool {
        let generation = sub.generation;
        if !(sub.principal.active)() { return false; }
        let Ok(page) = self.read(|db| agent_bridge_missions::mission::poll_events(db.connection(),
            &sub.source.actor_context_handle, &sub.source.mission_id, Some(&sub.replay.cursor), None, 20))
            else { return false };
        for event in page["events"].as_array().into_iter().flatten() {
            let Some(event_id) = event["eventId"].as_str() else { return false };
            let Some(rank) = event_id.rsplit_once(':').and_then(|(_, rank)| rank.parse::<i64>().ok()) else { return false };
            let Some(timestamp) = event["timestamp"].as_str() else { return false };
            let skip = sub.replay.skips(rank, timestamp);
            let rank = rank.to_string();
            if skip {
                let mut entries = self.entries();
                let Some(current) = entries.get_mut(id).filter(|s| s.generation == generation) else { return false };
                current.replay.cursor = rank;
                continue;
            }
            let body = json!({"eventId":event_id,"name":EVENT,"timestamp":event["timestamp"],
                "data":event["data"],"cursor":rank}).to_string();
            let (message_id, spent) = match sub.retry.take() {
                Some(retry) => retry,
                None => {
                    let Ok(random) = nonce() else { return false };
                    (format!("msg_{random}"), 0)
                }
            };
            let mut delivered = false;
            let mut retry_from = 0;
            for attempt in spent..ATTEMPTS {
                if attempt > spent { sleep(Duration::from_secs(1 << attempt)); }
                // A refresh rotates the key in place. Re-read it before each
                // attempt, and check grant and actor again after DNS.
                let Some(key) = self.entries().get(id)
                    .filter(|s| s.generation == generation && s.expires > Instant::now())
                    .map(|s| s.key.clone()) else { return false };
                if !(sub.principal.active)() { retry_from = attempt; break; }
                let message = webhook::Message { url:&sub.url, key:&key, id:&message_id,
                    subscription:id, body:body.as_bytes(), verification:false };
                match post(&message, &|| self.allowed(id, &sub, &key)) {
                    Ok((200..=299 | 410 | 413, _)) => { delivered = true; break; }
                    // No POST occurred. A key can rotate twice before we get here.
                    Err("cancelled") => { retry_from = attempt; break; }
                    _ => {}
                }
            }
            if !delivered {
                // A concurrent renewal may keep the worker alive. A timeout
                // can hide a successful delivery, so preserve its deduplication ID.
                if let Some(current) = self.entries().get_mut(id).filter(|s| s.generation == generation) {
                    current.retry = Some((message_id, retry_from));
                }
                return false;
            }
            match self.entries().get_mut(id) {
                Some(current) if current.generation == generation => {
                    current.replay.cursor = rank;
                    current.retry = None;
                }
                _ => return false,
            }
        }
        true
    }
}

#[cfg(test)]
pub(crate) fn test_secret(rotated: bool) -> String {
    // Eight Base64 blocks represent 24 zero bytes, or 24 ones after rotation.
    let block = if rotated { "AQEB" } else { "AAAA" };
    format!("whsec_{}", block.repeat(8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_bridge_missions::dispatch_tool;
    use std::cell::Cell;
    use std::sync::atomic::AtomicBool;

    fn journal(test: impl FnOnce(&Arc<Registry>, Map<String, Value>, Arc<AtomicBool>)) {
        let path = crate::test_state_base().join(format!("webhook-{}.sqlite", nonce().unwrap()));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); } }
        let _cleanup = Cleanup(path.clone());
        let mut db = agent_bridge_core::CoreDatabase::initialize_new(&path).unwrap();
        let conn = db.connection_mut();
        let owner = dispatch_tool(conn, "agent_bridge_context_create", &json!({})).unwrap();
        let mission = dispatch_tool(conn, "agent_bridge_mission_create", &json!({
            "actor_context_handle":owner["context_handle"],"goal":"Private goal","idempotency_key":"watch"})).unwrap();
        dispatch_tool(conn, "agent_bridge_mission_checkpoint", &json!({
            "actor_context_handle":owner["context_handle"],"mission_id":mission["mission_id"],
            "summary":"Private checkpoint","if_revision":mission["revision"]})).unwrap();
        let args = json!({"op":"subscribe","arguments":{"mission_id":mission["mission_id"],
            "actor_context_handle":owner["context_handle"]},"url":"https://hook.fixture/events",
            "secret":test_secret(false),"cursor":"0"});
        let live = Arc::new(AtomicBool::new(true));
        let grant = Arc::clone(&live);
        let _guard = enter(Some(Principal { subject:"grant".into(),
            active: Arc::new(move || grant.load(Ordering::Acquire)) }));
        let registry = Registry::new(Arc::new(Mutex::new(db)));
        test(&registry, args.as_object().unwrap().clone(), live);
    }

    fn echo(message: &webhook::Message<'_>, allowed: &dyn Fn() -> bool) -> webhook::Reply {
        assert!(allowed() && message.verification);
        let body: Value = serde_json::from_slice(message.body).unwrap();
        assert_eq!(body["type"], "verification");
        assert!(message.id.starts_with("msg_verification_"));
        Ok((200, json!({"challenge":body["challenge"]}).to_string().into_bytes()))
    }

    fn no_post(_: &webhook::Message<'_>, _: &dyn Fn() -> bool) -> webhook::Reply {
        panic!("unexpected outbound request")
    }

    #[test]
    fn replay_handles_clock_rollback_without_filtering_new_events() {
        journal(|registry, mut args, _| {
            registry.database.lock().unwrap().connection().execute(
                "UPDATE events SET created_at='2001-01-01T00:00:00.0000000+00:00' WHERE event_type='mission.checkpoint'", []).unwrap();
            args.insert("max_age_ms".into(), json!(60_000));
            let replay = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
            let id = replay["id"].as_str().unwrap();
            let generation = registry.entries()[id].generation;
            assert_eq!(replay["cursor"], "0");
            assert_eq!(replay["truncated"], true);
            registry.database.lock().unwrap().connection().execute(
                "INSERT INTO events(mission_id,event_type,payload_redacted,created_at)
                 SELECT mission_id,event_type,payload_redacted,created_at FROM events WHERE event_type='mission.checkpoint'", []).unwrap();
            let seen = RefCell::new(Vec::new());
            assert!(registry.tick(id, generation, &|message, allowed| {
                assert!(allowed());
                let body: Value = serde_json::from_slice(message.body).unwrap();
                seen.borrow_mut().push(body["cursor"].clone());
                Ok((204, vec![]))
            }, |_| {}));
            assert_eq!(*seen.borrow(), vec![json!("1"), json!("3")]);
            assert_eq!(registry.entries()[id].replay.cursor, "3");
        });
    }

    #[test]
    fn stale_worker_snapshot_cannot_delete_a_live_renewal() {
        journal(|registry, mut args, _| {
            args.insert("cursor".into(), json!("2"));
            let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
            let id = result["id"].as_str().unwrap();
            let mut before = registry.entries()[id].clone();
            args.insert("ttl_ms".into(), json!(60_000));
            registry.process(&args, &no_post, |_, _| unreachable!()).unwrap();
            // Resume a worker after its old deadline without a wall-clock sleep.
            before.expires = Instant::now();
            assert!(registry.run_page(id, before, &no_post, |_| {}));
            assert!(registry.entries().contains_key(id));
        });
    }

    #[test]
    fn delivery_retries_keep_the_message_id_and_live_refresh_preserves_progress() {
        journal(|registry, mut args, _| {
            let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
            assert_eq!(result["cursor"], "0");
            let id = result["id"].as_str().unwrap();
            let generation = registry.entries()[id].generation;
            let seen = RefCell::new(Vec::new());
            assert!(registry.tick(id, generation, &|message, allowed| {
                assert!(allowed() && !message.verification);
                assert_eq!(message.subscription, id);
                let body: Value = serde_json::from_slice(message.body).unwrap();
                assert_eq!(body["name"], EVENT);
                assert_eq!(body["data"].as_object().unwrap().len(), 2);
                assert_eq!(body["data"]["mission_id"], args["arguments"]["mission_id"]);
                assert!(!body.to_string().contains("Private"));
                let mut seen = seen.borrow_mut();
                seen.push((message.id.to_owned(), body));
                Ok((if seen.len() == 1 { 503 } else { 204 }, vec![]))
            }, |_| {}));
            let seen = seen.borrow();
            assert_eq!(seen.len(), 3);
            assert_eq!(seen[0], seen[1]);
            assert_ne!(seen[0].0, seen[2].0);
            assert_ne!(seen[0].0, seen[0].1["eventId"]);
            assert_eq!(seen[2].1["data"]["event_type"], "mission.checkpoint");
            assert_eq!(seen[2].1["cursor"], "2");
            args.insert("secret".into(), json!(test_secret(true)));
            let refreshed = registry.process(&args, &no_post, |_, _| panic!("duplicate worker")).unwrap();
            assert_eq!(refreshed["id"], id);
            assert_eq!(refreshed["cursor"], "2");
            assert_eq!(registry.entries()[id].key, [1; 24]);
            args.insert("op".into(), json!("unsubscribe"));
            let unsubscribe = || registry.process(&args, &no_post, |_, _| unreachable!());
            {
                let _other = enter(Some(Principal { subject:"other".into(), active: Arc::new(||true) }));
                assert!(matches!(unsubscribe(), Err(ToolDispatchError::Protocol(e)) if e.code == -32023));
            }
            assert_eq!(unsubscribe().unwrap(), json!({}));
            assert!(!registry.tick(id, generation, &no_post, |_| {}));
        });
    }

    #[test]
    fn admission_limits_run_before_a_challenge_and_refresh_does_not_need_a_slot() {
        journal(|registry, mut args, _| {
            for grant in 0..4 {
                let _guard = enter(Some(Principal { subject:format!("grant-{grant}"), active:Arc::new(||true) }));
                for i in 0..16 {
                    args.insert("url".into(), json!(format!("https://hook.fixture/{i}")));
                    registry.process(&args, &echo, |_, _| Ok(())).unwrap();
                }
                registry.process(&args, &no_post, |_, _| unreachable!()).unwrap();
                args.insert("url".into(), json!("https://hook.fixture/extra"));
                assert!(registry.process(&args, &no_post, |_, _| unreachable!()).is_err());
            }
            assert!(registry.process(&args, &no_post, |_, _| unreachable!()).is_err());
        });
    }

    #[test]
    fn unsubscribe_cancels_verification_and_only_fresh_replay_applies_age() {
        journal(|registry, mut args, _| {
            let denied = registry.process(&args, &|message, allowed| {
                let reply = echo(message, allowed);
                let mut remove = args.clone();
                remove.insert("op".into(), json!("unsubscribe"));
                registry.process(&remove, &no_post, |_, _| unreachable!()).unwrap();
                reply
            }, |_, _| Ok(()));
            assert!(denied.is_err() && registry.entries().is_empty());
            args.insert("max_age_ms".into(), json!(0));
            let replay = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
            assert_eq!(replay["cursor"], "2");
            assert_eq!(replay["truncated"], true);
        });
    }

    #[test]
    fn rotation_during_dns_cancels_the_stale_signature_without_dropping_the_subscription() {
        for rotate_back in [false, true] {
            journal(|registry, mut args, _| {
                let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
                let id = result["id"].as_str().unwrap();
                let generation = registry.entries()[id].generation;
                let original = args.clone();
                args.insert("secret".into(), json!(test_secret(true)));
                let previous = RefCell::new(String::new());
                assert!(registry.tick(id, generation, &|message, allowed| {
                    if previous.borrow().is_empty() {
                        previous.replace(message.id.to_owned());
                        return Err("timeout");
                    }
                    registry.process(&args, &no_post, |_, _| unreachable!()).unwrap();
                    assert!(!allowed());
                    if rotate_back {
                        registry.process(&original, &no_post, |_, _| unreachable!()).unwrap();
                    }
                    Err("cancelled")
                }, |_| {}));
                assert_eq!(registry.entries()[id].replay.cursor, "0");
                assert!(registry.tick(id, generation, &|message, allowed| {
                    assert!(allowed());
                    assert_eq!(message.key, [u8::from(!rotate_back); 24]);
                    let body: Value = serde_json::from_slice(message.body).unwrap();
                    if body["cursor"] == "1" { assert_eq!(message.id, previous.borrow().as_str()); }
                    Ok((204, vec![]))
                }, |_| {}));
                assert_eq!(registry.entries()[id].replay.cursor, "2");
            });
        }
    }

    #[test]
    fn detachment_during_resolution_blocks_the_pending_post() {
        journal(|registry, args, _| {
            let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
            let id = result["id"].as_str().unwrap();
            let generation = registry.entries()[id].generation;
            assert!(!registry.tick(id, generation, &|_, allowed| {
                registry.database.lock().unwrap().connection()
                    .execute("UPDATE mission_memberships SET state='invited'", []).unwrap();
                assert!(!allowed());
                Err("cancelled")
            }, |_| {}));
            assert!(!registry.entries().contains_key(id));
        });
    }

    #[test]
    fn retries_stop_on_revocation_or_after_three_failed_attempts() {
        for revoke in [true, false] {
            journal(|registry, args, live| {
                let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
                let id = result["id"].as_str().unwrap();
                let generation = registry.entries()[id].generation;
                let count = Cell::new(0);
                assert!(!registry.tick(id, generation, &|_, allowed| {
                    assert!(allowed());
                    count.set(count.get()+1);
                    if revoke { live.store(false, Ordering::Release); }
                    Err("timeout")
                }, |_| {}));
                assert_eq!(count.get(), if revoke { 1 } else { 3 });
                assert!(!registry.entries().contains_key(id));
            });
        }
    }

    #[test]
    fn failed_page_cleanup_cannot_retire_a_newer_lease() {
        journal(|registry, mut args, _| {
            let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
            let id = result["id"].as_str().unwrap();
            let generation = registry.entries()[id].generation;
            args.insert("ttl_ms".into(), json!(60_000));
            let count = Cell::new(0);
            let pending = RefCell::new(String::new());
            assert!(registry.tick(id, generation, &|message, _| {
                count.set(count.get() + 1);
                if count.get() == 3 {
                    pending.replace(message.id.to_owned());
                    registry.process(&args, &no_post, |_, _| unreachable!()).unwrap();
                }
                Err("timeout")
            }, |_| {}));
            assert_eq!(registry.entries()[id].replay.cursor, "0");
            assert!(registry.tick(id, generation, &|message, _| {
                if !pending.borrow().is_empty() {
                    assert_eq!(message.id, pending.take(), "retry after refresh must keep the delivery ID");
                }
                Ok((204, vec![]))
            }, |_| {}));
            assert_eq!(registry.entries()[id].replay.cursor, "2");
        });
    }

    #[test]
    fn permanent_rejections_only_skip_one_event() {
        for status in [410, 413] {
            journal(|registry, args, _| {
                let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
                let id = result["id"].as_str().unwrap();
                let generation = registry.entries()[id].generation;
                let count = Cell::new(0);
                assert!(registry.tick(id, generation, &|_, _| {
                    count.set(count.get() + 1);
                    Ok((status, vec![]))
                }, |_| panic!("permanent error retried")));
                assert_eq!(count.get(), 2);
                assert_eq!(registry.entries()[id].replay.cursor, "2");
            });
        }
    }

    #[test]
    fn revocation_during_verification_and_expiry_during_a_page_stop_delivery() {
        journal(|registry, args, live| {
            let bad = registry.process(&args, &|_, _| Ok((200, b"{}".to_vec())), |_, _| unreachable!());
            assert!(matches!(bad, Err(ToolDispatchError::Protocol(e)) if e.code == -32027));
            let result = registry.process(&args, &|message, allowed| {
                let reply = echo(message, allowed);
                live.store(false, Ordering::Release);
                reply
            }, |_, _| Ok(()));
            assert!(matches!(result, Err(ToolDispatchError::Protocol(e)) if e.code == -32024));
            assert!(registry.entries().is_empty());
            live.store(true, Ordering::Release);
            let result = registry.process(&args, &echo, |_, _| Ok(())).unwrap();
            let id = result["id"].as_str().unwrap();
            let generation = registry.entries()[id].generation;
            let count = Cell::new(0);
            assert!(!registry.tick(id, generation, &|_, _| {
                count.set(count.get() + 1);
                registry.entries().get_mut(id).unwrap().expires = Instant::now();
                Ok((204, vec![]))
            }, |_| {}));
            assert_eq!(count.get(), 1);
        });
    }
}
