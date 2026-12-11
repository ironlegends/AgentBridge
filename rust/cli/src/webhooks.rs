//! Abonnements webhook à `mission.event` (SEP-3415, mode webhook), pour une
//! session OAuth du poste.
//!
//! Ils restent en mémoire : aucun secret ni poignée d'acteur n'est écrit sur
//! disque. Un abonnement dure au plus une heure et le client le renouvelle
//! avant `refreshBefore` avec son dernier curseur ; un redémarrage ou une
//! livraison abandonnée retarde donc les événements sans en perdre.

use agent_bridge_extensions::webhook;
use agent_bridge_gateway::modern::{CALLBACK_ENDPOINT_ERROR, EVENT_UNSUPPORTED};
use agent_bridge_gateway::{JsonRpcError, ToolCallResult, ToolDispatchError};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use crate::runtime::SharedCoreDatabase;

const EVENT: &str = "mission.event";
const TTL_MS: u64 = 3_600_000;
const MIN_TTL_MS: u64 = 60_000;
const PER_SUBJECT: usize = 16;
const TOTAL: usize = 64;
const TICK: Duration = Duration::from_secs(5);
const ATTEMPTS: u32 = 3;

/// L'appelant OAuth : sujet stable de sa concession et test qu'elle vit encore.
#[derive(Clone)]
pub(crate) struct Principal {
    pub(crate) subject: String,
    pub(crate) active: Arc<dyn Fn() -> bool + Send + Sync>,
}

thread_local! { static PRINCIPAL: RefCell<Option<Principal>> = const { RefCell::new(None) }; }

pub(crate) struct Guard(Option<Principal>);

/// Rend l'appelant visible au gestionnaire pendant une requête.
pub(crate) fn enter(principal: Option<Principal>) -> Guard {
    Guard(PRINCIPAL.with(|slot| slot.replace(principal)))
}

impl Drop for Guard {
    fn drop(&mut self) { PRINCIPAL.with(|slot| slot.replace(self.0.take())); }
}

struct Subscription {
    principal: Principal,
    arguments: Map<String, Value>,
    url: String,
    key: Vec<u8>,
    cursor: String,
    expires: Instant,
    database: SharedCoreDatabase,
    /// Chaque (ré)abonnement a son fil de livraison ; l'ancien s'arrête seul.
    generation: u64,
}

static SUBSCRIPTIONS: Mutex<BTreeMap<String, Subscription>> = Mutex::new(BTreeMap::new());
static GENERATION: AtomicU64 = AtomicU64::new(0);

fn subscriptions() -> MutexGuard<'static, BTreeMap<String, Subscription>> {
    SUBSCRIPTIONS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn invalid(message: &str) -> ToolDispatchError { ToolDispatchError::invalid_params(message) }

/// Gestionnaire de `events/subscribe` et `events/unsubscribe` (voir la passerelle).
pub(crate) fn handle(database: &SharedCoreDatabase, args: Map<String, Value>) -> Result<ToolCallResult, ToolDispatchError> {
    let principal = PRINCIPAL.with_borrow(Clone::clone).ok_or_else(|| ToolDispatchError::Protocol(JsonRpcError::new(
        EVENT_UNSUPPORTED, "Unsupported", Some(json!({"feature":"deliveryMode","value":"webhook"})))))?;
    let text = |key: &str| args.get(key).and_then(Value::as_str).unwrap_or_default();
    let url = text("url").to_owned();
    if !webhook::callback_url(&url) { return Err(invalid("callback url must be a public https URL")); }
    let arguments = args.get("arguments").and_then(Value::as_object).cloned().unwrap_or_default();
    if ["cursor", "max_age_ms", "max_events"].iter().any(|key| arguments.contains_key(*key)) {
        return Err(invalid("unexpected event argument"));
    }
    let id = hex::encode(Sha256::digest(json!([principal.subject, url, EVENT, canonical(&json!(arguments))]).to_string()));
    if text("op") == "unsubscribe" {
        subscriptions().remove(&id);
        return Ok(ToolCallResult::text("{}"));
    }
    let key = webhook::secret_key(text("secret")).ok_or_else(|| invalid("secret must be whsec_ with a 24 to 64 byte key"))?;
    let ttl = args.get("ttl_ms").and_then(Value::as_u64).unwrap_or(TTL_MS).clamp(MIN_TTL_MS, TTL_MS);
    // Un renouvellement sans curseur garde celui de l'abonnement en cours.
    let requested = args.get("cursor").and_then(Value::as_str).map(str::to_owned)
        .or_else(|| subscriptions().get(&id).map(|sub| sub.cursor.clone()));
    // Le sondage vérifie l'appartenance de l'acteur et le curseur fourni.
    let page = match poll(database, &arguments, requested.as_deref(), 1) {
        Ok(page) => page,
        Err(Some(("SECURITY_DENIED", message))) => return Ok(ToolCallResult::tool_error(message)),
        Err(Some((_, message))) => return Err(invalid(&message)),
        Err(None) => return Err(ToolDispatchError::internal("Core unavailable")),
    };
    let cursor = requested.or_else(|| page["cursor"].as_str().map(str::to_owned)).unwrap_or_default();
    let full = |subs: &BTreeMap<String, Subscription>| !subs.contains_key(&id) && (subs.len() >= TOTAL
        || subs.values().filter(|s| s.principal.subject == principal.subject).count() >= PER_SUBJECT);
    if full(&subscriptions()) { return Err(invalid("webhook subscription limit reached")); }
    verify(&url, &key, &id)?;
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed);
    let mut subs = subscriptions();
    if full(&subs) { return Err(invalid("webhook subscription limit reached")); }
    subs.insert(id.clone(), Subscription { principal, arguments, url, key, cursor: cursor.clone(),
        expires: Instant::now() + Duration::from_millis(ttl), database: Arc::clone(database), generation });
    drop(subs);
    let worker = id.clone();
    if std::thread::Builder::new().name("mcp-webhook".into()).spawn(move || deliver_while_current(&worker, generation)).is_err() {
        subscriptions().remove(&id);
        return Err(ToolDispatchError::internal("webhook delivery unavailable"));
    }
    let refresh = agent_bridge_missions::operator::utc_timestamp(SystemTime::now() + Duration::from_millis(ttl));
    Ok(ToolCallResult::text(json!({"id": id, "refreshBefore": refresh, "cursor": cursor,
        "truncated": page["truncated"].as_bool().unwrap_or(false)}).to_string()))
}

/// JSON aux clés triées, pour qu'un même abonnement garde le même identifiant.
fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(map.iter().collect::<BTreeMap<_, _>>().into_iter()
            .map(|(key, value)| (key.clone(), canonical(value))).collect()),
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

/// Lit le journal sans compter comme une activité de l'acteur. Une erreur
/// garde le code du Core (refus ou requête invalide), sauf panne.
fn poll(database: &SharedCoreDatabase, arguments: &Map<String, Value>, cursor: Option<&str>, max: i64)
    -> Result<Value, Option<(&'static str, String)>> {
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).unwrap_or_default();
    if arguments.keys().any(|key| !["actor_context_handle", "mission_id"].contains(&key.as_str())) {
        return Err(Some(("INVALID_PAYLOAD", "CORE_INVALID_PAYLOAD: Unknown argument for Agent Bridge tool.".into())));
    }
    let db = database.lock().map_err(|_| None)?;
    agent_bridge_missions::mission::poll_events(db.connection(), text("actor_context_handle"),
        text("mission_id"), cursor, None, max)
        .map_err(|error| ["SECURITY_DENIED", "INVALID_PAYLOAD"].into_iter().find(|code| *code == error.code)
            .map(|code| (code, format!("CORE_{}: {}", error.code, error.message))))
}

/// Défi signé à usage unique : le point de rappel doit le renvoyer tel quel.
fn verify(url: &str, key: &[u8], id: &str) -> Result<(), ToolDispatchError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| ToolDispatchError::internal("randomness unavailable"))?;
    let challenge = hex::encode(nonce);
    let body = json!({"type": "verification", "challenge": challenge}).to_string();
    let reason = match webhook::post(url, key, &format!("msg_verification_{}", &challenge[..16]), id, body.as_bytes(), true) {
        Ok((200..=299, reply)) => {
            let echoed = serde_json::from_slice::<Value>(&reply).ok()
                .and_then(|reply| reply.get("challenge")?.as_str().map(str::to_owned));
            // Des empreintes de même taille évitent une comparaison qui fuit la position.
            if echoed.is_some_and(|echoed| Sha256::digest(echoed) == Sha256::digest(&challenge)) { return Ok(()); }
            "challenge_failed"
        }
        Ok(_) => "challenge_failed",
        // Une adresse privée ne se distingue pas d'un nom introuvable : pas de sonde du DNS interne.
        Err("timeout") => "timeout",
        Err(_) => "unreachable",
    };
    Err(ToolDispatchError::Protocol(JsonRpcError::new(CALLBACK_ENDPOINT_ERROR, "CallbackEndpointError",
        Some(json!({"reason": reason})))))
}

fn current(id: &str, generation: u64) -> bool {
    subscriptions().get(id).is_some_and(|sub| sub.generation == generation)
}

/// Fil d'un abonnement : un point de rappel lent ne retarde que le sien.
fn deliver_while_current(id: &str, generation: u64) {
    loop {
        std::thread::sleep(TICK);
        if !current(id, generation) { return; }
        if !deliver(id, generation) {
            let mut subs = subscriptions();
            if subs.get(id).is_some_and(|sub| sub.generation == generation) { subs.remove(id); }
            return;
        }
    }
}

/// Livre les nouvelles entrées, une par requête. `false` retire l'abonnement :
/// expiré, concession révoquée, acteur détaché, 410, ou échecs répétés (le
/// renouvellement du client reprendra à son dernier curseur).
fn deliver(id: &str, generation: u64) -> bool {
    let Some((principal, arguments, url, key, cursor, expires, database)) = subscriptions().get(id).map(|s|
        (s.principal.clone(), s.arguments.clone(), s.url.clone(), s.key.clone(), s.cursor.clone(), s.expires, Arc::clone(&s.database)))
    else { return false };
    if Instant::now() >= expires || !(principal.active)() { return false; }
    let page = match poll(&database, &arguments, Some(&cursor), 20) {
        Ok(page) => page,
        Err(error) => return error.is_none(),
    };
    for event in page["events"].as_array().into_iter().flatten() {
        let Some(event_id) = event["eventId"].as_str() else { return false };
        let rank = event_id.rsplit(':').next().unwrap_or_default().to_owned();
        let body = json!({"eventId": event_id, "name": EVENT, "timestamp": event["timestamp"],
            "data": event["data"], "cursor": rank}).to_string();
        let mut delivered = false;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 { std::thread::sleep(Duration::from_secs(1 << attempt)); }
            // Une révocation pendant la page arrête l'envoi suivant.
            if !current(id, generation) || !(principal.active)() { return false; }
            match webhook::post(&url, &key, event_id, id, body.as_bytes(), false) {
                Ok((200..=299 | 413, _)) => { delivered = true; break; }
                Ok((410, _)) => return false,
                _ => {}
            }
        }
        if !delivered { return false; }
        match subscriptions().get_mut(id) {
            Some(sub) if sub.generation == generation => sub.cursor = rank,
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn identical_arguments_give_the_same_canonical_form() {
        assert_eq!(super::canonical(&serde_json::json!({"b":{"d":1,"c":2},"a":[{"z":0,"y":1}]})).to_string(),
            r#"{"a":[{"y":1,"z":0}],"b":{"c":2,"d":1}}"#);
    }
}
