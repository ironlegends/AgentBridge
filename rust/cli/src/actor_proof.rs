//! Durable mission actor proofs. Core retains mission authorization.
#[cfg(unix)]
pub(crate) mod unix_key;
#[cfg(unix)]
use unix_key::{protect_mission_handle, unprotect_mission_handle};
#[cfg(windows)]
use agent_bridge_extensions::oauth::{protect_mission_handle, unprotect_mission_handle};
use agent_bridge_gateway::ToolDefinition;
use agent_bridge_missions::{signed_actors as store, BridgeError, Result};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

const REGISTER: &str = "agent_bridge_context_create";
const DOMAIN: &str = "AgentBridge/mission-proof/v1";
const MAX_SIGNATURE_SECONDS: u64 = 300;

#[derive(Clone)]
pub(crate) enum Audience {
    LocalStdio,
    #[cfg(windows)]
    OAuthGrant(String),
}
impl Audience {
    fn storage_key(&self) -> &str {
        match self {
            Self::LocalStdio => "local-stdio",
            #[cfg(windows)]
            Self::OAuthGrant(grant) => grant,
        }
    }
}

thread_local! {
    static AUDIENCE: std::cell::RefCell<Option<Audience>> = const { std::cell::RefCell::new(None) };
}

/// Scope only the synchronous dispatch. The guard cannot move between threads.
pub(crate) struct AudienceGuard(Option<Audience>, std::marker::PhantomData<std::rc::Rc<()>>);
pub(crate) fn enter(audience: Option<Audience>) -> AudienceGuard {
    AudienceGuard(
        AUDIENCE.with(|slot| slot.replace(audience)),
        std::marker::PhantomData,
    )
}
impl Drop for AudienceGuard {
    fn drop(&mut self) {
        AUDIENCE.with(|slot| slot.replace(self.0.take()));
    }
}
fn admitted() -> Result<Audience> {
    AUDIENCE.with_borrow(Clone::clone).ok_or_else(denied)
}

fn denied() -> BridgeError {
    BridgeError::new("SECURITY_DENIED", "Invalid or expired actor proof.")
}

fn supported(name: &str) -> bool {
    matches!(
        name,
        "agent_bridge_mission_create"
            | "agent_bridge_mission_get"
            | "agent_bridge_mission_observe"
            | "agent_bridge_mission_grant"
            | "agent_bridge_mission_attach"
            | "agent_bridge_mission_transfer"
            | "agent_bridge_mission_list"
            | "agent_bridge_mission_checkpoint"
            | "agent_bridge_mission_checkpoints"
            | "agent_bridge_mission_handoff"
            | "agent_bridge_mission_subtask_create"
            | "agent_bridge_mission_subtask_assign"
            | "agent_bridge_mission_subtask_list"
            | "agent_bridge_mission_subtask_update"
            | "agent_bridge_mission_complete"
            | "agent_bridge_mission_events"
            | crate::mission_focus::SEARCH
            | crate::mission_focus::CALL
    )
}
pub(crate) fn uses_actor(name: &str) -> bool {
    name == REGISTER || supported(name)
}

pub(crate) fn is_challenge(name: &str, args: &Map<String, Value>) -> bool {
    name == REGISTER && args.len() == 1 && args.get("challenge_context_id").is_some_and(Value::is_string)
}

#[cfg(any(test, windows))]
pub(crate) fn is_advertised(gateway: &crate::runtime::Router) -> bool {
    gateway.published_tools().into_iter().any(|tool| {
        tool.name == REGISTER && tool.input_schema.pointer("/properties/recovery_key").is_some()
    })
}

pub(crate) fn advertise(tools: &mut [ToolDefinition]) {
    if let Some(tool) = tools.iter_mut().find(|tool| tool.name == REGISTER) {
        tool.input_schema["properties"] = json!({
            "verification_key": {"type":"string","pattern":"^[0-9a-f]{64}$","description":"Public Ed25519 key for normal operations, or the replacement key for recovery."},
            "recovery_key": {"type":"string","pattern":"^[0-9a-f]{64}$","description":"Enroll with a distinct public Ed25519 recovery key controlled by the operator."},
            "challenge_context_id": {"type":"string","pattern":"^ctx_[0-9a-f]{32}$","description":"Read the next proof sequence for the public context ID under its original authorization."},
            "actor_context_handle": {"type":"string","description":"One-use proof signed by the recovery key. Supply it with the new verification key to recover the same actor."}
        });
    }
}

fn key(args: &Map<String, Value>, name: &str) -> Result<[u8; 32]> {
    let mut out = [0; 32];
    hex::decode_to_slice(
        args.get(name).and_then(Value::as_str).ok_or_else(denied)?,
        &mut out,
    )
    .map_err(|_| denied())?;
    Ok(out)
}

struct Proof<'a> {
    id: &'a str,
    sequence: i64,
    expires: u64,
    signature: [u8; 64],
}

impl<'a> Proof<'a> {
    fn parse(encoded: &'a str) -> Result<Self> {
        if encoded.len() > 256 {
            return Err(denied());
        }
        let mut fields = encoded.strip_prefix("abp1:").ok_or_else(denied)?.split(':');
        let id = fields.next().ok_or_else(denied)?;
        let sequence = fields
            .next()
            .ok_or_else(denied)?
            .parse::<i64>()
            .map_err(|_| denied())?;
        let expires = fields
            .next()
            .ok_or_else(denied)?
            .parse::<u64>()
            .map_err(|_| denied())?;
        let mut signature = [0; 64];
        hex::decode_to_slice(fields.next().ok_or_else(denied)?, &mut signature)
            .map_err(|_| denied())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| denied())?
            .as_secs();
        if fields.next().is_some()
            || sequence < 0
            || expires < now
            || expires - now > MAX_SIGNATURE_SECONDS
        {
            return Err(denied());
        }
        Ok(Self {
            id,
            sequence,
            expires,
            signature,
        })
    }

    fn verify(&self, name: &str, args: &Map<String, Value>, key: &[u8; 32]) -> Result<()> {
        let mut payload = BTreeMap::new();
        for (field, value) in args {
            if field == "actor_context_handle" {
                continue;
            }
            if !value.is_string() && !value.is_i64() && !value.is_u64() {
                return Err(denied());
            }
            payload.insert(field, value);
        }
        let message =
            serde_json::to_vec(&(DOMAIN, self.id, self.sequence, self.expires, name, payload))
                .map_err(|_| denied())?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&message, &self.signature)
            .map_err(|_| denied())
    }
}

pub(crate) fn run(
    db: &mut agent_bridge_core::CoreDatabase,
    name: &str,
    args: Map<String, Value>,
) -> Result<Value> {
    run_with(db, name, args, |db, tool, args, _| dispatch(db, tool, args))
}

pub(crate) fn run_with(
    db: &mut agent_bridge_core::CoreDatabase,
    name: &str,
    mut args: Map<String, Value>,
    dispatch: impl FnOnce(&mut agent_bridge_core::CoreDatabase, &str, Value, Option<(String, [u8; 32])>) -> Result<Value>,
) -> Result<Value> {
    let conn = db.connection_mut();
    let encoded = args.get("actor_context_handle").and_then(Value::as_str);
    let signed = encoded.is_some_and(|value| value.starts_with("abp1:"));
    if !(signed || name == REGISTER && !args.is_empty()) {
        return dispatch(db, name, Value::Object(args), None);
    }
    if !uses_actor(name) {
        return Err(denied());
    }
    let audience = admitted()?;
    let audience = audience.storage_key();
    if !signed {
        if let Some(id) = args
            .get("challenge_context_id")
            .and_then(Value::as_str)
            .filter(|_| is_challenge(name, &args))
        {
            let current = store::credential(conn, id, audience)?;
            #[cfg(unix)]
            unprotect_mission_handle(&format!("{audience}:{id}"), &current.sealed_handle)?;
            return Ok(json!({"context_id":id,"next_sequence":current.next_sequence}));
        }
        if args.len() != 2 {
            return Err(denied());
        }
        let verification = key(&args, "verification_key")?;
        let recovery = key(&args, "recovery_key")?;
        if verification == recovery {
            return Err(denied());
        }
        store::initialize(conn)?;
        let id = store::enroll(conn, audience, &verification, &recovery, |id, handle| {
            protect_mission_handle(&format!("{audience}:{id}"), handle.as_bytes())
                .map_err(|_| denied())
        })?;
        let current = store::credential(conn, &id, audience)?;
        // A restart with a different launch key cannot restore this actor.
        #[cfg(unix)]
        unprotect_mission_handle(&format!("{audience}:{id}"), &current.sealed_handle)?;
        return Ok(
            json!({"context_id":id,"next_sequence":current.next_sequence,"proof_version":1}),
        );
    }

    let proof = Proof::parse(encoded.ok_or_else(denied)?)?;
    let current = store::credential(conn, proof.id, audience)?;
    if current.next_sequence != proof.sequence {
        return Err(denied());
    }
    if name == REGISTER {
        if args.len() != 2 {
            return Err(denied());
        }
        let replacement = key(&args, "verification_key")?;
        if replacement == current.verification_key || replacement == current.recovery_key {
            return Err(denied());
        }
        proof.verify(name, &args, &current.recovery_key)?;
        #[cfg(unix)]
        unprotect_mission_handle(&format!("{audience}:{}", proof.id), &current.sealed_handle)?;
        let next = store::consume(conn, proof.id, audience, proof.sequence, Some(&replacement))?;
        return Ok(json!({"context_id":proof.id,"next_sequence":next,"recovered":true}));
    }
    proof.verify(name, &args, &current.verification_key)?;
    let native =
        unprotect_mission_handle(&format!("{audience}:{}", proof.id), &current.sealed_handle)
            .map_err(|_| denied())?;
    let handle = String::from_utf8(native).map_err(|_| denied())?;
    store::consume(conn, proof.id, audience, proof.sequence, None)?;
    let signer = (proof.id.to_owned(), current.verification_key);
    args.insert("actor_context_handle".into(), Value::String(handle));
    dispatch(db, name, Value::Object(args), Some(signer))
}

pub(crate) fn dispatch(
    db: &mut agent_bridge_core::CoreDatabase,
    name: &str,
    args: Value,
) -> Result<Value> {
    agent_bridge_missions::dispatch_tool_activity_observed(
        db.connection_mut(),
        name,
        &args,
        crate::client_sessions::link_activity,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    struct Temporary(std::path::PathBuf);
    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn value(db: &mut agent_bridge_core::CoreDatabase, name: &str, args: Value) -> Result<Value> {
        run(db, name, args.as_object().unwrap().clone())
    }

    pub(crate) fn sign(pair: &Ed25519KeyPair, id: &str, sequence: i64, tool: &str, mut args: Value) -> Value {
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 120;
        let payload = args.as_object().unwrap().iter().collect::<BTreeMap<_, _>>();
        let message = serde_json::to_vec(&(DOMAIN, id, sequence, expires, tool, payload)).unwrap();
        let sig = hex::encode(pair.sign(&message));
        args["actor_context_handle"] = json!(format!("abp1:{id}:{sequence}:{expires}:{sig}"));
        args
    }

    #[test]
    fn signed_actor_survives_restart_and_recovers_without_changing_owner() {
        const CREATE: &str = "agent_bridge_mission_create";
        const OBSERVE: &str = "agent_bridge_mission_observe";
        const CHECKPOINT: &str = "agent_bridge_mission_checkpoint";
        const READBACK: &str = "agent_bridge_mission_checkpoints";
        let root = Temporary(crate::test_state_base().join(format!(
            "signed-actor-{}",
            agent_bridge_missions::operator::random_token_hex(16)
        )));
        std::fs::create_dir(&root.0).unwrap();
        let path = root.0.join("missions.sqlite");
        let mut db = agent_bridge_core::CoreDatabase::initialize_new(&path).unwrap();
        #[cfg(unix)]
        let _key = unix_key::test_key();
        let _scope = enter(Some(Audience::LocalStdio));
        let active = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap();
        let recovery = Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
        let replacement = Ed25519KeyPair::from_seed_unchecked(&[6; 32]).unwrap();
        let public = |pair: &Ed25519KeyPair| hex::encode(pair.public_key());
        let enroll = json!({"verification_key":public(&active),"recovery_key":public(&recovery)});
        let new = value(&mut db, REGISTER, enroll.clone()).unwrap();
        let id = new["context_id"].as_str().unwrap();
        assert!(new.get("context_handle").is_none());
        assert_eq!(value(&mut db, REGISTER, enroll.clone()).unwrap(), new);
        let sealed = store::credential(db.connection(), id, "local-stdio")
            .unwrap()
            .sealed_handle;
        assert!(unprotect_mission_handle("wrong-scope", &sealed).is_err());
        assert!(!sealed.starts_with(b"ctx_"));
        let create = sign(
            &active,
            id,
            0,
            CREATE,
            json!({"goal":"resume","idempotency_key":"signed-resume"}),
        );
        let mission = value(&mut db, CREATE, create.clone()).unwrap();
        let mid = mission["mission_id"].as_str().unwrap();

        drop(db);
        let mut db = agent_bridge_core::CoreDatabase::open_existing(&path).unwrap();
        assert!(value(&mut db, CREATE, create).is_err());
        let observe = json!({"mission_id":mid});
        let seen = value(
            &mut db,
            OBSERVE,
            sign(&active, id, 1, OBSERVE, observe.clone()),
        )
        .unwrap();
        assert_eq!(seen["owner_context_id"], id);
        assert!(value(
            &mut db,
            OBSERVE,
            sign(&recovery, id, 2, OBSERVE, observe.clone())
        )
        .is_err());
        let rotate = json!({"verification_key":public(&replacement)});
        assert!(value(
            &mut db,
            REGISTER,
            sign(&active, id, 2, REGISTER, rotate.clone())
        )
        .is_err());
        let rotation = sign(&recovery, id, 2, REGISTER, rotate);
        let result = value(&mut db, REGISTER, rotation.clone()).unwrap();
        assert_eq!(result["context_id"], id);
        assert_eq!(result["next_sequence"], 3);
        assert!(value(&mut db, REGISTER, rotation).is_err());
        assert!(value(&mut db, REGISTER, enroll).is_err());
        assert!(value(
            &mut db,
            OBSERVE,
            sign(&active, id, 3, OBSERVE, observe.clone())
        )
        .is_err());

        let write = sign(
            &replacement,
            id,
            3,
            CHECKPOINT,
            json!({"if_revision":1,"mission_id":mid,"summary":"same owner"}),
        );
        assert_eq!(value(&mut db, CHECKPOINT, write).unwrap()["revision"], 2);
        let read = sign(&replacement, id, 4, READBACK, observe);
        let rows = value(&mut db, READBACK, read).unwrap();
        assert_eq!(rows[0]["summary"], "same owner");

        // Sign the poll handler's normalized replay arguments, not the wire envelope.
        drop(db);
        let proof = sign(&replacement, id, 5, "agent_bridge_mission_events",
            json!({"mission_id":mid,"cursor":"0","max_events":100}));
        // A subscription cannot consume the poll proof or turn it into a reusable handle.
        {
            let _grant = crate::webhooks::enter(Some(crate::webhooks::Principal {
                subject: "fixture".into(), active: std::sync::Arc::new(|| true) }));
            let events = crate::runtime::missions_with_webhooks(&path).unwrap();
            let denied = events.handle_value(json!({"jsonrpc":"2.0","id":1,"method":"events/subscribe","params":{
                "name":"mission.event","arguments":{"mission_id":mid,"actor_context_handle":proof["actor_context_handle"]},
                "delivery":{"mode":"webhook","url":"https://hook.fixture/events","secret":crate::webhooks::test_secret(false)}
            }})).unwrap();
            assert_eq!(denied.error.unwrap().code, agent_bridge_gateway::modern::EVENT_FORBIDDEN);
        }
        let router = crate::runtime::recovery_fixture_router(&path).unwrap();
        let response = router.handle_modern(json!({"jsonrpc":"2.0","id":1,"method":"events/poll","params":{
            "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},
            "name":"mission.event","arguments":{"mission_id":mid,"actor_context_handle":proof["actor_context_handle"]},
            "cursor":"0","maxEvents":500
        }})).unwrap().result.unwrap();
        assert_eq!(response["events"][0]["name"], "mission.event");
    }
}
