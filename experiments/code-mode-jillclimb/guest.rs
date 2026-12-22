//! Experimental replacement for code_mode::guest, not linked into the shipped CLI.
use std::{collections::TryReserveError, future::Future, pin::pin, sync::Mutex, task::{Context, Poll, Waker}};

use jillclimb::{
    compile, Clock, ClockHost, CompileOptions, ExtensionHost, ExtensionId, Host, HostBinding,
    HostDispatch, HostInput, HostResult, Limit, NativeResult, Policy, Realm, Resource,
    StringCompilationHost, StringCompilationPermission, Value, ValueHandle,
};
use jillclimb_local_storage::implement_storage;
use serde_json::Value as Json;

const READ: ExtensionId = ExtensionId::new(1);
type Read = Box<dyn FnMut(Json) -> Option<Json> + Send>;
struct Broker(Mutex<Read>);

impl Host for Broker {
    type Error = TryReserveError;
    fn cancelled(&self) -> bool { false } // The parent watchdog owns and may terminate this worker.
}

// All other optional services, including imports, secondary realms and entropy, remain denied.
implement_storage!(Broker; clock, scripts);

struct GuestServices;
impl Clock for GuestServices {
    type Error = TryReserveError;
    async fn utc_millis(&self) -> Result<Option<i64>, Self::Error> { Ok(Some(0)) }
}
impl ClockHost<TryReserveError> for Broker {
    type Clock = GuestServices;
    fn clock(&self) -> &Self::Clock { &GuestServices }
}
impl StringCompilationPermission for GuestServices {
    // In-realm ECMAScript only: Jillclimb charges the running budget. No new host binding.
    fn granted(&self) -> bool { true }
}
impl StringCompilationHost for Broker {
    type Compilation = GuestServices;
    fn string_compilation(&self) -> &Self::Compilation { &GuestServices }
}

impl ExtensionHost for Broker {
    fn native_service(&self, id: ExtensionId) -> bool { id == READ }

    async fn extension(request: HostDispatch<'_, Self>) -> Result<Option<HostResult<'_, Self>>, Self::Error> {
        let (host, id, call) = request.into_parts();
        if id != READ { return Ok(None) }
        let Ok(units) = call.string(HostInput::Argument(0)) else { return Ok(None) };
        if units.len() > 4096 { return Ok(None) }
        let Ok(args) = String::from_utf16(units) else { return Ok(None) };
        if args.len() > 4096 { return Ok(None) }
        let Ok(args) = serde_json::from_str(&args) else { return Ok(None) };
        let Some(value) = host.0.lock().ok().and_then(|mut read| read(args)) else { return Ok(None) };
        let Some(mut native) = call.native() else { return Ok(None) };
        let Ok(id) = native.intern_str(&value.to_string()).await else { return Ok(None) };
        Ok(Some(native.finish(NativeResult::Return(Value::String(id)))))
    }
}

// Code Mode has no asynchronous operations. A pending engine operation is not a valid result.
fn immediate<F: Future>(future: F) -> Option<F::Output> {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

pub(super) fn run(
    source: &str, read: impl FnMut(Json) -> Option<Json> + Send + 'static,
) -> Option<Json> {
    let host = Broker(Mutex::new(Box::new(read)));
    let mut policy = Policy::bounded();
    policy.set(Resource::MemoryBytes, Limit::Finite(12 << 20));
    let realm = Realm::new(&host, &policy);
    immediate(realm.install(None, "__abRead", HostBinding::Function { arity: 1, service: READ }))?.ok()?;
    let script = format!(r#"
        globalThis.performance = Object.defineProperties({{}}, {{
            now: {{value: {{now(){{return 0}}}}.now, enumerable:true}},
            timeOrigin: {{value:0, enumerable:true}}
        }});
        // Only Math.random: a fresh, explicit, non-cryptographic JS stream. No host entropy.
        Object.defineProperty(Math, 'random', {{configurable:true, writable:true, value:(() => {{
            let state = 1n;
            const bits = BigInt.asUintN, number = Number;
            return {{random() {{
                state ^= state >> 12n;
                state ^= bits(64, state << 25n);
                state ^= state >> 27n;
                return number(bits(64, state * 2685821657736338717n) >> 12n) / 4503599627370496;
            }}}}.random;
        }})()}});
        JSON.stringify((function main() {{
            'use strict';
            const bridge = (() => {{
                const read = globalThis.__abRead, parse = JSON.parse, stringify = JSON.stringify;
                delete globalThis.__abRead;
                const host = (_, args) => parse(read(stringify(args)));
                return {{ {} }};
            }})();
            const result = (() => {{
                {source}
            }})();
            if (result === undefined || typeof result?.then === 'function') throw Error();
            return result;
        }})({{}}))"#, super::sdk());
    let program = immediate(compile(&host, &script, CompileOptions::default(), &policy))?.ok()?;
    let ValueHandle::String(id) = immediate(realm.execute_value(&program))?.ok()? else { return None };
    let json = realm.with_string(id, |units| {
        (units.len() <= super::MAX_OUTPUT).then(|| String::from_utf16(units).ok()).flatten()
    }).ok()??;
    if json.len() > super::MAX_OUTPUT { return None }
    serde_json::from_str(&json).ok()
}
