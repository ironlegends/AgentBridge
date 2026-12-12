//! W3C trace context in MCP `params._meta` (SEP-414).
//! Trace metadata is untrusted and never grants authority. Ignore baggage.

use serde_json::Value;
use std::cell::RefCell;

const TRACESTATE_MAX: usize = 512;
const TRACESTATE_MEMBERS: usize = 32;

/// Validated, request-local trace context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceContext {
    trace_id: String,
    parent_id: u64,
    flags: u8,
    tracestate: Option<String>,
}

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn nonzero_hex(text: &str, len: usize) -> bool {
    lower_hex(text, len) && text.bytes().any(|b| b != b'0')
}

fn keychar(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-*/".contains(&b)
}

/// W3C Trace Context 1.0 permits a simple key or `tenant-id@system-id`.
fn key(key: &str) -> bool {
    let rest_ok = |part: &str| part.bytes().skip(1).all(keychar);
    match key.split_once('@') {
        None => (1..=256).contains(&key.len()) && key.starts_with(|c: char| c.is_ascii_lowercase()) && rest_ok(key),
        Some((tenant, system)) => (1..=241).contains(&tenant.len()) && (1..=14).contains(&system.len())
            && tenant.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && system.starts_with(|c: char| c.is_ascii_lowercase()) && rest_ok(tenant) && rest_ok(system),
    }
}

fn member_key(item: &str) -> Option<&str> {
    let (name, value) = item.split_once('=')?;
    let value_ok = (1..=256).contains(&value.len()) && !value.ends_with(' ')
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b',' && b != b'=');
    (key(name) && value_ok).then_some(name)
}

/// Invalid state never invalidates its parent. Empty entries count towards
/// the W3C list limit even though they are omitted on output.
fn tracestate(raw: &str) -> Option<String> {
    if raw.len() > TRACESTATE_MAX {
        return None;
    }
    let mut keys = Vec::new();
    let mut state = String::with_capacity(raw.len());
    for (index, entry) in raw.split(',').enumerate() {
        if index >= TRACESTATE_MEMBERS {
            return None;
        }
        let item = entry.trim_matches([' ', '\t']);
        if item.is_empty() {
            continue;
        }
        let name = member_key(item)?;
        if keys.contains(&name) {
            return None;
        }
        keys.push(name);
        if !state.is_empty() {
            state.push(',');
        }
        state.push_str(item);
    }
    (!state.is_empty()).then_some(state)
}

impl TraceContext {
    /// Decode the known 55-byte prefix of future versions, excluding `ff`.
    pub fn parse(traceparent: &str, tracestate_raw: Option<&str>) -> Option<Self> {
        let head = traceparent.get(..55).filter(|head| head.is_ascii())?;
        let version = &head[..2];
        if !lower_hex(version, 2) || version == "ff"
            || (version == "00" && traceparent.len() != 55)
            || (traceparent.len() > 55 && traceparent.as_bytes()[55] != b'-')
        {
            return None;
        }
        let mut fields = head.split('-');
        let (_, trace_id, parent_id, flags) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
        if fields.next().is_some() || !nonzero_hex(trace_id, 32) || !nonzero_hex(parent_id, 16) || !lower_hex(flags, 2) {
            return None;
        }
        Some(Self {
            trace_id: trace_id.to_owned(),
            parent_id: u64::from_str_radix(parent_id, 16).ok()?,
            flags: u8::from_str_radix(flags, 16).ok()? & 0x03,
            tracestate: tracestate_raw.and_then(tracestate),
        })
    }

    /// Read only trace metadata from an object-shaped `_meta`.
    pub fn from_meta(meta: Option<&Value>) -> Option<Self> {
        let meta = meta?.as_object()?;
        let parent = meta.get("traceparent")?.as_str()?;
        Self::parse(parent, meta.get("tracestate").and_then(Value::as_str))
    }

    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    pub fn tracestate(&self) -> Option<&str> {
        self.tracestate.as_deref()
    }

    /// Emit a distinct, nonzero span ID and only the sampled and random flags.
    pub fn child(&self, span: [u8; 8]) -> String {
        let mut span = u64::from_be_bytes(span).max(1);
        if span == self.parent_id {
            span = span.wrapping_add(1).max(1);
        }
        format!("00-{}-{span:016x}-{:02x}", self.trace_id, self.flags)
    }
}

thread_local! {
    static CURRENT: RefCell<Option<TraceContext>> = const { RefCell::new(None) };
}

/// Restore the surrounding synchronous scope even on unwind.
pub fn in_scope<T>(context: Option<TraceContext>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<TraceContext>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.with(|slot| slot.replace(self.0.take()));
        }
    }
    let _restore = Restore(CURRENT.with(|slot| slot.replace(context)));
    f()
}

/// Current synchronous `tools/call` context on this thread.
pub fn current() -> Option<TraceContext> {
    CURRENT.with(|slot| slot.borrow().clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    #[test]
    fn traceparent_follows_the_w3c_format() {
        let cases = [
            (format!("00-{ID}-00f067aa0ba902b7-01"), true),
            (format!("01-{ID}-00f067aa0ba902b7-01-extra"), true),
            (format!("01-{ID}-00f067aa0ba902b7-01"), true),
            (format!("00-{ID}-00f067aa0ba902b7-01-"), false),
            (format!("01-{ID}-00f067aa0ba902b7-01x"), false),
            (format!("ff-{ID}-00f067aa0ba902b7-01"), false),
            (format!("00-{}-00f067aa0ba902b7-01", ID.to_uppercase()), false),
            ("00-00000000000000000000000000000000-00f067aa0ba902b7-01".into(), false),
            (format!("00-{ID}-0000000000000000-01"), false),
            (format!("00-{ID}-00f067aa0ba902b7-1"), false),
            (format!("0g-{ID}-00f067aa0ba902b7-01"), false),
            (format!("00_{ID}-00f067aa0ba902b7-01"), false),
            (format!("0é-{ID}-00f067aa0ba902b7-01"), false),
            (String::new(), false),
        ];
        for (raw, ok) in cases {
            assert_eq!(TraceContext::parse(&raw, None).is_some(), ok, "{raw}");
        }
    }

    #[test]
    fn tracestate_is_kept_only_when_valid() {
        let parent = format!("00-{ID}-00f067aa0ba902b7-01");
        let long = format!("k={}", "v".repeat(TRACESTATE_MAX));
        let many = (0..33).map(|i| format!("k{i}=v")).collect::<Vec<_>>().join(",");
        let tenant = format!("{}@x=v", "a".repeat(242));
        let at_limit = format!("{}k=v", ",".repeat(31));
        let over_limit = format!(",{at_limit}");
        let max_bytes = format!("a={},b={}", "x".repeat(256), "y".repeat(251));
        let too_long = format!("{max_bytes}z");
        let cases = [
            (&at_limit[..], true),
            (&over_limit[..], false),
            (&max_bytes[..], true),
            (&too_long[..], false),
            ("congo=t61rcWkgMzE, rojo=00f067aa0ba902b7", true),
            ("tenant@sys=x", true),
            ("1t@sys=x", true),
            ("1abc=x", false),
            ("a@=x", false),
            ("a@1x=x", false),
            ("t@ssssssssssssss=x", true),
            ("t@sssssssssssssss=x", false),
            (tenant.as_str(), false),
            ("a=1,a=2", false),
            ("Upper=1", false),
            ("k=v,=w", false),
            ("k=", false),
            ("k=a\u{7f}", false),
            (long.as_str(), false),
            (many.as_str(), false),
        ];
        for (raw, ok) in cases {
            let context = TraceContext::parse(&parent, Some(raw)).expect("valid parent");
            assert_eq!(context.tracestate().is_some(), ok, "{raw}");
        }
        let context = TraceContext::parse(&parent, Some("\t, a=1 ,,b=2\t")).unwrap();
        assert_eq!(context.tracestate(), Some("a=1,b=2"));
    }

    #[test]
    fn child_keeps_the_trace_and_scope_restores_the_parent() {
        let meta = json!({"traceparent": format!("00-{ID}-00f067aa0ba902b7-01"), "baggage": "role=admin"});
        let context = TraceContext::from_meta(Some(&meta)).expect("trace context");
        assert_eq!(context.child([0; 8]), format!("00-{ID}-0000000000000001-01"));
        assert_eq!(context.child([0xab; 8]), format!("00-{ID}-abababababababab-01"));
        let collision = TraceContext::parse(&format!("00-{ID}-0000000000000001-01"), None).unwrap();
        for span in [0u64, 1] {
            let child = collision.child(span.to_be_bytes());
            assert_ne!(child, format!("00-{ID}-0000000000000001-01"));
            assert!(TraceContext::parse(&child, None).is_some());
        }
        for (flags, child) in [("ff", "03"), ("fe", "02"), ("00", "00")] {
            let future = TraceContext::parse(&format!("01-{ID}-00f067aa0ba902b7-{flags}-zz"), None).unwrap();
            assert_eq!(future.child([1; 8]), format!("00-{ID}-0101010101010101-{child}"));
        }
        assert!(TraceContext::from_meta(Some(&json!({"traceparent": 7}))).is_none());
        assert!(TraceContext::from_meta(Some(&json!("x"))).is_none());
        in_scope(Some(context.clone()), || {
            assert_eq!(current().as_ref(), Some(&context));
            assert!(std::thread::spawn(current).join().unwrap().is_none());
            let caught = std::panic::catch_unwind(|| in_scope(None, || panic!("unwind")));
            assert!(caught.is_err());
            assert_eq!(current().as_ref(), Some(&context));
        });
        assert!(current().is_none());
    }
}
