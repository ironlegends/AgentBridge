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

/// Shared by inbound requests and the persisted audit reader.
pub fn valid_trace_id(id: &str) -> bool {
    lower_hex(id, 32) && id.bytes().any(|b| b != b'0')
}

/// W3C Trace Context 1.0 permits a simple key or `tenant-id@system-id`.
fn key(key: &str) -> bool {
    let part = |s: &str, max: usize, tenant: bool| {
        s.len() <= max && s.starts_with(|c: char| c.is_ascii_lowercase() || (tenant && c.is_ascii_digit()))
            && s.bytes().skip(1).all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-*/".contains(&b))
    };
    match key.split_once('@') {
        None => part(key, 256, false),
        Some((tenant, system)) => part(tenant, 241, true) && part(system, 14, false),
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
    if raw.len() > TRACESTATE_MAX { return None; }
    let mut keys = [""; TRACESTATE_MEMBERS];
    let mut state = String::with_capacity(raw.len());
    for (index, entry) in raw.split(',').enumerate() {
        if index >= TRACESTATE_MEMBERS { return None; }
        let item = entry.trim_matches([' ', '\t']);
        if item.is_empty() { continue; }
        let name = member_key(item)?;
        if keys[..index].contains(&name) { return None; }
        keys[index] = name;
        if !state.is_empty() { state.push(','); }
        state.push_str(item);
    }
    (!state.is_empty()).then_some(state)
}

impl TraceContext {
    /// Decode the known 55-byte prefix of future versions, excluding `ff`.
    pub fn parse(traceparent: &str, tracestate_raw: Option<&str>) -> Option<Self> {
        let (head, tail) = traceparent.split_at_checked(55)?;
        let mut fields = head.split('-');
        let (version, trace_id, parent, flags) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?);
        if !lower_hex(version, 2) || version == "ff"
            || (!tail.is_empty() && (version == "00" || !tail.starts_with('-')))
            || !valid_trace_id(trace_id) || !lower_hex(parent, 16) || !lower_hex(flags, 2)
        {
            return None;
        }
        let parent_id = u64::from_str_radix(parent, 16).ok()?;
        if parent_id == 0 { return None; }
        Some(Self {
            trace_id: trace_id.to_owned(),
            parent_id,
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

    pub fn trace_id(&self) -> &str { &self.trace_id }

    pub fn tracestate(&self) -> Option<&str> { self.tracestate.as_deref() }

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
        fn drop(&mut self) { CURRENT.set(self.0.take()); }
    }
    let _restore = Restore(CURRENT.replace(context));
    f()
}

/// Current synchronous `tools/call` context on this thread.
pub fn current() -> Option<TraceContext> {
    CURRENT.with_borrow(Clone::clone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    #[test]
    fn traceparent_follows_the_w3c_format() {
        let body = format!("{ID}-00f067aa0ba902b7-01");
        for raw in [format!("00-{body}"), format!("01-{body}"), format!("01-{body}-extra")] {
            assert!(TraceContext::parse(&raw, None).is_some(), "{raw}");
        }
        for raw in [
            format!("00-{body}-"), format!("01-{body}x"), format!("ff-{body}"),
            format!("00-{}-00f067aa0ba902b7-01", ID.to_uppercase()), format!("00-{ID}-0000000000000000-01"),
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01".into(),
            format!("00-{ID}-00f067aa0ba902b7-1"), format!("0g-{body}"),
            format!("00_{body}"), format!("0é-{body}"), String::new(),
        ] {
            assert!(TraceContext::parse(&raw, None).is_none(), "{raw}");
        }
    }

    #[test]
    fn tracestate_is_kept_only_when_valid() {
        let parent = format!("00-{ID}-00f067aa0ba902b7-01");
        let at_limit = format!("{}k=v", ",".repeat(31));
        let max_bytes = format!("a={},b={}", "x".repeat(256), "y".repeat(251));
        let valid = |raw: &str| TraceContext::parse(&parent, Some(raw)).expect("valid parent").tracestate().is_some();
        for raw in [
            &at_limit[..], &max_bytes[..], "congo=t61rcWkgMzE, rojo=00f067aa0ba902b7",
            "tenant@sys=x", "1t@sys=x", "t@ssssssssssssss=x",
        ] {
            assert!(valid(raw), "{raw}");
        }
        let many = (0..33).map(|i| format!("k{i}=v")).collect::<Vec<_>>().join(",");
        for raw in [
            "1abc=x", "a@=x", "a@1x=x", "t@sssssssssssssss=x", "a=1,a=2", "Upper=1",
            "k=v,=w", "k=", "k=a\u{7f}", &many, &format!(",{at_limit}"), &format!("{max_bytes}z"),
            &format!("{}@x=v", "a".repeat(242)), &format!("k={}", "v".repeat(TRACESTATE_MAX)),
        ] {
            assert!(!valid(raw), "{raw}");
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
