//! Contexte de trace W3C (SEP-414) lu dans `params._meta`.
//!
//! Seuls `traceparent` et `tracestate` sont lus. `baggage` n'est jamais lu,
//! transmis ni utilisé pour une décision : c'est une donnée du client.

use serde_json::Value;
use std::cell::RefCell;

/// Taille maximale d'un `tracestate` accepté (W3C : 512 caractères).
const TRACESTATE_MAX: usize = 512;
/// Nombre maximal de membres d'un `tracestate` (W3C : 32).
const TRACESTATE_MEMBERS: usize = 32;

/// Contexte validé d'une requête entrante.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceContext {
    trace_id: String,
    parent_id: String,
    flags: String,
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

/// Clé W3C : `simple-key` ou `tenant-id@system-id`.
fn key(key: &str) -> bool {
    let rest_ok = |part: &str| part.bytes().skip(1).all(keychar);
    match key.split_once('@') {
        None => (1..=256).contains(&key.len()) && key.starts_with(|c: char| c.is_ascii_lowercase()) && rest_ok(key),
        Some((tenant, system)) => (1..=241).contains(&tenant.len()) && (1..=14).contains(&system.len())
            && tenant.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && system.starts_with(|c: char| c.is_ascii_lowercase()) && rest_ok(tenant) && rest_ok(system),
    }
}

/// Membre `clé=valeur` d'un `tracestate`, selon la grammaire W3C.
fn member(item: &str) -> Option<(&str, &str)> {
    let (name, value) = item.split_once('=')?;
    let value_ok = (1..=256).contains(&value.len()) && !value.ends_with(' ')
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b',' && b != b'=');
    (key(name) && value_ok).then_some((name, value))
}

/// Un `tracestate` invalide est ignoré, sans invalider le `traceparent`.
/// Les membres valides sont réassemblés, sans blancs ni membres vides.
fn tracestate(raw: &str) -> Option<String> {
    if raw.len() > TRACESTATE_MAX {
        return None;
    }
    let mut members: Vec<(&str, &str)> = Vec::new();
    for item in raw.split(',').map(|item| item.trim_matches([' ', '\t'])).filter(|i| !i.is_empty()) {
        let member = member(item)?;
        if members.iter().any(|(name, _)| *name == member.0) || members.len() == TRACESTATE_MEMBERS {
            return None;
        }
        members.push(member);
    }
    (!members.is_empty()).then(|| members.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(","))
}

impl TraceContext {
    /// Valide un `traceparent` W3C. Une version future est lue sur ses
    /// 55 premiers caractères ; la version `ff` est refusée.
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
            parent_id: parent_id.to_owned(),
            flags: flags.to_owned(),
            tracestate: tracestate_raw.and_then(tracestate),
        })
    }

    /// Lit le contexte d'un objet `_meta` ; toute autre forme est ignorée.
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

    /// `traceparent` enfant (version 00) : même trace, nouveau span. Seuls
    /// les drapeaux définis (échantillonné, aléatoire) sont recopiés.
    pub fn child(&self, span: [u8; 8]) -> String {
        let mut span = span;
        if span == [0; 8] {
            span[7] = 1;
        }
        let span: String = span.iter().map(|b| format!("{b:02x}")).collect();
        let flags = u8::from_str_radix(&self.flags, 16).unwrap_or(0) & 0x03;
        format!("00-{}-{span}-{flags:02x}", self.trace_id)
    }
}

thread_local! {
    static CURRENT: RefCell<Option<TraceContext>> = const { RefCell::new(None) };
}

/// Portée synchrone et réentrante ; le contexte précédent est restauré,
/// y compris en cas de panique.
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

/// Contexte de la requête `tools/call` en cours sur ce fil.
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
        let cases = [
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
            let context = TraceContext::parse(&parent, Some(raw)).expect("parent valide");
            assert_eq!(context.tracestate().is_some(), ok, "{raw}");
        }
        let context = TraceContext::parse(&parent, Some("\t, a=1 ,,b=2\t")).unwrap();
        assert_eq!(context.tracestate(), Some("a=1,b=2"));
    }

    #[test]
    fn child_keeps_the_trace_and_scope_restores_the_parent() {
        let meta = json!({"traceparent": format!("00-{ID}-00f067aa0ba902b7-01"), "baggage": "role=admin"});
        let context = TraceContext::from_meta(Some(&meta)).expect("contexte");
        assert_eq!(context.child([0; 8]), format!("00-{ID}-0000000000000001-01"));
        assert_eq!(context.child([0xab; 8]), format!("00-{ID}-abababababababab-01"));
        for (flags, child) in [("ff", "03"), ("fe", "02"), ("00", "00")] {
            let future = TraceContext::parse(&format!("01-{ID}-00f067aa0ba902b7-{flags}-zz"), None).unwrap();
            assert_eq!(future.child([1; 8]), format!("00-{ID}-0101010101010101-{child}"));
        }
        assert!(TraceContext::from_meta(Some(&json!({"traceparent": 7}))).is_none());
        assert!(TraceContext::from_meta(Some(&json!("x"))).is_none());
        in_scope(Some(context.clone()), || {
            assert_eq!(current().as_ref(), Some(&context));
            let caught = std::panic::catch_unwind(|| in_scope(None, || panic!("déroulement")));
            assert!(caught.is_err());
            assert_eq!(current().as_ref(), Some(&context));
        });
        assert!(current().is_none());
    }
}
