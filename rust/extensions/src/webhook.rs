//! Signed SEP-3415 requests to a public HTTPS endpoint.
//! Each attempt resolves and pins the entire answer set, without proxies or redirects.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_BODY: usize = 256 * 1024;
const MAX_REPLY: usize = 64 * 1024;
const DEADLINE: Duration = Duration::from_secs(10);

pub type Failure = &'static str;
pub type Reply = Result<(u16, Vec<u8>), Failure>;

pub fn callback_url(raw: &str) -> bool { crate::public_https_url(raw) && !raw.contains('#') }

/// Standard Webhooks supplies a base64-encoded key of 24 to 64 bytes.
pub fn secret_key(raw: &str) -> Option<Vec<u8>> {
    let encoded = raw.strip_prefix("whsec_")?;
    if !(32..=88).contains(&encoded.len()) { return None; }
    let key = STANDARD.decode(encoded).ok()?;
    (24..=64).contains(&key.len()).then_some(key)
}

fn signature(key: &[u8], id: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_broadcast()
                || a.is_documentation() || a.is_unspecified() || a.is_multicast() || x == 0 || x >= 240
                || (x == 100 && y & 0xc0 == 64) || (x == 198 && y & 0xfe == 18) || (x, y, z) == (192, 0, 0)
                || (x, y, z) == (192, 88, 99))
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => public_ip(IpAddr::V4(v4)),
            // Allow only global unicast, conservatively excluding the IETF
            // special assignments (2001::/23), documentation and 6to4.
            None => {
                let s = a.segments();
                s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x3fff && s[1] < 0x1000)
                    && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
            }
        },
    }
}

const MAX_LOOKUPS: usize = 32;
static LOOKUPS: AtomicUsize = AtomicUsize::new(0);

struct LookupPermit;

impl LookupPermit {
    fn acquire() -> Result<Self, Failure> {
        LOOKUPS.try_update(Ordering::Relaxed, Ordering::Relaxed,
            |n| (n < MAX_LOOKUPS).then_some(n + 1)).map(|_| Self).map_err(|_| "timeout")
    }
}

impl Drop for LookupPermit {
    fn drop(&mut self) { LOOKUPS.fetch_sub(1, Ordering::Relaxed); }
}

/// A timed-out OS resolution cannot be cancelled. Keep the permit on the
/// resolver thread itself until the OS actually returns.
fn resolve(host: &str) -> Result<Vec<SocketAddr>, Failure> {
    let permit = LookupPermit::acquire()?;
    let (sender, receiver) = std::sync::mpsc::channel();
    let name = host.to_owned();
    std::thread::Builder::new().name("mcp-webhook-dns".into())
        .spawn(move || {
            let _permit = permit;
            let _ = sender.send((name.as_str(), 443).to_socket_addrs().map(Iterator::collect));
        }).map_err(|_| "connection_refused")?;
    match receiver.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(_)) => Err("connection_refused"),
        Err(_) => Err("timeout"),
    }
}

pub struct Message<'a> {
    pub url: &'a str,
    pub key: &'a [u8],
    pub id: &'a str,
    pub subscription: &'a str,
    pub body: &'a [u8],
    pub verification: bool,
}

impl Message<'_> {
    /// Recheck authorization after DNS and before admitting a single network attempt.
    pub fn post(&self, allowed: &dyn Fn() -> bool) -> Reply {
        self.post_with(resolve, allowed, send)
    }

    fn post_with<F: std::future::Future<Output = Reply>>(&self,
        resolve: impl FnOnce(&str) -> Result<Vec<SocketAddr>, Failure>,
        allowed: &dyn Fn() -> bool,
        execute: impl FnOnce(reqwest::Client, reqwest::Request, bool) -> F,
    ) -> Reply {
        let started = Instant::now();
        if !callback_url(self.url) { return Err("invalid_url"); }
        if self.body.len() > MAX_BODY { return Err("payload_too_large"); }
        let parsed = reqwest::Url::parse(self.url).map_err(|_| "invalid_url")?;
        let host = parsed.host_str().ok_or("invalid_url")?;
        let addrs = resolve(host)?;
        if addrs.is_empty() || !addrs.iter().all(|addr| public_ip(addr.ip())) { return Err("private_address"); }
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| "connection_refused")?;
        runtime.block_on(async {
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .no_proxy()
                .tls_backend_preconfigured(crate::transport::https_tls().map_err(|_| "tls_error")?)
                .resolve_to_addrs(host, &addrs)
                .connect_timeout(Duration::from_secs(5))
                .build().map_err(|_| "connection_refused")?;
            if !allowed() { return Err("cancelled"); }
            let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "timeout")?.as_secs();
            let request = client.post(parsed.clone())
                .header("content-type", "application/json")
                .header("webhook-id", self.id)
                .header("webhook-timestamp", timestamp.to_string())
                .header("webhook-signature", signature(self.key, self.id, timestamp, self.body))
                .header("x-mcp-subscription-id", self.subscription)
                .body(self.body.to_vec())
                .build().map_err(|_| "invalid_url")?;
            // A single timer covers the complete response, including slow partial reads.
            let remaining = DEADLINE.checked_sub(started.elapsed()).ok_or("timeout")?;
            tokio::time::timeout(remaining, execute(client, request, self.verification)).await.map_err(|_| "timeout")?
        })
    }
}

async fn send(client: reqwest::Client, request: reqwest::Request, verification: bool) -> Reply {
    let mut response = client.execute(request).await
        .map_err(|error| if error.is_timeout() { "timeout" } else { "connection_refused" })?;
    let status = response.status().as_u16();
    let mut reply = Vec::new();
    if verification && response.status().is_success() {
        while let Some(chunk) = response.chunk().await.map_err(|_| "challenge_failed")? {
            if chunk.len() > MAX_REPLY - reply.len() { return Err("challenge_failed"); }
            reply.extend_from_slice(&chunk);
        }
    }
    Ok((status, reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_capacity_returns_when_a_worker_exits() {
        let mut slots: Vec<_> = (0..MAX_LOOKUPS).map(|_| LookupPermit::acquire().unwrap()).collect();
        assert!(LookupPermit::acquire().is_err());
        let last = slots.pop().unwrap();
        std::thread::spawn(move || drop(last)).join().unwrap();
        assert!(LookupPermit::acquire().is_ok());
    }

    #[test]
    fn signed_post_checks_all_answers_before_sending_and_preserves_the_wire_body() {
        let mut key = [0; 24];
        crate::transport::https_tls().unwrap().crypto_provider().secure_random.fill(&mut key).unwrap();
        let message = Message { url: "https://hook.fixture/events?tenant=one", key: &key,
            id: "msg_test", subscription: "sub_one", body: br#"{"name":"mission.event"}"#, verification: false };
        let address = "93.184.216.34:443".parse().unwrap();
        for answers in [vec![], vec![address, "127.0.0.1:443".parse().unwrap()]] {
            let result = message.post_with(|_| Ok(answers), &|| true, |_, _, _| async { panic!("unexpected send") });
            assert_eq!(result, Err("private_address"));
        }
        let result = message.post_with(|_| Ok(vec![address]), &|| false, |_, _, _| async { panic!("revoked") });
        assert_eq!(result, Err("cancelled"));
        let result = message.post_with(|_| Ok(vec![address]), &|| true, |_, request, _| async move {
            assert_eq!(request.method(), "POST");
            assert_eq!(request.url().as_str(), message.url);
            let headers = request.headers();
            assert_eq!(headers["content-type"], "application/json");
            assert_eq!(headers["webhook-id"], "msg_test");
            assert_eq!(headers["x-mcp-subscription-id"], "sub_one");
            let at: u64 = headers["webhook-timestamp"].to_str().unwrap().parse().unwrap();
            let body = request.body().unwrap().as_bytes().unwrap();
            assert_eq!(body, br#"{"name":"mission.event"}"#);
            let tag = headers["webhook-signature"].to_str().unwrap().strip_prefix("v1,").unwrap();
            let mut verifier = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
            verifier.update(format!("msg_test.{at}.").as_bytes());
            verifier.update(body);
            verifier.verify_slice(&STANDARD.decode(tag).unwrap()).unwrap();
            Ok((204, vec![]))
        });
        assert_eq!(result, Ok((204, vec![])));
    }

    #[test]
    fn secrets_addresses_and_signatures_are_checked() {
        let key = |n: usize| format!("whsec_{}", STANDARD.encode(vec![7u8; n]));
        for (raw, ok) in [(key(24), true), (key(64), true), (key(23), false), (key(65), false),
            ("whsec_!".into(), false), (STANDARD.encode([7u8; 32]), false)] {
            assert_eq!(secret_key(&raw).is_some(), ok, "{raw}");
        }
        for (ip, ok) in [("93.184.216.34", true), ("2606:4700::1", true), ("10.0.0.1", false),
            ("127.0.0.1", false), ("169.254.169.254", false), ("100.64.0.1", false), ("198.18.0.1", false),
            ("::1", false), ("fd00::1", false), ("fe80::1", false), ("::ffff:192.168.0.1", false),
            ("2001:db8::1", false), ("2002::1", false), ("64:ff9b::a00:1", false), ("3fff::1", false),
            ("2001:2::1", false), ("192.88.99.1", false), ("2001:4860::8888", true),
            ("2001:10::1", false), ("2001:20::1", false), ("2001:1ff::1", false)] {
            assert_eq!(public_ip(ip.parse().unwrap()), ok, "{ip}");
        }
        for (url, ok) in [("https://hooks.example/mcp", false), ("https://hooks.openai.com/mcp?x=1", true),
            ("http://hooks.openai.com/", false), ("https://10.0.0.1/", false), ("https://a.openai.com/#f", false)] {
            assert_eq!(callback_url(url), ok, "{url}");
        }
        // Independent HMAC-SHA256 vector with a 24-byte key.
        assert_eq!(signature(&secret_key(&key(24)).unwrap(), "msg_1", 1700000000, b"{}"), "v1,nCWKPtwT0+DNCvGUGCgarIrroOBVfuVdq0tBwsVr0cY=");
    }
}
