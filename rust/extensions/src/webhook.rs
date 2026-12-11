//! Envoi signé d'un webhook d'événement MCP (SEP-3415) vers un point de rappel
//! public, au format Standard Webhooks : `v1,` puis HMAC-SHA256 en base64 de
//! `id.horodatage.corps`. Pas de redirection, pas de proxy, et chaque adresse
//! résolue doit être publique, sinon rien n'est envoyé.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Taille maximale d'un corps envoyé (256 Kio).
pub const MAX_BODY: usize = 256 * 1024;

/// Raison classée d'un échec, reprise telle quelle dans `data.reason`.
pub type Failure = &'static str;

/// Une URL de rappel acceptable : `https` public, sans identifiants ni port autre que 443.
pub fn callback_url(raw: &str) -> bool { crate::public_https_url(raw) && !raw.contains('#') }

/// Clé de signature d'un secret `whsec_` : base64 de 24 à 64 octets.
pub fn secret_key(raw: &str) -> Option<Vec<u8>> {
    let key = STANDARD.decode(raw.strip_prefix("whsec_")?).ok()?;
    (24..=64).contains(&key.len()).then_some(key)
}

/// En-tête `webhook-signature` pour un message, un horodatage et un corps exact.
pub fn signature(key: &[u8], id: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepte toute clé");
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// Une adresse joignable sur Internet : ni locale, ni privée, ni réservée.
pub fn public_ip(ip: IpAddr) -> bool {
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
            // Seul 2000::/3 est routé, moins la documentation (2001:db8::/32,
            // 3fff::/20), 6to4, Teredo et le banc d'essai 2001:2::/48.
            None => {
                let s = a.segments();
                s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x3fff && s[1] < 0x1000)
                    && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0xdb8 || (s[1] == 2 && s[2] == 0)))
            }
        },
    }
}

/// Délai total d'un envoi, résolution, connexion et lecture comprises.
const DEADLINE: Duration = Duration::from_secs(10);

/// Résout l'hôte dans un fil à part : la résolution système n'a pas de délai.
fn resolve(host: &str) -> Result<Vec<SocketAddr>, Failure> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let name = host.to_owned();
    std::thread::Builder::new().name("mcp-webhook-dns".into())
        .spawn(move || { let _ = sender.send((name.as_str(), 443).to_socket_addrs().map(Iterator::collect)); })
        .map_err(|_| "unreachable")?;
    match receiver.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(_)) => Err("unreachable"),
        Err(_) => Err("timeout"),
    }
}

/// Envoie un corps signé une seule fois et rend le statut, avec au plus 64 Kio
/// de réponse si `read` est vrai (la vérification en a besoin, pas les livraisons).
pub fn post(url: &str, key: &[u8], id: &str, subscription: &str, body: &[u8], read: bool)
    -> Result<(u16, Vec<u8>), Failure> {
    let started = Instant::now();
    if !callback_url(url) { return Err("invalid_url"); }
    if body.len() > MAX_BODY { return Err("payload_too_large"); }
    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid_url")?;
    let host = parsed.host_str().ok_or("invalid_url")?.to_owned();
    let addrs = resolve(&host)?;
    // Toutes les adresses doivent être publiques : une seule privée suffit à refuser.
    if addrs.is_empty() || !addrs.iter().all(|addr| public_ip(addr.ip())) { return Err("private_address"); }
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .tls_backend_preconfigured(crate::transport::https_tls().map_err(|_| "unreachable")?)
        .resolve_to_addrs(&host, &addrs)
        .connect_timeout(Duration::from_secs(5))
        .timeout(DEADLINE.saturating_sub(started.elapsed()))
        .build()
        .map_err(|_| "unreachable")?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "unreachable")?.as_secs();
    let response = client.post(parsed)
        .header("content-type", "application/json")
        .header("webhook-id", id)
        .header("webhook-timestamp", timestamp.to_string())
        .header("webhook-signature", signature(key, id, timestamp, body))
        .header("x-mcp-subscription-id", subscription)
        .body(body.to_vec())
        .send()
        .map_err(|error| if error.is_timeout() { "timeout" } else { "unreachable" })?;
    let status = response.status().as_u16();
    let mut reply = Vec::new();
    if !read { return Ok((status, reply)); }
    // Un envoi lent goutte à goutte ne doit pas dépasser le délai total.
    let mut body = response.take(64 * 1024);
    let mut chunk = [0u8; 8192];
    loop {
        if started.elapsed() >= DEADLINE { return Err("timeout"); }
        match body.read(&mut chunk).map_err(|_| "unreachable")? {
            0 => return Ok((status, reply)),
            n => reply.extend_from_slice(&chunk[..n]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            ("2001:2::1", false), ("192.88.99.1", false), ("2001:4860::8888", true)] {
            assert_eq!(public_ip(ip.parse().unwrap()), ok, "{ip}");
        }
        for (url, ok) in [("https://hooks.example/mcp", false), ("https://hooks.openai.com/mcp?x=1", true),
            ("http://hooks.openai.com/", false), ("https://10.0.0.1/", false), ("https://a.openai.com/#f", false)] {
            assert_eq!(callback_url(url), ok, "{url}");
        }
        // Vecteur calculé indépendamment (HMAC-SHA256, clé de 24 octets à 7),
        // la clé passant par l'analyse du secret comme en production.
        assert_eq!(signature(&secret_key(&key(24)).unwrap(), "msg_1", 1700000000, b"{}"), "v1,nCWKPtwT0+DNCvGUGCgarIrroOBVfuVdq0tBwsVr0cY=");
    }
}
