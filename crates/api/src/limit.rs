//! Caps the sign-in posts one client can make: each `start` stores a pending sign-in, each
//! `token` tries a one-time code, each `join` may ask the provider for a sign-up link, and each
//! device handoff `redeem` spends a grant.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, HeaderName, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use sha2::{Digest, Sha256};

const PER_KEY: usize = 5;
/// No password hashing sits behind these any more, so the shared cap is looser than the
/// per-address one: a pending sign-in is one small row, and a code try is one indexed delete.
const GLOBAL: usize = 120;
const WINDOW: Duration = Duration::from_secs(60);

static START: LazyLock<Gate> = LazyLock::new(|| Gate::new(PER_KEY, GLOBAL, WINDOW));
static TOKEN: LazyLock<Gate> = LazyLock::new(|| Gate::new(PER_KEY, GLOBAL, WINDOW));
/// `POST /v1/auth/device-handoff/redeem`: as tight as `token`, which it stands beside.
static HANDOFF: LazyLock<Gate> = LazyLock::new(|| Gate::new(PER_KEY, GLOBAL, WINDOW));
/// Tighter: each try that gets through may make a sign-up link at the provider.
static JOIN: LazyLock<Gate> = LazyLock::new(|| Gate::new(JOIN_PER_KEY, JOIN_GLOBAL, WINDOW));
const JOIN_PER_KEY: usize = 3;
const JOIN_GLOBAL: usize = 30;
/// The passkey ceremonies. A sign-in is two posts and a sign-up four, so a person who mistypes
/// a few times still gets through; each `begin` stores a row and each `finish` checks a
/// signature, so one address cannot make many.
static PASSKEY: LazyLock<Gate> = LazyLock::new(|| Gate::new(30, 600, WINDOW));
/// The calls that take something to guess or spend: a recovery code, a claim link. Tight.
static PASSKEY_SECRET: LazyLock<Gate> = LazyLock::new(|| Gate::new(8, 120, WINDOW));
/// Signing in and up with a password: each try costs an Argon2 hash. Apart from the gate above,
/// so someone who used up their tries here can still use a recovery code.
static PASSWORD: LazyLock<Gate> = LazyLock::new(|| Gate::new(8, 120, WINDOW));
/// Wrong passwords for one username, from any address. `password.rs` counts them, since the
/// username is in the body. No shared cap, which would let one person stop everyone's sign-in;
/// the gate above bounds how many usernames this holds.
pub(crate) static USERNAME: LazyLock<Gate> =
    LazyLock::new(|| Gate::new(10, usize::MAX, Duration::from_secs(15 * 60)));

/// The gate for a path of the built-in sign-in, and a name for the log.
fn built_in_gate(path: &str) -> Option<(&'static Gate, &'static str)> {
    match path {
        "/v1/auth/passkey/recover/begin" | "/v1/auth/passkey/recover/finish" => {
            Some((&PASSKEY_SECRET, "/v1/auth/passkey/recover"))
        }
        "/v1/auth/passkey/claim/peek"
        | "/v1/auth/passkey/claim/begin"
        | "/v1/auth/passkey/claim/finish" => Some((&PASSKEY_SECRET, "/v1/auth/passkey/claim")),
        "/v1/auth/password/recover/peek" | "/v1/auth/password/recover" => {
            Some((&PASSKEY_SECRET, "/v1/auth/password/recover"))
        }
        "/v1/auth/password/claim" => Some((&PASSKEY_SECRET, "/v1/auth/password/claim")),
        path if path.starts_with("/v1/auth/password/") => Some((&PASSWORD, "/v1/auth/password")),
        path if path.starts_with("/v1/auth/passkey/") => Some((&PASSKEY, "/v1/auth/passkey")),
        _ => None,
    }
}

pub(crate) struct Gate {
    per_key: usize,
    global_limit: usize,
    window: Duration,
    keys: Mutex<HashMap<String, Vec<Instant>>>,
    global_hits: Mutex<Vec<Instant>>,
}

impl Gate {
    fn new(per_key: usize, global_limit: usize, window: Duration) -> Self {
        Self {
            per_key,
            global_limit,
            window,
            keys: Mutex::new(HashMap::new()),
            global_hits: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut keys = lock(&self.keys);
        let mut global = lock(&self.global_hits);
        prune(&mut global, now, self.window);
        // Allowed hits are capped by the global limit, so this walk stays small.
        keys.retain(|_, hits| {
            prune(hits, now, self.window);
            !hits.is_empty()
        });
        let used = keys.get(key).map_or(0, Vec::len);
        if used >= self.per_key || global.len() >= self.global_limit {
            return false;
        }
        keys.entry(key.to_string()).or_default().push(now);
        global.push(now);
        true
    }

    /// Forgets what `key` has used.
    pub(crate) fn forgive(&self, key: &str) {
        lock(&self.keys).remove(key);
    }
}

#[derive(Serialize)]
struct SlowDown {
    error: &'static str,
}

pub async fn guard(request: Request<Body>, next: Next) -> Response {
    let gate = match (request.method(), request.uri().path()) {
        (&Method::POST, "/v1/auth/start") => Some(&*START),
        (&Method::POST, "/v1/auth/token") => Some(&*TOKEN),
        (&Method::POST, HANDOFF_REDEEM) => Some(&*HANDOFF),
        (&Method::POST, "/v1/auth/join") => Some(&*JOIN),
        (&Method::POST, path) => built_in_gate(path).map(|(gate, _)| gate),
        _ => None,
    };
    if let Some(gate) = gate {
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip());
        if !gate.allow(&client_key(request.headers(), peer)) {
            let route = match request.uri().path() {
                "/v1/auth/start" => "/v1/auth/start",
                "/v1/auth/token" => "/v1/auth/token",
                HANDOFF_REDEEM => HANDOFF_REDEEM,
                "/v1/auth/join" => "/v1/auth/join",
                path => built_in_gate(path).map_or("unknown", |(_, route)| route),
            };
            tracing::warn!(route, "rate limited");
            if request.uri().path() == "/v1/auth/join" {
                return crate::auth::slow_down_page();
            }
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(SlowDown { error: "slow_down" }),
            )
                .into_response();
        }
    }
    next.run(request).await
}

const HANDOFF_REDEEM: &str = "/v1/auth/device-handoff/redeem";

/// The bucket a client is counted in, as every limit here counts it. The transfer relay counts
/// the tokens a client gets wrong by it.
pub(crate) fn client_key(headers: &HeaderMap, peer: Option<IpAddr>) -> String {
    let name = CLIENT_IP_HEADER.get_or_init(|| HeaderName::from_static(DEFAULT_CLIENT_IP_HEADER));
    client_key_by(headers, peer, name)
}

/// The header a trusted proxy puts the client's address in, when `TINYSERVER_CLIENT_IP_HEADER`
/// does not say otherwise: Cloudflare's.
const DEFAULT_CLIENT_IP_HEADER: &str = "cf-connecting-ip";
static CLIENT_IP_HEADER: OnceLock<HeaderName> = OnceLock::new();

/// `TINYSERVER_CLIENT_IP_HEADER`: the header a reverse proxy puts the real client address in, such
/// as `x-real-ip` or `x-forwarded-for`. It is believed only from a trusted proxy (see
/// [`trust_proxies`]), and the proxy must set or overwrite it, never pass on the client's own.
pub fn client_ip_header(name: &str) -> Result<(), String> {
    let name = HeaderName::from_bytes(name.trim().to_ascii_lowercase().as_bytes())
        .map_err(|_| format!("{name} is not a header name"))?;
    CLIENT_IP_HEADER
        .set(name)
        .map_err(|_| "the client address header was already set".to_string())
}

/// The address a header claims. A list, as `x-forwarded-for` is, is read from its right: each
/// proxy appends the address it saw, so only the last entry is the trusted proxy's word, and
/// the ones before it are whatever the client sent.
fn claimed_address(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
}

fn client_key_by(headers: &HeaderMap, peer: Option<IpAddr>, name: &HeaderName) -> String {
    let claimed = claimed_address(headers, name);
    // A header is only a claim. It counts when the connection it arrived on is from a proxy
    // we trust. A direct caller, however it fills the header in, is keyed by who it is.
    let address = match (peer, claimed) {
        (Some(peer), Some(claimed)) if trusted(peer) => Some(claimed),
        (Some(peer), _) => Some(peer),
        // No peer address at all: a test calling the router directly.
        (None, claimed) => claimed,
    };
    address.map_or_else(|| "direct".to_string(), keyed)
}

/// The key a client is counted under. The address itself is never stored: the map holds a
/// truncated SHA-256 of it under a secret made when the process starts and never written
/// anywhere, so a memory dump or a debugger shows buckets and not addresses. IPv6 counts by
/// its /64, which is what one subscriber holds, so one person cannot spend a whole prefix.
///
/// This is a privacy measure and not a secrecy one. There are only 2^32 IPv4 addresses, so
/// anyone who holds the secret can find which address made a bucket. The secret exists only
/// in this process's memory, and a bucket lasts one minute.
fn keyed(address: IpAddr) -> String {
    static SECRET: LazyLock<[u8; 32]> = LazyLock::new(|| {
        let mut secret = [0u8; 32];
        // Without randomness a fixed secret would make the key guessable, which is the one
        // outcome worse than a failed start. The process cannot sign anyone in either.
        getrandom::fill(&mut secret).expect("the operating system's random source");
        secret
    });
    let address = match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    let mut hasher = Sha256::new();
    hasher.update(*SECRET);
    match address {
        IpAddr::V4(v4) => {
            hasher.update([4]);
            hasher.update(v4.octets());
        }
        IpAddr::V6(v6) => {
            hasher.update([6]);
            hasher.update(&v6.octets()[..8]);
        }
    }
    hasher
        .finalize()
        .iter()
        .take(8)
        .fold(String::with_capacity(16), |mut text, byte| {
            use std::fmt::Write;
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Proxies whose client address header is believed. Unset means any private, loopback or
/// link-local peer: cloudflared on a Docker network, a reverse proxy on the same host. A
/// peer on the public internet is never believed.
static TRUSTED: OnceLock<Vec<Net>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Net {
    address: IpAddr,
    bits: u8,
}

impl Net {
    fn contains(self, candidate: IpAddr) -> bool {
        let (left, right) = match (self.address, candidate) {
            (IpAddr::V4(left), IpAddr::V4(right)) => {
                (u128::from(u32::from(left)), u128::from(u32::from(right)))
            }
            (IpAddr::V6(left), IpAddr::V6(right)) => (u128::from(left), u128::from(right)),
            _ => return false,
        };
        let width = if self.address.is_ipv4() { 32 } else { 128 };
        if self.bits == 0 {
            return true;
        }
        let shift = u32::from(width - self.bits);
        left >> shift == right >> shift
    }
}

/// `TINYSERVER_TRUSTED_PROXIES`: addresses or CIDR ranges, comma separated. `none` trusts no
/// proxy, so every client is keyed by its own connection.
pub fn trust_proxies(spec: &str) -> Result<(), String> {
    let mut nets = Vec::new();
    for part in spec
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        if part.eq_ignore_ascii_case("none") {
            continue;
        }
        let (address, bits) = part
            .split_once('/')
            .map_or((part, None), |(a, b)| (a, Some(b)));
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("{part} is not an address or range"))?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => width,
            Some(bits) => bits
                .parse::<u8>()
                .ok()
                .filter(|bits| *bits <= width)
                .ok_or_else(|| format!("{part} has a bad prefix length"))?,
        };
        nets.push(Net { address, bits });
    }
    TRUSTED
        .set(nets)
        .map_err(|_| "trusted proxies were already set".to_string())
}

fn trusted(peer: IpAddr) -> bool {
    let peer = match peer {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match TRUSTED.get() {
        Some(nets) => nets.iter().any(|net| net.contains(peer)),
        None => is_local(peer),
    }
}

fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // Carrier-grade NAT space, which Tailscale uses.
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                // fc00::/7 unique local, fe80::/10 link local.
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn prune(hits: &mut Vec<Instant>, now: Instant, window: Duration) {
    hits.retain(|hit| now.saturating_duration_since(*hit) < window);
}

#[cfg(test)]
mod tests {
    use super::{client_ip_header, client_key, client_key_by, is_local, lock, Gate, Net};
    use axum::http::{HeaderMap, HeaderName, HeaderValue};
    use std::net::IpAddr;
    use std::time::Duration;

    #[test]
    fn one_address_stops_and_a_second_address_shares_the_global_cap() {
        let gate = Gate::new(2, 3, Duration::from_secs(60));
        assert!(gate.allow("a"));
        assert!(gate.allow("a"));
        assert!(!gate.allow("a"));
        assert!(gate.allow("b"));
        assert!(!gate.allow("b"));
    }

    #[test]
    fn an_address_whose_hits_aged_out_is_forgotten() {
        let gate = Gate::new(2, 30, Duration::from_millis(20));
        assert!(gate.allow("a"));
        assert!(gate.allow("b"));
        std::thread::sleep(Duration::from_millis(40));
        assert!(gate.allow("c"));
        assert_eq!(lock(&gate.keys).len(), 1);
    }

    #[test]
    fn a_denied_address_leaves_no_entry() {
        let gate = Gate::new(1, 1, Duration::from_secs(60));
        assert!(gate.allow("a"));
        assert!(!gate.allow("b"));
        assert_eq!(lock(&gate.keys).len(), 1);
    }

    fn claim(address: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static(address));
        headers
    }

    fn ip(address: &str) -> Option<IpAddr> {
        Some(address.parse().expect("address"))
    }

    #[test]
    fn no_address_at_all_is_one_shared_bucket() {
        assert_eq!(client_key(&HeaderMap::new(), None), "direct");
        assert_eq!(client_key(&claim("not an address"), None), "direct");
        assert_eq!(client_key(&claim("203.0.113.8; drop"), None), "direct");
    }

    #[test]
    fn a_direct_caller_cannot_choose_its_bucket_by_filling_in_the_header() {
        // Whoever connects from the public internet is counted as itself, so rotating the
        // header does not get a fresh allowance.
        let from = ip("198.51.100.7");
        let first = client_key(&claim("203.0.113.1"), from);
        let second = client_key(&claim("203.0.113.2"), from);
        assert_eq!(first, second);
        assert_eq!(first, client_key(&HeaderMap::new(), from));
        assert_ne!(first, client_key(&HeaderMap::new(), ip("198.51.100.8")));
    }

    #[test]
    fn a_private_proxy_is_believed_about_who_is_behind_it() {
        // cloudflared on the Docker network, a reverse proxy on the same host.
        for proxy in [
            "172.30.53.10",
            "10.0.0.5",
            "192.168.1.9",
            "127.0.0.1",
            "::1",
            "fd00::2",
        ] {
            let proxy = ip(proxy);
            assert_eq!(
                client_key(&claim("203.0.113.8"), proxy),
                client_key(&HeaderMap::new(), ip("203.0.113.8")),
                "{proxy:?}"
            );
            assert_ne!(
                client_key(&claim("203.0.113.8"), proxy),
                client_key(&claim("203.0.113.9"), proxy)
            );
        }
    }

    fn header(name: &'static str, value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_static(value));
        headers
    }

    #[test]
    fn another_proxys_header_is_read_when_the_operator_names_it() {
        let real = HeaderName::from_static("x-real-ip");
        let behind = ip("172.18.0.2");
        let alone = client_key_by(&HeaderMap::new(), ip("203.0.113.8"), &real);
        // A proxy that sets `x-real-ip` is believed about it, and Cloudflare's header is then
        // not what counts.
        assert_eq!(
            client_key_by(&header("x-real-ip", "203.0.113.8"), behind, &real),
            alone
        );
        assert_ne!(
            client_key_by(&header("cf-connecting-ip", "203.0.113.8"), behind, &real),
            alone
        );
        // From a public address it is only a claim, as with any header.
        let public = ip("198.51.100.7");
        assert_eq!(
            client_key_by(&header("x-real-ip", "203.0.113.8"), public, &real),
            client_key_by(&HeaderMap::new(), public, &real)
        );
    }

    #[test]
    fn a_forwarded_for_list_counts_by_its_last_entry_which_the_proxy_wrote() {
        let forwarded = HeaderName::from_static("x-forwarded-for");
        let proxy = ip("10.0.0.5");
        let real = client_key_by(&HeaderMap::new(), ip("203.0.113.8"), &forwarded);
        // The client sent its own list; the proxy appended who it really saw.
        assert_eq!(
            client_key_by(
                &header("x-forwarded-for", "1.1.1.1, 2.2.2.2, 203.0.113.8"),
                proxy,
                &forwarded
            ),
            real
        );
        // So rotating what the client puts first changes nothing.
        assert_eq!(
            client_key_by(
                &header("x-forwarded-for", "9.9.9.9, 203.0.113.8"),
                proxy,
                &forwarded
            ),
            real
        );
        // Nothing usable at the end is the proxy's own address, not a guess from the front.
        assert_eq!(
            client_key_by(
                &header("x-forwarded-for", "203.0.113.8, junk"),
                proxy,
                &forwarded
            ),
            client_key_by(&HeaderMap::new(), proxy, &forwarded)
        );
    }

    #[test]
    fn the_client_address_header_must_be_a_header_name() {
        for bad in ["", "not a header", "x-real-ip\r\nx: y", "caf\u{e9}"] {
            assert!(client_ip_header(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_key_does_not_contain_the_address() {
        for address in ["203.0.113.8", "2001:db8:1:2:3:4:5:6"] {
            let key = client_key(&HeaderMap::new(), ip(address));
            assert_eq!(key.len(), 16, "{key}");
            assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{key}");
            for part in address.split(['.', ':']) {
                assert!(
                    part.len() < 4 || !key.contains(part),
                    "{key} holds a piece of {address}"
                );
            }
        }
    }

    #[test]
    fn one_subscriber_is_one_bucket_across_a_v6_prefix_and_a_v4_mapped_address() {
        assert_eq!(
            client_key(&HeaderMap::new(), ip("2001:db8:1:2:aaaa::1")),
            client_key(&HeaderMap::new(), ip("2001:db8:1:2:bbbb::9"))
        );
        assert_ne!(
            client_key(&HeaderMap::new(), ip("2001:db8:1:2::1")),
            client_key(&HeaderMap::new(), ip("2001:db8:1:3::1"))
        );
        assert_eq!(
            client_key(&HeaderMap::new(), ip("::ffff:203.0.113.8")),
            client_key(&HeaderMap::new(), ip("203.0.113.8"))
        );
    }

    #[test]
    fn a_proxy_range_matches_its_prefix_and_nothing_else() {
        let net = Net {
            address: "203.0.113.0".parse().expect("address"),
            bits: 24,
        };
        assert!(net.contains("203.0.113.200".parse().expect("address")));
        assert!(!net.contains("203.0.114.1".parse().expect("address")));
        assert!(!net.contains("::1".parse().expect("address")));
        let all = Net {
            address: "0.0.0.0".parse().expect("address"),
            bits: 0,
        };
        assert!(all.contains("8.8.8.8".parse().expect("address")));
        assert!(is_local("100.127.101.103".parse().expect("address")));
        assert!(!is_local("100.128.0.1".parse().expect("address")));
        assert!(!is_local("8.8.8.8".parse().expect("address")));
        assert!(!is_local("2606:4700::1".parse().expect("address")));
    }
}
