//! Per-peer admission for the maker's negotiation endpoint (RACE-13, CLI-12).
//!
//! The global negotiation cap bounds the maker's load, but a single peer
//! could hold every slot and every pre-chain fund reservation. Admission
//! adds two per-peer limits on top of it:
//!
//! - at most `max_active` negotiations at once;
//! - a token bucket of `per_minute` new negotiations, refilled continuously.
//!
//! A peer is an IPv4 address or an IPv6 /64, the smallest block an ISP hands
//! out, so rotating addresses within one allocation gains nothing. Memory is
//! bounded: past `MAX_TRACKED` peers, the idle peer seen longest ago is
//! forgotten.
//!
//! Behind a Tor onion service or a reverse proxy every connection comes from
//! one local address; per-peer limits must then be off, and the front end
//! limits instead (Tor's onion service DoS defences and proof of work).
//!
//! Logs name a peer by a pseudonym (PRIV-7): a keyed hash of the peer under
//! a key drawn when the process starts. The operator can follow one peer
//! through a run without its address ever being written down, and two runs
//! cannot be linked.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;

/// Upper bound on the peers tracked at once.
pub const MAX_TRACKED: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PeerKey {
    V4([u8; 4]),
    /// The /64 prefix.
    V6([u8; 8]),
}

impl PeerKey {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4.octets()),
                None => {
                    let mut prefix = [0u8; 8];
                    prefix.copy_from_slice(&v6.octets()[..8]);
                    Self::V6(prefix)
                }
            },
        }
    }
}

#[derive(Debug)]
struct Peer {
    active: usize,
    tokens: f64,
    seen: Instant,
}

/// Why a connection was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    TooManyActive,
    RateLimited,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooManyActive => "too many negotiations from this address at once",
            Self::RateLimited => "too many negotiations from this address; try again in a minute",
        })
    }
}

pub struct Admission {
    /// 0: no per-peer limits.
    max_active: usize,
    /// 0: no rate limit.
    per_minute: u32,
    peers: Mutex<HashMap<PeerKey, Peer>>,
    pseudonym_key: [u8; 32],
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission").field("max_active", &self.max_active).field("per_minute", &self.per_minute).finish()
    }
}

/// Held for the length of one negotiation.
#[derive(Debug)]
pub struct Ticket {
    admission: Arc<Admission>,
    key: Option<PeerKey>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(key) = self.key {
            if let Some(p) = crate::lock(&self.admission.peers).get_mut(&key) {
                p.active = p.active.saturating_sub(1);
            }
        }
    }
}

impl Admission {
    pub fn new(max_active: usize, per_minute: u32) -> Arc<Self> {
        let mut pseudonym_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut pseudonym_key);
        Arc::new(Self { max_active, per_minute, peers: Mutex::new(HashMap::new()), pseudonym_key })
    }

    /// The peer's name in this run's logs: 8 hex digits of
    /// `HMAC-SHA256(run key, peer)`. One IPv6 /64 is one peer.
    pub fn pseudonym(&self, ip: IpAddr) -> String {
        let key = PeerKey::of(ip);
        let bytes: &[u8] = match &key {
            PeerKey::V4(b) => b,
            PeerKey::V6(b) => b,
        };
        let mut tag = [0u8; 4];
        Hkdf::<Sha256>::new(Some(&self.pseudonym_key), bytes).expand(b"peer", &mut tag).expect("4 bytes");
        hex::encode(tag)
    }

    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Ticket, Refused> {
        self.admit_at(ip, Instant::now())
    }

    fn admit_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<Ticket, Refused> {
        if self.max_active == 0 && self.per_minute == 0 {
            return Ok(Ticket { admission: self.clone(), key: None });
        }
        let capacity = f64::from(self.per_minute);
        let key = PeerKey::of(ip);
        let mut peers = crate::lock(&self.peers);
        if !peers.contains_key(&key) && peers.len() >= MAX_TRACKED {
            // Forget the idle peer seen longest ago. At most the global
            // negotiation cap of peers is active, so one always exists.
            let oldest = peers.iter().filter(|(_, p)| p.active == 0).min_by_key(|(_, p)| p.seen).map(|(k, _)| *k);
            if let Some(k) = oldest {
                peers.remove(&k);
            }
        }
        let peer = peers.entry(key).or_insert(Peer { active: 0, tokens: capacity, seen: now });
        if self.per_minute > 0 {
            let refill = now.saturating_duration_since(peer.seen).as_secs_f64() * capacity / 60.0;
            peer.tokens = (peer.tokens + refill).min(capacity);
        }
        peer.seen = now;
        if self.max_active > 0 && peer.active >= self.max_active {
            return Err(Refused::TooManyActive);
        }
        if self.per_minute > 0 {
            if peer.tokens < 1.0 {
                return Err(Refused::RateLimited);
            }
            peer.tokens -= 1.0;
        }
        peer.active += 1;
        Ok(Ticket { admission: self.clone(), key: Some(key) })
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.peers.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    #[test]
    fn concurrent_negotiations_are_capped_per_peer() {
        let a = Admission::new(2, 0);
        let (t1, _t2) = (a.admit(v4(1)).unwrap(), a.admit(v4(1)).unwrap());
        assert_eq!(a.admit(v4(1)).unwrap_err(), Refused::TooManyActive);
        // Other peers are unaffected, and a finished negotiation frees a place.
        a.admit(v4(2)).unwrap();
        drop(t1);
        a.admit(v4(1)).unwrap();
    }

    #[test]
    fn new_negotiations_are_rate_limited_and_refill_over_time() {
        let a = Admission::new(0, 6);
        let t0 = Instant::now();
        for _ in 0..6 {
            drop(a.admit_at(v4(1), t0).unwrap());
        }
        assert_eq!(a.admit_at(v4(1), t0).unwrap_err(), Refused::RateLimited);
        // Refused attempts do not consume tokens; one comes back every 10 s.
        assert_eq!(a.admit_at(v4(1), t0 + Duration::from_secs(9)).unwrap_err(), Refused::RateLimited);
        drop(a.admit_at(v4(1), t0 + Duration::from_secs(10)).unwrap());
        assert_eq!(a.admit_at(v4(1), t0 + Duration::from_secs(10)).unwrap_err(), Refused::RateLimited);
    }

    #[test]
    fn an_ipv6_slash_64_is_one_peer_and_mapped_ipv4_is_ipv4() {
        let a = Admission::new(1, 0);
        let host = |h: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, h, 0, 0, 1));
        let _t = a.admit(host(1)).unwrap();
        assert_eq!(a.admit(host(2)).unwrap_err(), Refused::TooManyActive);
        a.admit(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1))).unwrap();

        let _u = a.admit(v4(9)).unwrap();
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped());
        assert_eq!(a.admit(mapped).unwrap_err(), Refused::TooManyActive);
    }

    #[test]
    fn memory_is_bounded_and_active_peers_are_never_forgotten() {
        let a = Admission::new(1, 0);
        let busy = a.admit(v4(1)).unwrap();
        let t0 = Instant::now();
        for i in 0..MAX_TRACKED as u32 + 100 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            drop(a.admit_at(ip, t0 + Duration::from_millis(u64::from(i))).unwrap());
        }
        assert_eq!(a.tracked(), MAX_TRACKED);
        // The busy peer is still tracked, so its limit still holds.
        assert_eq!(a.admit(v4(1)).unwrap_err(), Refused::TooManyActive);
        drop(busy);
    }

    #[test]
    fn pseudonyms_follow_a_peer_within_a_run_only() {
        let (a, b) = (Admission::new(0, 0), Admission::new(0, 0));
        assert_eq!(a.pseudonym(v4(1)), a.pseudonym(v4(1)));
        assert_ne!(a.pseudonym(v4(1)), a.pseudonym(v4(2)));
        assert_ne!(a.pseudonym(v4(1)), b.pseudonym(v4(1)), "two runs must not link a peer");
        assert!(!a.pseudonym(v4(1)).contains("203"));
    }

    #[test]
    fn limits_off_admits_everything() {
        let a = Admission::new(0, 0);
        let tickets: Vec<_> = (0..100).map(|_| a.admit(v4(1)).unwrap()).collect();
        assert_eq!(tickets.len(), 100);
        assert_eq!(a.tracked(), 0);
    }
}
