//! HTTP digest authentication (RFC 7616 with MD5 and `qop=auth`), the scheme
//! `monero-wallet-rpc --rpc-login` and `monerod --rpc-login` require (CLI-16).
//!
//! The password never crosses the wire: each request proves knowledge of it
//! with a fresh client nonce and an increasing nonce count.

use md5::{Digest, Md5};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// A `user:password` login for an RPC started with `--rpc-login`.
pub struct Login {
    user: String,
    password: Zeroizing<String>,
}

impl Login {
    /// Parses `user:password`; the password may itself contain colons.
    pub fn parse(s: &str) -> Option<Self> {
        let (user, password) = s.split_once(':')?;
        (!user.is_empty()).then(|| Self { user: user.to_string(), password: Zeroizing::new(password.to_string()) })
    }
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").field("user", &self.user).finish_non_exhaustive()
    }
}

/// The server's challenge, kept to answer later requests without a new
/// round trip (the nonce count keeps each answer unique).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    count: u32,
}

impl Challenge {
    /// Picks the usable challenge among a 401's `WWW-Authenticate` values:
    /// `Digest` with `qop` offering `auth`, and MD5 (stated or implied).
    pub fn from_headers<'a>(values: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        values.into_iter().find_map(|v| {
            let params = v.trim().strip_prefix("Digest ")?;
            let params = parse_params(params);
            let get = |k: &str| params.iter().find(|(name, _)| name.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
            let md5 = get("algorithm").is_none_or(|a| a.eq_ignore_ascii_case("MD5"));
            let auth = get("qop").is_some_and(|q| q.split(',').any(|o| o.trim().eq_ignore_ascii_case("auth")));
            if !(md5 && auth) {
                return None;
            }
            Some(Self { realm: get("realm")?, nonce: get("nonce")?, opaque: get("opaque"), count: 0 })
        })
    }

    /// The `Authorization` value for one request.
    pub fn authorize(&mut self, login: &Login, method: &str, uri: &str) -> String {
        let mut cnonce = [0u8; 16];
        OsRng.fill_bytes(&mut cnonce);
        self.authorize_with(login, method, uri, &hex::encode(cnonce))
    }

    fn authorize_with(&mut self, login: &Login, method: &str, uri: &str, cnonce: &str) -> String {
        self.count = self.count.wrapping_add(1);
        let nc = format!("{:08x}", self.count);
        let ha1 = Zeroizing::new(md5_hex(&format!("{}:{}:{}", login.user, self.realm, login.password.as_str())));
        let ha2 = md5_hex(&format!("{method}:{uri}"));
        let response = md5_hex(&format!("{}:{}:{nc}:{cnonce}:auth:{ha2}", ha1.as_str(), self.nonce));
        let mut header = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{uri}\", algorithm=MD5, qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{response}\"",
            quote(&login.user),
            quote(&self.realm),
            quote(&self.nonce),
        );
        if let Some(opaque) = &self.opaque {
            header.push_str(&format!(", opaque=\"{}\"", quote(opaque)));
        }
        header
    }
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `k=v` and `k="v"` pairs separated by commas; commas and escaped quotes may
/// appear inside quoted values.
fn parse_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| *c == ',' || c.is_whitespace()) {
            chars.next();
        }
        let name: String = chars.by_ref().take_while(|c| *c != '=').collect::<String>().trim().to_string();
        if name.is_empty() {
            return out;
        }
        let mut value = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => value.extend(chars.next()),
                    '"' => break,
                    c => value.push(c),
                }
            }
        } else {
            value = chars.by_ref().take_while(|c| *c != ',').collect::<String>().trim().to_string();
        }
        out.push((name, value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_2617_example() {
        // RFC 2617 §3.5.
        let header = r#"Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let mut c = Challenge::from_headers([header]).unwrap();
        let login = Login::parse("Mufasa:Circle Of Life").unwrap();
        let answer = c.authorize_with(&login, "GET", "/dir/index.html", "0a4f113b");
        assert!(answer.contains(r#"response="6629fae49393a05397450978507c4ef1""#), "{answer}");
        assert!(answer.contains("nc=00000001") && answer.contains(r#"opaque="5ccc069c403ebaf9f0171e9517f40e41""#));
        // The next request counts up, so its answer differs.
        let next = c.authorize_with(&login, "GET", "/dir/index.html", "0a4f113b");
        assert!(next.contains("nc=00000002") && !next.contains("6629fae49393a05397450978507c4ef1"));
    }

    #[test]
    fn picks_the_md5_auth_challenge_monero_offers() {
        // epee offers MD5-sess and MD5; only plain MD5 with qop=auth is used.
        let sess = r#"Digest qop="auth",algorithm=MD5-sess,realm="monero-rpc",nonce="AAA",stale=false"#;
        let md5 = r#"Digest qop="auth",algorithm=MD5,realm="monero-rpc",nonce="BBB",stale=false"#;
        let c = Challenge::from_headers([sess, md5]).unwrap();
        assert_eq!((c.realm.as_str(), c.nonce.as_str(), c.opaque.as_deref()), ("monero-rpc", "BBB", None));
        assert!(Challenge::from_headers([sess]).is_none());
        assert!(Challenge::from_headers([r#"Basic realm="x""#]).is_none());
        assert!(Challenge::from_headers([r#"Digest realm="x", nonce="y", qop="auth-int""#]).is_none());
    }

    #[test]
    fn logins_and_quoted_values_parse() {
        let l = Login::parse("swap:pa:ss").unwrap();
        assert_eq!((l.user.as_str(), l.password.as_str()), ("swap", "pa:ss"));
        assert!(Login::parse("nocolon").is_none() && Login::parse(":pw").is_none());
        assert!(!format!("{l:?}").contains("pa:ss"), "the password never reaches logs");
        let p = parse_params(r#"realm="a, \"b\"", nonce=xyz , qop="auth""#);
        assert_eq!(p[0], ("realm".into(), r#"a, "b""#.into()));
        assert_eq!(p[1], ("nonce".into(), "xyz".into()));
        assert_eq!(p[2], ("qop".into(), "auth".into()));
    }
}
