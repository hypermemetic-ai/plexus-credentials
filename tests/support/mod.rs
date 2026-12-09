//! A local issuer for the tests: discovery and a key set served over HTTP
//! on a loopback port the system picks, and tokens signed with the two test
//! keys in `fixtures/`. No test asks a real provider anything.

#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PEMS: [&str; 2] = [include_str!("../fixtures/key-1.pem"), include_str!("../fixtures/key-2.pem")];
const JWKS: [&str; 2] = [include_str!("../fixtures/key-1.jwk.json"), include_str!("../fixtures/key-2.jwk.json")];

/// Which of the two test keys.
#[derive(Clone, Copy)]
pub enum TestKey {
    One = 0,
    Two = 1,
}

struct Published {
    /// The key ids published, and which test key each is.
    keys: Vec<(String, TestKey)>,
    /// What the discovery document says its issuer is.
    says_issuer: String,
    cache_control: Option<String>,
}

pub struct LocalIssuer {
    /// The issuer's URL: `http://127.0.0.1:<port><path>`.
    pub url: String,
    published: Arc<Mutex<Published>>,
    pub discovery_hits: Arc<AtomicUsize>,
    pub jwks_hits: Arc<AtomicUsize>,
}

impl LocalIssuer {
    /// An issuer at the root of a fresh port, publishing test key one as
    /// `kid`.
    pub async fn start(kid: &str) -> Self {
        Self::start_at("", kid).await
    }

    /// An issuer under `path` (`/user_management/client_x`, or none).
    pub async fn start_at(path: &'static str, kid: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{path}", listener.local_addr().unwrap());
        let published = Arc::new(Mutex::new(Published {
            keys: vec![(kid.to_string(), TestKey::One)],
            says_issuer: url.clone(),
            cache_control: None,
        }));
        let discovery_hits = Arc::new(AtomicUsize::new(0));
        let jwks_hits = Arc::new(AtomicUsize::new(0));

        let (base, state, dh, jh) = (url.clone(), published.clone(), discovery_hits.clone(), jwks_hits.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let (base, state, dh, jh) = (base.clone(), state.clone(), dh.clone(), jh.clone());
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 2048];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let request = String::from_utf8_lossy(&request).to_string();
                    let target = request.split_whitespace().nth(1).unwrap_or("");
                    let (status, body, cache) = {
                        let p = state.lock().unwrap();
                        match target.strip_prefix(path) {
                            Some("/.well-known/openid-configuration") => {
                                dh.fetch_add(1, Ordering::SeqCst);
                                let doc = json!({ "issuer": p.says_issuer, "jwks_uri": format!("{base}/jwks.json") });
                                ("200 OK", doc.to_string(), None)
                            }
                            Some("/jwks.json") => {
                                jh.fetch_add(1, Ordering::SeqCst);
                                let keys: Vec<Value> = p
                                    .keys
                                    .iter()
                                    .map(|(kid, key)| {
                                        let mut jwk: Value = serde_json::from_str(JWKS[*key as usize]).unwrap();
                                        jwk["kid"] = json!(kid);
                                        jwk
                                    })
                                    .collect();
                                ("200 OK", json!({ "keys": keys }).to_string(), p.cache_control.clone())
                            }
                            _ => ("404 Not Found", String::new(), None),
                        }
                    };
                    let cache = cache.map(|c| format!("Cache-Control: {c}\r\n")).unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\n{cache}Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(response.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        Self { url, published, discovery_hits, jwks_hits }
    }

    /// Publish these keys from now on, and no others.
    pub fn publish(&self, keys: &[(&str, TestKey)]) {
        self.published.lock().unwrap().keys = keys.iter().map(|(kid, key)| (kid.to_string(), *key)).collect();
    }

    /// Have the discovery document name `issuer` as its own.
    pub fn say_issuer(&self, issuer: &str) {
        self.published.lock().unwrap().says_issuer = issuer.to_string();
    }

    pub fn jwks_fetches(&self) -> usize {
        self.jwks_hits.load(Ordering::SeqCst)
    }
}

/// A loopback address nothing listens on.
pub async fn closed_port() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("http://{}", listener.local_addr().unwrap())
}

/// An RS256 token with these claims, its header naming `kid`, signed with
/// `key`.
pub fn mint(kid: &str, key: TestKey, claims: Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.into());
    encode(&header, &claims, &EncodingKey::from_rsa_pem(PEMS[key as usize].as_bytes()).unwrap()).unwrap()
}

/// As [`mint`], with a header of the caller's making.
pub fn mint_with(header: Header, key: &EncodingKey, claims: Value) -> String {
    encode(&header, &claims, key).unwrap()
}

/// The time, in seconds since the epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}
