//! Each kind is a feature of its own: the package builds with that feature
//! alone, and the build holds none of another kind's dependencies.
//!
//! The dependency tree is cargo's own (`cargo tree`), over what a build
//! links: normal dependencies, with no test's.

use std::collections::BTreeSet;
use std::process::Command;

const KINDS: [&str; 5] = ["key", "oidc", "idp", "nostr", "passkey"];

/// What only a token kind needs: reading a JWT, and asking an issuer for its
/// keys over HTTP.
const JWT_AND_HTTP: [&str; 9] = ["jsonwebtoken", "reqwest", "hyper", "hyper-util", "hyper-rustls", "http", "rustls", "ring", "tokio"];
/// What only the nostr kind needs.
const NOSTR: [&str; 4] = ["nostr", "secp256k1", "secp256k1-sys", "bech32"];
/// What only the key kind needs.
const ED25519: [&str; 3] = ["ed25519-dalek", "ed25519", "curve25519-dalek"];

fn cargo(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo runs")
}

/// The names of every package a build with exactly `features` links.
fn tree(features: &str) -> BTreeSet<String> {
    let out = cargo(&["tree", "--locked", "--edges", "normal", "--prefix", "none", "--format", "{p}", "--no-default-features", "--features", features]);
    assert!(out.status.success(), "cargo tree --features {features:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

fn holds_none(features: &str, tree: &BTreeSet<String>, of: &[&str], what: &str) {
    let found: Vec<&str> = of.iter().copied().filter(|name| tree.contains(*name)).collect();
    assert!(found.is_empty(), "a build with `{features}` alone holds {what}: {found:?}");
}

#[test]
fn no_kind_is_on_unless_named() {
    let bare = tree("");
    assert_eq!(bare.into_iter().collect::<Vec<_>>(), ["plexus-credentials"], "with no feature, the package depends on nothing");

    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(manifest.contains("\ndefault = []\n"), "no feature is on by default");
    // every dependency a build can link is optional: a kind's feature names it
    let deps = manifest.split("\n[dependencies]\n").nth(1).unwrap().split("\n[").next().unwrap();
    for line in deps.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
        assert!(line.contains("optional = true"), "a dependency every build links: {line}");
    }
}

#[test]
fn key_alone_holds_no_jwt_http_client_or_nostr_crate() {
    let tree = tree("key");
    assert!(tree.contains("ed25519-dalek"), "{tree:?}");
    holds_none("key", &tree, &JWT_AND_HTTP, "a JWT or HTTP crate");
    holds_none("key", &tree, &NOSTR, "a nostr crate");
    holds_none("key", &tree, &["url"], "a URL parser");
}

#[test]
fn a_token_kind_alone_holds_no_other_kinds_crates() {
    for kind in ["oidc", "idp"] {
        let tree = tree(kind);
        assert!(tree.contains("jsonwebtoken") && tree.contains("reqwest"), "{kind}: {tree:?}");
        holds_none(kind, &tree, &NOSTR, "a nostr crate");
        holds_none(kind, &tree, &ED25519, "the key kind's crates");
    }
}

#[test]
fn nostr_alone_holds_no_other_kinds_crates() {
    let tree = tree("nostr");
    assert!(tree.contains("nostr"), "{tree:?}");
    holds_none("nostr", &tree, &JWT_AND_HTTP, "a JWT or HTTP crate");
    holds_none("nostr", &tree, &ED25519, "the key kind's crates");
}

#[test]
fn passkey_alone_holds_no_other_kinds_crates() {
    let tree = tree("passkey");
    assert!(tree.contains("webauthn-rs-core"), "{tree:?}");
    holds_none("passkey", &tree, &JWT_AND_HTTP, "a JWT or HTTP crate");
    holds_none("passkey", &tree, &NOSTR, "a nostr crate");
    holds_none("passkey", &tree, &ED25519, "the key kind's crates");
}

#[test]
fn no_build_depends_on_anything_of_plexus() {
    let all = tree(&KINDS.join(","));
    let plexus: Vec<&String> = all.iter().filter(|name| name.starts_with("plexus") && *name != "plexus-credentials").collect();
    assert!(plexus.is_empty(), "the package depends on {plexus:?}");
}

#[test]
fn each_feature_builds_alone() {
    for features in ["", "key", "oidc", "idp", "nostr", "passkey"] {
        let out = cargo(&["check", "--locked", "--lib", "--quiet", "--no-default-features", "--features", features]);
        assert!(out.status.success(), "cargo check --features {features:?}:\n{}", String::from_utf8_lossy(&out.stderr));
    }
}
