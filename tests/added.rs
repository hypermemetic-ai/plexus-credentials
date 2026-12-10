//! A kind is added as a new module behind a new feature, and no existing
//! kind's file changes: nothing in the package lists the kinds, and no kind
//! names another.

use plexus_credentials::{Kind, Reason, Refused, Verifying};

/// A kind this package has never heard of, written as a new one would be:
/// a type, and the one trait.
struct Passkey {
    known: Vec<(&'static str, &'static str)>,
}

impl Kind for Passkey {
    fn name(&self) -> &str {
        "passkey"
    }

    fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
        Box::pin(async move {
            let Some(assertion) = credential.strip_prefix("passkey.") else {
                return Err(Refused::new(Reason::NotThisKind, "not a passkey assertion"));
            };
            if at > 1_800_000_000 {
                return Err(Refused::new(Reason::Expired, "the challenge is past its time"));
            }
            self.known
                .iter()
                .find(|(a, _)| *a == assertion)
                .map(|(_, id)| format!("passkey:{id}"))
                .ok_or_else(|| Refused::new(Reason::Signature, "no credential signs this"))
        })
    }
}

/// Another, to stand beside it.
struct Ticket;

impl Kind for Ticket {
    fn name(&self) -> &str {
        "ticket"
    }

    fn verify<'a>(&'a self, credential: &'a str, _at: i64) -> Verifying<'a> {
        Box::pin(async move {
            match credential.strip_prefix("ticket.") {
                Some(holder) => Ok(format!("ticket:{holder}")),
                None => Err(Refused::new(Reason::NotThisKind, "not a ticket")),
            }
        })
    }
}

/// How an application tries its kinds: the first that takes the credential
/// answers for it.
async fn principal(kinds: &[Box<dyn Kind>], credential: &str, at: i64) -> Result<String, Refused> {
    for kind in kinds {
        match kind.verify(credential, at).await {
            Err(r) if r.reason == Reason::NotThisKind => continue,
            answer => return answer,
        }
    }
    Err(Refused::new(Reason::NotThisKind, "no kind takes this credential"))
}

#[tokio::test]
async fn a_new_kind_is_one_type_and_stands_beside_the_others() {
    let kinds: Vec<Box<dyn Kind>> = vec![Box::new(Ticket), Box::new(Passkey { known: vec![("a1b2", "ada")] })];
    assert_eq!(kinds.iter().map(|k| k.name()).collect::<Vec<_>>(), ["ticket", "passkey"]);
    let at = 1_791_600_000;
    assert_eq!(principal(&kinds, "passkey.a1b2", at).await.unwrap(), "passkey:ada");
    assert_eq!(principal(&kinds, "ticket.bo", at).await.unwrap(), "ticket:bo");
    // the kind that takes a credential answers for it; nobody after it is asked
    assert_eq!(principal(&kinds, "passkey.zzzz", at).await.unwrap_err().reason, Reason::Signature);
    assert_eq!(principal(&kinds, "passkey.a1b2", 1_900_000_000).await.unwrap_err().reason, Reason::Expired);
    assert_eq!(principal(&kinds, "something else", at).await.unwrap_err().reason, Reason::NotThisKind);
}

#[tokio::test]
async fn a_kind_that_says_nothing_of_an_end_answers_none() {
    // written against `verify` alone, as a kind was before an end could be said
    let proved = Ticket.prove("ticket.bo", 1_791_600_000).await.unwrap();
    assert_eq!((proved.principal.as_str(), proved.ends), ("ticket:bo", None));
    assert_eq!(Ticket.prove("nothing", 0).await.unwrap_err().reason, Reason::NotThisKind);
    // and one that knows its end says it, by the one other method
    struct Pass;
    impl Kind for Pass {
        fn name(&self) -> &str {
            "pass"
        }
        fn verify<'a>(&'a self, credential: &'a str, at: i64) -> Verifying<'a> {
            let proving = self.prove(credential, at);
            Box::pin(async move { Ok(proving.await?.principal) })
        }
        fn prove<'a>(&'a self, credential: &'a str, at: i64) -> plexus_credentials::Proving<'a> {
            Box::pin(async move {
                match credential.strip_prefix("pass.") {
                    Some(holder) => Ok(plexus_credentials::Proved::until(format!("pass:{holder}"), at + 300)),
                    None => Err(Refused::new(Reason::NotThisKind, "not a pass")),
                }
            })
        }
    }
    let kinds: Vec<Box<dyn Kind>> = vec![Box::new(Ticket), Box::new(Pass)];
    assert_eq!(kinds[1].prove("pass.ada", 100).await.unwrap().ends, Some(400));
    assert_eq!(kinds[1].verify("pass.ada", 100).await.unwrap(), "pass:ada");
    assert_eq!(kinds[0].prove("ticket.bo", 100).await.unwrap(), plexus_credentials::Proved::new("ticket:bo"));
}

/// Every feature's module, the passkey's among them: it is not a [`Kind`]
/// (a round trip, not one string presented), and is added the same way.
const KINDS: [&str; 5] = ["idp", "key", "nostr", "oidc", "passkey"];

fn source(file: &str) -> String {
    std::fs::read_to_string(format!("{}/src/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn every_kind_is_one_file_and_one_line_of_the_root() {
    let root = source("lib.rs");
    let mut modules: Vec<String> = Vec::new();
    let mut lines = root.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(feature) = line.strip_prefix("#[cfg(feature = \"").and_then(|l| l.strip_suffix("\")]")) {
            // a kind's feature gates one thing in the root: its module
            assert_eq!(lines.peek().copied(), Some(format!("pub mod {feature};").as_str()), "after {line}");
            modules.push(feature.to_string());
        }
    }
    assert_eq!(modules, KINDS, "the kinds the root declares");
    // outside its docs, the root says nothing more of any kind: no list of
    // kinds to extend, no type of one named
    let code: String = root.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    for kind in KINDS {
        let mentions = code.matches(&format!("{kind}::")).count() + code.matches(&format!("mod {kind};")).count();
        assert_eq!(mentions, 1, "`{kind}` in the root's code");
    }
}

#[test]
fn no_kinds_file_names_another_kind() {
    for kind in KINDS {
        let file = source(&format!("{kind}.rs"));
        for other in KINDS.iter().filter(|o| **o != kind) {
            for path in [format!("crate::{other}"), format!("super::{other}"), format!("feature = \"{other}\"")] {
                assert!(!file.contains(&path), "src/{kind}.rs names `{path}`");
            }
        }
    }
    // what the token kinds share is not a kind, and names none
    let shared = source("rs256.rs");
    for kind in KINDS {
        assert!(!shared.contains(&format!("crate::{kind}")), "src/rs256.rs names `crate::{kind}`");
    }
}

#[test]
fn a_kinds_feature_names_only_dependencies() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let features = manifest.split("\n[features]\n").nth(1).unwrap().split("\n[").next().unwrap();
    let mut seen = Vec::new();
    for line in features.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
        let (name, list) = line.split_once(" = ").unwrap();
        if name == "default" {
            continue;
        }
        seen.push(name);
        for item in list.trim_matches(['[', ']']).split(", ").filter(|i| !i.is_empty()) {
            // never another feature: turning a kind on turns no other kind on
            assert!(item.trim_matches('"').starts_with("dep:"), "feature `{name}` turns on {item}");
        }
    }
    seen.sort();
    assert_eq!(seen, KINDS);
}
