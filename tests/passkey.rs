//! The passkey: the challenge's vectors, a software ES256 authenticator
//! enrolling and asserting, each refusal, and the attestation policy.

#![cfg(feature = "passkey")]

use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{BasicConstraints, KeyUsage};
use openssl::x509::{X509, X509NameBuilder};
use plexus_credentials::passkey::{Asserted, Enrolled, PURPOSES, Policy, Verifier, challenge};
use plexus_credentials::{Reason, Refused};
use serde_cbor_2::Value as Cbor;
use sha2::{Digest as _, Sha256};

const RP: &str = "app.example";
const ORIGIN: &str = "https://app.example";

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- the challenge ----------------------------------------------------------

#[test]
fn the_vectors() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/challenge.json")).unwrap();
    let vectors: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
    assert!(vectors.len() >= 4, "at least four vectors");
    for v in &vectors {
        let (purpose, statement) = (v["purpose"].as_str().unwrap(), unhex(v["statement"].as_str().unwrap()));
        assert!(PURPOSES.contains(&purpose), "{purpose}");
        assert_eq!(hex(&challenge(purpose, &statement)), v["challenge"].as_str().unwrap(), "{purpose} over {} bytes", statement.len());
    }
}

/// The same vectors through the Web Crypto function a page copies, when Node
/// is there to run it.
#[test]
fn the_vectors_in_web_crypto() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/challenge.mjs");
    match Command::new("node").arg(script).output() {
        Err(e) => eprintln!("node not run ({e}); the Web Crypto vectors are unchecked here"),
        Ok(out) => assert!(
            out.status.success(),
            "node {script}:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}

#[test]
fn the_rule_is_the_rule() {
    let mut bytes = b"plexus-passkey/1\x00".to_vec();
    bytes.extend(12u16.to_be_bytes());
    bytes.extend(b"machine-join");
    bytes.extend(3u32.to_be_bytes());
    bytes.extend(b"xyz");
    assert_eq!(challenge("machine-join", b"xyz"), <[u8; 32]>::from(Sha256::digest(&bytes)));
    assert_ne!(challenge("sign-in", b"xyz"), challenge("machine-join", b"xyz"));
}

// ---- a software authenticator -------------------------------------------------

fn p256() -> PKey<Private> {
    PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap()).unwrap()
}

fn sign(key: &PKey<Private>, parts: &[&[u8]]) -> Vec<u8> {
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    for part in parts {
        signer.update(part).unwrap();
    }
    signer.sign_to_vec().unwrap()
}

fn client_data(kind: &str, challenge: &[u8; 32], origin: &str, cross_origin: bool) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": kind, "challenge": B64.encode(challenge), "origin": origin, "crossOrigin": cross_origin,
    }))
    .unwrap()
}

/// An ES256 passkey held in software, as Chromium's virtual authenticator
/// holds one.
struct Authenticator {
    key: PKey<Private>,
    id: Vec<u8>,
    aaguid: [u8; 16],
}

/// What `navigator.credentials.get()` answers.
struct Assertion {
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature: Vec<u8>,
}

impl Authenticator {
    fn new(aaguid: [u8; 16]) -> Self {
        let mut id = vec![0; 16];
        openssl::rand::rand_bytes(&mut id).unwrap();
        Self { key: p256(), id, aaguid }
    }

    fn cose(&self) -> Vec<u8> {
        let ec = self.key.ec_key().unwrap();
        let (mut x, mut y) = (BigNum::new().unwrap(), BigNum::new().unwrap());
        ec.public_key().affine_coordinates(ec.group(), &mut x, &mut y, &mut BigNumContext::new().unwrap()).unwrap();
        let key = Cbor::Map(
            [
                (Cbor::Integer(1), Cbor::Integer(2)),
                (Cbor::Integer(3), Cbor::Integer(-7)),
                (Cbor::Integer(-1), Cbor::Integer(1)),
                (Cbor::Integer(-2), Cbor::Bytes(x.to_vec_padded(32).unwrap())),
                (Cbor::Integer(-3), Cbor::Bytes(y.to_vec_padded(32).unwrap())),
            ]
            .into(),
        );
        serde_cbor_2::to_vec(&key).unwrap()
    }

    fn auth_data(&self, rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend(counter.to_be_bytes());
        if flags & AT != 0 {
            data.extend(self.aaguid);
            data.extend((self.id.len() as u16).to_be_bytes());
            data.extend(&self.id);
            data.extend(self.cose());
        }
        data
    }

    /// `navigator.credentials.create()` with no attestation: the
    /// attestation object and the client data.
    fn create(&self, challenge: &[u8; 32], flags: u8) -> (Vec<u8>, Vec<u8>) {
        let client = client_data("webauthn.create", challenge, ORIGIN, false);
        (attestation("none", self.auth_data(RP, flags | AT, 0), Cbor::Map(Default::default())), client)
    }

    /// `navigator.credentials.get()` over `client_data_json`.
    fn get_with(&self, rp_id: &str, flags: u8, counter: u32, client_data_json: Vec<u8>) -> Assertion {
        let authenticator_data = self.auth_data(rp_id, flags, counter);
        let signature = sign(&self.key, &[&authenticator_data, &Sha256::digest(&client_data_json)]);
        Assertion { authenticator_data, client_data_json, signature }
    }

    fn get(&self, challenge: &[u8; 32], flags: u8, counter: u32) -> Assertion {
        self.get_with(RP, flags, counter, client_data("webauthn.get", challenge, ORIGIN, false))
    }
}

fn attestation(fmt: &str, auth_data: Vec<u8>, statement: Cbor) -> Vec<u8> {
    serde_cbor_2::to_vec(&Cbor::Map(
        [
            (Cbor::Text("fmt".into()), Cbor::Text(fmt.into())),
            (Cbor::Text("attStmt".into()), statement),
            (Cbor::Text("authData".into()), Cbor::Bytes(auth_data)),
        ]
        .into(),
    ))
    .unwrap()
}

fn verifier() -> Verifier {
    Verifier::new(RP, &[ORIGIN], &PURPOSES).unwrap()
}

fn assert_with(v: &Verifier, held: &Enrolled, purpose: &str, statement: &[u8], a: &Assertion) -> Result<Asserted, Refused> {
    v.assert(held, purpose, statement, &a.authenticator_data, &a.client_data_json, &a.signature)
}

fn refused_for<T: std::fmt::Debug>(answer: Result<T, Refused>, reason: Reason) {
    match answer {
        Err(r) => assert_eq!(r.reason, reason, "{r}"),
        Ok(ok) => panic!("not refused ({reason} expected): {ok:?}"),
    }
}

const STATEMENT: &[u8] = b"join: device key 0x01, machine key 0x02, nonce 0x03";

/// A passkey enrolled for `machine-pair` over its own statement.
fn enrolled(v: &Verifier, a: &Authenticator) -> Enrolled {
    let (object, client) = a.create(&challenge("machine-pair", b"pair"), UP | UV);
    v.enrol("machine-pair", b"pair", &object, &client).unwrap()
}

// ---- a registration and an assertion -------------------------------------------

#[test]
fn a_registration_and_an_assertion_for_machine_join() {
    let v = verifier();
    let a = Authenticator::new([0; 16]);
    let (object, client) = a.create(&challenge("machine-join", STATEMENT), UP | UV);
    let held = v.enrol("machine-join", STATEMENT, &object, &client).unwrap();
    assert_eq!(held.credential_id, a.id);
    assert_eq!(held.public_key, a.cose());
    assert_eq!((held.sign_count, held.aaguid, held.backup_eligible, held.backed_up), (0, [0; 16], false, false));

    let asserted = assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&challenge("machine-join", STATEMENT), UP | UV, 7)).unwrap();
    assert_eq!(asserted, Asserted { sign_count: 7, backed_up: false });
}

#[test]
fn a_registration_is_refused_for_another_purpose_statement_origin_or_no_verification() {
    let v = verifier();
    let a = Authenticator::new([0; 16]);
    let (object, client) = a.create(&challenge("machine-join", STATEMENT), UP | UV);
    refused_for(v.enrol("machine-pair", STATEMENT, &object, &client), Reason::Challenge);
    refused_for(v.enrol("machine-join", b"another statement", &object, &client), Reason::Challenge);

    let elsewhere = client_data("webauthn.create", &challenge("machine-join", STATEMENT), "https://evil.example", false);
    refused_for(v.enrol("machine-join", STATEMENT, &object, &elsewhere), Reason::WrongAudience);
    let framed = client_data("webauthn.create", &challenge("machine-join", STATEMENT), ORIGIN, true);
    refused_for(v.enrol("machine-join", STATEMENT, &object, &framed), Reason::WrongAudience);
    let get = client_data("webauthn.get", &challenge("machine-join", STATEMENT), ORIGIN, false);
    refused_for(v.enrol("machine-join", STATEMENT, &object, &get), Reason::Malformed);

    let (object, client) = a.create(&challenge("machine-join", STATEMENT), UP);
    refused_for(v.enrol("machine-join", STATEMENT, &object, &client), Reason::Unverified);

    let other_rp = attestation("none", a.auth_data("other.example", UP | UV | AT, 0), Cbor::Map(Default::default()));
    let (_, client) = a.create(&challenge("machine-join", STATEMENT), UP | UV);
    refused_for(v.enrol("machine-join", STATEMENT, &other_rp, &client), Reason::WrongAudience);
}

#[test]
fn an_assertion_is_refused_for_another_purpose_statement_origin_or_no_verification() {
    let v = verifier();
    let a = Authenticator::new([0; 16]);
    let held = enrolled(&v, &a);
    let made = challenge("machine-join", STATEMENT);

    refused_for(assert_with(&v, &held, "machine-pair", STATEMENT, &a.get(&made, UP | UV, 1)), Reason::Challenge);
    refused_for(assert_with(&v, &held, "machine-join", b"another statement", &a.get(&made, UP | UV, 1)), Reason::Challenge);

    let elsewhere = a.get_with(RP, UP | UV, 1, client_data("webauthn.get", &made, "https://evil.example", false));
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &elsewhere), Reason::WrongAudience);
    let subdomain = a.get_with(RP, UP | UV, 1, client_data("webauthn.get", &made, "https://x.app.example", false));
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &subdomain), Reason::WrongAudience);
    let framed = a.get_with(RP, UP | UV, 1, client_data("webauthn.get", &made, ORIGIN, true));
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &framed), Reason::WrongAudience);
    let other_rp = a.get_with("other.example", UP | UV, 1, client_data("webauthn.get", &made, ORIGIN, false));
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &other_rp), Reason::WrongAudience);
    let create = a.get_with(RP, UP | UV, 1, client_data("webauthn.create", &made, ORIGIN, false));
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &create), Reason::Malformed);

    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&made, UP, 1)), Reason::Unverified);
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&made, UV, 1)), Reason::Unverified);

    let mut forged = a.get(&made, UP | UV, 1);
    forged.signature = sign(&p256(), &[&forged.authenticator_data, &Sha256::digest(&forged.client_data_json)]);
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &forged), Reason::Signature);

    // the same assertion, every rule kept, verifies
    assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&made, UP | UV, 1)).unwrap();
}

#[test]
fn a_counter_that_does_not_go_up_is_refused() {
    let v = verifier();
    let a = Authenticator::new([0; 16]);
    let mut held = enrolled(&v, &a);
    let made = challenge("machine-join", STATEMENT);

    let first = a.get(&made, UP | UV, 5);
    let asserted = assert_with(&v, &held, "machine-join", STATEMENT, &first).unwrap();
    held.sign_count = asserted.sign_count;
    held.backed_up = asserted.backed_up;

    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &first), Reason::Replayed);
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&made, UP | UV, 3)), Reason::Replayed);
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&made, UP | UV, 0)), Reason::Replayed);
    assert_eq!(assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&made, UP | UV, 6)).unwrap().sign_count, 6);
}

#[test]
fn a_backup_eligibility_that_changes_is_refused() {
    let v = verifier();
    let a = Authenticator::new([0; 16]);
    let held = enrolled(&v, &a);
    let made = challenge("machine-join", STATEMENT);
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &a.get(&made, UP | UV | BE, 1)), Reason::NotAdmitted);

    // a synced passkey is enrolled as one, and says when it is backed up
    let (object, client) = a.create(&challenge("machine-pair", b"pair"), UP | UV | BE | BS);
    let synced = v.enrol("machine-pair", b"pair", &object, &client).unwrap();
    assert!(synced.backup_eligible && synced.backed_up);
    let asserted = assert_with(&v, &synced, "machine-join", STATEMENT, &a.get(&made, UP | UV | BE, 0)).unwrap();
    assert_eq!(asserted, Asserted { sign_count: 0, backed_up: false });
}

// ---- a sign-in offered as an approval (PASSKEY-1 › challenge) -----------------

#[test]
fn a_sign_in_offered_as_an_approval_is_refused() {
    let v = verifier();
    let a = Authenticator::new([0; 16]);
    let held = enrolled(&v, &a);
    let sign_in = a.get(&challenge("sign-in", STATEMENT), UP | UV, 1);
    assert_with(&v, &held, "sign-in", STATEMENT, &sign_in).unwrap();
    refused_for(assert_with(&v, &held, "machine-join", STATEMENT, &sign_in), Reason::Challenge);

    // a verifier built for sign-in alone takes no machine's purpose at all
    let signin_only = Verifier::new(RP, &[ORIGIN], &["sign-in"]).unwrap();
    let join = a.get(&challenge("machine-join", STATEMENT), UP | UV, 2);
    refused_for(assert_with(&signin_only, &held, "machine-join", STATEMENT, &join), Reason::WrongAudience);
}

#[test]
fn a_verifier_is_built_with_a_closed_list_of_purposes_and_exact_origins() {
    assert!(Verifier::new(RP, &[ORIGIN], &["admin"]).is_err());
    assert!(Verifier::new(RP, &[ORIGIN], &["Sign-In"]).is_err());
    assert!(Verifier::new(RP, &[ORIGIN], &[]).is_err());
    assert!(Verifier::new(RP, &[], &["sign-in"]).is_err());
    assert!(Verifier::new(RP, &["https://app.example/"], &["sign-in"]).is_err());
    assert!(Verifier::new(RP, &["https://app.example/path"], &["sign-in"]).is_err());
    assert!(Verifier::new(RP, &["http://app.example"], &["sign-in"]).is_err());
    assert!(Verifier::new(RP, &["https://other.example"], &["sign-in"]).is_err());
    assert!(Verifier::new("https://app.example", &[ORIGIN], &["sign-in"]).is_err());
    assert!(Verifier::new("App.Example", &[ORIGIN], &["sign-in"]).is_err());
    assert!(Verifier::new("127.0.0.1", &["http://127.0.0.1:4000"], &["sign-in"]).is_err());

    Verifier::new(RP, &[ORIGIN, "https://login.app.example", "https://app.example:8443"], &["sign-in"]).unwrap();
    Verifier::new("localhost", &["http://localhost:4451"], &["machine-pair", "machine-join"]).unwrap();
}

// ---- what is kept -------------------------------------------------------------

#[test]
fn enrolled_is_kept_as_json() {
    let v = verifier();
    let held = enrolled(&v, &Authenticator::new(*b"0123456789abcdef"));
    let json = serde_json::to_value(&held).unwrap();
    assert_eq!(json["credential_id"], B64.encode(&held.credential_id));
    assert_eq!(json["aaguid"], "30313233-3435-3637-3839-616263646566");
    assert_eq!(serde_json::from_value::<Enrolled>(json).unwrap(), held);
}

/// What the relay's pairing kept before (a webauthn-rs-core `Credential`
/// as JSON) asserts as the same passkey.
#[test]
fn a_credential_the_relay_kept_reads_as_enrolled() {
    use webauthn_rs_core::proto::*;
    let v = verifier();
    let a = Authenticator::new([0; 16]);
    let held = enrolled(&v, &a);
    let value: Cbor = serde_cbor_2::from_slice(&held.public_key).unwrap();
    let old = Credential {
        cred_id: held.credential_id.clone().into(),
        cred: COSEKey::try_from(&value).unwrap(),
        counter: 4,
        transports: None,
        user_verified: true,
        backup_eligible: false,
        backup_state: false,
        registration_policy: UserVerificationPolicy::Required,
        extensions: RegisteredExtensions::none(),
        attestation: ParsedAttestation { data: ParsedAttestationData::None, metadata: AttestationMetadata::None },
        attestation_format: AttestationFormat::None,
    };
    let read = Enrolled::from_webauthn_rs_credential(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert_eq!(read, Enrolled { sign_count: 4, ..held.clone() });
    let made = challenge("machine-join", STATEMENT);
    refused_for(assert_with(&v, &read, "machine-join", STATEMENT, &a.get(&made, UP | UV, 4)), Reason::Replayed);
    assert_with(&v, &read, "machine-join", STATEMENT, &a.get(&made, UP | UV, 5)).unwrap();
}

// ---- an authenticator not on the policy ----------------------------------------

/// A synthetic manufacturer: a root CA and a model's attestation key under it.
struct Authority {
    root: X509,
    leaf: X509,
    key: PKey<Private>,
}

fn certificate(key: &PKey<Private>, issuer: Option<(&X509, &PKey<Private>)>) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    let cn = if issuer.is_some() { "Test model" } else { "Test root" };
    for (field, value) in [("C", "US"), ("O", "Synthetic test"), ("OU", "Authenticator Attestation"), ("CN", cn)] {
        name.append_entry_by_text(field, value).unwrap();
    }
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(if issuer.is_some() { 2 } else { 1 }).unwrap()).unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(issuer.map_or(&*name, |(root, _)| root.subject_name())).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    cert.set_pubkey(key).unwrap();
    let mut constraints = BasicConstraints::new();
    let mut usage = KeyUsage::new();
    if issuer.is_none() {
        constraints.ca();
        usage.key_cert_sign();
    } else {
        usage.digital_signature();
    }
    cert.append_extension(constraints.critical().build().unwrap()).unwrap();
    cert.append_extension(usage.critical().build().unwrap()).unwrap();
    cert.sign(issuer.map_or(key, |(_, key)| key), MessageDigest::sha256()).unwrap();
    cert.build()
}

impl Authority {
    fn new() -> Self {
        let ca = p256();
        let root = certificate(&ca, None);
        let key = p256();
        let leaf = certificate(&key, Some((&root, &ca)));
        Self { root, leaf, key }
    }

    fn pem(&self) -> Vec<u8> {
        self.root.to_pem().unwrap()
    }

    /// `navigator.credentials.create()` with `attestation: "direct"`: a
    /// packed attestation by this manufacturer's model key.
    fn create(&self, a: &Authenticator, challenge: &[u8; 32], flags: u8) -> (Vec<u8>, Vec<u8>) {
        let client = client_data("webauthn.create", challenge, ORIGIN, false);
        let data = a.auth_data(RP, flags | AT, 0);
        let statement = Cbor::Map(
            [
                (Cbor::Text("alg".into()), Cbor::Integer(-7)),
                (Cbor::Text("sig".into()), Cbor::Bytes(sign(&self.key, &[&data, &Sha256::digest(&client)]))),
                (Cbor::Text("x5c".into()), Cbor::Array(vec![Cbor::Bytes(self.leaf.to_der().unwrap())])),
            ]
            .into(),
        );
        (attestation("packed", data, statement), client)
    }
}

const MODEL: [u8; 16] = *b"model-on-policy!";
const OTHER_MODEL: [u8; 16] = *b"model-off-policy";

#[test]
fn the_policy_admits_its_model_and_refuses_another() {
    let maker = Authority::new();
    let pem = maker.pem();
    let v = verifier().with_attestation_policy(Policy::new(&[(MODEL, &pem)]).unwrap());
    assert!(v.requires_attestation());
    let made = challenge("machine-pair", b"pair");

    let listed = Authenticator::new(MODEL);
    let (object, client) = maker.create(&listed, &made, UP | UV);
    let held = v.enrol("machine-pair", b"pair", &object, &client).unwrap();
    assert_eq!(held.aaguid, MODEL);
    assert_eq!(
        assert_with(&v, &held, "machine-join", STATEMENT, &listed.get(&challenge("machine-join", STATEMENT), UP | UV, 1)).unwrap().sign_count,
        1
    );

    // another model by the same maker
    let other = Authenticator::new(OTHER_MODEL);
    let (object, client) = maker.create(&other, &made, UP | UV);
    refused_for(v.enrol("machine-pair", b"pair", &object, &client), Reason::NotAdmitted);

    // the listed model's AAGUID, attested by another maker
    let (object, client) = Authority::new().create(&listed, &made, UP | UV);
    refused_for(v.enrol("machine-pair", b"pair", &object, &client), Reason::NotAdmitted);

    // no attestation at all
    let (object, client) = listed.create(&made, UP | UV);
    refused_for(v.enrol("machine-pair", b"pair", &object, &client), Reason::NotAdmitted);

    // the listed model, as a passkey that may be synced
    let (object, client) = maker.create(&listed, &made, UP | UV | BE);
    refused_for(v.enrol("machine-pair", b"pair", &object, &client), Reason::NotAdmitted);

    // the same verifier without the policy takes any of them
    let open = verifier();
    let (object, client) = maker.create(&other, &made, UP | UV);
    assert_eq!(open.enrol("machine-pair", b"pair", &object, &client).unwrap().aaguid, OTHER_MODEL);
}

#[test]
fn a_policy_is_read_from_rows() {
    let maker = Authority::new();
    let dir = std::env::temp_dir().join(format!("plexus-passkey-policy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("root.pem"), maker.pem()).unwrap();
    let model = uuid::Uuid::from_bytes(MODEL);
    std::fs::write(dir.join("policy.json"), format!(r#"[{{"aaguid":"{model}","ca_pem":"root.pem"}}]"#)).unwrap();
    let v = verifier().with_attestation_policy(Policy::read(&dir.join("policy.json")).unwrap());
    let (object, client) = maker.create(&Authenticator::new(MODEL), &challenge("machine-pair", b"pair"), UP | UV);
    v.enrol("machine-pair", b"pair", &object, &client).unwrap();

    std::fs::write(dir.join("empty.json"), "[]").unwrap();
    assert!(Policy::read(&dir.join("empty.json")).is_err());
    std::fs::write(dir.join("leaf.pem"), maker.leaf.to_pem().unwrap()).unwrap();
    std::fs::write(dir.join("leaf.json"), format!(r#"[{{"aaguid":"{model}","ca_pem":"leaf.pem"}}]"#)).unwrap();
    assert!(Policy::read(&dir.join("leaf.json")).is_err(), "a certificate that is not a CA");
    assert!(Policy::new(&[([0; 16], &maker.pem())]).is_err(), "a nil AAGUID");
    for file in ["root.pem", "policy.json", "empty.json", "leaf.pem", "leaf.json"] {
        std::fs::remove_file(dir.join(file)).unwrap();
    }
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn a_verifier_is_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Verifier>();
    shared::<Policy>();
    shared::<Enrolled>();
}
