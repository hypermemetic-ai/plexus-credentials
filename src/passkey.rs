//! A passkey (WebAuthn): its registration and its assertions verified over a
//! challenge that names what it is for.
//!
//! A passkey is not one string presented, so this is not a [`crate::Kind`]:
//! it is a round trip that whoever serves the page or runs the machine
//! drives. This module is the checking half of it, with no HTTP and no async
//! runtime: [`challenge`] says what the authenticator signs, [`Verifier`]
//! checks what came back, [`Enrolled`] is what the caller keeps.
//!
//! # The challenge
//!
//! A passkey never signs a raw challenge. What goes to the authenticator as
//! `challenge` (and what `clientDataJSON` then carries) is
//!
//! ```text
//! SHA-256( "plexus-passkey/1" || 0x00 || u16_be(len(purpose)) || purpose
//!          || u32_be(len(statement)) || statement )
//! ```
//!
//! `purpose` is one of [`PURPOSES`]; `statement` is bytes the purpose
//! defines, and should carry the caller's own nonce. A verifier recomputes
//! the challenge from the purpose it expects and refuses any other, so a
//! signature made to sign in cannot verify as a machine's approval, whoever
//! chose the statement's bytes.
//!
//! # What the caller keeps
//!
//! A verifier keeps nothing. Who holds which [`Enrolled`], finding it by the
//! assertion's credential id, keeping the counter [`Verifier::assert`]
//! answers, and using a statement once are the caller's.

use std::fmt;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;
use webauthn_attestation_ca::{AttestationCaList, AttestationCaListBuilder};
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::error::WebauthnError;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AttestationFormat, AttestationMetadata, AuthenticatorAssertionResponseRaw,
    AuthenticatorAttestationResponseRaw, COSEAlgorithm, COSEKey, COSEKeyType, Credential, ECDSACurve, ParsedAttestation,
    ParsedAttestationData, PublicKeyCredential, RegisterPublicKeyCredential, RegisteredExtensions, UserVerificationPolicy,
};

use crate::{BadConfig, Reason, Refused};

/// The fixed label every challenge is hashed under.
pub const LABEL: &[u8] = b"plexus-passkey/1";

/// The closed list of purposes. A verifier is built with the ones it
/// accepts, and refuses every other; a new purpose is added here.
///
/// - `sign-in`: a person signs in to a service. The statement is the
///   service's own (its nonce, at least).
/// - `machine-pair`: the first device pairs with a machine.
/// - `machine-join`: a further device joins a machine's group.
pub const PURPOSES: [&str; 3] = ["sign-in", "machine-pair", "machine-join"];

/// The challenge an authenticator is given for `statement` made for
/// `purpose`: the rule above, and nothing else.
///
/// This is the byte rule alone and takes any purpose; whether a verifier
/// accepts it is the verifier's to say.
///
/// # Panics
///
/// When `purpose` is longer than 65,535 bytes or `statement` longer than
/// 4 GiB, which no length field can say.
pub fn challenge(purpose: &str, statement: &[u8]) -> [u8; 32] {
    let purpose_len = u16::try_from(purpose.len()).expect("a purpose is at most 65,535 bytes");
    let statement_len = u32::try_from(statement.len()).expect("a statement is at most 4 GiB");
    Sha256::new()
        .chain_update(LABEL)
        .chain_update([0u8])
        .chain_update(purpose_len.to_be_bytes())
        .chain_update(purpose.as_bytes())
        .chain_update(statement_len.to_be_bytes())
        .chain_update(statement)
        .finalize()
        .into()
}

/// Where registrations and assertions are accepted from, for which purposes,
/// and from which authenticators.
pub struct Verifier {
    core: WebauthnCore,
    origins: Vec<String>,
    purposes: Vec<&'static str>,
    policy: Option<Policy>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("origins", &self.origins)
            .field("purposes", &self.purposes)
            .field("policy", &self.policy.is_some())
            .finish()
    }
}

impl Verifier {
    /// A verifier for the relying party `rp_id` (a domain: `app.example`,
    /// `localhost`), accepting `clientDataJSON` from exactly the `origins`
    /// given (`https://app.example`, or `http://localhost:PORT`), for the
    /// `purposes` given, each one of [`PURPOSES`].
    ///
    /// Refused: an rp id that is not a domain; no origin, or one that is not
    /// an origin alone (a path, a trailing `/`), not https (but for
    /// `localhost`), or not the rp id or under it; no purpose, or one not on
    /// the list.
    pub fn new(rp_id: &str, origins: &[&str], purposes: &[&str]) -> Result<Verifier, BadConfig> {
        let bad = |what: String| Err(BadConfig(format!("passkey: {what}")));
        let parsed = Url::parse(&format!("https://{rp_id}/")).ok();
        let domain = parsed.as_ref().and_then(|u| u.domain()).map(str::to_string);
        if rp_id.is_empty() || domain.as_deref() != Some(rp_id) {
            return bad(format!("rp id {rp_id:?} is not a domain in lower case"));
        }
        if origins.is_empty() {
            return bad("no origin".into());
        }
        let mut urls = Vec::new();
        for origin in origins {
            let Ok(url) = Url::parse(origin) else { return bad(format!("origin {origin:?} does not parse")) };
            if url.origin().ascii_serialization() != *origin {
                return bad(format!("{origin:?} is not an origin alone (scheme, host and port, no path)"));
            }
            let host = url.host_str().unwrap_or_default();
            let secure = url.scheme() == "https" || (url.scheme() == "http" && host == "localhost");
            if !secure {
                return bad(format!("origin {origin:?} is not https"));
            }
            if host != rp_id && !host.ends_with(&format!(".{rp_id}")) {
                return bad(format!("origin {origin:?} is not {rp_id} or under it"));
            }
            urls.push(url);
        }
        if purposes.is_empty() {
            return bad("no purpose".into());
        }
        let mut accepted = Vec::new();
        for purpose in purposes {
            let Some(known) = PURPOSES.iter().find(|p| *p == purpose) else {
                return bad(format!("purpose {purpose:?} is not one of {PURPOSES:?}"));
            };
            accepted.push(*known);
        }
        let core = WebauthnCore::new_unsafe_experts_only(
            "plexus",
            rp_id,
            urls,
            std::time::Duration::from_secs(300),
            Some(false),
            Some(false),
        );
        Ok(Verifier { core, origins: origins.iter().map(|o| o.to_string()).collect(), purposes: accepted, policy: None })
    }

    /// The same verifier, admitting only the authenticators `policy` names.
    /// A page asks such an authenticator for `attestation: "direct"`.
    pub fn with_attestation_policy(self, policy: Policy) -> Verifier {
        Verifier { policy: Some(policy), ..self }
    }

    /// Whether this verifier holds an attestation policy, so that a page
    /// asks for `attestation: "direct"` and a synced passkey is refused.
    pub fn requires_attestation(&self) -> bool {
        self.policy.is_some()
    }

    /// A registration made for `challenge(purpose, statement)`: the
    /// `attestationObject` and `clientDataJSON` of what
    /// `navigator.credentials.create()` answered, user present and
    /// verified, an ES256 or RS256 key.
    pub fn enrol(
        &self,
        purpose: &str,
        statement: &[u8],
        attestation_object: &[u8],
        client_data_json: &[u8],
    ) -> Result<Enrolled, Refused> {
        let expected = self.expected(purpose, statement)?;
        self.client_data(client_data_json, "webauthn.create", &expected)?;
        let made = AuthData::of_attestation(attestation_object)?;

        let mut builder = self
            .core
            .new_challenge_register_builder(b"plexus-passkey", "plexus-passkey", "plexus-passkey")
            .map_err(refused)?
            .user_verification_policy(UserVerificationPolicy::Required)
            .credential_algorithms(COSEAlgorithm::secure_algs());
        if self.policy.is_some() {
            builder = builder
                .attestation(AttestationConveyancePreference::Direct)
                .reject_synchronised_authenticators(true);
        }
        let (_, state) = self.core.generate_challenge_register(builder).map_err(refused)?;
        let response = RegisterPublicKeyCredential {
            id: B64.encode(&made.credential_id),
            raw_id: made.credential_id.clone().into(),
            type_: "public-key".into(),
            extensions: Default::default(),
            response: AuthenticatorAttestationResponseRaw {
                attestation_object: attestation_object.to_vec().into(),
                client_data_json: client_data_json.to_vec().into(),
                transports: None,
            },
        };
        let cas = self.policy.as_ref().map(|p| &p.cas);
        let credential = self.core.register_credential(&response, &bind(state, &expected)?, cas).map_err(refused)?;

        if !credential.user_verified {
            return Err(Refused::new(Reason::Unverified, "the user was not verified"));
        }
        if self.policy.is_some() && (credential.backup_eligible || credential.backup_state) {
            return Err(Refused::new(Reason::NotAdmitted, "a passkey that may be backed up is not on the policy"));
        }
        let key = cose_key(&made.public_key)?;
        if credential.cred_id.as_slice() != made.credential_id || credential.cred != key {
            return Err(Refused::new(Reason::Malformed, "the attested credential data does not read the same twice"));
        }
        Ok(Enrolled {
            credential_id: made.credential_id,
            public_key: made.public_key,
            sign_count: credential.counter,
            aaguid: made.aaguid,
            backup_eligible: credential.backup_eligible,
            backed_up: credential.backup_state,
        })
    }

    /// An assertion by `held` over `challenge(purpose, statement)`: the
    /// `authenticatorData`, `clientDataJSON` and `signature` of what
    /// `navigator.credentials.get()` answered. User present and verified,
    /// the counter not gone backwards. Answers the counter and backup state
    /// to keep in `held`.
    ///
    /// `held` is the caller's to find, by the credential id the assertion
    /// came with (`rawId`): this checks the signature with its key.
    pub fn assert(
        &self,
        held: &Enrolled,
        purpose: &str,
        statement: &[u8],
        authenticator_data: &[u8],
        client_data_json: &[u8],
        signature: &[u8],
    ) -> Result<Asserted, Refused> {
        let expected = self.expected(purpose, statement)?;
        self.client_data(client_data_json, "webauthn.get", &expected)?;
        if self.policy.is_some() && held.backup_eligible {
            return Err(Refused::new(Reason::NotAdmitted, "a passkey that may be backed up is not on the policy"));
        }
        let credential = held.credential()?;
        let builder = self
            .core
            .new_challenge_authenticate_builder(vec![credential], Some(UserVerificationPolicy::Required))
            .map_err(refused)?;
        let (_, state) = self.core.generate_challenge_authenticate(builder).map_err(refused)?;
        let response = PublicKeyCredential {
            id: B64.encode(&held.credential_id),
            raw_id: held.credential_id.clone().into(),
            type_: "public-key".into(),
            extensions: Default::default(),
            response: AuthenticatorAssertionResponseRaw {
                authenticator_data: authenticator_data.to_vec().into(),
                client_data_json: client_data_json.to_vec().into(),
                signature: signature.to_vec().into(),
                user_handle: None,
            },
        };
        let observed = self.core.authenticate_credential(&response, &bind(state, &expected)?).map_err(refused)?;
        if !observed.user_verified() {
            return Err(Refused::new(Reason::Unverified, "the user was not verified"));
        }
        if self.policy.is_some() && (observed.backup_eligible() || observed.backup_state()) {
            return Err(Refused::new(Reason::NotAdmitted, "a passkey that may be backed up is not on the policy"));
        }
        Ok(Asserted { sign_count: observed.counter(), backed_up: observed.backup_state() })
    }

    /// The challenge for `purpose` and `statement`, if this verifier takes
    /// the purpose.
    fn expected(&self, purpose: &str, statement: &[u8]) -> Result<[u8; 32], Refused> {
        if !self.purposes.contains(&purpose) {
            return Err(Refused::new(
                Reason::WrongAudience,
                format!("purpose {purpose:?} is not one this verifier accepts ({:?})", self.purposes),
            ));
        }
        if u32::try_from(statement.len()).is_err() {
            return Err(Refused::new(Reason::Malformed, "a statement is at most 4 GiB"));
        }
        Ok(challenge(purpose, statement))
    }

    /// The client data's own checks, each with its reason, before
    /// webauthn-rs-core checks them again with the rest.
    fn client_data(&self, json: &[u8], kind: &str, expected: &[u8; 32]) -> Result<(), Refused> {
        #[derive(Deserialize)]
        struct ClientData {
            #[serde(rename = "type")]
            kind: String,
            challenge: String,
            origin: String,
            #[serde(rename = "crossOrigin")]
            cross_origin: Option<bool>,
            #[serde(rename = "topOrigin")]
            top_origin: Option<String>,
        }
        let data: ClientData = serde_json::from_slice(json)
            .map_err(|e| Refused::new(Reason::Malformed, format!("clientDataJSON: {e}")))?;
        if data.kind != kind {
            return Err(Refused::new(Reason::Malformed, format!("clientDataJSON's type is {:?}, not {kind:?}", data.kind)));
        }
        if data.challenge != B64.encode(expected) {
            return Err(Refused::new(Reason::Challenge, "the challenge is not the one this purpose and statement make"));
        }
        if !self.origins.contains(&data.origin) {
            return Err(Refused::new(Reason::WrongAudience, format!("origin {:?} is not this verifier's", data.origin)));
        }
        if data.cross_origin.unwrap_or(false) || data.top_origin.is_some() {
            return Err(Refused::new(Reason::WrongAudience, "made in a cross-origin frame"));
        }
        Ok(())
    }
}

/// Which authenticators a verifier admits: each a model's AAGUID paired with
/// its manufacturer's CA. Under a policy, a registration must carry an
/// attestation that chains to a listed CA and names an AAGUID listed with
/// it, and neither a registration nor an assertion may be backup eligible
/// or backed up.
///
/// The policy is the operator's, from model and CA information trusted
/// independently; it fetches no metadata and checks no revocation.
#[derive(Clone)]
pub struct Policy {
    cas: AttestationCaList,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy").field("cas", &self.cas.len()).finish()
    }
}

impl Policy {
    /// A policy admitting each `(aaguid, ca_pem)`: a model's AAGUID and the
    /// one CA certificate, PEM, that its attestations chain to. Refused:
    /// none, a nil AAGUID, a PEM that is not one CA certificate.
    pub fn new(devices: &[([u8; 16], &[u8])]) -> Result<Policy, BadConfig> {
        if devices.is_empty() {
            return Err(BadConfig("passkey policy: no authenticator".into()));
        }
        let mut builder = AttestationCaListBuilder::new();
        for (aaguid, pem) in devices {
            let aaguid = uuid::Uuid::from_bytes(*aaguid);
            if aaguid.is_nil() {
                return Err(BadConfig("passkey policy: a nil AAGUID names no model".into()));
            }
            let der = one_ca(pem).map_err(|e| BadConfig(format!("passkey policy: {aaguid}: {e}")))?;
            builder
                .insert_device_der(&der, aaguid, aaguid.to_string(), Default::default())
                .map_err(|e| BadConfig(format!("passkey policy: {aaguid}: {e}")))?;
        }
        Ok(Policy { cas: builder.build() })
    }

    /// A policy read from a JSON file of rows, each a model's AAGUID and
    /// its CA's PEM file, the path relative to the JSON file:
    ///
    /// ```json
    /// [{ "aaguid": "de17429a-e545-42f4-bf15-06155ecc6d33", "ca_pem": "vendor-root.pem" }]
    /// ```
    pub fn read(path: &Path) -> Result<Policy, BadConfig> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Row {
            aaguid: uuid::Uuid,
            ca_pem: std::path::PathBuf,
        }
        let bad = |e: &dyn fmt::Display| BadConfig(format!("passkey policy {}: {e}", path.display()));
        let text = std::fs::read(path).map_err(|e| bad(&e))?;
        let rows: Vec<Row> = serde_json::from_slice(&text).map_err(|e| bad(&e))?;
        let dir = path.parent().unwrap_or(Path::new("."));
        let mut pems = Vec::new();
        for row in &rows {
            let pem = std::fs::read(dir.join(&row.ca_pem)).map_err(|e| bad(&format!("{}: {e}", row.ca_pem.display())))?;
            pems.push((*row.aaguid.as_bytes(), pem));
        }
        let devices: Vec<([u8; 16], &[u8])> = pems.iter().map(|(a, p)| (*a, p.as_slice())).collect();
        Policy::new(&devices)
    }
}

/// The DER of the one CA certificate in `pem`.
fn one_ca(pem: &[u8]) -> Result<Vec<u8>, String> {
    let blocks: Vec<_> = x509_parser::pem::Pem::iter_from_buffer(pem).collect::<Result<_, _>>().map_err(|e| e.to_string())?;
    let [block] = blocks.as_slice() else { return Err(format!("expected one certificate, found {}", blocks.len())) };
    let cert = block.parse_x509().map_err(|e| e.to_string())?;
    if block.label != "CERTIFICATE" || !cert.is_ca() {
        return Err("expected a CA certificate".into());
    }
    Ok(block.contents.clone())
}

/// What a service or a machine keeps for one passkey.
///
/// Serialized, the bytes are base64url (no padding) and the AAGUID a UUID:
///
/// ```json
/// {"credential_id":"…","public_key":"…","sign_count":0,
///  "aaguid":"00000000-0000-0000-0000-000000000000","backup_eligible":false,"backed_up":false}
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrolled {
    /// The credential's id: what an assertion's `rawId` names it by.
    #[serde(with = "b64")]
    pub credential_id: Vec<u8>,
    /// Its public key, COSE, as the authenticator wrote it.
    #[serde(with = "b64")]
    pub public_key: Vec<u8>,
    /// The signature counter last seen; replace it with
    /// [`Asserted::sign_count`] after each assertion.
    pub sign_count: u32,
    /// The authenticator model's AAGUID; all zero when it gave none.
    #[serde(with = "aaguid")]
    pub aaguid: [u8; 16],
    /// Whether it may be backed up or synced (a phone's, a password
    /// manager's). It does not change: an assertion that says otherwise is
    /// refused.
    pub backup_eligible: bool,
    /// Whether it said it was backed up; replace it with
    /// [`Asserted::backed_up`] after each assertion.
    pub backed_up: bool,
}

impl Enrolled {
    /// What the relay's pairing kept before this crate (a
    /// `webauthn_rs_core::proto::Credential` as JSON), as an [`Enrolled`].
    /// The challenge it was enrolled over does not matter afterwards: an
    /// assertion is checked against its key and its counter.
    pub fn from_webauthn_rs_credential(json: &[u8]) -> Result<Enrolled, Refused> {
        let credential: Credential = serde_json::from_slice(json)
            .map_err(|e| Refused::new(Reason::Malformed, format!("a stored credential: {e}")))?;
        let aaguid = match &credential.attestation.metadata {
            AttestationMetadata::Packed { aaguid } | AttestationMetadata::Tpm { aaguid, .. } => *aaguid.as_bytes(),
            _ => [0; 16],
        };
        Ok(Enrolled {
            credential_id: credential.cred_id.to_vec(),
            public_key: cose_bytes(&credential.cred)?,
            sign_count: credential.counter,
            aaguid,
            backup_eligible: credential.backup_eligible,
            backed_up: credential.backup_state,
        })
    }

    /// The credential webauthn-rs-core checks an assertion against.
    fn credential(&self) -> Result<Credential, Refused> {
        Ok(Credential {
            cred_id: self.credential_id.clone().into(),
            cred: cose_key(&self.public_key)?,
            counter: self.sign_count,
            transports: None,
            user_verified: true,
            backup_eligible: self.backup_eligible,
            backup_state: self.backed_up,
            registration_policy: UserVerificationPolicy::Required,
            extensions: RegisteredExtensions::none(),
            attestation: ParsedAttestation { data: ParsedAttestationData::None, metadata: AttestationMetadata::None },
            attestation_format: AttestationFormat::None,
        })
    }
}

/// What an assertion answers: what to keep in the [`Enrolled`] it was
/// checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asserted {
    /// The counter to keep as [`Enrolled::sign_count`].
    pub sign_count: u32,
    /// The backup state to keep as [`Enrolled::backed_up`].
    pub backed_up: bool,
}

/// The parts of a registration's authenticator data read here: the
/// credential's id, its COSE key's exact bytes, the AAGUID.
struct AuthData {
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
    aaguid: [u8; 16],
}

impl AuthData {
    fn of_attestation(attestation_object: &[u8]) -> Result<AuthData, Refused> {
        use serde_cbor_2::Value;
        let malformed = |what: &str| Refused::new(Reason::Malformed, format!("attestationObject: {what}"));
        let object: Value = serde_cbor_2::from_slice(attestation_object).map_err(|e| malformed(&e.to_string()))?;
        let Value::Map(map) = object else { return Err(malformed("not a map")) };
        let Some(Value::Bytes(data)) = map.get(&Value::Text("authData".into())) else {
            return Err(malformed("no authData"));
        };
        // rpIdHash 32, flags 1, counter 4, then the attested credential data
        const AT: u8 = 0x40;
        if data.len() < 55 || data[32] & AT == 0 {
            return Err(malformed("no attested credential data"));
        }
        let aaguid: [u8; 16] = data[37..53].try_into().expect("16 bytes");
        let id_len = u16::from_be_bytes([data[53], data[54]]) as usize;
        let rest = &data[55..];
        if rest.len() < id_len {
            return Err(malformed("credential id past the end"));
        }
        let (credential_id, rest) = rest.split_at(id_len);
        let mut key = serde_cbor_2::Deserializer::from_slice(rest);
        Value::deserialize(&mut key).map_err(|e| malformed(&format!("credential public key: {e}")))?;
        let public_key = rest[..key.byte_offset()].to_vec();
        Ok(AuthData { credential_id: credential_id.to_vec(), public_key, aaguid })
    }
}

fn cose_key(bytes: &[u8]) -> Result<COSEKey, Refused> {
    let value: serde_cbor_2::Value =
        serde_cbor_2::from_slice(bytes).map_err(|e| Refused::new(Reason::Malformed, format!("COSE key: {e}")))?;
    COSEKey::try_from(&value).map_err(|e| Refused::new(Reason::Malformed, format!("COSE key: {e}")))
}

/// A key webauthn-rs-core read, written back as COSE (RFC 9053): an ES256
/// P-256 key or an RS256 key, the two this verifier enrols.
fn cose_bytes(key: &COSEKey) -> Result<Vec<u8>, Refused> {
    use serde_cbor_2::Value::{Bytes, Integer, Map};
    let map = match (&key.type_, &key.key) {
        (COSEAlgorithm::ES256, COSEKeyType::EC_EC2(ec)) if ec.curve == ECDSACurve::SECP256R1 => Map([
            (Integer(1), Integer(2)),
            (Integer(3), Integer(-7)),
            (Integer(-1), Integer(1)),
            (Integer(-2), Bytes(ec.x.to_vec())),
            (Integer(-3), Bytes(ec.y.to_vec())),
        ]
        .into()),
        (COSEAlgorithm::RS256, COSEKeyType::RSA(rsa)) => Map([
            (Integer(1), Integer(3)),
            (Integer(3), Integer(-257)),
            (Integer(-1), Bytes(rsa.n.to_vec())),
            (Integer(-2), Bytes(rsa.e.to_vec())),
        ]
        .into()),
        (alg, _) => return Err(Refused::new(Reason::Malformed, format!("a {alg:?} key is not one this verifier enrols"))),
    };
    serde_cbor_2::to_vec(&map).map_err(|e| Refused::new(Reason::Malformed, format!("COSE key: {e}")))
}

/// webauthn-rs-core makes its own random challenge; the one it checks is
/// replaced with ours in the state it keeps for the ceremony. No field of
/// the state comes from the client.
fn bind<T: Serialize + serde::de::DeserializeOwned>(state: T, challenge: &[u8; 32]) -> Result<T, Refused> {
    let internal = |e: &dyn fmt::Display| Refused::new(Reason::Malformed, format!("verifier state: {e}"));
    let mut value = serde_json::to_value(state).map_err(|e| internal(&e))?;
    let slot = value.get_mut("challenge").ok_or_else(|| internal(&"no challenge"))?;
    *slot = B64.encode(challenge).into();
    serde_json::from_value(value).map_err(|e| internal(&e))
}

/// webauthn-rs-core's refusal as this crate's.
fn refused(e: WebauthnError) -> Refused {
    use WebauthnError as W;
    let reason = match &e {
        W::MismatchedChallenge => Reason::Challenge,
        W::InvalidRPOrigin | W::InvalidRPIDHash | W::CredentialCrossOrigin => Reason::WrongAudience,
        W::UserNotPresent | W::UserNotVerified => Reason::Unverified,
        W::CredentialPossibleCompromise => Reason::Replayed,
        W::AuthenticationFailure
        | W::AttestationStatementSigInvalid
        | W::AttestationStatementSigMissing
        | W::AttestationTrustFailure
        | W::AttestationCredentialSubjectKeyMismatch => Reason::Signature,
        W::AttestationNotVerifiable
        | W::AttestationUntrustedAaguid
        | W::AttestationFormatMissingAaguid
        | W::AttestationChainNotTrusted(_)
        | W::AttestationCertificateTrustStoreEmpty
        | W::MissingAttestationCaList
        | W::CredentialMayNotBeHardwareBound
        | W::CredentialBackupEligibilityInconsistent
        | W::CredentialAlteredAlgFromRequest
        | W::CredentialInsecureCryptography => Reason::NotAdmitted,
        _ => Reason::Malformed,
    };
    Refused::new(reason, format!("webauthn: {e}"))
}

mod b64 {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        B64.decode(text).map_err(serde::de::Error::custom)
    }
}

mod aaguid {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(aaguid: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        uuid::Uuid::from_bytes(*aaguid).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        Ok(*uuid::Uuid::deserialize(d)?.as_bytes())
    }
}
