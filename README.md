# plexus-credentials

Credential kinds: each verifies what a client presents and answers the
principal it proves, or a refusal with a reason. One cargo feature a kind,
none on by default; a build with one holds nothing of another's. The crate's
docs (`src/lib.rs`) are the reference for the kinds that are a `Kind`:

| feature | what it checks | principal |
| --- | --- | --- |
| `key` | an agent's Ed25519 proof naming the socket's address | `key:<hex>` |
| `oidc` | an RS256 token of an OIDC issuer (generic, Auth0, WorkOS) | `oidc:<provider>/<sub>` |
| `idp` | a plexus-idp token | `idp:<uuid>` |
| `nostr` | a NIP-98 event | `nostr:<hex>` |
| `passkey` | a passkey's registration and assertions (WebAuthn) | none: the caller's |

## passkey

`passkey` is not a `Kind`. A passkey is not one string presented: it is a
round trip that a sign-in route or a machine's daemon drives, and this
feature is the checking half of it, with no HTTP and no async runtime.

### The challenge

A passkey never signs a raw challenge. What is given to the authenticator as
`challenge`, and what `clientDataJSON` then carries (base64url, no padding),
is:

```
challenge = SHA-256( "plexus-passkey/1" || 0x00 || u16_be(len(purpose)) || purpose || u32_be(len(statement)) || statement )
```

`purpose` is one of a closed list, `passkey::PURPOSES`: `sign-in`,
`machine-pair`, `machine-join`. `statement` is bytes the purpose defines and
should carry the caller's own nonce. A verifier recomputes the challenge from
the purpose it expects, so an assertion made for one purpose is refused as
another over the same statement, whoever chose the bytes.

`tests/vectors/challenge.json` holds vectors; `cargo test --features passkey`
checks them in Rust, and `node tests/vectors/challenge.mjs` in Web Crypto. The
`challenge` function in that script is standalone and dependency-free: a page
copies it.

### The verifier

```rust
use plexus_credentials::passkey::{challenge, Verifier};

let verifier = Verifier::new("app.example", &["https://app.example"], &["sign-in"])?;
// the page is given challenge("sign-in", statement) and answers with the
// browser's attestationObject and clientDataJSON
let mut held = verifier.enrol("sign-in", &statement, &attestation_object, &client_data_json)?;
// later: an assertion, the credential found by its rawId
let asserted = verifier.assert(&held, "sign-in", &statement, &authenticator_data, &client_data_json, &signature)?;
held.sign_count = asserted.sign_count;
held.backed_up = asserted.backed_up;
```

It requires the user present and verified, an ES256 or RS256 key, the exact
origins and rp id it was built with, `webauthn.create` / `webauthn.get`, no
cross-origin frame, and a counter that went up (unless it stays 0). It keeps
nothing: who holds which `Enrolled` (serializable), and that a statement is
used once, are the caller's.

### An attestation policy

`Verifier::with_attestation_policy(Policy)` admits only listed authenticator
models: each an AAGUID paired with its manufacturer's CA. A registration must
carry an attestation that chains to a listed CA and names an AAGUID listed
with it, and neither a registration nor an assertion may be backup eligible
or backed up. `Policy::read` takes the demo host's file, rows of an AAGUID
and a PEM path relative to the file:

```json
[{ "aaguid": "de17429a-e545-42f4-bf15-06155ecc6d33", "ca_pem": "vendor-root.pem" }]
```

The policy is the operator's, from model and CA information trusted
independently; nothing is fetched and no revocation is checked.
