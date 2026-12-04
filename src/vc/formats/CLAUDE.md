# formats — Context

## Purpose
Houses all Verifiable Credential format implementations (SD-JWT, W3C JSON-LD, ISO mso_mdoc) plus the shared `API` trait and `Error` type that unify them.

## Files

| File | Role |
|------|------|
| mod.rs | Generic `API` trait, `HasClaims`, `HasCredential`, `IsExpired`, `IsValid`, `GetDateTimeClaim` traits, shared `Error` and `VerifyOptions`. |
| vc.rs | `VCFormat` enum and `HasVCFormat` trait (JwtVcJson, JwtVcJsonLD, LdpVc, SdJwtVc, MsoMdoc). |
| vp.rs | `VPFormat` enum and `HasVPFormat` trait (SdJwtVp, JwtVp, LdpVp, MsoMdoc). |
| json_ld_vc.rs | W3C JSON-LD VC implementation: `JsonLdAPI`, `VC`, `VP`, `VCMetadata` using `ssi` data-integrity suites. `verify_vp` checks every embedded credential's proof (expired ones too; expiry stays with `IsExpired`), the presentation signer against the credential subject `id`s, and a `HolderBinder`'s nonce and verifier id against each proof's `challenge` and `domains`, or, for a BBS presentation, against each derived proof's presentation header (`{"challenge", "domain"}` JSON, set by `create_vp`). |
| sd_jwt_vc.rs | SD-JWT VC implementation: `SdJwtAPI`, `VCMetadata`, `SignerWrapper`, selective disclosure via `sd_jwt_rs`. `verify_vc` resolves the signing key from a DID URL `kid`, else an `x5c` chain validated against `VerifyOptions.trusted_certs` (native only; with `VerifyOptions.anchor_policy = IntegrityOnly` only for integrity, and no anchor is required), else a `kid`/`iss` DID; `verify_vp` resolves it through `DelegatingKeyResolver`, and rejects a Key Binding JWT whose `iat` is outside `VerifyOptions.kb_iat_window` (`None` = `sd-jwt-rs`'s default, at most 5 minutes old and 60 seconds ahead; `KbJwtIatWindow` is re-exported from `mod.rs`). |
| dsd_jwt.rs | Delegate SD-JWT (dSD-JWT/dSD-JWT+KB) format primitives — gated `delegate-sd-jwt`. |
| mso_mdoc.rs | ISO 18013-5 mDoc implementation: `MsoMdocAPI`, `Presentation` (CBOR base64url + optional encryption key). Passes the trusted IACA PEMs to one-core, which validates the Document Signer chain up to one of them; with `AnchorPolicy::Require` and no configured anchor (`None` or empty) the anchor check is **skipped** in `verify_vp` itself (developer decision). `verify_vp_with_issuer` also returns the issuer chain and the MSO status (`MdocStatus`, from one-core's `DetailCredential.status`: `status_list` first, else `identifier_list` with its `uri` and `id` read through one-core's `IDENTIFIER_LIST_*` constants and the id decoded strictly as base64url without padding, held in `CredentialId`, whose `Debug` does not print it; a malformed one fails as "Malformed mso_mdoc identifier_list"), for the first document only (it warns when there are more); `status_unverified` reads the status without verifying; under `AnchorPolicy::IntegrityOnly` one-core checks the chain's links and validity, `verify_vp_with_issuer` then rejects a self-signed Document Signer (`verify_chain_integrity`, as for an SD-JWT VC's `x5c`), and the caller evaluates issuer trust, which is how the OID4VP verifier uses it, so there an mdoc without anchors is `not_evaluated/no_anchors_configured` and fails under `Enforce`. Under both policies, `check_document_signer_profile` then checks the Document Signer (the first certificate of the chain) as the EUDI reference issuer checks a PID signer (`eudi-srv-web-issuing-eudiw-py` `check_leaf_certificate`): it must not be a CA, and an Extended Key Usage, when present, must list `1.0.18013.5.1.2` (`MDL_DS_EKU`); a DS without the extension passes, one certified only for another purpose (e.g. `serverAuth`, or only `anyExtendedKeyUsage`) fails, and a malformed or duplicate `basicConstraints` or EKU fails as malformed (`basicConstraints` is read with `get_extension_unique`, since `basic_constraints()` reads an unparseable one as absent). Stricter than EUDI on `keyUsage`: one-core requires the extension with `digitalSignature`. The check runs before issuer trust is evaluated, so a failing DS is a hard error under issuer-trust `report` too. Its country is not compared with the IACA's, and its issuer name is not chained to the anchor (one-core checks signatures only). Failures are `Presentation` errors starting "Document Signer certificate". Then `check_validity_info` checks the MSO `validityInfo` as the EUDI iOS library does (`eudi-lib-ios-iso18013-security` `MsoValidation.validateValidityInfo`, after ISO/IEC 18013-5 §9.3.1): `signed` (one-core's `issuance_date`) within the DS certificate's `notBefore`..`notAfter`, `validFrom` strictly before `validUntil`, and now within `validFrom`..`validUntil` give or take `VALIDITY_LEEWAY` (60 s, added to or taken from now, never an MSO date, which near year 9999 would overflow `OffsetDateTime` and panic), still failing as "Credential is not yet valid" / "Credential has expired"; a missing date fails. `validUntil` beyond the DS `notAfter` is allowed, as there by default. These run after the chain and DS checks. `tests::sample_mso_mdoc_vp_under(x5chain, ds_key)` builds a presentation under any signer. Its tests' presentation, `tests::sample_mso_mdoc_vp()`, is generated per call through `test_fixtures::mdoc` under a fresh IACA → DS chain (the DS carries the mdoc DS EKU) and bound to its nonce and `https://verifier.example.com`; the OID4VP verifier tests reuse it. |

## Key types / traits
- `API<CL, C, P, CM, PM, VR>` — async trait: `create_vc`, `create_vp`, `verify_vc`, `verify_vp`.
- `HasClaims<CL>` — `parse_claims()` and `has_type()`. For SD-JWT, `parse_claims` is
  **feature-gated**: without `delegate-sd-jwt` it resolves only the issuer SD-JWT's claims
  (`decode_sd_jwt`); with `delegate-sd-jwt` it uses `decode_dsd_jwt` and layers each dSD-JWT
  chain link's `delegate_payload` onto the issuer claims (chain order), so delegate-injected
  claims (e.g. `purchase_id`) are visible to discovery/DCQL value-matching. Unverified either
  way (selection/indexing only; the Verifier re-verifies the chain at presentation).
- `HasCredential<C>` — `get_credential()` from a VP.
- `VCFormat` / `VPFormat` — format identification enums.

## Dependencies
- Depends on: `ssi`, `sd_jwt_rs`, `one_core` (mso_mdoc, non-wasm), `one_core_portable`, `crate::crypto`, `crate::did::universal`, `crate::vc::claims`, `crate::vc::status_formats`, `test_fixtures` (tests only: SD-JWT issuer-identifier fixtures, the mdoc test presentation and its IACA → DS chain)
- Used by: `crate::vc::core`, `crate::vc::mod` (top-level `Credential` and `Presentation` types)

## Constraints
- `mso_mdoc.rs` is gated with `#[cfg(not(target_arch = "wasm32"))]`.
