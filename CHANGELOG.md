# Changelog

## 1.5.1

### Fixes

- Node: `OID4VPHolder.getAuthorizationRequest` returns `verifier_info` and `expected_origins` (#51)
- `serde_json` 1.0.157 and `p521` 0.14.1 clear RUSTSEC-2026-0649, -0650, -0659 and -0662 (#52)

## 1.5.0

### Breaking changes

- SD-JWT Key Binding JWT `iat` must be at most 5 min old and 60 s ahead by default; Rust callers building
  `VerifyOptions` / `VerificationParams` pass `kb_iat_window: None` (#42)
- mdoc status lists are accepted as CWT only (#46)
- mdoc Document Signer, MSO `validityInfo` and status list anchors are checked (#46)
- `Verifier` trait gains `reissue_authorization_request` (#47)

### New

- CWT status lists and Identifier Lists for mdoc credentials (#41, #43)
- Configurable Key Binding JWT `iat` window (#42)
- Re-issue a stored Request Object for a `request_uri` POST; Node: `reissueAuthorizationRequest` (#47)

### Fixes

- Node: the KMS `decrypt` callback's reason is kept in the JWE decryption error (#48)
