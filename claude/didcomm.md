# DIDComm — Summary

## What this domain does
Implements the DIDComm V2 protocol engine for secure, decentralised agent-to-agent messaging. Covers the full stack: cryptographic envelope packing/unpacking, an `Agent` runtime facade, connection lifecycle management, protocol registration and dispatch, and pluggable inbound/outbound transports. Includes production-ready Aries protocol implementations for credential issuance and presentation.

## Sub-areas

| Area | Path | Context file |
|------|------|--------------|
| Agent runtime | `src/didcomm/agent/` | [context](../src/didcomm/agent/CLAUDE.md) |
| Connection service | `src/didcomm/connection/` | [context](../src/didcomm/connection/CLAUDE.md) |
| Core infrastructure | `src/didcomm/core/` | [context](../src/didcomm/core/CLAUDE.md) |
| Envelope crypto (pack/unpack) | `src/didcomm/core/envelope/` | [context](../src/didcomm/core/envelope/CLAUDE.md) |
| Protocol trait abstractions | `src/didcomm/core/protocol/` | [context](../src/didcomm/core/protocol/CLAUDE.md) |
| Protocol implementations root | `src/didcomm/protocol/` | [context](../src/didcomm/protocol/CLAUDE.md) |
| Aries protocols root | `src/didcomm/protocol/aries/` | [context](../src/didcomm/protocol/aries/CLAUDE.md) |
| Aries common types | `src/didcomm/protocol/aries/common/` | [context](../src/didcomm/protocol/aries/common/CLAUDE.md) |
| Aries empty (ACK) | `src/didcomm/protocol/aries/empty/` | [context](../src/didcomm/protocol/aries/empty/CLAUDE.md) |
| Aries Issue Credential v3 | `src/didcomm/protocol/aries/issuance/` | [context](../src/didcomm/protocol/aries/issuance/CLAUDE.md) |
| Issuance — Issuer role | `src/didcomm/protocol/aries/issuance/issuer/` | [context](../src/didcomm/protocol/aries/issuance/issuer/CLAUDE.md) |
| Issuance — Holder role | `src/didcomm/protocol/aries/issuance/holder/` | [context](../src/didcomm/protocol/aries/issuance/holder/CLAUDE.md) |
| Issuance messages | `src/didcomm/protocol/aries/issuance/message/` | [context](../src/didcomm/protocol/aries/issuance/message/CLAUDE.md) |
| Aries Present Proof v3 | `src/didcomm/protocol/aries/present_proof/` | [context](../src/didcomm/protocol/aries/present_proof/CLAUDE.md) |
| Present Proof — Verifier role | `src/didcomm/protocol/aries/present_proof/verifier/` | [context](../src/didcomm/protocol/aries/present_proof/verifier/CLAUDE.md) |
| Present Proof — Holder role | `src/didcomm/protocol/aries/present_proof/holder/` | [context](../src/didcomm/protocol/aries/present_proof/holder/CLAUDE.md) |
| Present Proof messages | `src/didcomm/protocol/aries/present_proof/message/` | [context](../src/didcomm/protocol/aries/present_proof/message/CLAUDE.md) |
| Problem Report | `src/didcomm/protocol/aries/problem_report/` | [context](../src/didcomm/protocol/aries/problem_report/CLAUDE.md) |
| Basic Message 2.0 | `src/didcomm/protocol/basic_message/` | [context](../src/didcomm/protocol/basic_message/CLAUDE.md) |
| Out-of-Band 2.0 | `src/didcomm/protocol/outofband/` | [context](../src/didcomm/protocol/outofband/CLAUDE.md) |
| TicTacToe (demo protocol) | `src/didcomm/protocol/tictactoe/` | [context](../src/didcomm/protocol/tictactoe/CLAUDE.md) |
| Transport abstractions | `src/didcomm/transport/` | [context](../src/didcomm/transport/CLAUDE.md) |
| HTTP transport | `src/didcomm/transport/http/` | [context](../src/didcomm/transport/http/CLAUDE.md) |

## Cross-domain relationships
- Depends on: `crate::did` (`UniversalResolver` for envelope adapter), `crate::kms` (`DIDCommKms`), `crate::storage`, `crate::vault`, `crate::vc::core` (issuance + present-proof roles), `didcomm` crate (envelope crypto), `hyper` (HTTP server)
- Used by: Node.js wrapper (`wrappers/nodejs`); not exposed in WASM or UniFFI wrappers

## Key decisions / constraints
- The **entire module is non-wasm only** — excluded at the `Cargo.toml` feature level via `#[cfg(not(target_arch = "wasm32"))]`.
- `Agent` is the single public facade; all DIDComm interaction (send, receive, register protocol) goes through it.
- Protocols are registered at runtime and dispatched by message type string match — no compile-time protocol list.
- The `didcomm-http-transport` feature flag must be enabled to compile the HTTP transport.
- Inbound messages are capped at `MessageReceiverConfig::max_message_size` (default 1 MiB): `MessageReceiver` rejects larger input and the HTTP transport answers `413` without buffering it.
- Inbound `from` is authenticated before dispatch: `EnvelopeService::unpack` (via the `didcomm` crate) rejects a `from` that is not the DID of the authcrypt `skid` or signer `kid`, and a `to` that does not contain the recipient `kid`'s DID; `MessageReceiver` rejects a `from` that neither authenticated. Handlers receive no envelope metadata and treat `msg.from` as the peer DID.
- Aries handlers bind `msg.from` to the connection via `OutOfBandV2Protocol::establish_connection`: a message without `from` is rejected, the first message on an `Invited`/`Accepted` connection sets the peer, and every later message must come from that peer.
- Outbound `from` is authenticated too: `MessageSender` authcrypts as `SendOptions.from`, else `msg.from`, and anoncrypts only when neither is set.
- Present-proof presentations are bound to their request: the verifier sends Aries RFC 0510 proof options in the request attachment, a fresh random `options.challenge` and its invitation DID as `options.domain`; the holder signs with them (a JSON-LD proof's `challenge`/`domain`, a BBS derived proof's presentation header), and the verifier requires them, so a presentation is not accepted by another verifier or for another request. Both options are optional in RFC 0510: a missing challenge falls back to the request `id` and a missing domain to the invitation DID. Any operational domain is accepted, as RFC 0510 allows, but a DID domain must be the DID the request came from, which stops a verifier relaying another SDK verifier's request. The request attachment is labelled `dif/presentation-exchange/definitions@v1.0`; the presentation attachment carries no format, because the VP is not yet an RFC 0510 Presentation Submission. A caller-built presentation takes the binding from `PresentationHolder::holder_binder`. A request it cannot bind (stored without the verifier DID, or naming another verifier's domain) ends the exchange on either side with an `invalid-request` problem report and a `Failed` finish. Reason: RFC 0510 carries the binding explicitly, and other Aries agents read it from `options`.
- The present-proof verifier accepts only what its request asks for: a presentation message carries exactly one attachment, its VP passes `VerifierService::verify_presentation` under the `VerificationParams` the app gives `Verifier::new` (the OID4VP issuer-trust model: DID-issued EAAs pass unless the app restricts them), and the verified credential satisfies the request's presentation definition (descriptor formats, constraints, `submission_requirements`). Any failure sends an `invalid-presentation` problem report and leaves the state in `PresentationRequestSent`.
- Present-proof roles fetch status lists with the SDK's default `ReqwestClient`: HTTPS only, verified TLS, no redirects.
- Aries problem reports carry a fixed comment; error details stay in local logs and are never sent to the peer.
- The Aries issuer signs only what it offered: a `request-credential` whose credential differs from the offer in anything but a first-subject `id` the offer leaves out gets an `invalid-credential-request` problem report and is never signed.
- The Aries issuance holder requests credentials for its own DID only: an offer whose first subject `id` names another subject gets an `invalid-credential-offer` problem report.
- The Aries issuance holder stores only the credential it requested: one whose claims other than `proof` differ from the request, whose proof fails `JsonLdAPI::verify_vc`, or whose proof is not by its `issuer` DID gets an `invalid-credential` problem report and is never stored, acked or reported as issued.
- `StatefulMessageHandler` + `StateMachine` enforce a strict event-sourced state-transition model; state is always persisted before the handler returns.

