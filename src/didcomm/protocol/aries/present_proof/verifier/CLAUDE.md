# didcomm::protocol::aries::present_proof::verifier — Context

## Purpose
Implements the Verifier role for Aries Present Proof v3. The Verifier creates a `PresentationRequest`, distributes it via an OOB invitation, receives the Holder's VP, and verifies it using `vc::core::VerifierService`.

## Files

| File | Role |
|------|------|
| `mod.rs` | `Verifier` struct, `MessageHandler` impl, `Protocol` impl, construction logic |
| `state_machine.rs` | `VerifierSM` — drives `VerifierState` transitions |
| `states.rs` | `VerifierState` enum and concrete state structs |

## Key types / traits

### `Verifier<KMS, KH, C, S>`
Generic over KMS, KH, C (connection service), S (state storage for `VerifierState`).

Fields: `agent`, `storage`, `event_emitter`, `oob`, `connection_key_type`, `key_mutex`, `verifier_service`.

### Construction (`Verifier::new`)
1. Creates `VerifierService` with the caller's `VerificationParams`: the same issuer-trust anchors and mode as the OID4VP verifier, so DID-issued EAAs pass unless the app restricts them.
2. Registers three protocols with the agent: `PresentationProtocol`, `ProblemReportProtocol`, `EmptyProtocol`.

### Public API
```
create_presentation_request(proof_request) → String (ID)
create_invitation(pr_id, config)           → Url  (Initiated only; makes the invitation DID, sets the request's RFC 0510 options, stores the bound request)
get_state(id)                              → VerifierState
get_presentation_request(id)               → PresentationRequest
step(id, message)                          → ()
observe_state(id)                          → (Subscription, EventObservable<VerifierState>)
```

### State machine (`VerifierSM`)
```
Initiated
  + SendPresentationRequest(connection) → PresentationRequestSent

PresentationRequestSent
  + PresentationReceived(pres)          → Finished (Success) if valid; sends ProblemReport if invalid
  + PresentationRejectReceived(report)  → Finished (Rejected)
  + ProblemReport(report)               → Finished (Rejected)

Finished → Finished (terminal)
```

### States
- `InitialState` — holds `presentation_request`
- `PresentationRequestSentState` — holds `verifier_did`, the DID the request was sent from. A presentation message must carry exactly one attachment (`InvalidAttachment` otherwise). Its VP goes through `VerifierService::verify_presentation` with the request's `HolderBinder` (see [../CLAUDE.md](../CLAUDE.md)) and the default `ReqwestClient` (HTTPS only, verified TLS, no redirects) for status list fetches; a client that fails to build fails with `ReqwestClientBuilder`. The verified claims must then satisfy the presentation definition in the request's first attachment (`presentation_exchange::validate_presented_credential`: input descriptor formats and constraints, and `submission_requirements`; `PresentationDefinitionNotSatisfied` otherwise). The VP attachment decodes as an untagged `vc::Presentation`, which reads a JSON string as `JwtVp`, so an SD-JWT VP fails verification. On any failure it sends an `invalid-presentation` `ProblemReport` with the fixed comment `presentation verification failed`, logs the error locally, and stays in `PresentationRequestSent`. A state without `verifier_did` (stored before binding) cannot be answered: on a presentation it sends an `invalid-request` `ProblemReport` (`presentation request is no longer valid; request a new one`) and finishes `Failed`, and `verify_presentation` itself fails with `InvalidState`; the DID is not taken from the connection, whose `my_did` changes when the holder's first message completes it.
- `FinishedState` — holds `presentation_request`, optional `presentation`, `status`, `thread`

## Dependencies
- Depends on: `vc::core::{VerifierService, VerificationParams}`, `vc::presentation_exchange`, `protocol::outofband::OutOfBandV2Protocol`, `protocol::aries::problem_report`, `protocol::aries::empty`, `crate::didcomm::core::key_mutex::KeyMutex`
- Used by: `present_proof::PresentationProtocol::new_with_verifier`

## Constraints
- Non-wasm only.
