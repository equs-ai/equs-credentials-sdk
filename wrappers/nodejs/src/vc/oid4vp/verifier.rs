use crate::error::IntoNapiError;
use crate::utils::{from_json_object, parse_url_arg, serde_str, to_json_object};
use crate::vc::JsonObject;
use crate::vc::oid4vp::JsInnerAuthorizationResponse;
use equs_sdk::vc::dcql::NonEmptyVec;
use equs_sdk::vc::oid4vp::{
    AuthResponseOptions, AuthorizationRequestChanges, AuthorizationRequestMetadata, ClientMetadata,
    CredentialVerificationMetadata, ExpectedOrigins, HttpMethodForAuth, PassAuthRequestObject,
    PresentationSession as RustPresentationSession, Verifier, VerifierInfo, VerifierInfoEntry,
    WalletMetadata,
};
use equs_sdk::vc::trust::issuer::IssuerTrust;
use napi::{Error, Result, Status};
use napi_derive::napi;
use std::collections::HashMap;
use url::Url;

/// The `OID4VP` `Verifier` API.
/// This verifier api is used as the inner api the main wrapper in Node.js implementation
/// Supports presentation request and verification flow according to the `OID4VP` specification.
/// See <https://openid.net/specs/openid-4-verifiable-presentations-1_0-ID2.html>.
///
/// @property createAuthorizationRequest - {@link OID4VPVerifier.createAuthorizationRequest}
/// @property verifyPresentation - {@link OID4VPVerifier.verifyPresentation}
#[napi]
pub struct InternalOID4VPVerifier(Box<dyn Verifier>);

impl InternalOID4VPVerifier {
    pub fn from_verifier<V: Verifier + 'static>(verifier: V) -> InternalOID4VPVerifier {
        InternalOID4VPVerifier(Box::new(verifier))
    }
}

#[napi]
impl InternalOID4VPVerifier {
    /// Creates an `OID4VP` authorization request.
    ///
    /// @param {ResolvedPresentationQuery} resolved_presentation_query - the presentation definition specifying the presentation requirements.
    /// @param {AuthResponseOptions} passAuthRequestObject - how to pass an authorization request object to holder, by value or by reference.
    /// @param {PassAuthRequestObject} authResponseOptions - config about how and where to send authorization response.
    /// @param {WalletMetadata | null} [walletMetadata] - optional metadata of holder. if it is `null`, default metadata will be used
    ///
    /// @returns {AuthorizationRequestWithSession}
    #[napi]
    pub async fn create_authorization_request(
        &self,
        #[napi(ts_arg_type = "ResolvedPresentationQuery")] resolved_presentation_query: JsonObject,
        auth_request_metadata: JsAuthorizationRequestMetadata,
        #[napi(ts_arg_type = "WalletMetadata | undefined | null")] wallet_metadata: Option<
            JsonObject,
        >,
    ) -> Result<AuthorizationRequestWithSession> {
        let wallet_metadata: Option<WalletMetadata> = if let Some(metadata) = wallet_metadata {
            Some(from_json_object(metadata)?)
        } else {
            None
        };
        let (aut_req_obj_uri, session) = self
            .0
            .create_authorization_request(
                &from_json_object(resolved_presentation_query)?,
                &auth_request_metadata.try_into()?,
                wallet_metadata.as_ref(),
            )
            .await
            .map_err(IntoNapiError::into_napi_error)?;

        Ok(AuthorizationRequestWithSession {
            authorization_request_uri: aut_req_obj_uri.into(),
            authorization_request_jwt: session.auth_request_jwt.clone(),
            session: session.try_into()?,
        })
    }

    /// Verifies the presentation provided by the Holder.
    ///
    /// @param {AuthorizationResponse} authorizationResponse - the authorization response containing the VP token and presentation submission.
    /// @param {_PresentationSession} session - a session object containing `Nonce` and {@link ResolvedPresentationQuery}, which are generated when the {@link OID4VPVerifier.createAuthorizationRequest} method is called.
    /// @param {CredentialVerificationMetadata} verificationMetadata - metadata about:
    ///     - transaction_data - The transaction data hashes to verify.
    ///     - audience - In the case of DC API response mode, audience is the bare Origin of the Verifier (e.g. `https://verifier.example.com`). In DC API response mode, the SDK binds the presentation to `origin:<Origin>`.
    ///
    /// @returns {Claims} - The verified claims as a JSON object on success.
    #[napi(ts_return_type = "Promise<Claims>")]
    pub async fn verify_presentation(
        &self,
        authorization_response: JsInnerAuthorizationResponse,
        session: JsPresentationSession,
        verification_metadata: JsCredentialVerificationMetadata,
    ) -> Result<JsonObject> {
        self.0
            .verify_presentation(
                &authorization_response.try_into()?,
                &session.try_into()?,
                &verification_metadata.try_into()?,
            )
            .await
            .map_err(IntoNapiError::into_napi_error)
            .and_then(to_json_object)
    }

    /// Verifies the presentation **and** returns the raw presentations alongside the claims.
    ///
    /// Runs the same verification as {@link OID4VPVerifier.verifyPresentation} (transaction-data
    /// hashes, per-presentation holder binding / proof of possession), and additionally returns
    /// the raw presentation(s) per credential id. A Delegate Holder uses this to **store** a
    /// returned dSD-JWT delegation grant: the grant's KB-SD-JWT is Holder-signed (proof of
    /// possession), and its `aud`/`nonce` are verified, so it is accepted through this normal path.
    /// For a delegation chain, the claims are `issued_vc` and per-hop `delegations`.
    ///
    /// @param {AuthorizationResponse} authorizationResponse - the authorization response containing the VP token and presentation submission.
    /// @param {_PresentationSession} session - a session object containing `Nonce` and {@link ResolvedPresentationQuery}.
    /// @param {CredentialVerificationMetadata} verificationMetadata - transaction-data and audience metadata.
    ///
    /// @returns {ClaimsPresentations} - the verified claims plus the raw presentations keyed by credential id.
    #[napi(ts_return_type = "Promise<ClaimsPresentations>")]
    pub async fn verify_and_extract_presentation(
        &self,
        authorization_response: JsInnerAuthorizationResponse,
        session: JsPresentationSession,
        verification_metadata: JsCredentialVerificationMetadata,
    ) -> Result<JsClaimsPresentations> {
        let verified = self
            .0
            .verify_and_extract_presentation(
                &authorization_response.try_into()?,
                &session.try_into()?,
                &verification_metadata.try_into()?,
            )
            .await
            .map_err(IntoNapiError::into_napi_error)?;
        let presentations = verified.presentations;
        let claims = verified.claims;

        let claims = to_json_object(claims)?;
        let mut mapped_presentations = HashMap::with_capacity(presentations.len());
        for (id, preses) in presentations {
            let mut values = Vec::with_capacity(preses.len());
            for presentation in preses {
                values.push(serde_json::to_value(presentation).map_err(|e| {
                    Error::from_reason(format!("could not serialize presentation: {e}"))
                })?);
            }
            mapped_presentations.insert(id, values);
        }

        Ok(JsClaimsPresentations {
            claims,
            presentations: mapped_presentations,
            issuer_trust: verified
                .issuer_trust
                .into_iter()
                .map(JsIssuerTrust::try_from)
                .collect::<Result<_>>()?,
        })
    }

    /// Re-signs a stored Request Object with `changes` set and every other claim kept.
    ///
    /// @throws {Error} `KMS` if the key cannot be loaded, `RequestObjectReissue` if nothing changes
    /// or the stored object does not match this Verifier.
    #[napi]
    pub async fn reissue_authorization_request(
        &self,
        stored_jwt: String,
        changes: JsAuthorizationRequestChanges,
    ) -> Result<String> {
        self.0
            .reissue_authorization_request(&stored_jwt, changes.into())
            .await
            .map_err(IntoNapiError::into_napi_error)
    }
}

/// The claims to set. An empty value counts as absent.
#[napi(object, js_name = "AuthorizationRequestChanges")]
pub struct JsAuthorizationRequestChanges {
    /// Set as `wallet_nonce`.
    pub wallet_nonce: Option<String>,
    /// Set as `aud`.
    pub audience: Option<String>,
}

impl From<JsAuthorizationRequestChanges> for AuthorizationRequestChanges {
    fn from(value: JsAuthorizationRequestChanges) -> Self {
        AuthorizationRequestChanges {
            wallet_nonce: value.wallet_nonce,
            audience: value.audience,
        }
    }
}

/// The result of {@link OID4VPVerifier.verifyAndExtractPresentation}: the verified claims plus
/// the raw presentations, keyed by credential id, so the caller can process them (e.g. store a
/// returned dSD-JWT grant). For an SD-JWT-family presentation each value is the compact string.
#[napi(object, js_name = "ClaimsPresentations")]
pub struct JsClaimsPresentations {
    #[napi(ts_type = "Claims")]
    pub claims: JsonObject,
    #[napi(ts_type = "Record<string, Array<unknown>>")]
    pub presentations: HashMap<String, Vec<serde_json::Value>>,
    /// Issuer trust of every presented credential. Under `enforce` a rejected issuer throws
    /// `IssuerNotTrusted` instead, so only `report` returns untrusted entries.
    pub issuer_trust: Vec<JsIssuerTrust>,
}

/// Issuer trust of one presented credential.
#[napi(object, js_name = "IssuerTrust")]
pub struct JsIssuerTrust {
    /// DCQL credential query id.
    pub credential_id: String,
    /// Position among the presentations for that credential query id.
    pub index: u32,
    #[napi(ts_type = "'trusted' | 'untrusted' | 'not_evaluated'")]
    pub status: String,
    /// Subject Key Identifier of the matched anchor, when trusted.
    pub anchor_ski: Option<String>,
    /// `sourceRef` of the matched anchor.
    pub source_ref: Option<String>,
    /// `role` of the matched anchor.
    pub role: Option<String>,
    #[napi(
        ts_type = "'no_anchor_match' | 'chain_invalid' | 'no_anchors_configured' | 'no_anchors_for_category' | 'did_issuer' | 'did_issuer_not_allowed' | undefined"
    )]
    pub reason: Option<String>,
    /// Category the credential was evaluated under.
    #[napi(ts_type = "'pid' | 'qeaa' | 'pub_eaa' | 'eaa' | undefined")]
    pub category: Option<String>,
}

impl TryFrom<IssuerTrust> for JsIssuerTrust {
    type Error = Error;

    fn try_from(value: IssuerTrust) -> Result<Self> {
        Ok(Self {
            credential_id: value.credential_id,
            index: u32::try_from(value.index)
                .map_err(|e| Error::from_reason(format!("issuer trust index: {e}")))?,
            status: serde_str(value.outcome.status)?,
            anchor_ski: value.outcome.anchor_ski,
            source_ref: value.outcome.source_ref,
            role: value.outcome.role,
            reason: value.outcome.reason.map(serde_str).transpose()?,
            category: value.outcome.category.map(serde_str).transpose()?,
        })
    }
}

/// An `OID4VP` response configuration of authorization request object.
#[derive(Clone)]
#[napi(js_name = "AuthResponseOptions", object)]
pub struct JsAuthResponseOptions {
    pub type_: String,
    pub mode: String,
    pub submission_uri: Option<String>,
    pub state: Option<String>,
}

impl TryFrom<JsAuthResponseOptions> for AuthResponseOptions {
    type Error = Error;

    fn try_from(value: JsAuthResponseOptions) -> Result<Self> {
        Ok(Self {
            type_: value.type_.into(),
            mode: value.mode.into(),
            submission_uri: value
                .submission_uri
                .map(|uri| Url::parse(&uri).map_err(|e| Error::from_reason(e.to_string())))
                .transpose()?,
            state: value.state,
        })
    }
}
#[derive(PartialEq)]
#[napi(js_name = "PassAuthRequestObjectType")]
pub enum JsPassAuthRequestObjectType {
    ByValue,
    ByReference,
}

#[derive(Clone)]
#[napi(js_name = "PassAuthRequestObject", object)]
pub struct JsPassAuthRequestObject {
    pub type_: JsPassAuthRequestObjectType,
    pub request_uri: Option<String>,
    pub method: Option<JsHttpMethodForAuth>,
}

impl TryFrom<JsPassAuthRequestObject> for PassAuthRequestObject {
    type Error = Error;
    fn try_from(value: JsPassAuthRequestObject) -> Result<Self> {
        if value.type_ == JsPassAuthRequestObjectType::ByValue {
            Ok(PassAuthRequestObject::ByValue)
        } else {
            let uri = value
                .request_uri
                .ok_or("Request URI missing")
                .map_err(Error::from_reason)?;
            let uri = parse_url_arg(&uri)?;
            let method = value.method.map(|v| v.to_raw());
            Ok(PassAuthRequestObject::ByReference { uri, method })
        }
    }
}

#[derive(Clone)]
#[napi(js_name = "AuthorizationRequestMetadata", object)]
pub struct JsAuthorizationRequestMetadata {
    pub auth_response_options: JsAuthResponseOptions,
    pub pass_auth_request_object: JsPassAuthRequestObject,
    #[napi(ts_type = "Array<TransactionDataItem> | null | undefined")]
    pub transaction_data: Option<Vec<JsonObject>>,
    pub expected_origins: Option<Vec<String>>,
    #[napi(ts_type = "ClientMetadata | null | undefined")]
    pub client_metadata: Option<JsonObject>,
    #[napi(ts_type = "Array<VerifierInfoEntry> | null | undefined")]
    pub verifier_info: Option<Vec<JsonObject>>,
}

impl TryFrom<JsAuthorizationRequestMetadata> for AuthorizationRequestMetadata {
    type Error = Error;
    fn try_from(value: JsAuthorizationRequestMetadata) -> Result<Self> {
        let transaction_data = if let Some(items) = value.transaction_data {
            let mut td = Vec::new();
            for item in items {
                td.push(from_json_object(item)?);
            }
            Some(td)
        } else {
            None
        };

        let expected_origins = if let Some(origins) = value.expected_origins {
            let mut origin_urls = Vec::new();
            for origin in origins {
                origin_urls.push(
                    Url::parse(&origin)
                        .map(|u| u.origin())
                        .map_err(|e| Error::from_reason(e.to_string()))?,
                );
            }
            NonEmptyVec::maybe_new(origin_urls).map(ExpectedOrigins::new)
        } else {
            None
        };

        let client_metadata = match value.client_metadata {
            Some(metadata) => Some(
                ClientMetadata::try_from(from_json_object::<serde_json::Value>(metadata)?)
                    .map_err(|err| Error::new(Status::InvalidArg, err))?,
            ),
            None => None,
        };

        // Drop an empty list: `verifier_info: []` would claim attestations.
        let verifier_info = value
            .verifier_info
            .map(|entries| {
                entries
                    .into_iter()
                    .map(from_json_object::<VerifierInfoEntry>)
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?
            .and_then(NonEmptyVec::maybe_new)
            .map(VerifierInfo::from);

        Ok(Self {
            auth_response_options: value.auth_response_options.try_into()?,
            pass_auth_request_object: value.pass_auth_request_object.try_into()?,
            transaction_data,
            expected_origins,
            client_metadata,
            verifier_info,
        })
    }
}

#[derive(Clone)]
#[napi(js_name = "CredentialVerificationMetadata", object)]
pub struct JsCredentialVerificationMetadata {
    #[napi(ts_type = "Array<TransactionDataItem> | null | undefined")]
    pub transaction_data: Option<Vec<JsonObject>>,
    pub audience: Option<String>,
}

impl TryFrom<JsCredentialVerificationMetadata> for CredentialVerificationMetadata {
    type Error = Error;
    fn try_from(value: JsCredentialVerificationMetadata) -> Result<Self> {
        let td_items = if let Some(td) = value.transaction_data {
            let mut items = Vec::new();
            for item in td {
                items.push(from_json_object(item)?);
            }
            Some(items)
        } else {
            None
        };
        Ok(Self {
            transaction_data: td_items,
            audience: value.audience,
        })
    }
}

/// A session with state managed during the presentation.
///
/// @property {string} nonce
/// @property {ResolvedPresentationQuery} resolved_presentation_query
/// @property {string | null} [authorizationRequestJwt]
#[napi(object, js_name = "_PresentationSession")]
pub struct JsPresentationSession {
    pub nonce: String,
    #[napi(ts_type = "ResolvedPresentationQuery")]
    pub resolved_presentation_query: JsonObject,
    pub authorization_request_jwt: Option<String>,
}

impl TryFrom<RustPresentationSession> for JsPresentationSession {
    type Error = Error;

    fn try_from(value: RustPresentationSession) -> Result<Self> {
        Ok(Self {
            nonce: value.nonce.secret().to_string(),
            resolved_presentation_query: to_json_object(value.resolved_presentation_query)?,
            authorization_request_jwt: value.auth_request_jwt,
        })
    }
}

impl TryFrom<JsPresentationSession> for RustPresentationSession {
    type Error = Error;

    fn try_from(value: JsPresentationSession) -> Result<Self> {
        Ok(Self {
            nonce: serde_json::from_value(serde_json::Value::String(value.nonce))?,
            resolved_presentation_query: from_json_object(value.resolved_presentation_query)?,
            auth_request_jwt: value.authorization_request_jwt,
        })
    }
}

#[napi(object)]
pub struct AuthorizationRequestWithSession {
    pub authorization_request_uri: String,
    pub authorization_request_jwt: Option<String>,
    pub session: JsPresentationSession,
}

#[napi(js_name = "HttpMethodForAuth")]
pub enum JsHttpMethodForAuth {
    GET,
    POST,
}

impl JsHttpMethodForAuth {
    fn to_raw(self) -> HttpMethodForAuth {
        match self {
            JsHttpMethodForAuth::GET => HttpMethodForAuth::GET,
            JsHttpMethodForAuth::POST => HttpMethodForAuth::POST,
        }
    }
}
