use crate::did::universal::UniversalResolver;
use crate::http::HttpClient;
use crate::vc::Presentation;
use crate::vc::claims::Claims;
use crate::vc::core::Result;
use crate::vc::core::api::{
    CredentialExpiredSnafu, ExpirationCheckSnafu, ParseSnafu, VCNotValidSnafu,
};
use crate::vc::core::{
    ClaimsSnafu, CredentialStatusNotSupportedSnafu, FormatNotSupportedSnafu, HolderBinder,
    IssuerNotTrustedSnafu, VCSnafu, VCStatusSnafu, Verifier,
};
#[cfg(feature = "delegate-sd-jwt")]
use crate::vc::formats::dsd_jwt::{DsdJwtAPI, DsdJwtPurpose};
use crate::vc::formats::json_ld_vc::JsonLdAPI;
use crate::vc::formats::sd_jwt_vc::SdJwtAPI;
#[cfg(feature = "delegate-sd-jwt")]
use crate::vc::formats::sd_jwt_vc::delegated_claims;
use crate::vc::formats::{
    API, AnchorPolicy, HasCredential, IsExpired, KbJwtIatWindow, VerifyOptions,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::vc::status_formats::list_trust::ListTrust;
use crate::vc::status_formats::status_list_token_jwt;
use crate::vc::status_formats::status_list_token_jwt::StatusListJwt;
use crate::vc::trust::issuer::{
    CredentialCategory, IssuerTrustConfig, IssuerTrustMode, IssuerTrustOutcome,
    IssuerTrustVerification, TrustAnchor,
};
use crate::vc::{HasVPFormat, VCStatus};
use async_trait::async_trait;
use snafu::ResultExt;
use std::collections::HashMap;
use std::convert::TryFrom;
use tracing::{Level, info, instrument};

#[derive(Debug, Default, Clone)]
pub struct VerificationParams {
    // PEM of each trusted x509 anchor, keyed by its Subject Key Identifier (SKI).
    pub trusted_certs: Option<HashMap<String, String>>,
    /// Issuer-trust anchors and mode for [Verifier::verify_presentation]. When
    /// unset, `trusted_certs` are used as anchors in [IssuerTrustMode::Enforce].
    pub issuer_trust: Option<IssuerTrustConfig>,
    /// How far an SD-JWT Key Binding JWT's `iat` may be from now; `None` uses the default.
    pub kb_iat_window: Option<KbJwtIatWindow>,
}

#[derive(Clone)]
pub struct VerifierService {
    verifier_id: String,
    did_resolver: UniversalResolver,
    verification_params: VerificationParams,
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl Verifier for VerifierService {
    #[instrument(level = Level::TRACE, skip_all, err())]
    async fn verify_presentation(
        &self,
        holder_binder: Option<HolderBinder>,
        presentation: &Presentation,
        http_client: &dyn HttpClient,
    ) -> Result<IssuerTrustVerification> {
        #[cfg(target_arch = "wasm32")]
        let verified = {
            // wasm has no `x5c` or mdoc issuer chain
            let (claims, category) = self
                .verify_claims(holder_binder, presentation, http_client)
                .await?;
            IssuerTrustVerification::without_chain(
                claims,
                IssuerTrustOutcome::without_chain(category),
            )
        };
        #[cfg(not(target_arch = "wasm32"))]
        let verified = self
            .verify_with_issuer_trust(holder_binder, presentation, http_client)
            .await?;

        self.enforce_issuer_trust(verified)
    }

    #[cfg(feature = "delegate-sd-jwt")]
    #[instrument(level = Level::TRACE, skip_all, err())]
    async fn verify_delegation(
        &self,
        holder_binder: Option<HolderBinder>,
        presentation: &Presentation,
        http_client: &dyn HttpClient,
    ) -> Result<IssuerTrustVerification> {
        let Presentation::SdJwtVp(vp) = presentation else {
            return FormatNotSupportedSnafu {
                format: presentation.format().to_string(),
            }
            .fail();
        };

        let view = DsdJwtAPI::verify_dsd_jwt(
            vp,
            self.did_resolver.clone(),
            DsdJwtPurpose::Delegation(holder_binder),
        )
        .await
        .context(VCSnafu)?;

        let issued_vc = Claims::try_from(view.verified_claims).context(ClaimsSnafu)?;
        // a grant's issued credential is signed through a DID
        let category = self
            .issuer_trust_config()
            .classification
            .classify_claims(&issued_vc);

        let claims = delegated_claims(issued_vc.clone(), view.delegate_payloads);

        let verified = self.enforce_issuer_trust(IssuerTrustVerification::without_chain(
            claims,
            IssuerTrustOutcome::without_chain(category),
        ))?;
        self.check_sd_jwt_expiry_and_status(&issued_vc, http_client, AnchorPolicy::Require)
            .await?;
        Ok(verified)
    }

    #[instrument(level = Level::TRACE, skip_all, err(), ret())]
    async fn obtain_credential_status(
        &self,
        presentation: &Presentation,
        http_client: &dyn HttpClient,
    ) -> Result<Option<VCStatus>> {
        match presentation {
            Presentation::SdJwtVp(vp) => {
                let claims = SdJwtAPI::issuer_signed_claims(vp).context(VCSnafu)?;
                self.obtain_sd_jwt_vc_status(&claims, http_client, AnchorPolicy::Require)
                    .await
            }
            #[cfg(not(target_arch = "wasm32"))]
            Presentation::MsoMdoc(vp) => {
                use crate::vc::formats::mso_mdoc::MsoMdocAPI;

                let unverified = MsoMdocAPI::status_unverified(vp).await.context(VCSnafu)?;
                let anchors = self
                    .verification_params
                    .trusted_certs
                    .iter()
                    .flat_map(HashMap::values)
                    .map(String::as_str)
                    .collect();
                let list_check = MdocListCheck::Anchored {
                    issuer_chain: unverified.issuer_chain.as_deref(),
                    anchors,
                    mso_verified: false,
                };
                self.obtain_mdoc_status(&unverified.status, list_check, http_client)
                    .await
            }
            _ => CredentialStatusNotSupportedSnafu.fail(),
        }
    }
}

impl VerifierService {
    #[instrument(level = Level::TRACE, skip(did_resolver))]
    pub fn new(verifier_id: &str, did_resolver: UniversalResolver) -> Self {
        Self {
            verifier_id: verifier_id.to_owned(),
            did_resolver,
            verification_params: Default::default(),
        }
    }

    #[instrument(level = Level::TRACE, skip(self))]
    pub fn with_verification_params(mut self, opts: VerificationParams) -> Self {
        self.verification_params = opts;
        self
    }

    #[instrument(level = Level::TRACE, skip_all, err())]
    /// Verifies against `trusted_certs`, without evaluating issuer trust, and classifies the
    /// issuer-signed claims.
    async fn verify_claims(
        &self,
        holder_binder: Option<HolderBinder>,
        presentation: &Presentation,
        http_client: &dyn HttpClient,
    ) -> Result<(Claims, CredentialCategory)> {
        let classification = self.issuer_trust_config().classification;
        let cred_claims: Claims = match presentation {
            Presentation::SdJwtVp(vp) => {
                let verified = SdJwtAPI::verify_presentation(
                    vp,
                    holder_binder,
                    VerifyOptions {
                        trusted_certs: self.verification_params.trusted_certs.clone(),
                        selective_claims: None,
                        anchor_policy: AnchorPolicy::Require,
                        kb_iat_window: self.verification_params.kb_iat_window,
                    },
                    self.did_resolver.clone(),
                )
                .await
                .context(VCSnafu)?;

                self.check_sd_jwt_expiry_and_status(
                    &verified.issued,
                    http_client,
                    AnchorPolicy::Require,
                )
                .await?;

                let category = classification.classify_claims(&verified.issued);
                return Ok((verified.into_claims(), category));
            }
            Presentation::LdpVp(vp) => {
                JsonLdAPI::verify_vp(
                    vp,
                    holder_binder,
                    Default::default(),
                    self.did_resolver.clone(),
                )
                .await
                .context(VCSnafu)?;

                let claims = Claims::try_from(serde_json::to_value(vp).context(ParseSnafu)?)
                    .context(ClaimsSnafu)?;

                if JsonLdAPI::is_expired(&vp.get_credential().context(ExpirationCheckSnafu)?)
                    .context(ExpirationCheckSnafu)?
                {
                    CredentialExpiredSnafu.fail()?
                }

                claims
            }
            #[cfg(not(target_arch = "wasm32"))]
            Presentation::MsoMdoc(vp) => {
                use crate::vc::formats::mso_mdoc::MsoMdocAPI;

                let verified = MsoMdocAPI::verify_vp_with_issuer(
                    vp,
                    holder_binder,
                    VerifyOptions {
                        trusted_certs: self.verification_params.trusted_certs.clone(),
                        selective_claims: None,
                        anchor_policy: AnchorPolicy::Require,
                        kb_iat_window: None,
                    },
                    self.did_resolver.clone(),
                )
                .await
                .context(VCSnafu)?;
                let anchors = self
                    .verification_params
                    .trusted_certs
                    .iter()
                    .flat_map(HashMap::values)
                    .map(String::as_str)
                    .collect();
                let list_check = MdocListCheck::Anchored {
                    issuer_chain: verified.issuer_chain.as_deref(),
                    anchors,
                    mso_verified: true,
                };
                self.check_mdoc_status(&verified.status, list_check, http_client)
                    .await?;

                verified.claims
            }
            _ => FormatNotSupportedSnafu {
                format: presentation.format().to_string(),
            }
            .fail()?,
        };

        let category = classification.classify_claims(&cred_claims);
        Ok((cred_claims, category))
    }

    fn enforce_issuer_trust(
        &self,
        verified: IssuerTrustVerification,
    ) -> Result<IssuerTrustVerification> {
        if self.issuer_trust_config().mode == IssuerTrustMode::Enforce
            && verified.outcome.rejected_when_enforced()
        {
            return IssuerNotTrustedSnafu {
                verified: Box::new(verified),
            }
            .fail();
        }
        Ok(verified)
    }

    fn issuer_trust_config(&self) -> IssuerTrustConfig {
        self.verification_params
            .issuer_trust
            .clone()
            .unwrap_or_else(|| IssuerTrustConfig {
                mode: IssuerTrustMode::Enforce,
                anchors: self
                    .verification_params
                    .trusted_certs
                    .iter()
                    .flat_map(|certs| certs.values())
                    .map(TrustAnchor::new)
                    .collect(),
                ..Default::default()
            })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn issuer_anchors_by_ski(&self, anchors: &[TrustAnchor]) -> Option<HashMap<String, String>> {
        let only_non_issuing = |pem: &str| {
            let mut same = anchors.iter().filter(|anchor| anchor.pem == pem).peekable();
            same.peek().is_some() && same.all(|anchor| !anchor.anchors_issuers())
        };
        self.verification_params
            .trusted_certs
            .as_ref()
            .map(|certs| {
                certs
                    .iter()
                    .filter(|(_, pem)| !only_non_issuing(pem))
                    .map(|(ski, pem)| (ski.clone(), pem.clone()))
                    .collect()
            })
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[instrument(level = Level::TRACE, skip_all, err())]
    async fn verify_with_issuer_trust(
        &self,
        holder_binder: Option<HolderBinder>,
        presentation: &Presentation,
        http_client: &dyn HttpClient,
    ) -> Result<IssuerTrustVerification> {
        use crate::utils::certificate_validator::SharedCertificateValidator;
        use crate::vc::formats::mso_mdoc::MsoMdocAPI;
        use crate::vc::trust::issuer::{
            SdJwtIssuerKey, evaluate_chain_for_category, sd_jwt_issuer_key,
        };
        use crate::vc::trust::trusted_authorities::chain_authority_key_identifiers;

        let config = self.issuer_trust_config();
        let certificate_validator = SharedCertificateValidator::get();
        let anchors_by_ski = self.issuer_anchors_by_ski(&config.anchors);
        let integrity_only = VerifyOptions {
            trusted_certs: anchors_by_ski,
            selective_claims: None,
            anchor_policy: AnchorPolicy::IntegrityOnly,
            kb_iat_window: self.verification_params.kb_iat_window,
        };

        match presentation {
            Presentation::SdJwtVp(vp) => {
                let verified = SdJwtAPI::verify_presentation(
                    vp,
                    holder_binder,
                    integrity_only,
                    self.did_resolver.clone(),
                )
                .await
                .context(VCSnafu)?;

                let category = config.classification.classify_claims(&verified.issued);
                let (outcome, issuer_chain_akis) = match sd_jwt_issuer_key(vp).context(VCSnafu)? {
                    SdJwtIssuerKey::X5c(chain) => (
                        evaluate_chain_for_category(
                            &certificate_validator,
                            &chain,
                            &config,
                            category,
                        )
                        .await
                        .map_err(rejected_issuer_chain)
                        .context(VCSnafu)?,
                        Some(chain_authority_key_identifiers(&chain)),
                    ),
                    SdJwtIssuerKey::Other => (IssuerTrustOutcome::without_chain(category), None),
                };

                if let Some(policy) = status_anchor_policy(config.mode, &outcome) {
                    self.check_sd_jwt_expiry_and_status(&verified.issued, http_client, policy)
                        .await?;
                }
                Ok(IssuerTrustVerification::new(
                    verified.into_claims(),
                    outcome,
                    issuer_chain_akis,
                ))
            }
            Presentation::MsoMdoc(vp) => {
                let verified = MsoMdocAPI::verify_vp_with_issuer(
                    vp,
                    holder_binder,
                    integrity_only,
                    self.did_resolver.clone(),
                )
                .await
                .context(VCSnafu)?;
                let category = config.classification.classify_claims(&verified.claims);
                let (outcome, issuer_chain_akis) = match verified.issuer_chain.as_deref() {
                    Some(chain) => (
                        evaluate_chain_for_category(
                            &certificate_validator,
                            chain,
                            &config,
                            category,
                        )
                        .await
                        .map_err(rejected_issuer_chain)
                        .context(VCSnafu)?,
                        Some(chain_authority_key_identifiers(chain)),
                    ),
                    None => (IssuerTrustOutcome::without_chain(category), None),
                };

                if let Some(policy) = status_anchor_policy(config.mode, &outcome) {
                    let issuer_anchors: Vec<String> = config
                        .anchors_for(category)
                        .into_iter()
                        .filter(|anchor| anchor.anchors_issuers())
                        .map(|anchor| anchor.pem)
                        .collect();
                    let issuer_chain = verified.issuer_chain.as_deref();
                    let list_check = match policy {
                        AnchorPolicy::Require => MdocListCheck::Anchored {
                            issuer_chain,
                            anchors: issuer_anchors.iter().map(String::as_str).collect(),
                            mso_verified: true,
                        },
                        AnchorPolicy::IntegrityOnly => {
                            MdocListCheck::IntegrityOnly { issuer_chain }
                        }
                    };
                    self.check_mdoc_status(&verified.status, list_check, http_client)
                        .await?;
                }
                Ok(IssuerTrustVerification::new(
                    verified.claims,
                    outcome,
                    issuer_chain_akis,
                ))
            }
            _ => {
                let (claims, category) = self
                    .verify_claims(holder_binder, presentation, http_client)
                    .await?;
                Ok(IssuerTrustVerification::without_chain(
                    claims,
                    IssuerTrustOutcome::without_chain(category),
                ))
            }
        }
    }

    #[instrument(level = Level::TRACE, skip_all, err())]
    /// Checks the expiry and revocation status in the issuer-signed `claims`.
    async fn check_sd_jwt_expiry_and_status(
        &self,
        claims: &Claims,
        http_client: &dyn HttpClient,
        anchor_policy: AnchorPolicy,
    ) -> Result<()> {
        if SdJwtAPI::is_expired(claims).context(ExpirationCheckSnafu)? {
            CredentialExpiredSnafu.fail()?
        };

        ensure_valid(
            self.obtain_sd_jwt_vc_status(claims, http_client, anchor_policy)
                .await?,
        )
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[instrument(level = Level::TRACE, skip(self, status, list_check, http_client), err())]
    async fn check_mdoc_status(
        &self,
        status: &crate::vc::formats::mso_mdoc::MdocStatus,
        list_check: MdocListCheck<'_>,
        http_client: &dyn HttpClient,
    ) -> Result<()> {
        ensure_valid(
            self.obtain_mdoc_status(status, list_check, http_client)
                .await?,
        )
    }

    /// The status of an mdoc's MSO `status_list` or `identifier_list`; any other mechanism fails.
    /// A `status_list` must be a CWT ([StatusListCwt::get_status]). A credential in its Identifier
    /// List is `Invalid`. The list must chain to the anchor [MdocListCheck] names.
    #[cfg(not(target_arch = "wasm32"))]
    #[instrument(level = Level::TRACE, skip(self, status, list_check, http_client), err(), ret())]
    async fn obtain_mdoc_status(
        &self,
        status: &crate::vc::formats::mso_mdoc::MdocStatus,
        list_check: MdocListCheck<'_>,
        http_client: &dyn HttpClient,
    ) -> Result<Option<VCStatus>> {
        use crate::vc::formats::mso_mdoc::MdocStatus;
        use crate::vc::status_formats::identifier_list_token_cwt::IdentifierListCwt;
        use crate::vc::status_formats::status_list_token_cwt::StatusListCwt;

        let trust =
            |status: &MdocStatus| list_check.trust(status.certificate()).map_err(status_error);
        match status {
            MdocStatus::None => Ok(None),
            MdocStatus::Unsupported(mechanisms) => VCStatusSnafu {
                details: format!("status mechanism not supported: {}", mechanisms.join(", ")),
            }
            .fail(),
            MdocStatus::StatusList { uri, idx, .. } => {
                StatusListCwt::get_status(http_client, uri, *idx, &trust(status)?)
                    .await
                    .map(|status| Some(VCStatus::StatusListToken(status)))
                    .map_err(status_error)
            }
            MdocStatus::IdentifierList { uri, id, .. } => {
                IdentifierListCwt::is_revoked(http_client, uri, &id.0, &trust(status)?)
                    .await
                    .map(|revoked| {
                        Some(VCStatus::StatusListToken(if revoked {
                            status_list_token_jwt::VCStatus::Invalid
                        } else {
                            status_list_token_jwt::VCStatus::Valid
                        }))
                    })
                    .map_err(status_error)
            }
        }
    }

    /// The status of the `status` claim in the issuer-signed `claims`: a delegate payload
    /// never supplies it, on the presentation and the delegation path alike.
    #[instrument(level = Level::TRACE, skip_all, err(), ret())]
    async fn obtain_sd_jwt_vc_status(
        &self,
        claims: &Claims,
        http_client: &dyn HttpClient,
        anchor_policy: AnchorPolicy,
    ) -> Result<Option<VCStatus>> {
        let status = StatusListJwt::get_vc_status_with_trusted_certs(
            claims,
            http_client,
            self.did_resolver.clone(),
            None,
            self.verification_params.trusted_certs.as_ref(),
            anchor_policy,
        )
        .await
        .map_err(|e| {
            VCStatusSnafu {
                details: e.to_string(),
            }
            .build()
        })?;

        match status {
            Some(vc_status) => Ok(Some(VCStatus::StatusListToken(vc_status))),
            None => Ok(None),
        }
    }
}

fn ensure_valid(status: Option<VCStatus>) -> Result<()> {
    match status {
        None => {
            info!("Verifiable Credential does not contain the status information");
        }

        Some(VCStatus::StatusListToken(status_list_token_jwt::VCStatus::Valid)) => {
            info!("The status of the verifiable credential is valid.");
        }

        Some(VCStatus::StatusListToken(status)) => VCNotValidSnafu {
            details: format!("The status of the verifiable credential is '{status}'"),
        }
        .fail()?,
    }

    Ok(())
}

/// A status-list failure as a [crate::vc::core::api::Error].
#[cfg(not(target_arch = "wasm32"))]
fn status_error(err: impl std::fmt::Display) -> crate::vc::core::api::Error {
    VCStatusSnafu {
        details: err.to_string(),
    }
    .build()
}

/// What an mdoc's revocation list must chain to (see [ListTrust]).
#[cfg(not(target_arch = "wasm32"))]
enum MdocListCheck<'a> {
    /// A trusted issuer, or an MSO read without verification.
    Anchored {
        issuer_chain: Option<&'a str>,
        anchors: Vec<&'a str>,
        mso_verified: bool,
    },
    /// An untrusted issuer under `Report`.
    IntegrityOnly { issuer_chain: Option<&'a str> },
}

#[cfg(not(target_arch = "wasm32"))]
impl MdocListCheck<'_> {
    fn trust(&self, certificate: Option<&[u8]>) -> crate::vc::status_formats::Result<ListTrust> {
        let now = time::OffsetDateTime::now_utc();
        match self {
            Self::Anchored {
                issuer_chain,
                anchors,
                mso_verified,
            } => ListTrust::mdoc_anchored(
                certificate,
                *issuer_chain,
                anchors.as_slice(),
                *mso_verified,
                now,
            ),
            Self::IntegrityOnly { issuer_chain } => {
                ListTrust::mdoc_integrity_only(certificate, *issuer_chain, now)
            }
        }
    }
}

/// How the status list signer is checked: anchored for a trusted issuer and under `Enforce`,
/// integrity-only for an untrusted issuer under `Report`, skipped once `Enforce` rejected it.
#[cfg(not(target_arch = "wasm32"))]
fn status_anchor_policy(
    mode: IssuerTrustMode,
    outcome: &IssuerTrustOutcome,
) -> Option<AnchorPolicy> {
    match mode {
        IssuerTrustMode::Enforce if outcome.rejected_when_enforced() => None,
        IssuerTrustMode::Enforce => Some(AnchorPolicy::Require),
        IssuerTrustMode::Report
            if outcome.status == crate::vc::trust::issuer::IssuerTrustStatus::Trusted =>
        {
            Some(AnchorPolicy::Require)
        }
        IssuerTrustMode::Report => Some(AnchorPolicy::IntegrityOnly),
    }
}

/// A path from an issuer chain to an anchor that is revoked or out of its validity period.
#[cfg(not(target_arch = "wasm32"))]
fn rejected_issuer_chain(
    error: one_core::proto::certificate_validator::Error,
) -> crate::vc::formats::Error {
    crate::vc::formats::VerifyingSnafu {
        details: format!("Issuer certificate chain is not valid: {error}"),
    }
    .build()
}

#[cfg(test)]
mod tests {
    use crate::did::didkey::DIDKey;
    use crate::did::universal::UniversalResolver;
    use crate::did::{DID, DIDBuf, DIDResolver};
    use crate::inmem::kms::{KeyHandle, LocalKms};
    use crate::kms::Kms;
    use crate::reqwest::builder::ReqwestClientBuilder;
    use crate::utils::test_utils::with_kb_jwt_iat;
    use crate::vc::VCStatusesData;
    use crate::vc::core::status_issuer::StatusIssuerService;
    use crate::vc::core::tests::fixtures::VERIFIER_ID;
    use crate::vc::core::tests::utils::{CredTestCase, random_nonce};
    use crate::vc::core::{
        Error, HolderBinder, KeyMetadata, StatusIssuer, StatusIssuerMetadata, StatusListDefinition,
        VerificationParams, Verifier, VerifierService,
    };
    use crate::vc::formats::KbJwtIatWindow;
    use crate::vc::presentation_exchange::StatusSize;
    use crate::vc::status_formats::StatusListFormat;
    use crate::vc::status_formats::status_list_token_jwt::{VCStatus, VCStatuses};
    use crate::{kms, vc};
    use rstest::rstest;
    use std::str::FromStr;
    use url::Url;

    #[rstest]
    #[case::sd_jwt(CredTestCase::sd_jwt())]
    #[case::ldp_vc(CredTestCase::ldp_vc())]
    #[tokio::test]
    async fn verifier_verifies_credential_correctly(#[case] case: CredTestCase) {
        let kms = LocalKms::new();

        let nonce = random_nonce().await;

        let (vc, _) = case.generate_vc(&kms, None).await;
        let vp = case.generate_vp(&kms, &vc, Some(nonce.clone())).await;

        let verifier = verifier_service();

        let claims = verifier
            .verify_presentation(
                Some(HolderBinder {
                    nonce,
                    verifier_id: VERIFIER_ID.to_string(),
                    response_uri: None,
                }),
                &vp,
                &ReqwestClientBuilder::new().insecure().build().unwrap(),
            )
            .await
            .unwrap();

        case.assert_verified_claims(&claims.claims).await;
    }

    #[tokio::test]
    async fn verifier_verifies_credential_correctly_without_holder_binding_for_sd_jwt() {
        let case = CredTestCase::sd_jwt();
        let kms = LocalKms::new();

        let (vc, _) = case.generate_vc(&kms, None).await;
        let vp = case.generate_vp(&kms, &vc, None).await;

        let verifier = verifier_service();

        let claims = verifier
            .verify_presentation(
                None,
                &vp,
                &ReqwestClientBuilder::new().insecure().build().unwrap(),
            )
            .await
            .unwrap();

        case.assert_verified_claims(&claims.claims).await;
    }

    #[should_panic(expected = "Verification error: invalid input: InvalidToken")]
    #[tokio::test]
    async fn verifier_verifies_credential_and_panics_without_holder_binding_for_sd_jwt() {
        let case = CredTestCase::sd_jwt();
        let kms = LocalKms::new();

        let nonce = random_nonce().await;
        let (vc, _) = case.generate_vc(&kms, None).await;
        let vp = case.generate_vp(&kms, &vc, None).await;

        let verifier = verifier_service();

        let claims = verifier
            .verify_presentation(
                Some(HolderBinder {
                    nonce,
                    verifier_id: VERIFIER_ID.to_string(),
                    response_uri: None,
                }),
                &vp,
                &ReqwestClientBuilder::new().insecure().build().unwrap(),
            )
            .await
            .unwrap();

        case.assert_verified_claims(&claims.claims).await;
    }

    #[rstest]
    #[case::sd_jwt_non_expired(CredTestCase::sd_jwt(), false)]
    #[case::ldp_vc_non_expired(CredTestCase::ldp_vc(), false)]
    #[should_panic(expected = "Credential is expired")]
    #[case::sd_jwt_expired(CredTestCase::sd_jwt(), true)]
    #[should_panic(expected = "Credential is expired")]
    #[case::ldp_vc_expired(CredTestCase::ldp_vc(), true)]
    #[tokio::test]
    async fn verifier_throws_error_on_expired_creds(
        #[case] case: CredTestCase,
        #[case] expire: bool,
    ) {
        let kms = LocalKms::new();

        let nonce = random_nonce().await;

        let (vc, _) = case
            .generate_vc(&kms, expire.then_some(Default::default()))
            .await;
        let vp = case.generate_vp(&kms, &vc, Some(nonce.to_owned())).await;

        let verifier = verifier_service();

        let claims = verifier
            .verify_presentation(
                Some(HolderBinder {
                    nonce,
                    verifier_id: VERIFIER_ID.to_string(),
                    response_uri: None,
                }),
                &vp,
                &ReqwestClientBuilder::new().insecure().build().unwrap(),
            )
            .await
            .unwrap();

        case.assert_verified_claims(&claims.claims).await;
    }

    #[rstest]
    #[case::sd_jwt_non_revoked(CredTestCase::sd_jwt(), false)]
    #[case::ldp_vc_non_revoked(CredTestCase::ldp_vc(), false)]
    #[should_panic(expected = "Credential is expired")]
    #[case::sd_jwt_expired(CredTestCase::sd_jwt(), true)]
    #[should_panic(expected = "Format ldp_vc does not support status_list")]
    #[case::ldp_vc_expired(CredTestCase::ldp_vc(), true)] // NOT SUPPORTED YET
    #[tokio::test]
    async fn verifier_throws_error_on_revoked_creds(
        #[case] mut case: CredTestCase,
        #[case] revoke: bool,
    ) {
        let server = httpmock::MockServer::start_async().await;

        let host = server.host();
        let port = server.port();
        let server_list_path = "/status_list";

        let status_list_url =
            Url::parse(&format!("http://{host}:{port}{server_list_path}")).unwrap();

        let staus_issuer = build_status_issuer(status_list_url.clone()).await;

        let status_list = issue_status_list_with_revoked_indexes(&staus_issuer, vec![1]).await;

        server
            .mock_async(|when, then| {
                when.method("GET").path(server_list_path);
                then.status(200)
                    .header("content-type", "application/statuslist+jwt")
                    .body(status_list.clone());
            })
            .await;

        if revoke {
            case = case.add_revoked_status(status_list_url);
        }

        let kms = LocalKms::new();
        let nonce = random_nonce().await;

        let (vc, _) = case
            .generate_vc(&kms, revoke.then_some(Default::default()))
            .await;
        let vp = case.generate_vp(&kms, &vc, Some(nonce.to_owned())).await;

        let verifier = verifier_service();

        let claims = verifier
            .verify_presentation(
                Some(HolderBinder {
                    nonce,
                    verifier_id: VERIFIER_ID.to_string(),
                    response_uri: None,
                }),
                &vp,
                &ReqwestClientBuilder::new().insecure().build().unwrap(),
            )
            .await
            .unwrap();

        case.assert_verified_claims(&claims.claims).await;
    }

    #[rstest]
    #[case::sd_jwt(CredTestCase::sd_jwt())]
    #[tokio::test]
    async fn verifier_verify_fails_on_invalid_nonce(#[case] case: CredTestCase) {
        let kms = LocalKms::new();

        let nonce1 = random_nonce().await;
        let nonce2 = random_nonce().await;

        let (vc, _) = case.generate_vc(&kms, None).await;
        let vp = case.generate_vp(&kms, &vc, Some(nonce1)).await;

        let verifier = verifier_service();

        let res = verifier
            .verify_presentation(
                Some(HolderBinder {
                    nonce: nonce2,
                    verifier_id: VERIFIER_ID.to_string(),
                    response_uri: None,
                }),
                &vp,
                &ReqwestClientBuilder::new().insecure().build().unwrap(),
            )
            .await;

        assert!(matches!(res.err(), Some(Error::VC { .. })));
    }

    #[tokio::test]
    async fn verifier_applies_the_kb_iat_window_from_its_params() {
        let case = CredTestCase::sd_jwt();
        let kms = LocalKms::new();
        let nonce = random_nonce().await;
        let (vc, _) = case.generate_vc(&kms, None).await;
        let vc::Presentation::SdJwtVp(vp) = case.generate_vp(&kms, &vc, Some(nonce.clone())).await
        else {
            panic!("expected an SD-JWT presentation");
        };
        let holder = kms.get(&vc.kid).await.unwrap();
        let vp = vc::Presentation::SdJwtVp(with_kb_jwt_iat(&vp, -2 * 3600, &holder).await);
        let binder = || {
            Some(HolderBinder {
                nonce: nonce.clone(),
                verifier_id: VERIFIER_ID.to_string(),
                response_uri: None,
            })
        };
        let http_client = ReqwestClientBuilder::new().insecure().build().unwrap();

        let err = verifier_service()
            .verify_presentation(binder(), &vp, &http_client)
            .await
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("KB-JWT is too old"),
            "unexpected error: {err:?}"
        );

        VerifierService::new(VERIFIER_ID, UniversalResolver::default())
            .with_verification_params(VerificationParams {
                kb_iat_window: Some(KbJwtIatWindow::new(
                    std::time::Duration::from_secs(3 * 3600),
                    std::time::Duration::from_secs(60),
                )),
                ..Default::default()
            })
            .verify_presentation(binder(), &vp, &http_client)
            .await
            .unwrap();
    }

    fn verifier_service() -> impl Verifier {
        VerifierService::new(VERIFIER_ID, UniversalResolver::default())
    }

    /// The first hop of a delegation chain needs only the holder's `cnf` key, so a holder can
    /// delegate a revoked credential to itself and point `status` at a valid index.
    #[cfg(feature = "delegate-sd-jwt")]
    mod self_delegated_status {
        use super::{
            build_status_issuer, issue_status_list_with_revoked_indexes, verifier_service,
        };
        use crate::did::universal::UniversalResolver;
        use crate::inmem::kms::LocalKms;
        use crate::kms::Kms;
        use crate::reqwest::builder::ReqwestClientBuilder;
        use crate::vault::CredentialEntry;
        use crate::vc::core::tests::fixtures::VERIFIER_ID;
        use crate::vc::core::tests::utils::{random_nonce, self_delegated_status};
        use crate::vc::core::{Error, HolderBinder, Verifier};
        use crate::vc::formats::API;
        use crate::vc::formats::sd_jwt_vc::{SdJwtAPI, VPMetadata};
        use crate::vc::status_formats::status_list_token_jwt;
        use crate::vc::{Credential, Presentation, VCStatus};
        use serde_json::Map;
        use url::Url;

        #[tokio::test]
        async fn verify_presentation_reads_the_issuer_signed_status() {
            let server = httpmock::MockServer::start_async().await;
            let binder = binder().await;
            let (_, vp) = grant_and_presentation(&server, &binder).await;

            let err = verifier_service()
                .verify_presentation(
                    Some(binder),
                    &vp,
                    &ReqwestClientBuilder::new().insecure().build().unwrap(),
                )
                .await
                .expect_err("a revoked credential must not verify through a delegation chain");

            assert!(
                matches!(err, Error::VCNotValid { .. }),
                "unexpected error: {err:?}"
            );
        }

        #[tokio::test]
        async fn obtain_credential_status_reads_the_issuer_signed_status() {
            let server = httpmock::MockServer::start_async().await;
            let (_, vp) = grant_and_presentation(&server, &binder().await).await;

            let status = verifier_service()
                .obtain_credential_status(
                    &vp,
                    &ReqwestClientBuilder::new().insecure().build().unwrap(),
                )
                .await
                .unwrap();

            assert_eq!(
                status,
                Some(VCStatus::StatusListToken(
                    status_list_token_jwt::VCStatus::Invalid
                ))
            );
        }

        #[tokio::test]
        async fn verify_delegation_reads_the_issuer_signed_status() {
            let server = httpmock::MockServer::start_async().await;
            let (grant, _) = grant_and_presentation(&server, &binder().await).await;

            let err = verifier_service()
                .verify_delegation(
                    None,
                    &grant,
                    &ReqwestClientBuilder::new().insecure().build().unwrap(),
                )
                .await
                .expect_err("a revoked credential must not verify as a grant");

            assert!(
                matches!(err, Error::VCNotValid { .. }),
                "unexpected error: {err:?}"
            );
        }

        async fn binder() -> HolderBinder {
            HolderBinder {
                nonce: random_nonce().await,
                verifier_id: VERIFIER_ID.to_string(),
                response_uri: None,
            }
        }

        /// The grant and its presentation bound to `binder`, with index 1 of the status list
        /// `server` serves revoked.
        async fn grant_and_presentation(
            server: &httpmock::MockServer,
            binder: &HolderBinder,
        ) -> (Presentation, Presentation) {
            let path = "/status_list";
            let url = Url::parse(&server.url(path)).unwrap();
            let status_list = issue_status_list_with_revoked_indexes(
                &build_status_issuer(url.clone()).await,
                vec![1],
            )
            .await;
            server
                .mock_async(|when, then| {
                    when.method("GET").path(path);
                    then.status(200)
                        .header("content-type", "application/statuslist+jwt")
                        .body(status_list);
                })
                .await;

            let kms = LocalKms::new();
            let CredentialEntry {
                credential: Credential::SdJwt(grant),
                kid,
                ..
            } = self_delegated_status(&kms, url).await
            else {
                unreachable!("the grant is an SD-JWT");
            };
            let vp = SdJwtAPI::create_vp(
                &grant,
                kms.get(&kid).await.unwrap(),
                VPMetadata {
                    disclosures: Map::new(),
                    holder_binder: Some(binder.clone()),
                },
                UniversalResolver::default(),
            )
            .await
            .unwrap();

            (Presentation::SdJwtVp(grant), Presentation::SdJwtVp(vp))
        }
    }

    async fn build_status_issuer(status_list_url: Url) -> impl StatusIssuer {
        // Initialization
        println!("Status issuer creating...");

        let kms = LocalKms::new();
        let (_, key_metadata, _) = create_did_keymetadata_keyhandle(&kms).await;

        let metadata = StatusIssuerMetadata {
            issuer_id: "123456".to_string(),
            supported_status_lists: vec![StatusListDefinition {
                id: "test".to_string(),
                format: StatusListFormat::StatusListTokenJwt(
                    vc::status_formats::status_list_token_jwt::SLMetadata {
                        statuses_nr: 32,
                        status_list_url,
                        status_size: StatusSize::try_from(1u8).unwrap(),
                    },
                ),
                key_metadata,
            }],
        };

        StatusIssuerService::new(kms, metadata)
    }

    async fn create_did_keymetadata_keyhandle(kms: &LocalKms) -> (DID, KeyMetadata, KeyHandle) {
        let (kid, kh) = kms
            .create_and_handle(kms::KeyType::P256, kms::CreateOptions::default())
            .await
            .unwrap();

        let did = DIDKey::generate(kh.clone()).unwrap();

        let vm = UniversalResolver::default()
            .resolve_into_any_verification_method(DIDBuf::from_str(&did).unwrap().as_did())
            .await
            .unwrap()
            .unwrap()
            .id;

        (
            did,
            KeyMetadata {
                kid,
                did_url: vm.to_string(),
            },
            kh,
        )
    }

    async fn issue_status_list_with_revoked_indexes(
        status_issuer: &impl StatusIssuer,
        revoked: Vec<usize>,
    ) -> String {
        let mut statuses = VCStatuses::new();

        for idx in revoked {
            statuses.set(idx, VCStatus::Invalid);
        }

        let status_list = status_issuer
            .issue_status_list("test", VCStatusesData::StatusListToken(statuses))
            .await
            .unwrap();

        let crate::vc::StatusList::StatusListTokenJwt(status_list) = status_list;

        status_list
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod mdoc_status {
        use crate::did::universal::UniversalResolver;
        use crate::http::{HttpResponse, HttpSnafu, MockHttpClient};
        use crate::utils::http::test::{mock_http_fn, mock_http_fn_with_plain_text_resp};
        use crate::utils::test_utils::{anchors, mdl_iaca};
        use crate::vc::core::{VerificationParams, Verifier, VerifierService};
        use crate::vc::formats::mso_mdoc;
        use crate::vc::formats::mso_mdoc::tests::{sample_binder, sample_mso_mdoc_vp_with_status};
        use crate::vc::status_formats::identifier_list_token_cwt::tests::{
            LISTED_ID, identifier_list_cwt, identifier_list_cwt_signed_by,
        };
        use crate::vc::status_formats::status_list_token_cwt::tests::{
            status_list_cwt_signed_by, x5c_status_list_cwt,
        };
        use crate::vc::status_formats::status_list_token_jwt;
        use crate::vc::status_formats::status_list_token_jwt::tests::{
            status_list_root_ca, status_list_signer_cert, x5c_status_list_token,
        };
        use crate::vc::trust::issuer::{
            IssuerTrustConfig, IssuerTrustMode, IssuerTrustStatus, IssuerTrustVerification,
            TrustAnchor,
        };
        use crate::vc::{Presentation, VCStatus};
        use oauth2::http::Method;
        use oauth2::http::header::CONTENT_TYPE;
        use rstest::rstest;
        use serde_json::{Value, json};
        use std::str::FromStr;
        use url::Url;

        const STATUS_LIST_URI: &str = "https://status.example/mdoc/1";
        const IDENTIFIER_LIST_URI: &str = "https://status.example/identifiers/1";
        const VALID: usize = 0;
        const INVALID: usize = 2;

        fn status_list(idx: usize) -> Value {
            json!({ "status_list": { "idx": idx, "uri": STATUS_LIST_URI } })
        }

        fn identifier_list() -> Value {
            identifier_list_naming(LISTED_ID)
        }

        /// An MSO `identifier_list` naming the base64url `id`.
        fn identifier_list_naming(id: &str) -> Value {
            json!({ "id": { "$bytes": id }, "uri": IDENTIFIER_LIST_URI })
        }

        /// `status` with each list naming [status_list_root_ca], which signs the fixture lists,
        /// as its MSO `certificate`.
        fn naming_status_list_root(mut status: Value) -> Value {
            use base64::Engine;
            let der = x509_parser::pem::Pem::iter_from_buffer(status_list_root_ca().as_bytes())
                .next()
                .unwrap()
                .unwrap()
                .contents;
            let certificate =
                json!({ "$bytes": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(der) });
            for mechanism in ["status_list", "identifier_list"] {
                if let Some(list) = status.get_mut(mechanism) {
                    list["certificate"] = certificate.clone();
                }
            }
            status
        }

        /// Serves `cwt` once at [STATUS_LIST_URI] as a CWT status list.
        fn serving_status_list_cwt(cwt: Vec<u8>) -> MockHttpClient {
            let mut http_client = MockHttpClient::new();
            mock_http_fn(
                &mut http_client,
                Method::GET,
                Url::from_str(STATUS_LIST_URI).unwrap(),
                move |_| {
                    let mut response = HttpResponse::new(cwt.clone());
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, "application/statuslist+cwt".parse().unwrap());
                    Ok(response)
                },
                1.into(),
            );
            http_client
        }

        /// Serves the fixture Identifier List, which lists [LISTED_ID], once.
        fn serving_identifier_list() -> MockHttpClient {
            serving_identifier_list_cwt(identifier_list_cwt(IDENTIFIER_LIST_URI))
        }

        /// Serves `cwt` once at [IDENTIFIER_LIST_URI] as an Identifier List.
        fn serving_identifier_list_cwt(cwt: Vec<u8>) -> MockHttpClient {
            let mut http_client = MockHttpClient::new();
            mock_http_fn(
                &mut http_client,
                Method::GET,
                Url::from_str(IDENTIFIER_LIST_URI).unwrap(),
                move |_| {
                    let mut response = HttpResponse::new(cwt.clone());
                    response.headers_mut().insert(
                        CONTENT_TYPE,
                        "application/identifierlist+cwt".parse().unwrap(),
                    );
                    Ok(response)
                },
                1.into(),
            );
            http_client
        }

        /// Serves the fixture `x5c` status list JWT once at [STATUS_LIST_URI].
        fn serving_status_list_jwt() -> MockHttpClient {
            let mut http_client = MockHttpClient::new();
            mock_http_fn_with_plain_text_resp(
                &mut http_client,
                Method::GET,
                Url::from_str(STATUS_LIST_URI).unwrap(),
                x5c_status_list_token(STATUS_LIST_URI, "statuslist+jwt", true),
                1.into(),
            );
            http_client
        }

        /// A verifier whose issuer anchor is `iaca` (an mDL issuer) and whose trusted
        /// certificates also hold the status list root unless `status_list_anchored` is false.
        fn verifier(
            iaca: &str,
            mode: IssuerTrustMode,
            status_list_anchored: bool,
        ) -> VerifierService {
            verifier_with(iaca, mode, status_list_anchored.then(status_list_root_ca))
        }

        fn verifier_with(
            iaca: &str,
            mode: IssuerTrustMode,
            status_list_anchor: Option<&str>,
        ) -> VerifierService {
            let mut trusted = vec![iaca];
            trusted.extend(status_list_anchor);
            VerifierService::new(mso_mdoc::tests::VERIFIER, UniversalResolver::default())
                .with_verification_params(VerificationParams {
                    trusted_certs: Some(anchors(&trusted)),
                    kb_iat_window: None,
                    issuer_trust: Some(IssuerTrustConfig {
                        mode,
                        anchors: vec![TrustAnchor {
                            pem: iaca.to_string(),
                            source_ref: None,
                            role: Some("eaa_provider".to_string()),
                            service_type: None,
                        }],
                        ..Default::default()
                    }),
                })
        }

        async fn verify(
            status: Value,
            mode: IssuerTrustMode,
            status_list_anchored: bool,
            http_client: MockHttpClient,
        ) -> crate::vc::core::Result<IssuerTrustVerification> {
            let status = if status_list_anchored {
                naming_status_list_root(status)
            } else {
                status
            };
            let (vp, iaca) = sample_mso_mdoc_vp_with_status(status);
            verifier(&iaca, mode, status_list_anchored)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &http_client,
                )
                .await
        }

        fn assert_fails_with<T: std::fmt::Debug>(
            result: crate::vc::core::Result<T>,
            expected: &str,
        ) {
            let error = result.unwrap_err().to_string();
            assert!(error.contains(expected), "unexpected error: {error}");
        }

        #[tokio::test]
        async fn valid_mdoc_status_is_trusted_under_enforce() {
            let verified = verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                true,
                serving_status_list(),
            )
            .await
            .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Trusted);
        }

        #[rstest]
        #[case::enforce(IssuerTrustMode::Enforce)]
        #[case::report(IssuerTrustMode::Report)]
        #[tokio::test]
        async fn revoked_mdoc_is_rejected(#[case] mode: IssuerTrustMode) {
            let result = verify(status_list(INVALID), mode, true, serving_status_list()).await;

            assert_fails_with(
                result,
                "The status of the verifiable credential is 'Invalid'",
            );
        }

        #[tokio::test]
        async fn status_list_signer_under_no_anchor_fails_under_enforce() {
            let result = verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                false,
                serving_status_list(),
            )
            .await;

            assert_fails_with(result, "Certificate chain is not trusted");
        }

        #[tokio::test]
        async fn status_list_signer_held_only_as_a_revocation_anchor_is_rejected() {
            let (vp, iaca) = sample_mso_mdoc_vp_with_status(status_list(VALID));

            let result = verifier_with(
                &iaca,
                IssuerTrustMode::Enforce,
                Some(status_list_signer_cert()),
            )
            .verify_presentation(
                Some(sample_binder()),
                &Presentation::MsoMdoc(mso_mdoc::Presentation {
                    value: vp,
                    enc_pub_key: None,
                }),
                &serving_status_list(),
            )
            .await;

            assert_fails_with(result, "Certificate chain is not trusted");
        }

        #[tokio::test]
        async fn status_list_under_the_ca_the_mso_names_passes_without_holding_it() {
            let (vp, iaca) =
                sample_mso_mdoc_vp_with_status(naming_status_list_root(status_list(VALID)));

            let verified = verifier_with(&iaca, IssuerTrustMode::Enforce, None)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list(),
                )
                .await
                .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Trusted);
        }

        #[tokio::test]
        async fn status_list_signer_under_no_anchor_fails_for_a_trusted_issuer_under_report() {
            let result = verify(
                status_list(VALID),
                IssuerTrustMode::Report,
                false,
                serving_status_list(),
            )
            .await;

            assert_fails_with(result, "Certificate chain is not trusted");
        }

        #[tokio::test]
        async fn status_list_named_by_the_mso_passes_for_an_untrusted_issuer_under_report() {
            let (vp, _) =
                sample_mso_mdoc_vp_with_status(naming_status_list_root(status_list(VALID)));
            let unrelated_iaca = mdl_iaca(&test_fixtures::JWK::generate_p256());

            let verified = verifier(&unrelated_iaca, IssuerTrustMode::Report, false)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list(),
                )
                .await
                .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Untrusted);
        }

        #[tokio::test]
        async fn status_list_under_another_issuer_fails_for_an_untrusted_issuer_under_report() {
            let (vp, _) = sample_mso_mdoc_vp_with_status(status_list(VALID));
            let unrelated_iaca = mdl_iaca(&test_fixtures::JWK::generate_p256());

            let result = verifier(&unrelated_iaca, IssuerTrustMode::Report, false)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list(),
                )
                .await;

            assert_fails_with(
                result,
                "not issued under the issuer of the Document Signer chain",
            );
        }

        #[rstest]
        #[case::enforce(IssuerTrustMode::Enforce)]
        #[case::report(IssuerTrustMode::Report)]
        #[tokio::test]
        async fn unreachable_status_list_is_rejected(#[case] mode: IssuerTrustMode) {
            let mut http_client = MockHttpClient::new();
            mock_http_fn(
                &mut http_client,
                Method::GET,
                Url::from_str(STATUS_LIST_URI).unwrap(),
                |_| {
                    HttpSnafu {
                        details: "connection refused",
                    }
                    .fail()
                },
                1.into(),
            );

            let result = verify(status_list(VALID), mode, true, http_client).await;

            assert_fails_with(result, "Could not fetch status list");
        }

        fn serving_status_list() -> MockHttpClient {
            let mut http_client = MockHttpClient::new();
            mock_http_fn(
                &mut http_client,
                Method::GET,
                Url::from_str(STATUS_LIST_URI).unwrap(),
                |_| {
                    let mut response = HttpResponse::new(x5c_status_list_cwt(STATUS_LIST_URI));
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, "application/statuslist+cwt".parse().unwrap());
                    Ok(response)
                },
                1.into(),
            );
            http_client
        }

        #[tokio::test]
        async fn status_list_served_as_cwt_is_checked() {
            let verified = verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                true,
                serving_status_list(),
            )
            .await
            .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Trusted);
        }

        #[tokio::test]
        async fn revoked_entry_of_a_cwt_status_list_is_rejected() {
            let result = verify(
                status_list(INVALID),
                IssuerTrustMode::Enforce,
                true,
                serving_status_list(),
            )
            .await;

            assert_fails_with(
                result,
                "The status of the verifiable credential is 'Invalid'",
            );
        }

        #[tokio::test]
        async fn status_list_is_not_fetched_for_an_mdoc_that_fails_verification() {
            let (vp, _) = sample_mso_mdoc_vp_with_status(status_list(VALID));
            let unrelated_iaca = mdl_iaca(&test_fixtures::JWK::generate_p256());

            // No mock is set up, so fetching the status list would panic.
            let result = verifier(&unrelated_iaca, IssuerTrustMode::Enforce, true)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &MockHttpClient::new(),
                )
                .await;

            assert!(result.is_err());
        }

        #[tokio::test]
        async fn cwt_status_list_under_no_anchor_fails_under_enforce() {
            let result = verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                false,
                serving_status_list(),
            )
            .await;

            assert_fails_with(result, "Certificate chain is not trusted");
        }

        /// `lst` of a 2-bit status list whose entries are all valid.
        fn all_valid_lst() -> String {
            let bits = ssi::status::token_status_list::BitString::new_zeroed(
                crate::vc::presentation_exchange::StatusSize::try_from(2).unwrap(),
                16,
            );
            let list = ssi::status::token_status_list::json::JsonStatusList::encode(
                &bits,
                flate2::Compression::best(),
            );
            serde_json::to_value(list).unwrap()["lst"]
                .as_str()
                .unwrap()
                .to_string()
        }

        /// Serves `body` once at [STATUS_LIST_URI] with `content_type` and `status`.
        fn serving_at_status_list_uri(
            body: Vec<u8>,
            content_type: &'static str,
            status: oauth2::http::StatusCode,
        ) -> MockHttpClient {
            let mut http_client = MockHttpClient::new();
            let mut body = Some(body);
            mock_http_fn(
                &mut http_client,
                Method::GET,
                Url::from_str(STATUS_LIST_URI).unwrap(),
                move |_| {
                    let mut response = HttpResponse::new(body.take().unwrap());
                    *response.status_mut() = status;
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, content_type.parse().unwrap());
                    Ok(response)
                },
                1.into(),
            );
            http_client
        }

        #[rstest]
        #[case::enforce(IssuerTrustMode::Enforce)]
        #[case::report(IssuerTrustMode::Report)]
        #[tokio::test]
        async fn revoked_mdoc_with_a_did_signed_status_list_jwt_is_rejected(
            #[case] mode: IssuerTrustMode,
        ) {
            // whoever answers for the status URI serves a did:key JWT saying every entry is valid
            let forged = crate::utils::test_utils::status_list_jwt(
                STATUS_LIST_URI,
                1790000000,
                &all_valid_lst(),
                2,
            );
            let http_client = serving_at_status_list_uri(
                forged.into_bytes(),
                "application/statuslist+jwt",
                oauth2::http::StatusCode::OK,
            );

            let result = verify(status_list(INVALID), mode, true, http_client).await;

            assert_fails_with(result, "not served as application/statuslist+cwt");
        }

        #[tokio::test]
        async fn did_signed_status_list_jwt_labelled_as_cwt_is_rejected() {
            // the attacker controls the header too
            let forged = crate::utils::test_utils::status_list_jwt(
                STATUS_LIST_URI,
                1790000000,
                &all_valid_lst(),
                2,
            );
            let http_client = serving_at_status_list_uri(
                forged.into_bytes(),
                "application/statuslist+cwt",
                oauth2::http::StatusCode::OK,
            );

            let result = verify(
                status_list(INVALID),
                IssuerTrustMode::Enforce,
                true,
                http_client,
            )
            .await;

            assert_fails_with(result, "not a COSE_Sign1");
        }

        #[tokio::test]
        async fn obtain_credential_status_rejects_a_status_list_jwt_for_an_mdoc() {
            let (vp, iaca) = sample_mso_mdoc_vp_with_status(status_list(VALID));

            let result = verifier(&iaca, IssuerTrustMode::Enforce, true)
                .obtain_credential_status(
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list_jwt(),
                )
                .await;

            assert_fails_with(result, "not served as application/statuslist+cwt");
        }

        #[tokio::test]
        async fn status_list_jwt_under_an_anchor_is_rejected_for_an_mdoc() {
            let result = verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                true,
                serving_status_list_jwt(),
            )
            .await;

            assert_fails_with(result, "not served as application/statuslist+cwt");
        }

        #[tokio::test]
        async fn mdoc_status_list_is_requested_as_cwt_only() {
            let mut http_client = MockHttpClient::new();
            mock_http_fn(
                &mut http_client,
                Method::GET,
                Url::from_str(STATUS_LIST_URI).unwrap(),
                |request| {
                    assert_eq!(
                        request.headers()[oauth2::http::header::ACCEPT],
                        "application/statuslist+cwt"
                    );
                    let mut response = HttpResponse::new(x5c_status_list_cwt(STATUS_LIST_URI));
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, "application/statuslist+cwt".parse().unwrap());
                    Ok(response)
                },
                1.into(),
            );

            verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                true,
                http_client,
            )
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn status_list_error_response_is_rejected() {
            let http_client = serving_at_status_list_uri(
                x5c_status_list_cwt(STATUS_LIST_URI),
                "application/statuslist+cwt",
                oauth2::http::StatusCode::NOT_FOUND,
            );

            let result = verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                true,
                http_client,
            )
            .await;

            assert_fails_with(result, "status list request failed with 404");
        }

        #[tokio::test]
        async fn oversized_status_list_is_rejected() {
            let http_client = serving_at_status_list_uri(
                vec![0; 10 * 1024 * 1024 + 1],
                "application/statuslist+cwt",
                oauth2::http::StatusCode::OK,
            );

            let result = verify(
                status_list(VALID),
                IssuerTrustMode::Enforce,
                true,
                http_client,
            )
            .await;

            assert_fails_with(result, "status list is larger than");
        }

        #[tokio::test]
        async fn identifier_list_beside_a_status_list_is_not_fetched() {
            let mut status = status_list(VALID);
            status["identifier_list"] = identifier_list();

            // the mock serves the status list only: a fetch of the identifier list would panic
            let verified = verify(
                status,
                IssuerTrustMode::Enforce,
                true,
                serving_status_list(),
            )
            .await
            .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Trusted);
        }

        #[rstest]
        #[case::enforce(IssuerTrustMode::Enforce)]
        #[case::report(IssuerTrustMode::Report)]
        #[tokio::test]
        async fn mdoc_in_its_identifier_list_is_rejected(#[case] mode: IssuerTrustMode) {
            let result = verify(
                json!({ "identifier_list": identifier_list() }),
                mode,
                true,
                serving_identifier_list(),
            )
            .await;

            assert_fails_with(
                result,
                "The status of the verifiable credential is 'Invalid'",
            );
        }

        #[tokio::test]
        async fn mdoc_not_in_its_identifier_list_is_trusted() {
            let verified = verify(
                json!({ "identifier_list": identifier_list_naming("AQID") }),
                IssuerTrustMode::Enforce,
                true,
                serving_identifier_list(),
            )
            .await
            .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Trusted);
        }

        #[tokio::test]
        async fn identifier_list_under_no_anchor_fails_under_enforce() {
            let result = verify(
                json!({ "identifier_list": identifier_list() }),
                IssuerTrustMode::Enforce,
                false,
                serving_identifier_list(),
            )
            .await;

            assert_fails_with(result, "Certificate chain is not trusted");
        }

        #[tokio::test]
        async fn identifier_list_named_by_the_mso_passes_for_an_untrusted_issuer_under_report() {
            let (vp, _) = sample_mso_mdoc_vp_with_status(naming_status_list_root(json!({
                "identifier_list": identifier_list_naming("AQID")
            })));
            let unrelated_iaca = mdl_iaca(&test_fixtures::JWK::generate_p256());

            let verified = verifier(&unrelated_iaca, IssuerTrustMode::Report, false)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_identifier_list(),
                )
                .await
                .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Untrusted);
        }

        #[tokio::test]
        async fn rejected_issuer_under_enforce_fetches_no_identifier_list() {
            let (vp, _) =
                sample_mso_mdoc_vp_with_status(json!({ "identifier_list": identifier_list() }));
            let unrelated_iaca = mdl_iaca(&test_fixtures::JWK::generate_p256());

            // no identifier list is served: a fetch would panic
            let error = verifier(&unrelated_iaca, IssuerTrustMode::Enforce, true)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &MockHttpClient::new(),
                )
                .await
                .unwrap_err();

            assert!(
                matches!(error, crate::vc::core::Error::IssuerNotTrusted { .. }),
                "expected IssuerNotTrusted, got {error}"
            );
        }

        #[tokio::test]
        async fn identifier_list_with_a_text_id_is_rejected_as_malformed() {
            let result = verify(
                json!({ "identifier_list": { "id": "6482", "uri": IDENTIFIER_LIST_URI } }),
                IssuerTrustMode::Enforce,
                true,
                MockHttpClient::new(),
            )
            .await;

            let error = format!("{:?}", result.unwrap_err());
            assert!(
                error.contains("Malformed mso_mdoc identifier_list"),
                "unexpected error: {error}"
            );
        }

        #[tokio::test]
        async fn identifier_list_error_does_not_name_the_identifier() {
            let error = verify(
                json!({ "identifier_list": identifier_list() }),
                IssuerTrustMode::Enforce,
                false,
                serving_identifier_list(),
            )
            .await
            .unwrap_err();

            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains(LISTED_ID), "{text}");
                assert!(!text.contains("6482"), "{text}");
            }
        }

        #[tokio::test]
        async fn rejected_issuer_under_enforce_fetches_no_status() {
            let (vp, _) = sample_mso_mdoc_vp_with_status(status_list(INVALID));
            let unrelated_iaca = mdl_iaca(&test_fixtures::JWK::generate_p256());

            // no status list is served: a fetch would panic
            let error = verifier(&unrelated_iaca, IssuerTrustMode::Enforce, true)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &MockHttpClient::new(),
                )
                .await
                .unwrap_err();

            let crate::vc::core::Error::IssuerNotTrusted { verified } = error else {
                panic!("expected IssuerNotTrusted, got {error}");
            };
            assert_eq!(verified.outcome.status, IssuerTrustStatus::Untrusted);
        }

        #[tokio::test]
        async fn index_beyond_the_status_list_is_rejected() {
            let result = verify(
                status_list(100_000),
                IssuerTrustMode::Enforce,
                true,
                serving_status_list(),
            )
            .await;

            assert_fails_with(result, "failed to get index 100000");
        }

        #[rstest]
        #[case::empty(json!({}))]
        #[case::null_status_list(json!({ "status_list": null }))]
        #[tokio::test]
        async fn status_naming_no_mechanism_is_rejected(#[case] status: Value) {
            let result = verify(status, IssuerTrustMode::Report, true, MockHttpClient::new()).await;

            let error = format!("{:?}", result.unwrap_err());
            assert!(error.contains("MSO status"), "unexpected error: {error}");
        }

        #[tokio::test]
        async fn obtain_credential_status_reads_the_identifier_list() {
            let (vp, iaca) = sample_mso_mdoc_vp_with_status(naming_status_list_root(json!({
                "identifier_list": identifier_list()
            })));

            let status = verifier(&iaca, IssuerTrustMode::Enforce, true)
                .obtain_credential_status(
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_identifier_list(),
                )
                .await
                .unwrap();

            assert_eq!(
                status,
                Some(VCStatus::StatusListToken(
                    status_list_token_jwt::VCStatus::Invalid
                ))
            );
        }

        #[tokio::test]
        async fn unknown_status_mechanism_is_rejected() {
            let result = verify(
                json!({ "future_list": { "uri": IDENTIFIER_LIST_URI } }),
                IssuerTrustMode::Enforce,
                true,
                MockHttpClient::new(),
            )
            .await;

            assert_fails_with(result, "status mechanism not supported: future_list");
        }

        #[rstest]
        #[case::enforce(IssuerTrustMode::Enforce)]
        // the Document Signer profile is checked before issuer trust, so `report` fails too
        #[case::report(IssuerTrustMode::Report)]
        #[tokio::test]
        async fn mdoc_signed_by_a_leaf_for_another_purpose_is_rejected(
            #[case] mode: IssuerTrustMode,
        ) {
            // e.g. a TLS or other signer the trusted IACA also certified, for another purpose
            let iaca_key = test_fixtures::JWK::generate_p256();
            let iaca = mdl_iaca(&iaca_key);
            let leaf_key = test_fixtures::JWK::generate_p256();
            let leaf = test_fixtures::x509(
                &json!({
                    "subject": [["CN", "Other signer"], ["C", "US"]],
                    "not_before": "2026-01-01", "not_after": "2046-01-01",
                    "key_usages": ["digital_signature"], "extended_key_usages": ["server_auth"],
                    "authority_key_identifier": true
                }),
                &leaf_key,
                Some((&iaca, &iaca_key)),
            );
            let vp = mso_mdoc::tests::sample_mso_mdoc_vp_under(&leaf, &leaf_key);

            let result = verifier(&iaca, mode, true)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &MockHttpClient::new(),
                )
                .await;

            let error = format!("{:?}", result.unwrap_err());
            assert!(
                error.contains("1.0.18013.5.1.2"),
                "unexpected error: {error}"
            );
        }

        #[tokio::test]
        async fn mdoc_without_status_verifies_without_a_fetch() {
            let (vp, iaca) = mso_mdoc::tests::sample_mso_mdoc_vp_with_iaca();

            let verified = verifier(&iaca, IssuerTrustMode::Enforce, true)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &MockHttpClient::new(),
                )
                .await
                .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Trusted);
        }

        #[tokio::test]
        async fn verify_presentation_rejects_a_revoked_mdoc() {
            let (vp, iaca) =
                sample_mso_mdoc_vp_with_status(naming_status_list_root(status_list(INVALID)));

            let result = verifier(&iaca, IssuerTrustMode::Enforce, true)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list(),
                )
                .await;

            assert_fails_with(
                result,
                "The status of the verifiable credential is 'Invalid'",
            );
        }

        /// An IACA with a Document Signer and a list signer under it, and their keys.
        struct OneIaca {
            iaca: String,
            ds: String,
            ds_key: test_fixtures::JWK,
            signer: String,
            signer_key: test_fixtures::JWK,
        }

        fn one_iaca() -> OneIaca {
            let iaca_key = test_fixtures::JWK::generate_p256();
            let iaca = mdl_iaca(&iaca_key);
            let issued = |common_name: &str, key: &test_fixtures::JWK, eku: Value| {
                test_fixtures::x509(
                    &json!({
                        "subject": [["CN", common_name], ["C", "US"]],
                        "not_before": "2026-01-01", "not_after": "2046-01-01",
                        "key_usages": ["digital_signature"], "extended_key_usages": eku,
                        "authority_key_identifier": true
                    }),
                    key,
                    Some((&iaca, &iaca_key)),
                )
            };
            let ds_key = test_fixtures::JWK::generate_p256();
            let ds = issued("Test DS", &ds_key, json!(["mdl_ds"]));
            let signer_key = test_fixtures::JWK::generate_p256();
            let signer = issued("Test Status List Signer", &signer_key, json!([]));
            OneIaca {
                iaca,
                ds,
                ds_key,
                signer,
                signer_key,
            }
        }

        /// An mdoc without an MSO `certificate`, and its status list, both under one IACA.
        fn mdoc_and_list_under_one_iaca(idx: usize) -> (String, String, Vec<u8>) {
            let pki = one_iaca();
            let vp = mso_mdoc::tests::sample_mso_mdoc_vp_with_status_under(
                &pki.ds,
                &pki.ds_key,
                status_list(idx),
            );
            let list = status_list_cwt_signed_by(STATUS_LIST_URI, &pki.signer, &pki.signer_key);
            (vp, pki.iaca, list)
        }

        #[rstest]
        #[case::not_listed("AQID", None)]
        #[case::listed(
            LISTED_ID,
            Some("The status of the verifiable credential is 'Invalid'")
        )]
        #[tokio::test]
        async fn identifier_list_under_the_document_signer_iaca_needs_no_certificate(
            #[case] id: &str,
            #[case] expected_error: Option<&str>,
        ) {
            let pki = one_iaca();
            let vp = mso_mdoc::tests::sample_mso_mdoc_vp_with_status_under(
                &pki.ds,
                &pki.ds_key,
                json!({ "identifier_list": identifier_list_naming(id) }),
            );
            let list =
                identifier_list_cwt_signed_by(IDENTIFIER_LIST_URI, &pki.signer, &pki.signer_key);

            let result = verifier(&pki.iaca, IssuerTrustMode::Enforce, false)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_identifier_list_cwt(list),
                )
                .await;

            match expected_error {
                None => assert_eq!(result.unwrap().outcome.status, IssuerTrustStatus::Trusted),
                Some(expected) => assert_fails_with(result, expected),
            }
        }

        #[tokio::test]
        async fn status_list_under_the_document_signer_iaca_needs_no_certificate() {
            let (vp, iaca, list) = mdoc_and_list_under_one_iaca(VALID);

            let verified = verifier(&iaca, IssuerTrustMode::Enforce, false)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list_cwt(list),
                )
                .await
                .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Trusted);
        }

        #[tokio::test]
        async fn revoked_entry_under_the_document_signer_iaca_is_rejected() {
            let (vp, iaca, list) = mdoc_and_list_under_one_iaca(INVALID);

            let result = verifier(&iaca, IssuerTrustMode::Enforce, false)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list_cwt(list),
                )
                .await;

            assert_fails_with(
                result,
                "The status of the verifiable credential is 'Invalid'",
            );
        }

        /// A verifier that holds the status list root as an issuing anchor, beside `iaca`.
        fn verifier_holding_the_list_root_as_an_issuer_anchor(
            iaca: &str,
            mode: IssuerTrustMode,
        ) -> VerifierService {
            let anchor = |pem: &str| TrustAnchor {
                pem: pem.to_string(),
                source_ref: None,
                role: Some("eaa_provider".to_string()),
                service_type: None,
            };
            VerifierService::new(mso_mdoc::tests::VERIFIER, UniversalResolver::default())
                .with_verification_params(VerificationParams {
                    trusted_certs: Some(anchors(&[iaca, status_list_root_ca()])),
                    issuer_trust: Some(IssuerTrustConfig {
                        mode,
                        anchors: vec![anchor(iaca), anchor(status_list_root_ca())],
                        ..Default::default()
                    }),
                    kb_iat_window: None,
                })
        }

        #[rstest]
        #[case::enforce(IssuerTrustMode::Enforce)]
        #[case::report(IssuerTrustMode::Report)]
        #[tokio::test]
        async fn status_list_under_another_issuing_anchor_is_rejected(
            #[case] mode: IssuerTrustMode,
        ) {
            let (vp, iaca) = sample_mso_mdoc_vp_with_status(status_list(VALID));

            let result = verifier_holding_the_list_root_as_an_issuer_anchor(&iaca, mode)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list(),
                )
                .await;

            assert_fails_with(result, "Certificate chain is not trusted");
        }

        #[tokio::test]
        async fn identifier_list_under_another_issuing_anchor_is_rejected() {
            let (vp, iaca) =
                sample_mso_mdoc_vp_with_status(json!({ "identifier_list": identifier_list() }));

            let result =
                verifier_holding_the_list_root_as_an_issuer_anchor(&iaca, IssuerTrustMode::Enforce)
                    .verify_presentation(
                        Some(sample_binder()),
                        &Presentation::MsoMdoc(mso_mdoc::Presentation {
                            value: vp,
                            enc_pub_key: None,
                        }),
                        &serving_identifier_list(),
                    )
                    .await;

            assert_fails_with(result, "Certificate chain is not trusted");
        }

        #[tokio::test]
        async fn status_list_under_the_document_signer_issuer_passes_for_an_untrusted_issuer_under_report()
         {
            let (vp, _, list) = mdoc_and_list_under_one_iaca(VALID);
            let unrelated_iaca = mdl_iaca(&test_fixtures::JWK::generate_p256());

            let verified = verifier(&unrelated_iaca, IssuerTrustMode::Report, false)
                .verify_presentation(
                    Some(sample_binder()),
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list_cwt(list),
                )
                .await
                .unwrap();

            assert_eq!(verified.outcome.status, IssuerTrustStatus::Untrusted);
        }

        #[tokio::test]
        async fn obtain_credential_status_rejects_an_unheld_certificate_of_an_unverified_mso() {
            let (vp, iaca) =
                sample_mso_mdoc_vp_with_status(naming_status_list_root(status_list(INVALID)));

            let result = verifier(&iaca, IssuerTrustMode::Enforce, false)
                .obtain_credential_status(
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &MockHttpClient::new(),
                )
                .await;

            assert_fails_with(result, "unverified credential is not a trusted anchor");
        }

        #[tokio::test]
        async fn obtain_credential_status_reads_a_list_under_the_document_signer_iaca() {
            let (vp, iaca, list) = mdoc_and_list_under_one_iaca(INVALID);

            let status = verifier(&iaca, IssuerTrustMode::Enforce, false)
                .obtain_credential_status(
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list_cwt(list),
                )
                .await
                .unwrap();

            assert_eq!(
                status,
                Some(VCStatus::StatusListToken(
                    status_list_token_jwt::VCStatus::Invalid
                ))
            );
        }

        #[tokio::test]
        async fn obtain_credential_status_reads_the_mdoc_status() {
            let (vp, iaca) =
                sample_mso_mdoc_vp_with_status(naming_status_list_root(status_list(INVALID)));

            let status = verifier(&iaca, IssuerTrustMode::Enforce, true)
                .obtain_credential_status(
                    &Presentation::MsoMdoc(mso_mdoc::Presentation {
                        value: vp,
                        enc_pub_key: None,
                    }),
                    &serving_status_list(),
                )
                .await
                .unwrap();

            assert_eq!(
                status,
                Some(VCStatus::StatusListToken(
                    status_list_token_jwt::VCStatus::Invalid
                ))
            );
        }
    }
}
