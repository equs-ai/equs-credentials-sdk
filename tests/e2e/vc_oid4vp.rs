use crate::utils::fixtures::oid4vp::{
    MDL_CLIENT_ID, MDL_NONCE, MockNonceHandler, mdl_chain, mdl_iaca, mdl_vp_token,
    sample_dcql_query_for_mso_mdoc_vp_request,
};
use crate::utils::fixtures::oid4vp::{NONCE, create_vc, generate_did_key_and_vm};
use crate::utils::helpers::create_did_keymetadata_keyhandle;
use crate::utils::http::HttpClientEmulator;
use equs_sdk::http::HttpClient;
use equs_sdk::inmem::kms::LocalKms;
use equs_sdk::inmem::vault::InMemVault;
use equs_sdk::vault::Vault;
use equs_sdk::vc::oid4vp::{
    AuthResponseOptions, AuthorizationRequestChanges, AuthorizationRequestMetadata,
    AuthorizationResponse, AuthorizationResponseMetadata, ClientId, ClientMetadata,
    CredentialVerificationMetadata, IdTokenMetadata, PassAuthRequestObject,
    ResolvedPresentationQuery, ResponseMode, ResponseType,
};
use equs_sdk::vc::oid4vp::{AuthorizationResponseObject, Holder};
use equs_sdk::vc::oid4vp::{HolderBuilder, PresentationSession};
use equs_sdk::vc::oid4vp::{Verifier, VerifierBuilder};
use futures::executor;
use oauth2::HttpResponse;
use oauth2::http::header::CONTENT_TYPE;
use oauth2::http::{HeaderValue, Method};
use openid4vp::core::authorization_request::parameters::HttpMethodForAuth;
use rstest::rstest;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use url::Url;

use crate::utils::fixtures::find_vcs_to_present;
use crate::utils::fixtures::oid4vp::{
    Oid4VpTestCase, STATE, VERIFIER_URL, ValidateClaimsFunc, dcql_multiple_sdjwt_presentation_case,
    presentation_exchange_multiple_sdjwt_presentation_case, single_jsonld_presentation_case,
    single_sdjwt_presentation_case,
};
use equs_sdk::inmem::nonce::LocalNonceHandler;
use equs_sdk::nonce::Nonce;

#[rstest]
#[case::single_jsonld_presentation(single_jsonld_presentation_case())]
#[case::single_sdjwt_presentation(single_sdjwt_presentation_case())]
#[case::multiple_sdjwt_presentation(presentation_exchange_multiple_sdjwt_presentation_case())]
#[tokio::test]
async fn credentials_presentation_and_verification(#[case] test_case: Oid4VpTestCase) {
    println!("7. Store Credential");
    let holder_kms = LocalKms::new();
    let (holder_key_metadata, holder_kh) = generate_did_key_and_vm(&holder_kms).await;
    let holder_vault = InMemVault::new();

    // Create and store VCs
    for credential in test_case.credentials {
        let (vc, vc_meta) = create_vc(
            credential.format,
            &holder_key_metadata.did_url,
            holder_key_metadata.kid.clone(),
            holder_kh.clone(),
            credential.claims,
        )
        .await;

        println!("\nvc: {:?}\n", vc);

        holder_vault.store_credential(vc, &vc_meta).await.unwrap();
    }

    // Create Verifier
    let verifier = build_verifier().await;

    println!("8.1 Verifier: Create Authorization Request");
    // TODO: We should not use a test constant for Presentation Definition here,
    //  we need to build a new one (as every Verifier will build it).
    let response_uri: Url = format!("{}/auth", VERIFIER_URL).parse().unwrap();
    let request_uri: Url = format!("{}/request", VERIFIER_URL).parse().unwrap();
    let auth_response_options = AuthResponseOptions {
        type_: ResponseType::VpTokenIdToken,
        mode: ResponseMode::DirectPost,
        submission_uri: Some(response_uri),
        state: Some(STATE.to_string()),
    };

    let (auth_request, session) = verifier
        .create_authorization_request(
            &ResolvedPresentationQuery::PresentationDefinition(test_case.presentation_definition),
            &AuthorizationRequestMetadata {
                transaction_data: None,
                auth_response_options,
                pass_auth_request_object: PassAuthRequestObject::ByReference {
                    uri: request_uri.clone(),
                    method: Some(HttpMethodForAuth::POST),
                },
                expected_origins: None,
                client_metadata: None,
                verifier_info: None,
            },
            None,
        )
        .await
        .unwrap();

    let http_client = prepare_http_client_for_holder(
        session.auth_request_jwt.clone().unwrap(),
        verifier,
        test_case.validate,
        session,
        false,
        Method::POST,
    );

    // Create Holder
    let holder = build_holder(http_client, holder_kms, holder_vault).await;

    println!("8.2 Holder: Get Authorization Request");
    let request_object = holder
        .get_authorization_request(&auth_request)
        .await
        .unwrap();

    println!("{:?}", request_object);
    assert_eq!(
        serde_json::to_value(&request_object.client_metadata).unwrap(),
        serde_json::from_str::<serde_json::Value>(DEFAULT_CLIENT_METADATA).unwrap()
    );

    println!("9. Present Credentials");

    let auth_resp_metadata = AuthorizationResponseMetadata {
        id_token_metadata: Some(IdTokenMetadata {
            key_metadata: holder_key_metadata,
            lifetime: time::Duration::minutes(5),
        }),
        claims_to_exclude: None,
        dc_api_origin: None,
    };

    let creds_mapping = find_vcs_to_present(&holder, &request_object).await;
    holder
        .present_credentials(&request_object, &creds_mapping, &auth_resp_metadata)
        .await
        .unwrap();
}

#[rstest]
#[case::single_jsonld_presentation(single_jsonld_presentation_case())]
#[case::single_sdjwt_presentation(single_sdjwt_presentation_case())]
#[case::multiple_sdjwt_presentation(dcql_multiple_sdjwt_presentation_case())]
#[tokio::test]
async fn credentials_presentation_and_verification_with_dcql(#[case] test_case: Oid4VpTestCase) {
    println!("7. Store Credential");
    let holder_kms = LocalKms::new();
    let (holder_key_metadata, holder_kh) = generate_did_key_and_vm(&holder_kms).await;
    let holder_vault = InMemVault::new();

    // Create and store VCs
    for credential in test_case.credentials {
        let (vc, vc_meta) = create_vc(
            credential.format,
            &holder_key_metadata.did_url,
            holder_key_metadata.kid.clone(),
            holder_kh.clone(),
            credential.claims,
        )
        .await;

        println!("\nvc: {:?}\n", vc);

        holder_vault.store_credential(vc, &vc_meta).await.unwrap();
    }

    // Create Verifier
    let verifier = build_verifier().await;

    println!("8.1 Verifier: Create Authorization Request");
    // TODO: We should not use a test constant for Presentation Definition here,
    //  we need to build a new one (as every Verifier will build it).
    let response_uri: Url = format!("{}/auth", VERIFIER_URL).parse().unwrap();
    let request_uri: Url = format!("{}/request", VERIFIER_URL).parse().unwrap();
    let auth_response_options = AuthResponseOptions {
        type_: ResponseType::VpTokenIdToken,
        mode: ResponseMode::DirectPost,
        submission_uri: Some(response_uri),
        state: Some(STATE.to_string()),
    };

    let (auth_request, session) = verifier
        .create_authorization_request(
            &ResolvedPresentationQuery::DCQL(test_case.dcql.unwrap()),
            &AuthorizationRequestMetadata {
                transaction_data: None,
                auth_response_options,
                pass_auth_request_object: PassAuthRequestObject::ByReference {
                    uri: request_uri.clone(),
                    method: None,
                },
                expected_origins: None,
                client_metadata: None,
                verifier_info: None,
            },
            None,
        )
        .await
        .unwrap();

    let http_client = prepare_http_client_for_holder(
        session.auth_request_jwt.clone().unwrap(),
        verifier,
        test_case.validate,
        session,
        true,
        Method::GET,
    );

    // Create Holder
    let holder = build_holder(http_client, holder_kms, holder_vault).await;

    println!("8.2 Holder: Get Authorization Request");
    let request_object = holder
        .get_authorization_request(&auth_request)
        .await
        .unwrap();

    println!("{}", serde_json::to_string_pretty(&request_object).unwrap());
    assert_eq!(
        serde_json::to_value(&request_object.client_metadata).unwrap(),
        serde_json::from_str::<serde_json::Value>(DEFAULT_CLIENT_METADATA).unwrap()
    );

    println!("9. Present Credentials");

    let auth_resp_metadata = AuthorizationResponseMetadata {
        id_token_metadata: Some(IdTokenMetadata {
            key_metadata: holder_key_metadata,
            lifetime: time::Duration::minutes(5),
        }),
        claims_to_exclude: None,
        dc_api_origin: None,
    };

    let creds_mapping = find_vcs_to_present(&holder, &request_object).await;
    holder
        .present_credentials(&request_object, &creds_mapping, &auth_resp_metadata)
        .await
        .unwrap();
}

#[rstest]
#[case::ds_cert_of_vp_was_signed_by_trusted_cert(true)]
#[should_panic(expected = "Issuer not trusted")]
#[case::ds_cert_of_vp_was_signed_by_untrusted_cert(false)]
#[tokio::test]
async fn presentation_verification_flow_with_mdl(#[case] trusted: bool) {
    let (iaca, ds, ds_key) = mdl_chain();
    let anchor = if trusted {
        iaca
    } else {
        mdl_iaca(&test_fixtures::JWK::generate_p256())
    };
    let kms = LocalKms::new();
    let nonce_gen = LocalNonceHandler::default();

    let (did, key_metadata, _) = create_did_keymetadata_keyhandle(&kms).await;

    let verifier = VerifierBuilder::new(
        kms,
        nonce_gen,
        key_metadata,
        ClientId::from_did(&did).unwrap(),
    )
    .with_client_metadata(default_verifier_metadata())
    .add_trusted_root_certificate(anchor.as_bytes())
    .unwrap()
    .build()
    .await
    .unwrap();

    let session = PresentationSession {
        nonce: Nonce::from_secret(MDL_NONCE.to_string()),
        resolved_presentation_query: ResolvedPresentationQuery::DCQL(
            sample_dcql_query_for_mso_mdoc_vp_request(),
        ),
        auth_request_jwt: Default::default(),
    };

    let auth_response = serde_json::from_value(json!(
        {
            "vp_token": {
                "mDL": [mdl_vp_token(&ds, &ds_key)]
            }
        }
    ))
    .unwrap();

    let verified_claims = verifier
        .verify_presentation(
            &auth_response,
            &session,
            &CredentialVerificationMetadata {
                transaction_data: None,
                audience: Some(MDL_CLIENT_ID.to_string()),
            },
        )
        .await
        .unwrap();

    let claims = &verified_claims["vp_token"]["mDL"].as_vec().unwrap()[0]["org.iso.18013.5.1"];
    assert_eq!(claims["family_name"].as_str(), Some("Mustermann"));
    assert_eq!(claims["given_name"].as_str(), Some("Erika"));
}

fn prepare_http_client_for_holder(
    request_object_jwt: String,
    verifier: impl Verifier + 'static,
    validate_claims_func: Box<ValidateClaimsFunc>,
    session: PresentationSession,
    is_dcql: bool,
    http_method_for_auth: Method,
) -> impl HttpClient {
    let mut http_client = HttpClientEmulator::new();
    let verifier = Arc::new(verifier);
    let request_verifier = Arc::clone(&verifier);

    http_client.add_handler(
        Url::parse(VERIFIER_URL).unwrap().join("/request").unwrap(),
        Box::new(move |req| {
            assert_eq!(req.method(), http_method_for_auth);
            let request_object_jwt = if http_method_for_auth == Method::POST {
                let form: HashMap<String, String> =
                    serde_urlencoded::from_bytes(req.body()).unwrap();
                let wallet_nonce = form.get("wallet_nonce").cloned();
                assert_eq!(wallet_nonce.as_deref(), Some(NONCE));
                executor::block_on(request_verifier.reissue_authorization_request(
                    &request_object_jwt,
                    AuthorizationRequestChanges {
                        wallet_nonce,
                        audience: None,
                    },
                ))
                .unwrap()
            } else {
                request_object_jwt.to_owned()
            };
            let mut resp = HttpResponse::new(Vec::from(request_object_jwt));
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));

            Ok(resp)
        }),
    );

    http_client.add_handler(
        Url::parse(VERIFIER_URL).unwrap().join("/auth").unwrap(),
        Box::new(move |req| {
            assert_eq!(req.method(), Method::POST);

            println!("10. Verify Presentation");
            let form: HashMap<String, String> = serde_urlencoded::from_bytes(req.body()).unwrap();
            // Retrieve vp_token and presentation_definition from submitted form
            let vp_token_str = form.get("vp_token").unwrap().as_str();
            let vp_token = match is_dcql {
                true => {
                    let vp_token: HashMap<String, Vec<Value>> =
                        serde_json::from_str(vp_token_str).unwrap();
                    serde_json::to_value(vp_token).unwrap()
                }
                false => serde_json::from_str(vp_token_str)
                    .unwrap_or(serde_json::to_value(vp_token_str).unwrap()),
            };
            println!(
                "vp_token: {}",
                serde_json::to_string_pretty(&vp_token).unwrap()
            );
            let presentation_submission = match is_dcql {
                true => None,
                false => {
                    serde_json::from_str(form.get("presentation_submission").unwrap().as_str())
                        .unwrap()
                }
            };
            let id_token = form.get("id_token").cloned();
            let state = form.get("state").cloned();
            assert_eq!(state.clone().unwrap(), STATE);

            let auth_response = AuthorizationResponseObject {
                vp_token,
                presentation_submission,
                id_token,
                state,
                transaction_data_response: None,
            };

            let result = executor::block_on(verifier.verify_presentation(
                &AuthorizationResponse::Plain(auth_response),
                &session,
                &CredentialVerificationMetadata::default(),
            ));
            let claims = result.unwrap();
            println!(
                "Presentation Claims: {}",
                serde_json::to_string_pretty(&claims).unwrap()
            );

            validate_claims_func(claims);

            Ok(HttpResponse::new(vec![]))
        }),
    );

    http_client
}

async fn build_verifier() -> impl Verifier {
    let kms = LocalKms::new();
    let nonce_gen = LocalNonceHandler::default();

    let (did, key_metadata, _) = create_did_keymetadata_keyhandle(&kms).await;

    VerifierBuilder::new(
        kms,
        nonce_gen,
        key_metadata,
        ClientId::from_did(&did).unwrap(),
    )
    .with_client_metadata(default_verifier_metadata())
    .build()
    .await
    .unwrap()
}

async fn build_holder(
    http_client: impl HttpClient + 'static,
    kms: LocalKms,
    vault: InMemVault,
) -> impl Holder {
    HolderBuilder::new(kms, vault, "wallet-dev".to_string(), http_client)
        .with_nonce_handler(Box::new(MockNonceHandler::default()))
        .build()
        .await
        .unwrap()
}

fn default_verifier_metadata() -> ClientMetadata {
    ClientMetadata::try_from(serde_json::from_str::<Value>(DEFAULT_CLIENT_METADATA).unwrap())
        .unwrap()
}

const DEFAULT_CLIENT_METADATA: &str = r#"{
    "vp_formats_supported": {
        "dc+sd-jwt": {
            "sd-jwt_alg_values": ["EdDSA", "ES256"],
            "kb-jwt_alg_values": ["EdDSA", "ES256"]
        },
        "ldp_vc": {
          "proof_type": [
            "Ed25519Signature2018",
            "EcdsaSecp256k1Signature2019"
          ]
        }
    },
    "subject_syntax_types_supported": [
        "did:key"
    ]
}"#;
