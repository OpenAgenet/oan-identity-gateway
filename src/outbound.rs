// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use crate::{
    config::VpMode,
    outbound_vp::{create_outbound, OutboundPresentation, OutboundPresentationInput},
    runtime_connector::{AuthenticatedRuntimeConnector, RuntimeIpcTransport},
};
use base64::Engine;
use reqwest::{Client, Method, Url};
use serde_json::Value;
use sha2::Digest;

pub struct OutboundRequest {
    pub method: Method,
    pub target: Url,
    pub body: Vec<u8>,
    pub request_id: String,
    pub audience_did: String,
    pub purpose: String,
}

pub struct OutboundPresentationOptions {
    pub mode: VpMode,
    pub identity_ref: Option<String>,
    pub local_holder_did: String,
    pub signed_request: Option<Value>,
    pub protocol: String,
    pub protocol_version: Option<String>,
    pub operation: String,
    pub session_id: String,
    pub service_ref: String,
    pub content_type: Option<String>,
    pub cryptosuite: Option<String>,
    pub timeout_ms: u64,
}

pub async fn send_authenticated_with_presentation<T: RuntimeIpcTransport>(
    runtime: &AuthenticatedRuntimeConnector<T>,
    request: OutboundRequest,
    options: OutboundPresentationOptions,
) -> Result<reqwest::Response, String> {
    if request.target.username() != ""
        || request.target.password().is_some()
        || request.target.fragment().is_some()
    {
        return Err("outbound_target_invalid".into());
    }
    let business_payload_digest = format!("sha256:{:x}", sha2::Sha256::digest(&request.body));
    let target = match request.target.query() {
        Some(query) => format!("{}?{}", request.target.path(), query),
        None => request.target.path().to_owned(),
    };
    let outbound = create_outbound(
        runtime,
        OutboundPresentationInput {
            mode: options.mode,
            identity_ref: options.identity_ref.as_deref(),
            local_holder_did: &options.local_holder_did,
            peer_did: &request.audience_did,
            purpose: &request.purpose,
            protocol: &options.protocol,
            protocol_version: options.protocol_version.as_deref(),
            operation: &options.operation,
            session_id: &options.session_id,
            method: Some(request.method.as_str()),
            target: &target,
            content_type: options.content_type.as_deref(),
            payload_digest: Some(&business_payload_digest),
            service_ref: &options.service_ref,
            signed_request: options.signed_request.as_ref(),
            cryptosuite: options.cryptosuite.as_deref(),
            timeout_ms: options.timeout_ms,
        },
    )
    .await?;
    let (body, content_type, intent) = match outbound.as_ref() {
        Some(value) => {
            let body =
                http_presentation_body(value, options.content_type.as_deref(), &request.body)?;
            let payload_digest = format!("sha256:{:x}", sha2::Sha256::digest(&body));
            let intent = serde_json::json!({
                "method":request.method.as_str(), "target":request.target.as_str(),
                "requestId":request.request_id, "audienceDid":request.audience_did,
                "purpose":request.purpose, "payloadDigest":payload_digest,
                "businessPayloadDigest":business_payload_digest,
                "vpRequestId":value.presentation_request_id,
            });
            (body, Some("application/vnd.openagenet.vp+json"), intent)
        }
        None => {
            let intent = serde_json::json!({
                "method":request.method.as_str(), "target":request.target.as_str(),
                "requestId":request.request_id, "audienceDid":request.audience_did,
                "purpose":request.purpose, "payloadDigest":business_payload_digest,
            });
            (request.body, None, intent)
        }
    };
    let signed = runtime.sign_authenticated(&intent).await?;
    let envelope = signed.get("envelope").ok_or("outbound_envelope_missing")?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(envelope).map_err(|_| "outbound_envelope_invalid")?);
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "outbound_client_init_failed")?;
    let mut outbound_request = client
        .request(request.method, request.target)
        .header("x-oan-envelope", encoded)
        .header("x-oan-request-id", request.request_id);
    if let Some(value) = content_type {
        outbound_request = outbound_request.header(reqwest::header::CONTENT_TYPE, value);
    }
    outbound_request
        .body(body)
        .send()
        .await
        .map_err(|_| "outbound_unavailable".into())
}

fn http_presentation_body(
    outbound: &OutboundPresentation,
    content_type: Option<&str>,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&serde_json::json!({
        "profile":"oan-http-vp",
        "contentType":content_type.unwrap_or("application/octet-stream"),
        "payloadBase64url":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload),
        "vp":{
            "presentationRequestId":outbound.presentation_request_id,
            "presentation":outbound.presentation,
        },
    }))
    .map_err(|_| "vp_carrier_invalid".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_connector::RuntimeIpcTransport;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    struct CaptureMock(Arc<Mutex<Option<Value>>>);
    impl RuntimeIpcTransport for CaptureMock {
        async fn round_trip(&self, frame: Vec<u8>) -> Result<Vec<u8>, String> {
            let request: Value = serde_json::from_slice(&frame).unwrap();
            let intent = request["intent"].clone();
            *self.0.lock().unwrap() = Some(intent.clone());
            let caller = request["expectedCallerId"].as_str().unwrap();
            let tenant = request["expectedTenantId"].as_str();
            Ok(serde_json::to_vec(&json!({
                "version":"oan-runtime-ipc-v1","callerId":caller,"tenantId":tenant,
                "signed":{"envelope":{"intent":intent}},
                "inputDigest":crate::runtime_connector::sign_input_digest(&intent,caller,tenant)
            }))
            .unwrap())
        }
    }

    #[test]
    fn http_vp_uses_a_body_wrapper_and_preserves_original_bytes() {
        let outbound = OutboundPresentation {
            presentation_request_id: "request-1".into(),
            presentation: json!({"holder":"did:oan:TEST:holder"}),
            generation_receipt: json!({"receiptId":"receipt-1"}),
        };
        let body =
            http_presentation_body(&outbound, Some("application/json"), b"{\"a\":1}").unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["profile"], "oan-http-vp");
        assert_eq!(value["contentType"], "application/json");
        assert_eq!(value["vp"]["presentationRequestId"], "request-1");
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(value["payloadBase64url"].as_str().unwrap())
                .unwrap(),
            b"{\"a\":1}"
        );
        assert!(serde_json::to_string(&value)
            .unwrap()
            .find("receipt-1")
            .is_none());
    }

    #[tokio::test]
    async fn disabled_mode_preserves_the_legacy_outbound_intent() {
        let captured = Arc::new(Mutex::new(None));
        let runtime = AuthenticatedRuntimeConnector::new(
            CaptureMock(captured.clone()),
            "x".repeat(32),
            "caller".into(),
            Some("tenant".into()),
        )
        .unwrap();
        let request = OutboundRequest {
            method: Method::POST,
            target: Url::parse("http://127.0.0.1:1/invoke").unwrap(),
            body: b"{}".to_vec(),
            request_id: "request-1".into(),
            audience_did: "did:oan:TEST:peer".into(),
            purpose: "invoke".into(),
        };
        let options = OutboundPresentationOptions {
            mode: VpMode::Disabled,
            identity_ref: None,
            local_holder_did: "did:oan:TEST:holder".into(),
            signed_request: None,
            protocol: "http".into(),
            protocol_version: Some("1.1".into()),
            operation: "resource.invoke".into(),
            session_id: "session-1".into(),
            service_ref: "did:oan:TEST:peer#service".into(),
            content_type: Some("application/json".into()),
            cryptosuite: None,
            timeout_ms: 1000,
        };
        assert_eq!(
            send_authenticated_with_presentation(&runtime, request, options)
                .await
                .unwrap_err(),
            "outbound_unavailable"
        );
        let intent = captured.lock().unwrap().clone().unwrap();
        assert!(intent.get("vp").is_none());
        assert!(intent.get("vpRequestId").is_none());
        assert!(intent.get("businessPayloadDigest").is_none());
    }
}
