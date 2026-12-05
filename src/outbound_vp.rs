// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use crate::{
    config::VpMode,
    runtime_connector::{AuthenticatedRuntimeConnector, RuntimeIpcTransport},
};
use serde_json::{json, Value};

const PRESENTATION_CONTRACT_DIGEST: &str =
    "sha256:72e4ff7fdbeaf4719754c19988117d5e46c24b2758633ec81a31ad2f3fa64d50";
use sha2::{Digest, Sha256};

pub struct OutboundPresentationInput<'a> {
    pub mode: VpMode,
    pub identity_ref: Option<&'a str>,
    pub local_holder_did: &'a str,
    pub peer_did: &'a str,
    pub purpose: &'a str,
    pub protocol: &'a str,
    pub protocol_version: Option<&'a str>,
    pub operation: &'a str,
    pub session_id: &'a str,
    pub method: Option<&'a str>,
    pub target: &'a str,
    pub content_type: Option<&'a str>,
    pub payload_digest: Option<&'a str>,
    pub service_ref: &'a str,
    pub signed_request: Option<&'a Value>,
    pub cryptosuite: Option<&'a str>,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OutboundPresentation {
    pub presentation_request_id: String,
    pub presentation: Value,
    pub generation_receipt: Value,
}

pub async fn create_outbound<T: RuntimeIpcTransport>(
    runtime: &AuthenticatedRuntimeConnector<T>,
    input: OutboundPresentationInput<'_>,
) -> Result<Option<OutboundPresentation>, String> {
    if input.mode == VpMode::Disabled {
        return Ok(None);
    }
    let Some(signed_request) = input.signed_request else {
        return if input.mode == VpMode::Optional {
            Ok(None)
        } else {
            Err("vp_request_required".into())
        };
    };
    let request = signed_request
        .get("request")
        .ok_or("vp_request_malformed")?;
    let request_id = request
        .get("requestId")
        .and_then(Value::as_str)
        .ok_or("vp_request_malformed")?;
    require_request_binding(request, &input)?;
    let identity_ref = input.identity_ref.ok_or("vp_identity_ref_missing")?;
    if input
        .cryptosuite
        .is_some_and(|value| !supported_cryptosuite(value))
    {
        return Err("vp_cryptosuite_unsupported".into());
    }
    let mut context = json!({
        "identityRef": identity_ref, "peerDid": input.peer_did, "purpose": input.purpose,
        "protocol": input.protocol, "operation": input.operation, "sessionId": input.session_id,
    });
    if let Some(value) = input.protocol_version {
        context
            .as_object_mut()
            .unwrap()
            .insert("protocolVersion".into(), Value::String(value.into()));
    }
    let capability_id = format!("vp-out-cap-{}", short_digest(input.session_id));
    let capability = runtime.presentation(json!({
        "schemaVersion":"1", "requestId":capability_id, "operation":"presentation.capabilities"
    }), input.timeout_ms).await?;
    require_capabilities(&capability, &capability_id, input.cryptosuite)?;
    let verify_id = format!("vp-request-verify-{}", short_digest(request_id));
    let verified = runtime.presentation(json!({
        "schemaVersion":"1", "requestId":verify_id, "operation":"presentation.request.verify",
        "input":{"context":context,"signedRequest":signed_request}
    }), input.timeout_ms).await?;
    require_allow(&verified, &verify_id)?;
    let create_id = format!(
        "vp-create-{}",
        short_digest(&format!("{}:{}", input.session_id, request_id))
    );
    let mut create_input = json!({"context":context,"signedRequest":signed_request});
    if let Some(cryptosuite) = input.cryptosuite {
        create_input
            .as_object_mut()
            .unwrap()
            .insert("cryptosuite".into(), Value::String(cryptosuite.into()));
    }
    let created = runtime
        .presentation(
            json!({
                "schemaVersion":"1", "requestId":create_id, "operation":"presentation.create",
                "input":create_input
            }),
            input.timeout_ms,
        )
        .await?;
    require_allow(&created, &create_id)?;
    let result = created.get("result").ok_or("vp_create_result_malformed")?;
    let presentation = result
        .get("presentation")
        .cloned()
        .ok_or("vp_create_result_malformed")?;
    let receipt = result
        .get("receipt")
        .cloned()
        .ok_or("vp_create_result_malformed")?;
    if presentation
        .pointer("/presentationContext/requestId")
        .and_then(Value::as_str)
        != Some(request_id)
        || presentation
            .pointer("/presentationContext/sessionId")
            .and_then(Value::as_str)
            != Some(input.session_id)
        || presentation
            .pointer("/presentationContext/operation")
            .and_then(Value::as_str)
            != Some(input.operation)
        || presentation
            .pointer("/presentationContext/verifier")
            .and_then(Value::as_str)
            != Some(input.peer_did)
        || presentation
            .pointer("/presentationContext/purpose")
            .and_then(Value::as_str)
            != Some(input.purpose)
        || presentation
            .pointer("/presentationContext/protocol")
            .and_then(Value::as_str)
            != Some(input.protocol)
        || presentation
            .pointer("/presentationContext/protocolVersion")
            .and_then(Value::as_str)
            != input.protocol_version
        || presentation.get("holder").and_then(Value::as_str) != Some(input.local_holder_did)
        || !valid_generated_presentation_proof(
            &presentation,
            input.local_holder_did,
            input.cryptosuite,
        )
        || receipt.get("requestId").and_then(Value::as_str) != Some(request_id)
        || receipt.get("holder").and_then(Value::as_str) != Some(input.local_holder_did)
        || receipt.get("verifier").and_then(Value::as_str) != Some(input.peer_did)
        || receipt
            .get("credentialDigests")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
        || receipt
            .get("presentationDigest")
            .and_then(Value::as_str)
            .is_none_or(|value| !valid_digest(value))
        || contains_secret(&receipt)
    {
        return Err("vp_create_result_binding_mismatch".into());
    }
    Ok(Some(OutboundPresentation {
        presentation_request_id: request_id.into(),
        presentation,
        generation_receipt: receipt,
    }))
}

pub fn attach_to_message_payload(
    envelope: &mut Value,
    outbound: &OutboundPresentation,
) -> Result<(), String> {
    let payload = envelope
        .pointer_mut("/message/payload")
        .and_then(Value::as_object_mut)
        .ok_or("vp_carrier_invalid")?;
    if payload.contains_key("vp") {
        return Err("vp_carrier_conflict".into());
    }
    payload.insert(
        "vp".into(),
        json!({
            "presentationRequestId":outbound.presentation_request_id,
            "presentation":outbound.presentation,
        }),
    );
    Ok(())
}

pub fn attach_to_mcp_params(
    request: &mut Value,
    outbound: &OutboundPresentation,
) -> Result<(), String> {
    let params = request
        .get_mut("params")
        .and_then(Value::as_object_mut)
        .ok_or("vp_carrier_invalid")?;
    if !params.contains_key("_meta") {
        params.insert("_meta".into(), json!({}));
    }
    let metadata = params
        .get_mut("_meta")
        .and_then(Value::as_object_mut)
        .ok_or("vp_carrier_invalid")?;
    if metadata.contains_key("oanVp") {
        return Err("vp_carrier_conflict".into());
    }
    metadata.insert(
        "oanVp".into(),
        json!({
            "presentationRequestId":outbound.presentation_request_id,
            "presentation":outbound.presentation,
        }),
    );
    Ok(())
}

fn require_request_binding(
    request: &Value,
    input: &OutboundPresentationInput<'_>,
) -> Result<(), String> {
    if request.get("expectedHolder").and_then(Value::as_str) != Some(input.local_holder_did)
        || request.get("audience").and_then(Value::as_str) != Some(input.local_holder_did)
        || request.get("verifier").and_then(Value::as_str) != Some(input.peer_did)
        || request.get("purpose").and_then(Value::as_str) != Some(input.purpose)
        || request.get("protocol").and_then(Value::as_str) != Some(input.protocol)
        || request.get("protocolVersion").and_then(Value::as_str) != input.protocol_version
        || request.get("operation").and_then(Value::as_str) != Some(input.operation)
        || request.get("sessionId").and_then(Value::as_str) != Some(input.session_id)
        || request
            .pointer("/requestBinding/target")
            .and_then(Value::as_str)
            != Some(input.target)
        || request
            .pointer("/requestBinding/serviceRef")
            .and_then(Value::as_str)
            != Some(input.service_ref)
        || request
            .pointer("/requestBinding/httpMethod")
            .and_then(Value::as_str)
            != input.method
        || request
            .pointer("/requestBinding/contentType")
            .and_then(Value::as_str)
            != input.content_type
        || request
            .pointer("/requestBinding/businessPayloadDigest")
            .and_then(Value::as_str)
            != input.payload_digest
    {
        return Err("vp_request_binding_mismatch".into());
    }
    Ok(())
}

fn require_capabilities(
    value: &Value,
    request_id: &str,
    selected_cryptosuite: Option<&str>,
) -> Result<(), String> {
    require_allow(value, request_id)?;
    if value
        .pointer("/result/contractDigest")
        .and_then(Value::as_str)
        != Some(PRESENTATION_CONTRACT_DIGEST)
    {
        return Err("vp_runtime_unsupported".into());
    }
    let operations = value
        .pointer("/result/operations")
        .and_then(Value::as_array)
        .ok_or("vp_runtime_unsupported")?;
    if !["presentation.request.verify", "presentation.create"]
        .iter()
        .all(|operation| {
            operations
                .iter()
                .any(|item| item.as_str() == Some(operation))
        })
    {
        return Err("vp_runtime_unsupported".into());
    }
    let cryptosuites = value
        .pointer("/result/cryptosuites")
        .and_then(Value::as_array)
        .ok_or("vp_runtime_unsupported")?;
    if cryptosuites.is_empty()
        || cryptosuites.iter().any(|value| {
            value
                .as_str()
                .is_none_or(|value| !supported_cryptosuite(value))
        })
        || cryptosuites.iter().enumerate().any(|(index, value)| {
            cryptosuites[..index]
                .iter()
                .any(|previous| previous == value)
        })
        || selected_cryptosuite.is_some_and(|selected| {
            !cryptosuites
                .iter()
                .any(|value| value.as_str() == Some(selected))
        })
    {
        return Err("vp_runtime_unsupported".into());
    }
    Ok(())
}

fn valid_generated_presentation_proof(
    presentation: &Value,
    holder: &str,
    expected_cryptosuite: Option<&str>,
) -> bool {
    let Some(proof) = presentation.get("proof") else {
        return false;
    };
    let Some(cryptosuite) = proof.get("cryptosuite").and_then(Value::as_str) else {
        return false;
    };
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof")
        || proof.get("proofPurpose").and_then(Value::as_str) != Some("authentication")
        || !proof
            .get("verificationMethod")
            .and_then(Value::as_str)
            .is_some_and(|method| method.starts_with(&format!("{holder}#")))
        || !supported_cryptosuite(cryptosuite)
        || expected_cryptosuite.is_some_and(|expected| expected != cryptosuite)
    {
        return false;
    }
    let Some(proof_value) = proof.get("proofValue").and_then(Value::as_str) else {
        return false;
    };
    match cryptosuite {
        "mldsa44-jcs-2024" => {
            proof_value.len() == 3228
                && proof_value.starts_with('u')
                && proof_value[1..]
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }
        _ => {
            (2..=1024).contains(&proof_value.len())
                && proof_value.starts_with('z')
                && proof_value[1..].bytes().all(|byte| {
                    matches!(byte,
                        b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z'
                        | b'a'..=b'k' | b'm'..=b'z')
                })
        }
    }
}

fn supported_cryptosuite(value: &str) -> bool {
    matches!(
        value,
        "eddsa-jcs-2022" | "oan-sm2-sm3-jcs-2026" | "mldsa44-jcs-2024"
    )
}

fn require_allow(value: &Value, request_id: &str) -> Result<(), String> {
    if value.get("schemaVersion").and_then(Value::as_str) != Some("1")
        || value.get("requestId").and_then(Value::as_str) != Some(request_id)
        || value.get("decision").and_then(Value::as_str) != Some("allow")
    {
        return Err(value
            .get("errorCode")
            .and_then(Value::as_str)
            .filter(|value| safe_code(value))
            .unwrap_or("vp_runtime_denied")
            .into());
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|value| value.is_ascii_hexdigit() && !value.is_ascii_uppercase())
}

fn contains_secret(value: &Value) -> bool {
    match value {
        Value::Array(values) => values.iter().any(contains_secret),
        Value::Object(values) => values.iter().any(|(key, value)| {
            matches!(
                key.to_ascii_lowercase().as_str(),
                "keyref"
                    | "proofvalue"
                    | "privatekey"
                    | "privatekeyjwk"
                    | "token"
                    | "accesstoken"
                    | "bearer"
                    | "authorization"
                    | "secret"
            ) || contains_secret(value)
        }),
        _ => false,
    }
}

fn safe_code(value: &str) -> bool {
    value.len() <= 96
        && value.starts_with("vp_")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn short_digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))[..24].into()
}
