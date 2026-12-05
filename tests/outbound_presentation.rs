// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use oan_identity_gateway::{
    config::VpMode,
    outbound_vp::{
        attach_to_mcp_params, attach_to_message_payload, create_outbound, OutboundPresentationInput,
    },
    runtime_connector::{AuthenticatedRuntimeConnector, RuntimeIpcTransport},
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

struct Mock {
    calls: Arc<Mutex<Vec<String>>>,
    behavior: Behavior,
}

#[derive(Clone, Copy)]
enum Behavior {
    Normal,
    TransportFailure,
    MissingCapability,
    ContractMismatch,
    SensitiveReceipt,
    UnknownCapabilitySuite,
    UnknownPresentationSuite,
    TruncatedMldsaProof,
    MissingSelectedSuite,
    EdPresentation,
}
impl RuntimeIpcTransport for Mock {
    async fn round_trip(&self, frame: Vec<u8>) -> Result<Vec<u8>, String> {
        if matches!(self.behavior, Behavior::TransportFailure) {
            return Err("runtime_unavailable".into());
        }
        let outer: Value = serde_json::from_slice(&frame).unwrap();
        let request = &outer["frame"];
        let operation = request["operation"].as_str().unwrap();
        self.calls.lock().unwrap().push(operation.into());
        let request_id = request["requestId"].as_str().unwrap();
        let presentation = match operation {
            "presentation.capabilities" => json!({
                "schemaVersion":"1","requestId":request_id,"decision":"allow","result":{
                    "contractDigest":if matches!(self.behavior, Behavior::ContractMismatch) {
                        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    } else { "sha256:72e4ff7fdbeaf4719754c19988117d5e46c24b2758633ec81a31ad2f3fa64d50" },
                    "operations":if matches!(self.behavior, Behavior::MissingCapability) {
                        json!(["presentation.request.verify"])
                    } else {
                        json!(["presentation.request.verify","presentation.create"])
                    },
                    "cryptosuites":if matches!(self.behavior, Behavior::UnknownCapabilitySuite) {
                        json!(["unknown-suite"])
                    } else if matches!(self.behavior, Behavior::MissingSelectedSuite) {
                        json!(["eddsa-jcs-2022"])
                    } else { json!(["eddsa-jcs-2022","mldsa44-jcs-2024"]) }
                }
            }),
            "presentation.request.verify" => json!({
                "schemaVersion":"1","requestId":request_id,"decision":"allow","result":request["input"]["signedRequest"]
            }),
            "presentation.create" => {
                assert_eq!(
                    request["input"]["cryptosuite"],
                    if matches!(self.behavior, Behavior::EdPresentation) {
                        "eddsa-jcs-2022"
                    } else {
                        "mldsa44-jcs-2024"
                    }
                );
                json!({
                "schemaVersion":"1","requestId":request_id,"decision":"allow","receiptId":"generation-1","result":{
                    "presentation":{
                        "holder":"did:oan:TEST:holder",
                        "proof":{
                            "type":"DataIntegrityProof",
                            "cryptosuite":if matches!(self.behavior, Behavior::UnknownPresentationSuite) {
                                "unknown-suite"
                            } else if matches!(self.behavior, Behavior::EdPresentation) {
                                "eddsa-jcs-2022"
                            } else { "mldsa44-jcs-2024" },
                            "verificationMethod":"did:oan:TEST:holder#key-pq-1",
                            "proofPurpose":"authentication",
                            "proofValue":if matches!(self.behavior, Behavior::TruncatedMldsaProof) {
                                format!("u{}", "A".repeat(128))
                            } else if matches!(self.behavior, Behavior::EdPresentation) {
                                format!("z{}", "1".repeat(88))
                            } else { format!("u{}", "A".repeat(3227)) }
                        },
                        "presentationContext":{
                            "requestId":"request-1","sessionId":"session-1","operation":"resource.invoke",
                            "verifier":"did:oan:TEST:peer","purpose":request["input"]["context"]["purpose"],
                            "protocol":request["input"]["context"]["protocol"],"protocolVersion":request["input"]["context"]["protocolVersion"]
                        }
                    },
                    "receipt":if matches!(self.behavior, Behavior::SensitiveReceipt) { json!({
                        "receiptId":"generation-1","requestId":"request-1",
                        "holder":"did:oan:TEST:holder","verifier":"did:oan:TEST:peer",
                        "credentialDigests":["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                        "presentationDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "privateKey":"must-not-leak"
                    }) } else { json!({
                        "receiptId":"generation-1","requestId":"request-1",
                        "holder":"did:oan:TEST:holder","verifier":"did:oan:TEST:peer",
                        "credentialDigests":["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                        "presentationDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    }) }
                }
                })
            }
            _ => unreachable!(),
        };
        Ok(serde_json::to_vec(&json!({
            "version":"oan-runtime-ipc-v1","callerId":"boundary","tenantId":"tenant-a",
            "presentation":presentation
        }))
        .unwrap())
    }
}

fn signed_request() -> Value {
    json!({
        "request":{
            "requestId":"request-1","verifier":"did:oan:TEST:peer",
            "expectedHolder":"did:oan:TEST:holder","audience":"did:oan:TEST:holder",
            "purpose":"invoke","protocol":"http","protocolVersion":"1.1",
            "operation":"resource.invoke","sessionId":"session-1",
            "requestBinding":{
                "httpMethod":"POST","target":"/invoke","contentType":"application/json",
                "businessPayloadDigest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "serviceRef":"did:oan:TEST:peer#service"
            }
        },
        "signature":{"proofValue":"redacted"}
    })
}

fn input<'a>(request: Option<&'a Value>) -> OutboundPresentationInput<'a> {
    OutboundPresentationInput {
        mode: VpMode::Required,
        identity_ref: Some("holder"),
        local_holder_did: "did:oan:TEST:holder",
        peer_did: "did:oan:TEST:peer",
        purpose: "invoke",
        protocol: "http",
        protocol_version: Some("1.1"),
        operation: "resource.invoke",
        session_id: "session-1",
        method: Some("POST"),
        target: "/invoke",
        content_type: Some("application/json"),
        payload_digest: Some(
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ),
        service_ref: "did:oan:TEST:peer#service",
        signed_request: request,
        cryptosuite: Some("mldsa44-jcs-2024"),
        timeout_ms: 1000,
    }
}

#[tokio::test]
async fn holder_side_verifies_request_then_creates_bound_presentation() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let runtime = AuthenticatedRuntimeConnector::new(
        Mock {
            calls: calls.clone(),
            behavior: Behavior::Normal,
        },
        "x".repeat(32),
        "boundary".into(),
        Some("tenant-a".into()),
    )
    .unwrap();
    let request = signed_request();
    let created = create_outbound(&runtime, input(Some(&request)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        created.presentation.pointer("/proof/cryptosuite"),
        Some(&json!("mldsa44-jcs-2024"))
    );
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        [
            "presentation.capabilities",
            "presentation.request.verify",
            "presentation.create"
        ]
    );
    let mut carrier = json!({"message":{"payload":{"input":"value"}}});
    attach_to_message_payload(&mut carrier, &created).unwrap();
    assert_eq!(
        carrier
            .pointer("/message/payload/vp/presentationRequestId")
            .and_then(Value::as_str),
        Some("request-1")
    );
    assert!(JSON_SECRET_KEYS
        .iter()
        .all(|key| !serde_json::to_string(&created.generation_receipt)
            .unwrap()
            .contains(key)));
}

#[tokio::test]
async fn holder_side_rejects_cross_target_and_present_invalid_optional_request() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let runtime = AuthenticatedRuntimeConnector::new(
        Mock {
            calls: calls.clone(),
            behavior: Behavior::Normal,
        },
        "x".repeat(32),
        "boundary".into(),
        Some("tenant-a".into()),
    )
    .unwrap();
    let request = signed_request();
    let mut moved = input(Some(&request));
    moved.target = "/other";
    assert_eq!(
        create_outbound(&runtime, moved).await.unwrap_err(),
        "vp_request_binding_mismatch"
    );
    let mut changed_body = input(Some(&request));
    changed_body.payload_digest =
        Some("sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
    assert_eq!(
        create_outbound(&runtime, changed_body).await.unwrap_err(),
        "vp_request_binding_mismatch"
    );
    let mut changed_method = input(Some(&request));
    changed_method.method = Some("PUT");
    assert_eq!(
        create_outbound(&runtime, changed_method).await.unwrap_err(),
        "vp_request_binding_mismatch"
    );
    let mut optional = input(Some(&request));
    optional.mode = VpMode::Optional;
    optional.peer_did = "did:oan:TEST:other";
    assert_eq!(
        create_outbound(&runtime, optional).await.unwrap_err(),
        "vp_request_binding_mismatch"
    );
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn disabled_and_optional_absence_do_not_call_runtime() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let runtime = AuthenticatedRuntimeConnector::new(
        Mock {
            calls: calls.clone(),
            behavior: Behavior::Normal,
        },
        "x".repeat(32),
        "boundary".into(),
        Some("tenant-a".into()),
    )
    .unwrap();
    let mut disabled = input(None);
    disabled.mode = VpMode::Disabled;
    assert!(create_outbound(&runtime, disabled).await.unwrap().is_none());
    let mut optional = input(None);
    optional.mode = VpMode::Optional;
    assert!(create_outbound(&runtime, optional).await.unwrap().is_none());
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a2a_and_mcp_use_the_same_bound_runtime_sequence() {
    for protocol in ["a2a", "mcp"] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runtime = AuthenticatedRuntimeConnector::new(
            Mock {
                calls,
                behavior: Behavior::Normal,
            },
            "x".repeat(32),
            "boundary".into(),
            Some("tenant-a".into()),
        )
        .unwrap();
        let mut request = signed_request();
        request["request"]["protocol"] = json!(protocol);
        let mut value = input(Some(&request));
        value.protocol = protocol;
        let created = create_outbound(&runtime, value).await.unwrap().unwrap();
        if protocol == "a2a" {
            let mut carrier = json!({"message":{"payload":{"input":"value"}}});
            attach_to_message_payload(&mut carrier, &created).unwrap();
            assert_eq!(
                carrier.pointer("/message/payload/vp/presentationRequestId"),
                Some(&json!("request-1"))
            );
            assert_eq!(
                attach_to_message_payload(&mut carrier, &created).unwrap_err(),
                "vp_carrier_conflict"
            );
        } else {
            let mut carrier = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
            attach_to_mcp_params(&mut carrier, &created).unwrap();
            assert_eq!(
                carrier.pointer("/params/_meta/oanVp/presentationRequestId"),
                Some(&json!("request-1"))
            );
            assert_eq!(
                attach_to_mcp_params(&mut carrier, &created).unwrap_err(),
                "vp_carrier_conflict"
            );
        }
    }
}

#[tokio::test]
async fn runtime_failure_and_missing_capability_fail_closed() {
    for (behavior, expected) in [
        (Behavior::TransportFailure, "runtime_unavailable"),
        (Behavior::MissingCapability, "vp_runtime_unsupported"),
        (Behavior::ContractMismatch, "vp_runtime_unsupported"),
        (Behavior::UnknownCapabilitySuite, "vp_runtime_unsupported"),
        (Behavior::MissingSelectedSuite, "vp_runtime_unsupported"),
    ] {
        let runtime = AuthenticatedRuntimeConnector::new(
            Mock {
                calls: Arc::new(Mutex::new(Vec::new())),
                behavior,
            },
            "x".repeat(32),
            "boundary".into(),
            Some("tenant-a".into()),
        )
        .unwrap();
        let request = signed_request();
        assert_eq!(
            create_outbound(&runtime, input(Some(&request)))
                .await
                .unwrap_err(),
            expected
        );
    }
}

#[tokio::test]
async fn malformed_or_unknown_generated_proof_fails_closed() {
    for behavior in [
        Behavior::UnknownPresentationSuite,
        Behavior::TruncatedMldsaProof,
    ] {
        let runtime = AuthenticatedRuntimeConnector::new(
            Mock {
                calls: Arc::new(Mutex::new(Vec::new())),
                behavior,
            },
            "x".repeat(32),
            "boundary".into(),
            Some("tenant-a".into()),
        )
        .unwrap();
        let request = signed_request();
        assert_eq!(
            create_outbound(&runtime, input(Some(&request)))
                .await
                .unwrap_err(),
            "vp_create_result_binding_mismatch"
        );
    }
}

#[tokio::test]
async fn explicit_legacy_suite_remains_selectable() {
    let runtime = AuthenticatedRuntimeConnector::new(
        Mock {
            calls: Arc::new(Mutex::new(Vec::new())),
            behavior: Behavior::EdPresentation,
        },
        "x".repeat(32),
        "boundary".into(),
        Some("tenant-a".into()),
    )
    .unwrap();
    let request = signed_request();
    let mut selected = input(Some(&request));
    selected.cryptosuite = Some("eddsa-jcs-2022");
    let created = create_outbound(&runtime, selected).await.unwrap().unwrap();
    assert_eq!(
        created.presentation.pointer("/proof/cryptosuite"),
        Some(&json!("eddsa-jcs-2022"))
    );
}

#[tokio::test]
async fn sensitive_generation_receipt_is_rejected() {
    let runtime = AuthenticatedRuntimeConnector::new(
        Mock {
            calls: Arc::new(Mutex::new(Vec::new())),
            behavior: Behavior::SensitiveReceipt,
        },
        "x".repeat(32),
        "boundary".into(),
        Some("tenant-a".into()),
    )
    .unwrap();
    let request = signed_request();
    assert_eq!(
        create_outbound(&runtime, input(Some(&request)))
            .await
            .unwrap_err(),
        "vp_create_result_binding_mismatch"
    );
}

const JSON_SECRET_KEYS: [&str; 5] = ["keyRef", "proofValue", "privateKey", "token", "bearer"];
