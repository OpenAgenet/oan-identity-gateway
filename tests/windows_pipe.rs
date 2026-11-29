// Copyright (c) 2026 OpenAgenet contributors
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com
#![cfg(windows)]

use oan_identity_gateway::config::VpMode;
use oan_identity_gateway::runtime_connector::AuthenticatedRuntimeConnector;
use oan_identity_gateway::runtime_connector::{local_runtime_transport, RuntimeIpcTransport};
use oan_identity_gateway::vp::{enforce, VpBoundaryInput, VpBoundaryResult};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::process::{Command, Stdio};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ServerOptions;

#[tokio::test]
async fn gateway_transport_exchanges_one_bounded_frame_with_windows_runtime_pipe() {
    let path = format!(r"\\.\pipe\oan-gateway-{}", std::process::id());
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&path)
        .unwrap();
    let task = tokio::spawn(async move {
        server.connect().await.unwrap();
        let mut bytes = Vec::new();
        let mut reader = BufReader::new(server);
        reader.read_until(b'\n', &mut bytes).await.unwrap();
        assert_eq!(bytes, b"{\"test\":true}\n");
        let mut server = reader.into_inner();
        server.write_all(b"{\"ok\":true}\n").await.unwrap();
        server.flush().await.unwrap();
    });
    let transport =
        local_runtime_transport(&format!("pipe:{path}"), None, Some(std::process::id())).unwrap();
    let result = transport
        .round_trip(b"{\"test\":true}".to_vec())
        .await
        .unwrap();
    assert_eq!(result, b"{\"ok\":true}\n");
    task.await.unwrap();
    assert!(local_runtime_transport("pipe:runtime", None, None).is_err());
}

#[tokio::test]
async fn gateway_transport_rejects_wrong_runtime_process_before_sending_frame() {
    let path = format!(r"\\.\pipe\oan-gateway-owner-{}", std::process::id());
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&path)
        .unwrap();
    let transport =
        local_runtime_transport(&format!("pipe:{path}"), None, Some(std::process::id() + 1))
            .unwrap();
    assert_eq!(
        transport.round_trip(b"{}".to_vec()).await.unwrap_err(),
        "runtime_ipc_owner_mismatch"
    );
    drop(server);
}

#[tokio::test]
#[ignore = "requires sibling oan-identity-runtime build and Node >=22.13; run explicitly for cross-language IPC acceptance"]
async fn gateway_connects_to_actual_node_runtime_pipe() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../oan-identity-runtime/test-cases/windows-ipc-host.mjs");
    if !script.exists() {
        panic!("Runtime cross-language fixture missing");
    }
    let pipe = format!(r"\\.\pipe\oan-gateway-node-{}", std::process::id());
    let token = "gateway-test-bearer-with-more-than-thirty-two-characters";
    let mut child = Command::new("node")
        .arg(script)
        .arg(&pipe)
        .arg(token)
        .arg("gateway-test")
        .arg("tenant-test")
        .stdout(Stdio::piped())
        .spawn()
        .expect("start Node Runtime fixture");
    let mut ready = String::new();
    use std::io::BufRead;
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "READY");
    let transport =
        local_runtime_transport(&format!("pipe:{pipe}"), None, Some(child.id())).unwrap();
    let connector = AuthenticatedRuntimeConnector::new(
        transport,
        token.into(),
        "gateway-test".into(),
        Some("tenant-test".into()),
    )
    .unwrap();
    let envelope = json!({"resource":"test"});
    let context = connector
        .verify_authenticated(&envelope, "did:oan:audience", "req-1", "sha256:test")
        .await
        .unwrap();
    assert_eq!(context.subject_did, "did:oan:fixture");
    let signed = connector
        .sign_authenticated(&json!({"kind":"gateway-response"}))
        .await
        .unwrap();
    assert_eq!(signed["fixtureSigned"], true);
    let wrong_connector = AuthenticatedRuntimeConnector::new(
        local_runtime_transport(&format!("pipe:{pipe}"), None, Some(child.id())).unwrap(),
        token.into(),
        "gateway-other".into(),
        Some("tenant-test".into()),
    )
    .unwrap();
    assert!(wrong_connector
        .presentation(
            json!({"schemaVersion":"1","requestId":"wrong-caller","operation":"presentation.capabilities"}),
            5_000,
        )
        .await
        .unwrap_err()
        .ends_with("ipc_schema_invalid"));
    let wrong_tenant_connector = AuthenticatedRuntimeConnector::new(
        local_runtime_transport(&format!("pipe:{pipe}"), None, Some(child.id())).unwrap(),
        token.into(),
        "gateway-test".into(),
        Some("tenant-other".into()),
    )
    .unwrap();
    assert!(wrong_tenant_connector
        .presentation(
            json!({"schemaVersion":"1","requestId":"wrong-tenant","operation":"presentation.capabilities"}),
            5_000,
        )
        .await
        .unwrap_err()
        .ends_with("ipc_schema_invalid"));
    let payload_digest = "sha256:gateway-business-payload";
    let request_binding_digest = binding_digest(
        "POST",
        "/invoke",
        Some("application/json"),
        payload_digest,
        "did:oan:fixture-resource#service-1",
    );
    let vp_envelope = presentation_envelope(&request_binding_digest);
    let verified = enforce(&connector, vp_input(&vp_envelope, payload_digest))
        .await
        .unwrap();
    assert!(verified.authorization_current());
    let VpBoundaryResult::Verified(principal) = verified else {
        panic!("expected verified VP principal");
    };
    assert_eq!(principal.holder, "did:oan:fixture");
    assert_eq!(principal.verifier, "did:oan:fixture-resource");
    assert_eq!(principal.credential_types, ["AgentCredential"]);
    assert_eq!(
        enforce(
            &connector,
            vp_input(&vp_envelope, "sha256:tampered-business-payload"),
        )
        .await
        .unwrap_err(),
        "vp_result_binding_mismatch"
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

fn presentation_envelope(request_binding_digest: &str) -> serde_json::Value {
    json!({"message":{"payload":{"vp":{
        "presentationRequestId":"vp-request-cross-language",
        "presentation":{
            "holder":"did:oan:fixture",
            "presentationContext":{
                "profile":"oan-vp",
                "verifier":"did:oan:fixture-resource",
                "sessionId":"session-cross-language",
                "operation":"POST /invoke",
                "protocol":"http",
                "purpose":"protected-resource-invocation",
                "requestBindingDigest":request_binding_digest
            }
        }
    }}}})
}

fn vp_input<'a>(envelope: &'a serde_json::Value, payload_digest: &'a str) -> VpBoundaryInput<'a> {
    VpBoundaryInput {
        mode: VpMode::Required,
        profile: "oan-vp",
        max_presentation_bytes: 192 * 1024,
        timeout_ms: 5_000,
        identity_ref: Some("fixture-resource"),
        expected_caller_id: "gateway-test",
        expected_tenant_id: "tenant-test",
        resource_did: "did:oan:fixture-resource",
        service_ref: "did:oan:fixture-resource#service-1",
        authenticated_caller_did: "did:oan:fixture",
        method: "POST",
        target: "/invoke",
        content_type: Some("application/json"),
        payload_digest,
        envelope,
    }
}

fn binding_digest(
    method: &str,
    target: &str,
    content_type: Option<&str>,
    payload_digest: &str,
    service_ref: &str,
) -> String {
    let value = json!({
        "businessPayloadDigest": payload_digest,
        "contentType": content_type,
        "httpMethod": method,
        "serviceRef": service_ref,
        "target": target
    });
    format!(
        "sha256:{:x}",
        Sha256::digest(canonical_json(&value).as_bytes())
    )
}

fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".into(),
        serde_json::Value::Bool(value) => value.to_string(),
        serde_json::Value::Number(value) => value.to_string(),
        serde_json::Value::String(value) => serde_json::to_string(value).unwrap(),
        serde_json::Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Vec<_>>()
                .join(",")
        ),
        serde_json::Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        serde_json::to_string(key).unwrap(),
                        canonical_json(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}
