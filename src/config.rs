// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use crate::GatewayError;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VpMode {
    #[default]
    Disabled,
    Optional,
    Required,
}
fn default_vp_profile() -> String {
    "oan-vp-v1".into()
}
fn default_vp_max_presentation_bytes() -> usize {
    192 * 1024
}
fn default_vp_runtime_timeout_ms() -> u64 {
    5_000
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantRoute {
    pub tenant_id: String,
    pub resource_did: String,
    pub destination: String,
    #[serde(default)]
    pub vp_mode: VpMode,
    #[serde(default = "default_vp_profile")]
    pub vp_profile: String,
    #[serde(default = "default_vp_max_presentation_bytes")]
    pub vp_max_presentation_bytes: usize,
    #[serde(default = "default_vp_runtime_timeout_ms")]
    pub vp_runtime_timeout_ms: u64,
    #[serde(default)]
    pub vp_identity_ref: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub runtime_endpoint: String,
    pub routes: Vec<TenantRoute>,
    #[serde(default)]
    pub gateway_did: Option<String>,
    #[serde(default)]
    pub ingress_bind: Option<String>,
    #[serde(default)]
    pub runtime_bearer: Option<String>,
    #[serde(default)]
    pub backend_auth_token: Option<String>,
    #[serde(default)]
    pub caller_id: Option<String>,
    #[serde(default)]
    pub runtime_owner_uid: Option<u32>,
    #[serde(default)]
    pub runtime_owner_pid: Option<u32>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    /// Opt-in chain to another independently verifying identity ingress.
    /// Default forwarding continues to strip the original identity envelope.
    #[serde(default)]
    pub forward_verified_envelope: bool,
    /// Local caller egress: Runtime validates the local sender and the receiver
    /// retains ownership of the end-to-end response proof.
    #[serde(default)]
    pub outbound_passthrough: bool,
    /// Bounded backend budget for multi-hop workflows; existing default is 30s.
    #[serde(default = "default_backend_timeout")]
    pub backend_timeout_secs: u64,
}
fn default_backend_timeout() -> u64 {
    30
}
impl Config {
    /// Serving preflight checks local configuration only, never starts or
    /// cleans business processes. OS isolation remains deployment-owned.
    pub fn validate_serving(&self) -> Result<(), GatewayError> {
        self.validate()?;
        if self.routes.is_empty()
            || self.ingress_bind.is_none()
            || self.runtime_bearer.is_none()
            || self.backend_auth_token.is_none()
            || self
                .caller_id
                .as_ref()
                .is_none_or(|value| value.trim().is_empty())
        {
            return Err(GatewayError::InvalidConfig);
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<(), GatewayError> {
        if !(1..=300).contains(&self.backend_timeout_secs) {
            return Err(GatewayError::InvalidConfig);
        }
        if self.outbound_passthrough && !self.forward_verified_envelope {
            return Err(GatewayError::InvalidConfig);
        }
        if !((self.runtime_endpoint.starts_with("unix:/") && self.runtime_endpoint.len() > 6)
            || (self.runtime_endpoint.starts_with(r"pipe:\\.\pipe\")
                && self.runtime_endpoint.len() > r"pipe:\\.\pipe\".len()))
        {
            return Err(GatewayError::InvalidConfig);
        }
        let mut unique = std::collections::HashSet::new();
        for route in &self.routes {
            if route.tenant_id.is_empty()
                || oan_did_oan::DidOan::parse(&route.resource_did).is_err()
                || !unique.insert((&route.tenant_id, &route.resource_did))
            {
                return Err(GatewayError::InvalidConfig);
            }
            let url =
                url::Url::parse(&route.destination).map_err(|_| GatewayError::InvalidConfig)?;
            let loopback_http = self.allow_loopback_http
                && url.scheme() == "http"
                && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "::1"));
            if (!loopback_http && url.scheme() != "https")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                return Err(GatewayError::InvalidConfig);
            }
            if route.vp_profile != "oan-vp-v1"
                || !(1..=192 * 1024).contains(&route.vp_max_presentation_bytes)
                || !(100..=30_000).contains(&route.vp_runtime_timeout_ms)
                || (!matches!(route.vp_mode, VpMode::Disabled)
                    && route
                        .vp_identity_ref
                        .as_deref()
                        .is_none_or(|value| value.is_empty() || value.len() > 256))
            {
                return Err(GatewayError::InvalidConfig);
            }
        }
        if let Some(bind) = &self.ingress_bind {
            let url = url::Url::parse(&format!("http://{bind}"))
                .map_err(|_| GatewayError::InvalidConfig)?;
            if !matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "::1"))
                || url.path() != "/"
                || url.port().is_none()
            {
                return Err(GatewayError::InvalidConfig);
            }
        }
        for token in [&self.runtime_bearer, &self.backend_auth_token] {
            if let Some(value) = token {
                if !(32..=512).contains(&value.len()) {
                    return Err(GatewayError::InvalidConfig);
                }
            }
        }
        if let Some(did) = &self.gateway_did {
            oan_did_oan::DidOan::parse(did).map_err(|_| GatewayError::InvalidConfig)?;
        }
        if self.runtime_endpoint.starts_with("unix:") && self.runtime_owner_uid.is_none() {
            return Err(GatewayError::InvalidConfig);
        }
        if self.runtime_endpoint.starts_with("pipe:") && self.runtime_owner_pid.is_none() {
            return Err(GatewayError::InvalidConfig);
        }
        Ok(())
    }
    /// Tenant identity must come from authenticated transport, not a request field.
    pub fn route(
        &self,
        authenticated_tenant: &str,
        resource_did: &str,
    ) -> Result<&TenantRoute, GatewayError> {
        self.routes
            .iter()
            .find(|r| r.tenant_id == authenticated_tenant && r.resource_did == resource_did)
            .ok_or(GatewayError::RouteDenied)
    }
}
