//! Bridge between EphemeralML's COSE attestation verifier and cml-transport's
//! `AttestationVerifier` trait.
//!
//! `CoseVerifierBridge` wraps the existing 630-line COSE_Sign1 + cert chain +
//! PCR validation into cml-transport's `AttestationVerifier::verify()`.
//!
//! `MockVerifierBridge` delegates to cml-transport's `MockVerifier` for mock mode.

#[cfg(feature = "gcp")]
use crate::error::ClientError;
#[cfg(feature = "gcp")]
use ciborium::Value as CborValue;
use confidential_ml_transport::attestation::types::{
    AttestationDocument as CmlAttestationDocument, VerifiedAttestation,
};
use confidential_ml_transport::error::AttestError;
use confidential_ml_transport::AttestationVerifier as CmlAttestationVerifier;
use ephemeral_ml_common::transport_types::EphemeralUserData;
#[cfg(feature = "gcp")]
use ephemeral_ml_common::EphemeralError;
use ephemeral_ml_common::PcrMeasurements;
#[cfg(feature = "gcp")]
use ephemeral_ml_common::{
    cs_attestation_challenge, cs_transport_audience, is_cs_transport_audience,
    tdx_reportdata_binding, CS_TDX_PLATFORM, CS_TRANSPORT_AUDIENCE_PREFIX,
};
use std::collections::BTreeMap;
#[cfg(feature = "gcp")]
use std::collections::HashMap;
use std::sync::Mutex;
#[cfg(feature = "gcp")]
use std::sync::RwLock;

use crate::attestation_verifier::{AttestationVerifier, EnclaveIdentity};
use crate::PolicyManager;

/// Wraps the production COSE verifier as cml-transport's `AttestationVerifier`.
///
/// Nonce checking is handled by cml-transport's handshake, so this bridge
/// does NOT call `FreshnessEnforcer`. It only verifies the COSE signature,
/// cert chain, and PCR policy.
pub struct CoseVerifierBridge {
    verifier: Mutex<AttestationVerifier>,
}

impl CoseVerifierBridge {
    pub fn new(policy_manager: PolicyManager) -> Self {
        Self {
            verifier: Mutex::new(AttestationVerifier::new(policy_manager)),
        }
    }

    fn identity_to_verified(identity: &EnclaveIdentity, _raw_doc: &[u8]) -> VerifiedAttestation {
        // Convert PCR measurements to BTreeMap
        let mut measurements = BTreeMap::new();
        measurements.insert(0, identity.measurements.pcr0.clone());
        measurements.insert(1, identity.measurements.pcr1.clone());
        measurements.insert(2, identity.measurements.pcr2.clone());

        // Serialize EphemeralUserData for the user_data field
        let user_data = EphemeralUserData::new(
            identity.receipt_signing_key,
            identity.protocol_version,
            identity.supported_features.clone(),
        )
        .with_platform_evidence_hash_opt(identity.platform_evidence_hash);
        let ud_cbor = user_data.to_cbor().ok();

        VerifiedAttestation {
            document_hash: identity.attestation_hash,
            public_key: Some(identity.hpke_public_key.to_vec()),
            user_data: ud_cbor,
            nonce: identity.nonce.clone(),
            measurements,
        }
    }
}

#[async_trait::async_trait]
impl CmlAttestationVerifier for CoseVerifierBridge {
    async fn verify(
        &self,
        doc: &CmlAttestationDocument,
    ) -> std::result::Result<VerifiedAttestation, AttestError> {
        let mut verifier = self.verifier.lock().map_err(|e| {
            AttestError::VerificationFailed(format!("Verifier lock poisoned: {}", e))
        })?;

        // Reconstruct EphemeralML's AttestationDocument from raw bytes
        let ephemeral_doc = ephemeral_ml_common::AttestationDocument {
            module_id: String::new(), // will be extracted from payload
            digest: vec![],
            timestamp: 0,
            pcrs: PcrMeasurements::new(vec![], vec![], vec![]),
            certificate: vec![],
            signature: doc.raw.clone(), // raw COSE_Sign1 bytes
            nonce: None,
        };

        // The transport handshake validates nonce binding. PCR policy remains
        // enforced whenever the client loaded an attestation policy.
        //
        // Pass an empty nonce — cml-transport handles nonce verification.
        // We skip freshness validation since it's handled by the handshake.
        let identity = verify_attestation_for_bridge(&mut verifier, &ephemeral_doc)
            .map_err(|e| AttestError::VerificationFailed(format!("{}", e)))?;

        Ok(Self::identity_to_verified(&identity, &doc.raw))
    }
}

/// Internal helper that performs COSE verification without nonce checks.
///
/// In mock mode, this parses the CBOR map directly.
/// In production mode, this verifies COSE_Sign1 + cert chain, skips nonce
/// validation (cml-transport's handshake handles nonce verification), and
/// enforces PCR allowlist policy when one is loaded.
fn verify_attestation_for_bridge(
    verifier: &mut AttestationVerifier,
    doc: &ephemeral_ml_common::AttestationDocument,
) -> crate::Result<EnclaveIdentity> {
    verifier.verify_attestation_skip_nonce(doc)
}

/// Policy pins for CS envelope verification.
///
/// When set, each field is validated against the corresponding JWT claim.
/// Fail-closed: any mismatch causes verification to fail.
///
/// Independent of the pins, a token is accepted only from the production
/// Confidential Space image on an Intel TDX machine: `hwmodel` must be
/// `GCP_INTEL_TDX`, `dbgstat` must be `disabled-since-boot`, and
/// `submods.confidential_space.support_attributes` must contain `STABLE`.
/// Its audience must be a transport audience: a token that the workload asked
/// for in order to show it to another party, such as the one it exchanges for
/// access to the model key, is not accepted as handshake evidence.
#[cfg(feature = "gcp")]
#[derive(Clone, Debug, Default)]
pub struct CsPolicy {
    /// Expected container image digest (e.g., "sha256:abc123...").
    /// Validated against JWT claim `submods.container.image_digest`.
    pub expected_image_digest: Option<String>,
    /// Expected GCE project ID (e.g., "my-project-123").
    /// Validated against JWT claim `submods.gce.project_id`.
    pub expected_project: Option<String>,
    /// Expected GCE zone (e.g., "us-central1-a").
    /// Validated against JWT claim `submods.gce.zone`.
    pub expected_zone: Option<String>,
    /// Workload identity pool audience of the deployment (the WIP audience URI).
    /// The token shown in the handshake does not carry this value itself but
    /// the transport audience derived from it
    /// (`ephemeral_ml_common::cs_transport_audience`). When set, the JWT claim
    /// `aud` must be exactly that derived audience (fail-closed).
    pub expected_audience: Option<String>,
    /// Development only: also accept the Confidential Space debug image.
    ///
    /// On the debug image the operator can log in to the machine that runs the
    /// workload, so a client that accepts it has no protection from the
    /// operator. When set, `dbgstat` and the support attributes are not
    /// checked; the hardware model still is.
    pub allow_debug_image: bool,
}

#[cfg(feature = "gcp")]
impl CsPolicy {
    /// Load policy pins from environment variables.
    ///
    /// - `EPHEMERALML_EXPECTED_IMAGE_DIGEST` — container image digest
    /// - `EPHEMERALML_EXPECTED_PROJECT` — GCE project ID
    /// - `EPHEMERALML_EXPECTED_ZONE` — GCE zone
    /// - `EPHEMERALML_EXPECTED_AUDIENCE` — the WIP audience URI of the
    ///   deployment; the JWT must carry the transport audience derived from it
    /// - `EPHEMERALML_ALLOW_CS_DEBUG_IMAGE=I_UNDERSTAND` — development only:
    ///   also accept the Confidential Space debug image
    pub fn from_env() -> Self {
        Self {
            expected_image_digest: std::env::var("EPHEMERALML_EXPECTED_IMAGE_DIGEST").ok(),
            expected_project: std::env::var("EPHEMERALML_EXPECTED_PROJECT").ok(),
            expected_zone: std::env::var("EPHEMERALML_EXPECTED_ZONE").ok(),
            expected_audience: std::env::var("EPHEMERALML_EXPECTED_AUDIENCE").ok(),
            allow_debug_image: std::env::var("EPHEMERALML_ALLOW_CS_DEBUG_IMAGE")
                .map(|v| v == "I_UNDERSTAND")
                .unwrap_or(false),
        }
    }
}

/// JWKS key cache for CS JWT signature verification.
#[cfg(feature = "gcp")]
struct JwksCache {
    keys: HashMap<String, jsonwebtoken::DecodingKey>,
    fetched_at: Option<std::time::Instant>,
}

#[cfg(feature = "gcp")]
impl JwksCache {
    fn new() -> Self {
        Self {
            keys: HashMap::new(),
            fetched_at: None,
        }
    }

    fn is_stale(&self) -> bool {
        match self.fetched_at {
            Some(t) => t.elapsed() > std::time::Duration::from_secs(3600),
            None => true,
        }
    }
}

/// Combined TDX + CS envelope verifier bridge for GCP Confidential Space.
///
/// Handles two envelope formats:
/// - `TeeAttestationEnvelope` (platform: "tdx") — inner TDX quote verified via `TdxVerifier`
/// - `CsTransportAttestation` (platform: "cs-tdx") — Launcher JWT with nonce/key binding
///
/// Falls back to plain TDX wire format if the document is not an envelope.
///
/// Measurement pinning (TDX only): reads `EPHEMERALML_EXPECTED_MRTD` env var.
/// CS policy pins: image digest, project, zone via `CsPolicy` or env vars.
#[cfg(feature = "gcp")]
pub struct TdxEnvelopeVerifierBridge {
    inner: confidential_ml_transport::attestation::tdx::TdxVerifier,
    /// Expected JWT issuer for CS envelopes.
    cs_expected_issuer: String,
    /// Policy pins for CS envelope validation.
    cs_policy: CsPolicy,
    /// Cached JWKS keys for RS256 signature verification.
    jwks_cache: RwLock<JwksCache>,
    /// HTTP client for fetching OIDC discovery and JWKS.
    http_client: reqwest::Client,
    /// Raw TDX quote verification currently has no Intel DCAP collateral path in
    /// this bridge. Keep it fail-closed unless explicitly enabled for development.
    allow_raw_tdx_without_collateral: bool,
}

#[cfg(feature = "gcp")]
impl TdxEnvelopeVerifierBridge {
    /// Expected issuer for Confidential Space Launcher JWTs.
    const CS_ISSUER: &'static str = "https://confidentialcomputing.googleapis.com";
    /// `hwmodel` of an Intel TDX machine on Google Cloud.
    const CS_HWMODEL_TDX: &'static str = "GCP_INTEL_TDX";
    /// `dbgstat` of the production Confidential Space image.
    const CS_DBGSTAT_PRODUCTION: &'static str = "disabled-since-boot";
    /// Support attribute of an image that Google supports for production.
    const CS_SUPPORT_STABLE: &'static str = "STABLE";

    /// Create a new TDX/CS envelope verifier bridge.
    ///
    /// `expected_mrtd`: optional 48-byte MRTD to validate against (TDX mode only).
    /// Pass `None` to accept any MRTD (useful for development).
    ///
    /// If `expected_mrtd` is `None`, also checks the `EPHEMERALML_EXPECTED_MRTD`
    /// environment variable (hex-encoded, 48 bytes = 96 hex chars).
    ///
    /// Returns `Err(ClientError)` if required security pins are missing.
    pub fn new(expected_mrtd: Option<Vec<u8>>) -> std::result::Result<Self, ClientError> {
        let mrtd = expected_mrtd.or_else(|| {
            std::env::var("EPHEMERALML_EXPECTED_MRTD")
                .ok()
                .and_then(|hex_str| hex::decode(hex_str).ok())
                .filter(|bytes| bytes.len() == 48)
        });

        if mrtd.is_none() {
            // Default to requiring MRTD pinning. Opt out for development by
            // setting EPHEMERALML_REQUIRE_MRTD=false explicitly.
            let require = std::env::var("EPHEMERALML_REQUIRE_MRTD")
                .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false")))
                .unwrap_or(true);
            if require {
                return Err(ClientError::Client(EphemeralError::ConfigurationError(
                    "No expected MRTD configured and MRTD pinning is required (default). \
                     Set EPHEMERALML_EXPECTED_MRTD (96 hex chars) for production use, \
                     or set EPHEMERALML_REQUIRE_MRTD=false for development."
                        .to_string(),
                )));
            }
            eprintln!(
                "[client] WARNING: No expected MRTD configured (EPHEMERALML_REQUIRE_MRTD=false). \
                 TDX peer measurements are NOT pinned. This is unsafe for production."
            );
        }

        let cs_policy = CsPolicy::from_env();
        if cs_policy.allow_debug_image {
            eprintln!(
                "[client] WARNING: Confidential Space debug images are accepted \
                 (EPHEMERALML_ALLOW_CS_DEBUG_IMAGE=I_UNDERSTAND). The operator of a \
                 debug image can log in to the machine that runs the workload. \
                 Do NOT use in production."
            );
        }
        let allow_raw_tdx_without_collateral =
            std::env::var("EPHEMERALML_ALLOW_RAW_TDX_NO_COLLATERAL")
                .map(|v| v == "I_UNDERSTAND")
                .unwrap_or(false);

        // Audience pinning: fail-closed by default in GCP mode.
        // Opt out for development by setting EPHEMERALML_ALLOW_UNPINNED_AUDIENCE=true.
        if cs_policy.expected_audience.is_none() {
            let allow_unpinned = std::env::var("EPHEMERALML_ALLOW_UNPINNED_AUDIENCE")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !allow_unpinned {
                return Err(ClientError::Client(EphemeralError::ConfigurationError(
                    "No expected audience configured and audience pinning is required (default). \
                     Set EPHEMERALML_EXPECTED_AUDIENCE to the WIP audience URI for production use, \
                     or set EPHEMERALML_ALLOW_UNPINNED_AUDIENCE=true for development."
                        .to_string(),
                )));
            }
            eprintln!(
                "[client] WARNING: No expected audience configured \
                 (EPHEMERALML_ALLOW_UNPINNED_AUDIENCE=true). \
                 The JWT audience is NOT matched against a deployment. \
                 This is unsafe for production."
            );
        }

        // F10 fix: Fail hard if both security bypasses are active simultaneously,
        // unless the operator explicitly acknowledges the risk.
        //
        // With both MRTD and audience pinning bypassed, attestation provides
        // almost no security — only the cryptographic signature is checked.
        // Require an explicit override to prevent accidental unsafe deployment.
        let mrtd_bypassed = mrtd.is_none();
        let aud_bypassed = cs_policy.expected_audience.is_none();
        if mrtd_bypassed && aud_bypassed {
            let insecure_override = std::env::var("EPHEMERALML_INSECURE_ALLOW_UNPINNED")
                .map(|v| v == "I_UNDERSTAND")
                .unwrap_or(false);
            if !insecure_override {
                return Err(ClientError::Client(EphemeralError::ConfigurationError(
                    "Both MRTD pinning and audience pinning are bypassed. \
                     This configuration provides almost no attestation security. \
                     For production: set EPHEMERALML_EXPECTED_MRTD and EPHEMERALML_EXPECTED_AUDIENCE. \
                     For development: set EPHEMERALML_INSECURE_ALLOW_UNPINNED=I_UNDERSTAND \
                     to acknowledge the risk."
                        .to_string(),
                )));
            }
            eprintln!(
                "[client] WARNING: Both MRTD and audience pinning bypassed \
                 (EPHEMERALML_INSECURE_ALLOW_UNPINNED=I_UNDERSTAND). \
                 Attestation security is minimal. Do NOT use in production."
            );
        }

        Ok(Self {
            inner: confidential_ml_transport::attestation::tdx::TdxVerifier::new(mrtd),
            cs_expected_issuer: Self::CS_ISSUER.to_string(),
            cs_policy,
            jwks_cache: RwLock::new(JwksCache::new()),
            http_client: reqwest::Client::new(),
            allow_raw_tdx_without_collateral,
        })
    }

    /// Set CS policy pins explicitly (overrides env vars).
    pub fn with_cs_policy(mut self, policy: CsPolicy) -> Self {
        self.cs_policy = policy;
        self
    }

    /// Create a verifier with a pre-populated JWKS cache (for testing).
    #[cfg(test)]
    fn with_jwks_cache(mut self, cache: JwksCache) -> Self {
        self.jwks_cache = RwLock::new(cache);
        self
    }

    /// Fetch JWKS keys from Google's OIDC discovery endpoint.
    async fn fetch_jwks(
        &self,
    ) -> std::result::Result<HashMap<String, jsonwebtoken::DecodingKey>, AttestError> {
        // 1. OIDC discovery
        let discovery_url = format!("{}/.well-known/openid-configuration", Self::CS_ISSUER);
        let discovery: serde_json::Value = self
            .http_client
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| {
                AttestError::VerificationFailed(format!(
                    "JWKS fetch failed: OIDC discovery request error: {}",
                    e
                ))
            })?
            .json()
            .await
            .map_err(|e| {
                AttestError::VerificationFailed(format!(
                    "JWKS fetch failed: OIDC discovery parse error: {}",
                    e
                ))
            })?;

        let jwks_uri = discovery["jwks_uri"].as_str().ok_or_else(|| {
            AttestError::VerificationFailed(
                "JWKS fetch failed: no jwks_uri in OIDC discovery".to_string(),
            )
        })?;

        // 2. Fetch JWKS
        let jwks: serde_json::Value = self
            .http_client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| AttestError::VerificationFailed(format!("JWKS fetch failed: {}", e)))?
            .json()
            .await
            .map_err(|e| {
                AttestError::VerificationFailed(format!(
                    "JWKS fetch failed: JWKS parse error: {}",
                    e
                ))
            })?;

        // 3. Parse RSA keys
        let mut keys = HashMap::new();
        if let Some(key_array) = jwks["keys"].as_array() {
            for key in key_array {
                let kid = match key["kid"].as_str() {
                    Some(k) => k.to_string(),
                    None => continue,
                };
                let n = match key["n"].as_str() {
                    Some(v) => v,
                    None => continue,
                };
                let e = match key["e"].as_str() {
                    Some(v) => v,
                    None => continue,
                };
                if let Ok(dk) = jsonwebtoken::DecodingKey::from_rsa_components(n, e) {
                    keys.insert(kid, dk);
                }
            }
        }

        if keys.is_empty() {
            return Err(AttestError::VerificationFailed(
                "JWKS fetch failed: no usable RSA keys in JWKS".to_string(),
            ));
        }

        Ok(keys)
    }

    /// Build a `jsonwebtoken::Validation` configured for CS JWT verification.
    fn jwt_validation(&self) -> jsonwebtoken::Validation {
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        v.set_issuer(&[&self.cs_expected_issuer]);
        v.validate_exp = true;
        // Audience: the token shown in the handshake carries the transport
        // audience derived from the pinned workload identity pool audience,
        // never the pool audience itself. Without a pin the exact value is not
        // matched here; `verify_cs_envelope` still requires a transport audience.
        if let Some(ref wip_audience) = self.cs_policy.expected_audience {
            v.set_audience(&[cs_transport_audience(wip_audience)]);
        } else {
            v.validate_aud = false;
        }
        v
    }

    /// Verify JWT RS256 signature using cached JWKS keys.
    ///
    /// Returns verified claims. Fetches JWKS on cache miss or staleness.
    /// On transient JWKS fetch failure, falls back to stale cache keys
    /// if the kid is present (graceful degradation).
    async fn verify_jwt_signature(
        &self,
        jwt: &str,
    ) -> std::result::Result<CsJwtClaims, AttestError> {
        // 1. Decode header to get kid
        let header = jsonwebtoken::decode_header(jwt).map_err(|e| {
            AttestError::VerificationFailed(format!(
                "JWT signature verification failed: header decode: {}",
                e
            ))
        })?;

        let kid = header.kid.ok_or_else(|| {
            AttestError::VerificationFailed("JWT header missing key ID (kid)".to_string())
        })?;

        let validation = self.jwt_validation();

        // 2. Try cache (fresh hit = immediate return)
        {
            let cache = self.jwks_cache.read().map_err(|e| {
                AttestError::VerificationFailed(format!("JWKS cache lock poisoned: {}", e))
            })?;
            if !cache.is_stale() {
                if let Some(key) = cache.keys.get(&kid) {
                    let token_data = jsonwebtoken::decode::<CsJwtClaims>(jwt, key, &validation)
                        .map_err(cs_jwt_decode_error)?;
                    return Ok(token_data.claims);
                }
            }
        }

        // 3. Cache miss or stale — try to fetch fresh JWKS
        match self.fetch_jwks().await {
            Ok(new_keys) => {
                let key = new_keys.get(&kid).ok_or_else(|| {
                    AttestError::VerificationFailed(format!(
                        "JWT key ID '{}' not found in JWKS",
                        kid
                    ))
                })?;

                let token_data = jsonwebtoken::decode::<CsJwtClaims>(jwt, key, &validation)
                    .map_err(cs_jwt_decode_error)?;

                // Update cache on successful fetch
                if let Ok(mut cache) = self.jwks_cache.write() {
                    cache.keys = new_keys;
                    cache.fetched_at = Some(std::time::Instant::now());
                }

                Ok(token_data.claims)
            }
            Err(fetch_err) => {
                // 4. Fetch failed — fall back to stale cache if kid is present.
                // This handles transient network outages gracefully.
                let cache = self.jwks_cache.read().map_err(|e| {
                    AttestError::VerificationFailed(format!("JWKS cache lock poisoned: {}", e))
                })?;
                if let Some(key) = cache.keys.get(&kid) {
                    let token_data = jsonwebtoken::decode::<CsJwtClaims>(jwt, key, &validation)
                        .map_err(cs_jwt_decode_error)?;
                    return Ok(token_data.claims);
                }
                // No stale key either — propagate the original fetch error
                Err(fetch_err)
            }
        }
    }

    /// Verify a CS transport attestation envelope.
    ///
    /// Validates:
    /// 1. Envelope structure (platform, key sizes, nonce non-empty)
    /// 2. JWT RS256 signature via JWKS
    /// 3. JWT claims: issuer, expiry, and that the audience is a transport
    ///    audience (the one of the pinned deployment, where pinned)
    /// 4. Challenge binding (`eat_nonce` matches the transport binding challenge)
    /// 5. Software name, age, hardware model, and that the image is the
    ///    production Confidential Space image (not the debug image)
    /// 6. Policy pins, where set
    async fn verify_cs_envelope(
        &self,
        envelope: &ephemeral_ml_common::CsTransportAttestation,
        raw_bytes: &[u8],
    ) -> std::result::Result<VerifiedAttestation, AttestError> {
        // 1. Structural validation
        envelope.validate_structure().map_err(|e| {
            AttestError::VerificationFailed(format!("CS envelope structure invalid: {}", e))
        })?;

        // 2. Verify JWT RS256 signature via JWKS and extract verified claims.
        // jsonwebtoken validates issuer and expiry during decode.
        let claims = self.verify_jwt_signature(&envelope.launcher_jwt).await?;

        // 2b. Audience class. A workload asks the Launcher for tokens for
        // different readers, and only the one it asked for in order to show it
        // to clients is handshake evidence. A server that shows any other token
        // is handing out a credential: before 0.3.0 it showed a token with the
        // workload identity pool audience, the one that Google's token service
        // exchanges for access to the model key. With a pinned audience the
        // exact value has been matched above; this also holds without a pin.
        if claims.aud.is_empty() || !claims.aud.iter().all(|a| is_cs_transport_audience(a)) {
            return Err(AttestError::VerificationFailed(format!(
                "CS JWT audience is not a transport audience: got {:?}, expected one that \
                 starts with '{}'. A server older than 0.3.0 shows clients a token with the \
                 workload identity pool audience; upgrade the server.",
                claims.aud, CS_TRANSPORT_AUDIENCE_PREFIX
            )));
        }

        // 3. Validate challenge binding. The Launcher JWT must carry the same
        // domain-separated challenge that the enclave requested: this binds the
        // signed JWT to the handshake key, nonce, receipt key, protocol version,
        // and platform evidence hash.
        let expected_challenge = cs_attestation_challenge(
            CS_TDX_PLATFORM,
            envelope.protocol_version,
            &envelope.handshake_public_key,
            &envelope.receipt_signing_key,
            &envelope.nonce,
            envelope.platform_evidence_hash,
        )
        .map_err(|e| {
            AttestError::VerificationFailed(format!(
                "CS transport challenge construction failed: {}",
                e
            ))
        })?;
        if !claims.eat_nonce.contains(&expected_challenge) {
            return Err(AttestError::VerificationFailed(format!(
                "CS JWT eat_nonce does not contain expected transport challenge. \
                 Expected: {}, Got: {:?}",
                expected_challenge, claims.eat_nonce
            )));
        }

        // 4a. Validate swname — must be "CONFIDENTIAL_SPACE" for legitimate CS tokens.
        if claims.swname != "CONFIDENTIAL_SPACE" {
            return Err(AttestError::VerificationFailed(format!(
                "CS JWT swname mismatch: expected 'CONFIDENTIAL_SPACE', got '{}'",
                claims.swname
            )));
        }

        // 4b. Validate iat freshness — reject tokens issued more than 2 hours ago.
        if claims.iat > 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let max_age_secs = 7200; // 2 hours
            if now > claims.iat + max_age_secs {
                return Err(AttestError::VerificationFailed(format!(
                    "CS JWT too old: iat={}, now={}, max_age={}s",
                    claims.iat, now, max_age_secs
                )));
            }
            // Reject tokens from the future (clock skew > 5 min)
            if claims.iat > now + 300 {
                return Err(AttestError::VerificationFailed(format!(
                    "CS JWT iat is in the future: iat={}, now={}",
                    claims.iat, now
                )));
            }
        }

        // 4c. Hardware. This envelope is the "cs-tdx" platform. Google's token
        // reference lists further hardware models for this issuer, among them
        // GCP_SHIELDED_VM, a machine type without memory encryption.
        if claims.hwmodel != Self::CS_HWMODEL_TDX {
            return Err(AttestError::VerificationFailed(format!(
                "CS JWT hwmodel mismatch: expected '{}', got '{}'",
                Self::CS_HWMODEL_TDX,
                claims.hwmodel
            )));
        }

        // 4d. Image. The debug image has the same software name as the
        // production image, and the same container can run on it; its operator
        // can log in to the machine. A production image says that debugging has
        // been disabled since boot and carries the STABLE support attribute
        // while Google supports it.
        if !self.cs_policy.allow_debug_image {
            if claims.dbgstat != Self::CS_DBGSTAT_PRODUCTION {
                return Err(AttestError::VerificationFailed(format!(
                    "CS JWT dbgstat mismatch: expected '{}', got '{}'. A Confidential Space \
                     debug image is refused; for development only, set \
                     EPHEMERALML_ALLOW_CS_DEBUG_IMAGE=I_UNDERSTAND.",
                    Self::CS_DBGSTAT_PRODUCTION,
                    claims.dbgstat
                )));
            }
            let support = claims
                .submods
                .confidential_space
                .support_attributes
                .as_deref()
                .unwrap_or_default();
            if !support.iter().any(|a| a == Self::CS_SUPPORT_STABLE) {
                return Err(AttestError::VerificationFailed(format!(
                    "CS JWT support attributes do not contain '{}': got {:?}. The \
                     Confidential Space image is not one that Google supports for production.",
                    Self::CS_SUPPORT_STABLE,
                    support
                )));
            }
        }

        // 4e. Validate policy pins (fail-closed on mismatch)
        if let Some(ref expected) = self.cs_policy.expected_image_digest {
            if claims.submods.container.image_digest != *expected {
                return Err(AttestError::VerificationFailed(format!(
                    "CS image digest mismatch: got '{}', expected '{}'",
                    claims.submods.container.image_digest, expected
                )));
            }
        }
        if let Some(ref expected) = self.cs_policy.expected_project {
            if claims.submods.gce.project_id != *expected {
                return Err(AttestError::VerificationFailed(format!(
                    "CS project mismatch: got '{}', expected '{}'",
                    claims.submods.gce.project_id, expected
                )));
            }
        }
        if let Some(ref expected) = self.cs_policy.expected_zone {
            if claims.submods.gce.zone != *expected {
                return Err(AttestError::VerificationFailed(format!(
                    "CS zone mismatch: got '{}', expected '{}'",
                    claims.submods.gce.zone, expected
                )));
            }
        }

        // 5. Build VerifiedAttestation
        let document_hash = {
            use sha2::{Digest, Sha256};
            Sha256::digest(raw_bytes).into()
        };

        // Convert receipt signing key to EphemeralUserData for cml-transport compatibility
        let mut receipt_key = [0u8; 32];
        if envelope.receipt_signing_key.len() == 32 {
            receipt_key.copy_from_slice(&envelope.receipt_signing_key);
        } else {
            return Err(AttestError::VerificationFailed(format!(
                "CS envelope receipt_signing_key wrong length: {}",
                envelope.receipt_signing_key.len()
            )));
        }
        let ud = EphemeralUserData::new(
            receipt_key,
            envelope.protocol_version,
            vec!["cs-tdx".to_string()],
        )
        .with_platform_evidence_hash_opt(envelope.platform_evidence_hash);
        let ud_cbor = ud.to_cbor().map_err(|e| {
            AttestError::VerificationFailed(format!("CS user_data CBOR encode failed: {}", e))
        })?;

        Ok(VerifiedAttestation {
            document_hash,
            public_key: Some(envelope.handshake_public_key.clone()),
            user_data: Some(ud_cbor),
            nonce: if envelope.nonce.is_empty() {
                None
            } else {
                Some(envelope.nonce.clone())
            },
            measurements: BTreeMap::new(), // CS mode: no TDX measurements in envelope
        })
    }
}

#[cfg(feature = "gcp")]
#[async_trait::async_trait]
impl CmlAttestationVerifier for TdxEnvelopeVerifierBridge {
    async fn verify(
        &self,
        doc: &CmlAttestationDocument,
    ) -> std::result::Result<VerifiedAttestation, AttestError> {
        // First: try to detect envelope format by checking the "platform" field.
        // This avoids deserializing the full document twice.
        if let Ok(CborValue::Map(ref m)) =
            ephemeral_ml_common::cbor::from_slice::<CborValue>(&doc.raw)
        {
            let platform_key = CborValue::Text("platform".to_string());
            if let Some(CborValue::Text(ref platform)) =
                ephemeral_ml_common::cbor::map_get(m, &platform_key)
            {
                match platform.as_str() {
                    // CS Launcher JWT envelope
                    "cs-tdx" => {
                        let envelope =
                            ephemeral_ml_common::CsTransportAttestation::from_cbor(&doc.raw)
                                .map_err(|e| {
                                    AttestError::VerificationFailed(format!(
                                        "CS envelope decode failed: {}",
                                        e
                                    ))
                                })?;
                        return self.verify_cs_envelope(&envelope, &doc.raw).await;
                    }
                    // TDX quote envelope
                    "tdx" => {
                        let envelope =
                            ephemeral_ml_common::cbor::from_slice::<TdxEnvelopeHelper>(&doc.raw)
                                .map_err(|e| {
                                    AttestError::VerificationFailed(format!(
                                        "TDX envelope decode failed: {}",
                                        e
                                    ))
                                })?;
                        return self.verify_tdx_envelope(&envelope, &doc.raw).await;
                    }
                    other => {
                        return Err(AttestError::VerificationFailed(format!(
                            "Unknown attestation envelope platform: '{}'",
                            other
                        )));
                    }
                }
            }
        }

        // No "platform" key: genuine plain TDX wire format.
        self.ensure_raw_tdx_allowed()?;
        self.inner.verify(doc).await
    }
}

#[cfg(feature = "gcp")]
impl TdxEnvelopeVerifierBridge {
    fn extract_tdx_reportdata(tdx_wire: &[u8]) -> std::result::Result<[u8; 64], AttestError> {
        const TDX_MARKER: &[u8; 12] = b"TDX_V1\0\0\0\0\0\0";
        const TDX_HEADER_SIZE: usize = 48;
        const TDX_BODY_SIZE_V4: usize = 584;
        const TDX_REPORTDATA_OFFSET: usize = 520;
        const TDX_REPORTDATA_SIZE: usize = 64;

        if tdx_wire.len() < 16 || &tdx_wire[..12] != TDX_MARKER {
            return Err(AttestError::VerificationFailed(
                "TDX envelope tdx_wire is not a TDX_V1 document".to_string(),
            ));
        }
        let quote_size =
            u32::from_le_bytes([tdx_wire[12], tdx_wire[13], tdx_wire[14], tdx_wire[15]]) as usize;
        if tdx_wire.len() < 16 + quote_size {
            return Err(AttestError::VerificationFailed(
                "TDX envelope tdx_wire is truncated".to_string(),
            ));
        }
        let quote = &tdx_wire[16..16 + quote_size];
        let min_len = TDX_HEADER_SIZE + TDX_BODY_SIZE_V4;
        if quote.len() < min_len {
            return Err(AttestError::VerificationFailed(format!(
                "TDX quote too short for REPORTDATA: need at least {}, got {}",
                min_len,
                quote.len()
            )));
        }

        let body = &quote[TDX_HEADER_SIZE..];
        let mut reportdata = [0u8; TDX_REPORTDATA_SIZE];
        reportdata.copy_from_slice(
            &body[TDX_REPORTDATA_OFFSET..TDX_REPORTDATA_OFFSET + TDX_REPORTDATA_SIZE],
        );
        Ok(reportdata)
    }

    fn ensure_raw_tdx_allowed(&self) -> std::result::Result<(), AttestError> {
        if self.allow_raw_tdx_without_collateral {
            return Ok(());
        }
        Err(AttestError::VerificationFailed(
            "Raw TDX verification without Intel DCAP collateral is disabled by default. \
             Use the Confidential Space JWT path for production, or set \
             EPHEMERALML_ALLOW_RAW_TDX_NO_COLLATERAL=I_UNDERSTAND for development."
                .to_string(),
        ))
    }

    /// Verify a TDX envelope (platform: "tdx").
    async fn verify_tdx_envelope(
        &self,
        envelope: &TdxEnvelopeHelper,
        raw_bytes: &[u8],
    ) -> std::result::Result<VerifiedAttestation, AttestError> {
        if envelope.handshake_public_key.len() != 32 {
            return Err(AttestError::VerificationFailed(format!(
                "TDX envelope handshake_public_key must be 32 bytes, got {}",
                envelope.handshake_public_key.len()
            )));
        }
        if envelope.nonce.len() != 32 {
            return Err(AttestError::VerificationFailed(format!(
                "TDX envelope nonce must be 32 bytes, got {}",
                envelope.nonce.len()
            )));
        }
        if envelope.protocol_version != 1 {
            return Err(AttestError::VerificationFailed(format!(
                "TDX envelope unsupported protocol_version: {}",
                envelope.protocol_version
            )));
        }
        self.ensure_raw_tdx_allowed()?;

        let tdx_doc = CmlAttestationDocument::new(envelope.tdx_wire.clone());
        let mut verified = self.inner.verify(&tdx_doc).await?;

        // Override document_hash to match the full envelope bytes,
        // not just the inner tdx_wire.
        verified.document_hash = {
            use sha2::{Digest, Sha256};
            Sha256::digest(raw_bytes).into()
        };

        // Attach the user_data from the envelope (fail-closed: reject if missing/invalid)
        if envelope.user_data.is_empty() {
            return Err(AttestError::VerificationFailed(
                "TDX envelope user_data is empty — cannot extract receipt signing key".to_string(),
            ));
        }
        let ud = serde_json::from_slice::<EphemeralUserData>(&envelope.user_data).map_err(|e| {
            AttestError::VerificationFailed(format!("TDX envelope user_data parse failed: {}", e))
        })?;
        let expected_reportdata = tdx_reportdata_binding(
            &envelope.platform,
            envelope.protocol_version,
            &envelope.handshake_public_key,
            &ud.receipt_signing_key,
            &envelope.nonce,
            ud.platform_evidence_hash,
        )
        .map_err(|e| {
            AttestError::VerificationFailed(format!(
                "TDX REPORTDATA binding construction failed: {}",
                e
            ))
        })?;
        let actual_reportdata = Self::extract_tdx_reportdata(&envelope.tdx_wire)?;
        if actual_reportdata != expected_reportdata {
            return Err(AttestError::VerificationFailed(
                "TDX REPORTDATA does not bind envelope handshake key, nonce, receipt key, and platform evidence hash"
                    .to_string(),
            ));
        }

        let cbor = ud.to_cbor().map_err(|e| {
            AttestError::VerificationFailed(format!(
                "TDX envelope user_data CBOR encode failed: {}",
                e
            ))
        })?;
        verified.public_key = Some(envelope.handshake_public_key.clone());
        verified.nonce = Some(envelope.nonce.clone());
        verified.user_data = Some(cbor);

        Ok(verified)
    }
}

/// Minimal JWT claims for CS envelope verification.
///
/// `iss` and `exp` are validated by `jsonwebtoken::decode()` during signature
/// verification but retained here for serde deserialization.
#[cfg(feature = "gcp")]
#[derive(serde::Deserialize, Debug)]
#[allow(dead_code)]
struct CsJwtClaims {
    #[serde(default)]
    iss: String,
    /// Audience the workload asked the Launcher for: one string in a Launcher
    /// token; the JWT format also allows a list.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    aud: Vec<String>,
    #[serde(default)]
    exp: u64,
    #[serde(default)]
    iat: u64,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    eat_nonce: Vec<String>,
    /// Software name — should be "CONFIDENTIAL_SPACE" for legitimate CS tokens.
    #[serde(default)]
    swname: String,
    /// Hardware model, for example "GCP_INTEL_TDX".
    #[serde(default)]
    hwmodel: String,
    /// Debug status of the image: "disabled-since-boot" on the production
    /// image, "enabled" on the debug image.
    #[serde(default)]
    dbgstat: String,
    /// Software version of the Confidential Space image.
    ///
    /// Real Launcher tokens currently emit this as an array (for example
    /// `[260300]`), not a bare string, so keep it schema-flexible.
    #[serde(default)]
    swversion: serde_json::Value,
    /// Submodule claims (container image, GCE instance, etc.).
    #[serde(default)]
    submods: CsJwtSubmods,
}

/// JWT submods claims for policy pin validation.
#[cfg(feature = "gcp")]
#[derive(serde::Deserialize, Debug, Default)]
struct CsJwtSubmods {
    #[serde(default)]
    confidential_space: CsImageClaims,
    #[serde(default)]
    container: CsContainerClaims,
    #[serde(default)]
    gce: CsGceClaims,
}

/// Claims about the Confidential Space image itself.
#[cfg(feature = "gcp")]
#[derive(serde::Deserialize, Debug, Default)]
struct CsImageClaims {
    /// For example `["LATEST", "STABLE", "USABLE"]`. The debug image has none;
    /// the claim may then be absent or null.
    #[serde(default)]
    support_attributes: Option<Vec<String>>,
}

/// Container-level JWT claims.
#[cfg(feature = "gcp")]
#[derive(serde::Deserialize, Debug, Default)]
struct CsContainerClaims {
    #[serde(default)]
    image_digest: String,
}

/// GCE instance-level JWT claims.
#[cfg(feature = "gcp")]
#[derive(serde::Deserialize, Debug, Default)]
struct CsGceClaims {
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    zone: String,
}

/// Error for a Launcher JWT that did not pass the signature and claim checks
/// of `jsonwebtoken`.
#[cfg(feature = "gcp")]
fn cs_jwt_decode_error(e: jsonwebtoken::errors::Error) -> AttestError {
    let hint = match e.kind() {
        jsonwebtoken::errors::ErrorKind::InvalidAudience => {
            " (the token does not carry the transport audience of the pinned workload \
             identity pool; a server older than 0.3.0 shows clients a token with the pool \
             audience itself and has to be upgraded)"
        }
        _ => "",
    };
    AttestError::VerificationFailed(format!("JWT signature verification failed: {}{}", e, hint))
}

/// Deserialize a JSON value that may be a single string or an array of strings.
#[cfg(feature = "gcp")]
fn deserialize_string_or_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de;

    struct StringOrVec;

    impl<'de> de::Visitor<'de> for StringOrVec {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a string or an array of strings")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Vec<String>, E> {
            Ok(vec![v.to_string()])
        }

        fn visit_seq<A: de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Vec<String>, A::Error> {
            let mut vec = Vec::new();
            while let Some(s) = seq.next_element()? {
                vec.push(s);
            }
            Ok(vec)
        }
    }

    deserializer.deserialize_any(StringOrVec)
}

/// Helper struct for deserializing TeeAttestationEnvelope on the client side.
/// Mirrors enclave's TeeAttestationEnvelope without requiring the enclave crate.
#[cfg(feature = "gcp")]
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct TdxEnvelopeHelper {
    platform: String,
    #[serde(with = "serde_bytes")]
    tdx_wire: Vec<u8>,
    #[serde(with = "serde_bytes")]
    user_data: Vec<u8>,
    #[serde(default)]
    protocol_version: u32,
    #[serde(default, with = "serde_bytes")]
    handshake_public_key: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    nonce: Vec<u8>,
}

/// Mock verifier bridge that wraps cml-transport's MockVerifier.
///
/// For use in mock/test mode — delegates directly to cml-transport.
#[cfg(feature = "mock")]
pub struct MockVerifierBridge {
    inner: confidential_ml_transport::MockVerifier,
}

#[cfg(feature = "mock")]
impl MockVerifierBridge {
    pub fn new() -> Self {
        Self {
            inner: confidential_ml_transport::MockVerifier,
        }
    }
}

#[cfg(feature = "mock")]
impl Default for MockVerifierBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "mock")]
#[async_trait::async_trait]
impl CmlAttestationVerifier for MockVerifierBridge {
    async fn verify(
        &self,
        doc: &CmlAttestationDocument,
    ) -> std::result::Result<VerifiedAttestation, AttestError> {
        self.inner.verify(doc).await
    }
}

#[cfg(test)]
#[cfg(feature = "gcp")]
mod tests {
    use super::*;
    use confidential_ml_transport::AttestationVerifier as CmlAttestationVerifier;
    use ephemeral_ml_common::CsTransportAttestation;
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use std::ffi::OsString;
    use std::sync::{Mutex, OnceLock};

    const TEST_KID: &str = "test-key-1";
    /// A workload identity pool audience, as an operator pins it.
    const TEST_POOL_AUDIENCE: &str = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/example-pool/providers/example-provider";
    const STRICT_ENV_VARS: [&str; 7] = [
        "EPHEMERALML_ALLOW_CS_DEBUG_IMAGE",
        "EPHEMERALML_ALLOW_UNPINNED_AUDIENCE",
        "EPHEMERALML_REQUIRE_MRTD",
        "EPHEMERALML_EXPECTED_AUDIENCE",
        "EPHEMERALML_EXPECTED_MRTD",
        "EPHEMERALML_INSECURE_ALLOW_UNPINNED",
        "EPHEMERALML_ALLOW_RAW_TDX_NO_COLLATERAL",
    ];

    fn env_test_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    fn lock_env_vars() -> std::sync::MutexGuard<'static, ()> {
        env_test_lock().lock().expect("env test lock poisoned")
    }

    /// Serializes env-mutating tests and restores tracked env vars on drop.
    struct StrictEnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl StrictEnvGuard {
        fn acquire() -> Self {
            let lock = lock_env_vars();
            let saved = STRICT_ENV_VARS
                .iter()
                .map(|&name| (name, std::env::var_os(name)))
                .collect();
            Self { _lock: lock, saved }
        }
    }

    impl Drop for StrictEnvGuard {
        fn drop(&mut self) {
            for (name, value) in &self.saved {
                match value {
                    Some(v) => std::env::set_var(name, v),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    /// Generate an RSA keypair for test JWT signing.
    fn test_rsa_keys() -> (EncodingKey, jsonwebtoken::DecodingKey) {
        // Use a pre-generated 2048-bit RSA key (PEM) for deterministic tests.
        // This avoids slow key generation on every test run.
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let private_pem = rsa.private_key_to_pem().unwrap();
        let public_pem = rsa.public_key_to_pem().unwrap();
        let encoding = EncodingKey::from_rsa_pem(&private_pem).unwrap();
        let decoding = jsonwebtoken::DecodingKey::from_rsa_pem(&public_pem).unwrap();
        (encoding, decoding)
    }

    /// Build a pre-populated JwksCache with the test decoding key.
    fn test_jwks_cache(decoding_key: jsonwebtoken::DecodingKey) -> JwksCache {
        let mut keys = HashMap::new();
        keys.insert(TEST_KID.to_string(), decoding_key);
        JwksCache {
            keys,
            fetched_at: Some(std::time::Instant::now()),
        }
    }

    fn make_test_jwt(
        encoding_key: &EncodingKey,
        issuer: &str,
        exp: u64,
        nonces: &[&str],
    ) -> String {
        make_test_jwt_with_submods(encoding_key, issuer, exp, nonces, "", "", "")
    }

    fn make_test_jwt_with_submods(
        encoding_key: &EncodingKey,
        issuer: &str,
        exp: u64,
        nonces: &[&str],
        image_digest: &str,
        project_id: &str,
        zone: &str,
    ) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());

        let nonce_value = if nonces.len() == 1 {
            serde_json::Value::String(nonces[0].to_string())
        } else {
            serde_json::Value::Array(
                nonces
                    .iter()
                    .map(|n| serde_json::Value::String(n.to_string()))
                    .collect(),
            )
        };

        let claims = serde_json::json!({
            "iss": issuer,
            "exp": exp,
            "eat_nonce": nonce_value,
            "aud": cs_transport_audience("test"),
            "swname": "CONFIDENTIAL_SPACE",
            "dbgstat": "disabled-since-boot",
            "hwmodel": "GCP_INTEL_TDX",
            "submods": {
                "confidential_space": { "support_attributes": ["LATEST", "STABLE", "USABLE"] },
                "container": { "image_digest": image_digest },
                "gce": { "project_id": project_id, "zone": zone }
            }
        });

        jsonwebtoken::encode(&header, &claims, encoding_key).unwrap()
    }

    /// The claims of a token from the production Confidential Space image on an
    /// Intel TDX machine. Names, shapes and values are those of the tokens that
    /// our own CPU and GPU deployments got in December 2026; the identifiers
    /// are made up.
    fn production_claims(nonce: &str) -> serde_json::Value {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        serde_json::json!({
            "attester_tcb": ["INTEL"],
            "aud": cs_transport_audience(TEST_POOL_AUDIENCE),
            "dbgstat": "disabled-since-boot",
            "eat_nonce": nonce,
            "eat_profile": "https://cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims",
            "exp": now + 3600,
            "google_service_accounts": ["workload@example-project.iam.gserviceaccount.com"],
            "hwmodel": "GCP_INTEL_TDX",
            "iat": now,
            "iss": "https://confidentialcomputing.googleapis.com",
            "nbf": now,
            "oemid": 11129,
            "secboot": true,
            "sub": "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/instances/example-instance",
            "submods": {
                "confidential_space": {
                    "monitoring_enabled": { "memory": false },
                    "support_attributes": ["LATEST", "STABLE", "USABLE"]
                },
                "container": {
                    "args": ["/app/ephemeral-ml-enclave", "--gcp"],
                    "image_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "image_reference": "us-docker.pkg.dev/example-project/ephemeralml/enclave:latest",
                    "restart_policy": "Never"
                },
                "gce": {
                    "instance_id": "1234567890123456789",
                    "instance_name": "example-instance",
                    "project_id": "example-project",
                    "project_number": "123456789012",
                    "zone": "us-central1-a"
                }
            },
            "swname": "CONFIDENTIAL_SPACE",
            "swversion": ["261200"],
            "tdx": {
                "gcp_attester_tcb_date": "2025-05-14T00:00:00Z",
                "gcp_attester_tcb_status": "UpToDate",
                "tcb_evaluation_data_number": 19
            }
        })
    }

    /// Verify a token with the given claims under the given policy.
    async fn verify_claims(
        claims: &serde_json::Value,
        nonce: &[u8; 32],
        policy: CsPolicy,
    ) -> std::result::Result<VerifiedAttestation, String> {
        let (enc_key, dec_key) = test_rsa_keys();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        let jwt = jsonwebtoken::encode(&header, claims, &enc_key).unwrap();
        let envelope = make_cs_envelope(&jwt, nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();
        let verifier = make_verifier(dec_key).with_cs_policy(policy);
        verifier
            .verify(&CmlAttestationDocument::new(cbor))
            .await
            .map_err(|e| format!("{:?}", e))
    }

    fn make_cs_envelope(jwt: &str, nonce: &[u8]) -> CsTransportAttestation {
        CsTransportAttestation::new(jwt.to_string(), [0xAA; 32], vec![0xBB; 32], nonce.to_vec())
    }

    fn challenge_for(nonce: &[u8], platform_hash: Option<[u8; 32]>) -> String {
        cs_attestation_challenge(
            CS_TDX_PLATFORM,
            1,
            &[0xBB; 32],
            &[0xAA; 32],
            nonce,
            platform_hash,
        )
        .unwrap()
    }

    fn nonce32(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[derive(serde::Serialize)]
    struct TestTdxEnvelope {
        platform: String,
        #[serde(with = "serde_bytes")]
        tdx_wire: Vec<u8>,
        #[serde(with = "serde_bytes")]
        user_data: Vec<u8>,
        protocol_version: u32,
        #[serde(with = "serde_bytes")]
        handshake_public_key: Vec<u8>,
        #[serde(with = "serde_bytes")]
        nonce: Vec<u8>,
    }

    fn make_tdx_envelope_cbor(
        handshake_pk: [u8; 32],
        nonce: [u8; 32],
        receipt_key: [u8; 32],
        reportdata_nonce: [u8; 32],
    ) -> Vec<u8> {
        let user_data = EphemeralUserData::new(receipt_key, 1, vec!["gateway".to_string()]);
        let user_data = serde_json::to_vec(&user_data).unwrap();
        let reportdata = tdx_reportdata_binding(
            "tdx",
            1,
            &handshake_pk,
            &receipt_key,
            &reportdata_nonce,
            None,
        )
        .unwrap();
        let raw_quote = confidential_ml_transport::attestation::tdx::build_synthetic_tdx_quote(
            reportdata,
            [0xAA; 48],
            [[0xBB; 48], [0xCC; 48], [0xDD; 48], [0xEE; 48]],
        );
        let tdx_wire = confidential_ml_transport::attestation::tdx::encode_tdx_document(&raw_quote);
        let envelope = TestTdxEnvelope {
            platform: "tdx".to_string(),
            tdx_wire,
            user_data,
            protocol_version: 1,
            handshake_public_key: handshake_pk.to_vec(),
            nonce: nonce.to_vec(),
        };
        ephemeral_ml_common::cbor::to_vec(&envelope).unwrap()
    }

    fn make_verifier(decoding_key: jsonwebtoken::DecodingKey) -> TdxEnvelopeVerifierBridge {
        let _env_lock = lock_env_vars();
        std::env::set_var("EPHEMERALML_REQUIRE_MRTD", "false");
        std::env::set_var("EPHEMERALML_ALLOW_UNPINNED_AUDIENCE", "true");
        // F10: both bypasses active requires explicit insecure override.
        std::env::set_var("EPHEMERALML_INSECURE_ALLOW_UNPINNED", "I_UNDERSTAND");
        std::env::set_var("EPHEMERALML_ALLOW_RAW_TDX_NO_COLLATERAL", "I_UNDERSTAND");
        TdxEnvelopeVerifierBridge::new(None)
            .unwrap()
            .with_jwks_cache(test_jwks_cache(decoding_key))
    }

    #[tokio::test]
    async fn test_tdx_envelope_reportdata_binding_valid() {
        let (_enc_key, dec_key) = test_rsa_keys();
        let handshake_pk = [0x31; 32];
        let nonce = [0x32; 32];
        let receipt_key = [0x33; 32];
        let cbor = make_tdx_envelope_cbor(handshake_pk, nonce, receipt_key, nonce);
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let verified = verifier.verify(&doc).await.unwrap();

        assert_eq!(verified.public_key, Some(handshake_pk.to_vec()));
        assert_eq!(verified.nonce, Some(nonce.to_vec()));
        let user_data = EphemeralUserData::from_cbor(verified.user_data.as_ref().unwrap()).unwrap();
        assert_eq!(user_data.receipt_signing_key, receipt_key);
    }

    #[tokio::test]
    async fn test_tdx_envelope_rejects_reportdata_binding_mismatch() {
        let (_enc_key, dec_key) = test_rsa_keys();
        let handshake_pk = [0x41; 32];
        let nonce = [0x42; 32];
        let receipt_key = [0x43; 32];
        let cbor = make_tdx_envelope_cbor(handshake_pk, nonce, receipt_key, [0x44; 32]);
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(err.contains("REPORTDATA"), "Error: {}", err);
    }

    #[tokio::test]
    async fn test_tdx_envelope_requires_explicit_no_collateral_override() {
        let _env_guard = StrictEnvGuard::acquire();
        std::env::set_var("EPHEMERALML_REQUIRE_MRTD", "false");
        std::env::set_var("EPHEMERALML_ALLOW_UNPINNED_AUDIENCE", "true");
        std::env::set_var("EPHEMERALML_INSECURE_ALLOW_UNPINNED", "I_UNDERSTAND");
        std::env::remove_var("EPHEMERALML_ALLOW_RAW_TDX_NO_COLLATERAL");

        let (_enc_key, dec_key) = test_rsa_keys();
        let cbor = make_tdx_envelope_cbor([0x51; 32], [0x52; 32], [0x53; 32], [0x52; 32]);
        let verifier = TdxEnvelopeVerifierBridge::new(None)
            .unwrap()
            .with_jwks_cache(test_jwks_cache(dec_key));

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(err.contains("DCAP collateral"), "Error: {}", err);
    }

    #[tokio::test]
    async fn test_cs_envelope_verify_valid() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x10);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());

        let verified = result.unwrap();
        assert!(verified.user_data.is_some());
        assert_eq!(verified.public_key, Some(vec![0xBB; 32]));
        assert_eq!(verified.nonce, Some(nonce.to_vec()));
        assert!(verified.measurements.is_empty());
    }

    #[tokio::test]
    async fn test_cs_envelope_preserves_platform_evidence_hash() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x11);
        let nonce_hex = challenge_for(&nonce, Some([0x5A; 32]));
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce).with_platform_evidence_hash([0x5A; 32]);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);
        let doc = CmlAttestationDocument::new(cbor);
        let verified = verifier.verify(&doc).await.unwrap();
        let user_data = EphemeralUserData::from_cbor(verified.user_data.as_ref().unwrap()).unwrap();
        assert_eq!(user_data.platform_evidence_hash, Some([0x5A; 32]));
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_wrong_issuer() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x12);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt(
            &enc_key,
            "https://evil.example.com",
            9999999999,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("InvalidIssuer") || err.contains("issuer"),
            "Error: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_expired() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x13);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            1577836800,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("ExpiredSignature") || err.contains("expired"),
            "Error: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_nonce_mismatch() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x14);
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &["wrong-nonce-hex"],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(err.contains("eat_nonce"), "Error: {}", err);
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_unknown_platform() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x15);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );
        let mut envelope = make_cs_envelope(&jwt, &nonce);
        envelope.platform = "unknown-platform".to_string();
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("Unknown attestation envelope platform"),
            "Error: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_policy_pin_image_digest_match() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x16);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt_with_submods(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
            "sha256:abc123",
            "my-project",
            "us-central1-a",
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let policy = CsPolicy {
            expected_image_digest: Some("sha256:abc123".to_string()),
            expected_project: Some("my-project".to_string()),
            expected_zone: Some("us-central1-a".to_string()),
            ..Default::default()
        };
        let verifier = make_verifier(dec_key).with_cs_policy(policy);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());
    }

    #[tokio::test]
    async fn test_cs_policy_pin_image_digest_mismatch() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x17);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt_with_submods(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
            "sha256:wrong",
            "my-project",
            "us-central1-a",
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let policy = CsPolicy {
            expected_image_digest: Some("sha256:abc123".to_string()),
            ..Default::default()
        };
        let verifier = make_verifier(dec_key).with_cs_policy(policy);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(err.contains("image digest mismatch"), "Error: {}", err);
    }

    #[tokio::test]
    async fn test_cs_policy_pin_project_mismatch() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x18);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt_with_submods(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
            "sha256:abc123",
            "wrong-project",
            "us-central1-a",
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let policy = CsPolicy {
            expected_project: Some("my-project".to_string()),
            ..Default::default()
        };
        let verifier = make_verifier(dec_key).with_cs_policy(policy);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(err.contains("project mismatch"), "Error: {}", err);
    }

    #[tokio::test]
    async fn test_cs_policy_pin_zone_mismatch() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x19);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt_with_submods(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
            "",
            "",
            "europe-west1-b",
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let policy = CsPolicy {
            expected_zone: Some("us-central1-a".to_string()),
            ..Default::default()
        };
        let verifier = make_verifier(dec_key).with_cs_policy(policy);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(err.contains("zone mismatch"), "Error: {}", err);
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_malformed_cbor() {
        let (_enc_key, dec_key) = test_rsa_keys();
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(vec![0xFF, 0xFE, 0xFD, 0x00]);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err(), "Expected error for malformed CBOR");
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_empty_document() {
        let (_enc_key, dec_key) = test_rsa_keys();
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(vec![]);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err(), "Expected error for empty document");
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_cbor_integer() {
        let (_enc_key, dec_key) = test_rsa_keys();
        let verifier = make_verifier(dec_key);

        let cbor = ephemeral_ml_common::cbor::to_vec(&ciborium::Value::Integer(42.into())).unwrap();
        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err(), "Expected error for CBOR integer");
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_truncated_cbor() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x1A);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let truncated = cbor[..cbor.len() / 2].to_vec();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(truncated);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err(), "Expected error for truncated CBOR");
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_jwt_missing_eat_nonce() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x1B);

        // JWT with no eat_nonce field
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "swname": "CONFIDENTIAL_SPACE",
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("eat_nonce"),
            "Expected eat_nonce error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_jwt_empty_nonce_array() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x1C);

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "swname": "CONFIDENTIAL_SPACE",
            "eat_nonce": [],
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("eat_nonce"),
            "Expected eat_nonce error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_policy_all_three_pins_mismatch_reports_first() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x1D);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt_with_submods(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
            "sha256:wrong-digest",
            "wrong-project",
            "wrong-zone",
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let policy = CsPolicy {
            expected_image_digest: Some("sha256:correct-digest".to_string()),
            expected_project: Some("correct-project".to_string()),
            expected_zone: Some("correct-zone".to_string()),
            ..Default::default()
        };
        let verifier = make_verifier(dec_key).with_cs_policy(policy);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("mismatch"),
            "Expected mismatch error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_policy_no_pins_accepts_any() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x1E);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt_with_submods(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
            "sha256:anything",
            "any-project",
            "any-zone",
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key).with_cs_policy(CsPolicy::default());

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());
    }

    // --- New tests for JWKS signature verification ---

    #[tokio::test]
    async fn test_cs_envelope_reject_invalid_signature() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x1F);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );

        // Tamper with the payload (flip a character in the middle)
        let parts: Vec<&str> = jwt.split('.').collect();
        let mut payload_bytes = parts[1].as_bytes().to_vec();
        if let Some(b) = payload_bytes.get_mut(10) {
            *b = if *b == b'A' { b'B' } else { b'A' };
        }
        let tampered_jwt = format!(
            "{}.{}.{}",
            parts[0],
            String::from_utf8(payload_bytes).unwrap(),
            parts[2]
        );

        let envelope = make_cs_envelope(&tampered_jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("signature verification failed") || err.contains("InvalidSignature"),
            "Expected signature error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_wrong_signing_key() {
        let (enc_key, _dec_key) = test_rsa_keys();
        let (_wrong_enc_key, wrong_dec_key) = test_rsa_keys();
        let nonce = nonce32(0x20);
        let nonce_hex = challenge_for(&nonce, None);

        // Sign with enc_key, but verifier has wrong_dec_key
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        // Use the wrong decoding key in the verifier
        let verifier = make_verifier(wrong_dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("signature verification failed") || err.contains("InvalidSignature"),
            "Expected signature error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_missing_kid() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x21);
        let nonce_hex = challenge_for(&nonce, None);

        // Create JWT without kid in header
        let mut header = Header::new(Algorithm::RS256);
        header.kid = None; // No kid
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "swname": "CONFIDENTIAL_SPACE",
            "eat_nonce": nonce_hex,
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("missing key ID (kid)"),
            "Expected missing kid error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_unknown_kid() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x22);
        let nonce_hex = challenge_for(&nonce, None);

        // Create JWT with a kid that's NOT in the cache
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("unknown-key-id".to_string());
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "swname": "CONFIDENTIAL_SPACE",
            "eat_nonce": nonce_hex,
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        // Pre-populate cache with the correct key under TEST_KID,
        // but JWT uses "unknown-key-id" — should fail on cache lookup,
        // then fail on JWKS fetch (no network in tests).
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("not found in JWKS") || err.contains("JWKS fetch failed"),
            "Expected unknown kid error, got: {}",
            err
        );
    }

    // --- Audience validation tests ---

    #[tokio::test]
    async fn test_cs_envelope_audience_match() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x23);
        let nonce_hex = challenge_for(&nonce, None);
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let policy = CsPolicy {
            expected_audience: Some("test".to_string()),
            ..Default::default()
        };
        let verifier = make_verifier(dec_key).with_cs_policy(policy);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());
    }

    #[tokio::test]
    async fn test_cs_envelope_audience_mismatch() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x24);
        let nonce_hex = challenge_for(&nonce, None);
        // JWT audience is the transport audience of "test" (set by make_test_jwt)
        let jwt = make_test_jwt(
            &enc_key,
            "https://confidentialcomputing.googleapis.com",
            9999999999,
            &[&nonce_hex],
        );
        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();

        let policy = CsPolicy {
            expected_audience: Some("//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/prov".to_string()),
            ..Default::default()
        };
        let verifier = make_verifier(dec_key).with_cs_policy(policy);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("InvalidAudience") || err.contains("audience"),
            "Expected audience error, got: {}",
            err
        );
    }

    // --- The handshake token is not the key-release token ---
    //
    // A server shows every client a Launcher token. Before 0.3.0 that token
    // carried the workload identity pool audience, which Google's token service
    // exchanges for access to the model key. A client now accepts only a token
    // with a transport audience.

    fn pinned_to_test_pool() -> CsPolicy {
        CsPolicy {
            expected_audience: Some(TEST_POOL_AUDIENCE.to_string()),
            ..Default::default()
        }
    }

    /// The token of the pinned deployment, as a server shows it now.
    #[tokio::test]
    async fn test_cs_transport_audience_of_the_pinned_pool_is_accepted() {
        let nonce = nonce32(0x60);
        let claims = production_claims(&challenge_for(&nonce, None));
        assert_eq!(
            claims["aud"],
            format!("ephemeralml-transport:{TEST_POOL_AUDIENCE}")
        );
        let result = verify_claims(&claims, &nonce, pinned_to_test_pool()).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());
    }

    /// What a server before 0.3.0 showed: a token with the pool audience itself.
    #[tokio::test]
    async fn test_cs_key_release_audience_is_refused_when_pinned() {
        let nonce = nonce32(0x61);
        let mut claims = production_claims(&challenge_for(&nonce, None));
        claims["aud"] = serde_json::json!(TEST_POOL_AUDIENCE);
        let err = verify_claims(&claims, &nonce, pinned_to_test_pool())
            .await
            .unwrap_err();
        assert!(err.contains("InvalidAudience"), "Error: {}", err);
        assert!(err.contains("has to be upgraded"), "Error: {}", err);
    }

    /// The same token is refused by a client that pins no audience.
    #[tokio::test]
    async fn test_cs_key_release_audience_is_refused_when_unpinned() {
        let nonce = nonce32(0x62);
        let mut claims = production_claims(&challenge_for(&nonce, None));
        claims["aud"] = serde_json::json!(TEST_POOL_AUDIENCE);
        let err = verify_claims(&claims, &nonce, CsPolicy::default())
            .await
            .unwrap_err();
        assert!(err.contains("not a transport audience"), "Error: {}", err);
    }

    /// Other tokens that a workload can get from the Launcher: the default one
    /// for workload identity federation, the pool audience in its other
    /// accepted spelling, and the one our server logs at start.
    #[tokio::test]
    async fn test_cs_tokens_for_other_readers_are_refused() {
        let https_pool = format!("https:{TEST_POOL_AUDIENCE}");
        for audience in [
            "https://sts.googleapis.com",
            https_pool.as_str(),
            "ephemeralml-boot",
            "",
        ] {
            for policy in [CsPolicy::default(), pinned_to_test_pool()] {
                let nonce = nonce32(0x63);
                let mut claims = production_claims(&challenge_for(&nonce, None));
                claims["aud"] = serde_json::json!(audience);
                let result = verify_claims(&claims, &nonce, policy).await;
                let err = result.expect_err(audience);
                assert!(err.contains("udience"), "{}: {}", audience, err);
            }
        }
    }

    /// A token without any audience is not handshake evidence.
    #[tokio::test]
    async fn test_cs_token_without_audience_is_refused() {
        for policy in [CsPolicy::default(), pinned_to_test_pool()] {
            let nonce = nonce32(0x64);
            let mut claims = production_claims(&challenge_for(&nonce, None));
            claims.as_object_mut().unwrap().remove("aud");
            let err = verify_claims(&claims, &nonce, policy).await.unwrap_err();
            assert!(
                err.contains("udience") || err.contains("aud"),
                "Error: {}",
                err
            );
        }
    }

    /// A token for several readers at once is not a transport token, also when
    /// one of them is the pinned transport audience.
    #[tokio::test]
    async fn test_cs_token_with_a_second_audience_is_refused() {
        for policy in [CsPolicy::default(), pinned_to_test_pool()] {
            let nonce = nonce32(0x65);
            let mut claims = production_claims(&challenge_for(&nonce, None));
            claims["aud"] = serde_json::json!([
                cs_transport_audience(TEST_POOL_AUDIENCE),
                TEST_POOL_AUDIENCE
            ]);
            let err = verify_claims(&claims, &nonce, policy).await.unwrap_err();
            assert!(err.contains("not a transport audience"), "Error: {}", err);
        }
    }

    /// The transport token of another deployment is refused when pinned, and
    /// accepted by a client that pins no audience (development only).
    #[tokio::test]
    async fn test_cs_transport_audience_of_another_pool() {
        let other = cs_transport_audience(
            "//iam.googleapis.com/projects/999/locations/global/workloadIdentityPools/other/providers/other",
        );
        let nonce = nonce32(0x66);
        let mut claims = production_claims(&challenge_for(&nonce, None));
        claims["aud"] = serde_json::json!(other);
        let err = verify_claims(&claims, &nonce, pinned_to_test_pool())
            .await
            .unwrap_err();
        assert!(err.contains("InvalidAudience"), "Error: {}", err);
        let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());
    }

    // --- Strict mode enforcement tests ---
    // These tests prove the fail-closed defaults: audience and MRTD must be
    // configured in production mode. The opt-out env vars must be explicitly set.

    #[test]
    fn test_strict_mode_rejects_no_audience() {
        let _env_guard = StrictEnvGuard::acquire();
        // Clear the opt-out var so strict mode is active.
        std::env::remove_var("EPHEMERALML_ALLOW_UNPINNED_AUDIENCE");
        std::env::remove_var("EPHEMERALML_EXPECTED_AUDIENCE");
        std::env::set_var("EPHEMERALML_REQUIRE_MRTD", "false");

        let result = TdxEnvelopeVerifierBridge::new(None);
        match result {
            Err(e) => {
                let err = format!("{}", e);
                assert!(
                    err.contains("audience pinning is required"),
                    "Expected audience pinning error, got: {}",
                    err
                );
            }
            Ok(_) => panic!("Expected error: no audience configured in strict mode"),
        }
    }

    #[test]
    fn test_strict_mode_rejects_no_mrtd() {
        let _env_guard = StrictEnvGuard::acquire();
        // Set audience so that check passes, but leave MRTD unconfigured.
        std::env::set_var("EPHEMERALML_EXPECTED_AUDIENCE", "//iam.googleapis.com/test");
        std::env::remove_var("EPHEMERALML_REQUIRE_MRTD");
        std::env::remove_var("EPHEMERALML_EXPECTED_MRTD");

        let result = TdxEnvelopeVerifierBridge::new(None);
        match result {
            Err(e) => {
                let err = format!("{}", e);
                assert!(
                    err.contains("MRTD pinning is required"),
                    "Expected MRTD pinning error, got: {}",
                    err
                );
            }
            Ok(_) => panic!("Expected error: no MRTD configured in strict mode"),
        }
    }

    #[test]
    fn test_strict_mode_allows_explicit_opt_out() {
        let _env_guard = StrictEnvGuard::acquire();
        // Explicitly opt out of both strict checks (development mode).
        // F10: both bypasses require the insecure override.
        std::env::set_var("EPHEMERALML_ALLOW_UNPINNED_AUDIENCE", "true");
        std::env::set_var("EPHEMERALML_REQUIRE_MRTD", "false");
        std::env::set_var("EPHEMERALML_INSECURE_ALLOW_UNPINNED", "I_UNDERSTAND");
        std::env::remove_var("EPHEMERALML_EXPECTED_AUDIENCE");
        std::env::remove_var("EPHEMERALML_EXPECTED_MRTD");

        match TdxEnvelopeVerifierBridge::new(None) {
            Ok(_) => {} // pass
            Err(e) => panic!("Expected OK with explicit opt-out, got: {}", e),
        }
    }

    /// F10 test: Both bypasses without insecure override → error.
    #[test]
    fn test_f10_dual_bypass_without_override_fails() {
        let _env_guard = StrictEnvGuard::acquire();
        std::env::set_var("EPHEMERALML_ALLOW_UNPINNED_AUDIENCE", "true");
        std::env::set_var("EPHEMERALML_REQUIRE_MRTD", "false");
        std::env::remove_var("EPHEMERALML_EXPECTED_AUDIENCE");
        std::env::remove_var("EPHEMERALML_EXPECTED_MRTD");
        std::env::remove_var("EPHEMERALML_INSECURE_ALLOW_UNPINNED");

        let result = TdxEnvelopeVerifierBridge::new(None);
        match result {
            Ok(_) => panic!("dual bypass without I_UNDERSTAND override should fail"),
            Err(e) => {
                let err_msg = format!("{e}");
                assert!(
                    err_msg.contains("EPHEMERALML_INSECURE_ALLOW_UNPINNED"),
                    "error should mention the required override env var, got: {err_msg}"
                );
            }
        }
    }

    /// F10 test: Wrong override value → still fails.
    #[test]
    fn test_f10_dual_bypass_wrong_override_fails() {
        let _env_guard = StrictEnvGuard::acquire();
        std::env::set_var("EPHEMERALML_ALLOW_UNPINNED_AUDIENCE", "true");
        std::env::set_var("EPHEMERALML_REQUIRE_MRTD", "false");
        std::env::set_var("EPHEMERALML_INSECURE_ALLOW_UNPINNED", "true"); // wrong value
        std::env::remove_var("EPHEMERALML_EXPECTED_AUDIENCE");
        std::env::remove_var("EPHEMERALML_EXPECTED_MRTD");

        if TdxEnvelopeVerifierBridge::new(None).is_ok() {
            panic!("dual bypass with wrong override value should fail");
        }
    }

    // ---- Track 2 hardening tests (added 2026-04-07) ----

    #[tokio::test]
    async fn test_cs_envelope_reject_wrong_swname() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x25);
        let nonce_hex = challenge_for(&nonce, None);

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "iat": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            "eat_nonce": nonce_hex,
            "swname": "NOT_CONFIDENTIAL_SPACE",
            "submods": { "container": { "image_digest": "" }, "gce": { "project_id": "", "zone": "" } }
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("swname mismatch"),
            "Expected swname mismatch error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_missing_swname() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x2F);
        let nonce_hex = challenge_for(&nonce, None);

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "iat": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            "eat_nonce": nonce_hex,
            "submods": { "container": { "image_digest": "" }, "gce": { "project_id": "", "zone": "" } }
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("swname mismatch"),
            "Expected swname mismatch error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_accepts_swversion_array_shape() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x26);
        let nonce_hex = challenge_for(&nonce, None);

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "iat": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            "eat_nonce": nonce_hex,
            "swname": "CONFIDENTIAL_SPACE",
            "swversion": [260300],
            "dbgstat": "disabled-since-boot",
            "hwmodel": "GCP_INTEL_TDX",
            "submods": {
                "confidential_space": { "support_attributes": ["LATEST", "STABLE", "USABLE"] },
                "container": { "image_digest": "sha256:test-digest" },
                "gce": { "project_id": "test-project", "zone": "us-central1-a" }
            }
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_stale_iat() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x27);
        let nonce_hex = challenge_for(&nonce, None);

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        // iat 3 hours ago — exceeds the 2-hour max_age
        let stale_iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 10800;
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "iat": stale_iat,
            "eat_nonce": nonce_hex,
            "swname": "CONFIDENTIAL_SPACE",
            "submods": { "container": { "image_digest": "" }, "gce": { "project_id": "", "zone": "" } }
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("too old"),
            "Expected 'too old' error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_future_iat() {
        let (enc_key, dec_key) = test_rsa_keys();
        let nonce = nonce32(0x28);
        let nonce_hex = challenge_for(&nonce, None);

        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        // iat 10 minutes in the future — exceeds 5-min clock skew tolerance
        let future_iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let claims = serde_json::json!({
            "iss": "https://confidentialcomputing.googleapis.com",
            "aud": cs_transport_audience("test"),
            "exp": 9999999999u64,
            "iat": future_iat,
            "eat_nonce": nonce_hex,
            "swname": "CONFIDENTIAL_SPACE",
            "submods": { "container": { "image_digest": "" }, "gce": { "project_id": "", "zone": "" } }
        });
        let jwt = jsonwebtoken::encode(&header, &claims, &enc_key).unwrap();

        let envelope = make_cs_envelope(&jwt, &nonce);
        let cbor = envelope.to_cbor_deterministic().unwrap();
        let verifier = make_verifier(dec_key);

        let doc = CmlAttestationDocument::new(cbor);
        let result = verifier.verify(&doc).await;
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("future"),
            "Expected 'future' error, got: {}",
            err
        );
    }

    // ---- Image and hardware claims (added 2026-12-27) ----

    #[tokio::test]
    async fn test_cs_envelope_accepts_production_claims() {
        // A CPU machine.
        let nonce = nonce32(0x30);
        let claims = production_claims(&challenge_for(&nonce, None));
        let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());

        // A GPU machine: the token has a GPU part with a hardware model of its own.
        let mut claims = production_claims(&challenge_for(&nonce, None));
        claims["submods"]["nvidia_gpu"] = serde_json::json!({
            "cc_feature": "SPT",
            "cc_mode": "ON",
            "gpus": [{
                "driver_version": "595.58.03",
                "hwmodel": "GCP_NVIDIA_H100",
                "vbios_version": "96.00.DB.00.02"
            }]
        });
        let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
        assert!(result.is_ok(), "Expected OK, got: {:?}", result.err());
    }

    /// The debug image keeps the software name CONFIDENTIAL_SPACE. It reports
    /// `dbgstat` "enabled" and has no support attributes; its operator can log
    /// in to the machine that runs the workload.
    #[tokio::test]
    async fn test_cs_envelope_reject_debug_image() {
        let nonce = nonce32(0x31);
        for support in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!([])),
        ] {
            let mut claims = production_claims(&challenge_for(&nonce, None));
            claims["dbgstat"] = "enabled".into();
            let cs = claims["submods"]["confidential_space"]
                .as_object_mut()
                .unwrap();
            match support {
                Some(value) => cs.insert("support_attributes".to_string(), value),
                None => cs.remove("support_attributes"),
            };

            let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
            let err = result.expect_err("a token of the debug image must be refused");
            assert!(
                err.contains("dbgstat"),
                "Expected dbgstat error, got: {}",
                err
            );
        }
    }

    #[tokio::test]
    async fn test_cs_envelope_reject_debug_status_other_than_disabled_since_boot() {
        let nonce = nonce32(0x32);
        for dbgstat in [
            Some("enabled"),
            Some("disabled"),
            Some("Disabled-Since-Boot"),
            Some(""),
            None,
        ] {
            let mut claims = production_claims(&challenge_for(&nonce, None));
            match dbgstat {
                Some(value) => claims["dbgstat"] = value.into(),
                None => {
                    claims.as_object_mut().unwrap().remove("dbgstat");
                }
            }

            let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
            let err = result.expect_err("only dbgstat disabled-since-boot may pass");
            assert!(
                err.contains("dbgstat"),
                "dbgstat {:?}: expected dbgstat error, got: {}",
                dbgstat,
                err
            );
        }
    }

    /// An image that Google no longer supports, or never supported for
    /// production, has no STABLE attribute.
    #[tokio::test]
    async fn test_cs_envelope_reject_image_without_stable_support() {
        let nonce = nonce32(0x33);
        for support in [
            Some(serde_json::json!(["USABLE"])),
            Some(serde_json::json!(["EXPERIMENTAL"])),
            Some(serde_json::json!(["LATEST", "USABLE"])),
            Some(serde_json::json!(["stable"])),
            Some(serde_json::json!([])),
            Some(serde_json::Value::Null),
            None,
        ] {
            let mut claims = production_claims(&challenge_for(&nonce, None));
            let cs = claims["submods"]["confidential_space"]
                .as_object_mut()
                .unwrap();
            match support.clone() {
                Some(value) => cs.insert("support_attributes".to_string(), value),
                None => cs.remove("support_attributes"),
            };

            let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
            let err = result.expect_err("an image without STABLE must be refused");
            assert!(
                err.contains("STABLE"),
                "support {:?}: expected STABLE error, got: {}",
                support,
                err
            );
        }

        // The whole confidential_space part is missing.
        let mut claims = production_claims(&challenge_for(&nonce, None));
        claims["submods"]
            .as_object_mut()
            .unwrap()
            .remove("confidential_space");
        let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
        let err = result.expect_err("an image without STABLE must be refused");
        assert!(
            err.contains("STABLE"),
            "Expected STABLE error, got: {}",
            err
        );
    }

    /// This envelope is the "cs-tdx" platform. Google's token reference lists
    /// further hardware models for this issuer, among them GCP_SHIELDED_VM, a
    /// machine type without memory encryption.
    #[tokio::test]
    async fn test_cs_envelope_reject_hardware_other_than_tdx() {
        let nonce = nonce32(0x34);
        for hwmodel in [
            Some("GCP_SHIELDED_VM"),
            Some("GCP_AMD_SEV"),
            Some("GCP_AMD_SEV_ES"),
            Some("GCP_NVIDIA_H100"),
            Some("gcp_intel_tdx"),
            Some(""),
            None,
        ] {
            let mut claims = production_claims(&challenge_for(&nonce, None));
            match hwmodel {
                Some(value) => claims["hwmodel"] = value.into(),
                None => {
                    claims.as_object_mut().unwrap().remove("hwmodel");
                }
            }

            let result = verify_claims(&claims, &nonce, CsPolicy::default()).await;
            let err = result.expect_err("only an Intel TDX machine may pass");
            assert!(
                err.contains("hwmodel"),
                "hwmodel {:?}: expected hwmodel error, got: {}",
                hwmodel,
                err
            );
        }
    }

    /// The debug image as Google describes it: `dbgstat` "enabled", no support
    /// attributes.
    fn debug_image_claims(nonce: &str) -> serde_json::Value {
        let mut claims = production_claims(nonce);
        claims["dbgstat"] = "enabled".into();
        claims["submods"]["confidential_space"]
            .as_object_mut()
            .unwrap()
            .remove("support_attributes");
        claims
    }

    #[tokio::test]
    async fn test_cs_envelope_debug_image_needs_the_explicit_allowance() {
        let nonce = nonce32(0x35);
        let allow = CsPolicy {
            allow_debug_image: true,
            ..Default::default()
        };

        let claims = debug_image_claims(&challenge_for(&nonce, None));
        let refused = verify_claims(&claims, &nonce, CsPolicy::default()).await;
        assert!(refused.is_err(), "refused without the allowance");
        let accepted = verify_claims(&claims, &nonce, allow.clone()).await;
        assert!(accepted.is_ok(), "Expected OK, got: {:?}", accepted.err());

        // The allowance does not reach the other checks.
        let mut claims = debug_image_claims(&challenge_for(&nonce, None));
        claims["hwmodel"] = "GCP_SHIELDED_VM".into();
        let err = verify_claims(&claims, &nonce, allow.clone())
            .await
            .expect_err("the hardware is checked on a debug image too");
        assert!(
            err.contains("hwmodel"),
            "Expected hwmodel error, got: {}",
            err
        );

        let mut claims = debug_image_claims(&challenge_for(&nonce, None));
        claims["swname"] = "GCE".into();
        let err = verify_claims(&claims, &nonce, allow.clone())
            .await
            .expect_err("the software name is checked on a debug image too");
        assert!(
            err.contains("swname"),
            "Expected swname error, got: {}",
            err
        );

        let claims = debug_image_claims(&challenge_for(&nonce, None));
        let pinned = CsPolicy {
            expected_image_digest: Some("sha256:other".to_string()),
            ..allow
        };
        let err = verify_claims(&claims, &nonce, pinned)
            .await
            .expect_err("the pins are checked on a debug image too");
        assert!(
            err.contains("digest"),
            "Expected digest error, got: {}",
            err
        );
    }

    #[test]
    fn test_cs_policy_debug_allowance_from_env_needs_the_exact_word() {
        let _env_guard = StrictEnvGuard::acquire();

        std::env::remove_var("EPHEMERALML_ALLOW_CS_DEBUG_IMAGE");
        assert!(!CsPolicy::from_env().allow_debug_image);
        assert!(!CsPolicy::default().allow_debug_image);

        for value in ["true", "1", "yes", "i_understand", "I_UNDERSTAND ", ""] {
            std::env::set_var("EPHEMERALML_ALLOW_CS_DEBUG_IMAGE", value);
            assert!(
                !CsPolicy::from_env().allow_debug_image,
                "value {:?} must not allow the debug image",
                value
            );
        }

        std::env::set_var("EPHEMERALML_ALLOW_CS_DEBUG_IMAGE", "I_UNDERSTAND");
        assert!(CsPolicy::from_env().allow_debug_image);
    }
}
