use crate::policy::PolicyManager;
use crate::{ClientError, EphemeralError, Result};
use confidential_ml_transport::session::channel::Message;
use confidential_ml_transport::{
    ChannelTiming, ChannelTimingOperation, SecureChannel, SessionConfig,
};
use ephemeral_ml_common::transport_types::EphemeralUserData;
use ephemeral_ml_common::{AttestationReceipt, WorkerAttestationUserData};
pub use ephemeral_ml_common::{InferenceHandlerInput, InferenceHandlerOutput};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tokio::net::TcpStream;
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
struct InferenceHandlerError {
    error: String,
}

fn parse_inference_handler_output(response_bytes: &[u8]) -> Result<InferenceHandlerOutput> {
    if let Ok(err) = serde_json::from_slice::<InferenceHandlerError>(response_bytes) {
        return Err(ClientError::Client(EphemeralError::InferenceError(
            format!("Server error: {}", err.error),
        )));
    }

    serde_json::from_slice(response_bytes)
        .map_err(|e| ClientError::Client(EphemeralError::SerializationError(e.to_string())))
}

/// Result of an inference request, including the output tensor and the signed receipt.
pub struct InferenceResult {
    pub output_tensor: Vec<f32>,
    pub receipt: AttestationReceipt,
    /// Generated text (only present for text generation requests).
    pub generated_text: Option<String>,
    /// Base64-encoded boot attestation document (raw TEE quote bytes).
    /// Present when the server provides boot attestation evidence.
    pub boot_attestation_b64: Option<String>,
    /// Model manifest JSON string.
    /// Present when the server provides a model manifest.
    pub model_manifest_json: Option<String>,
    /// Base64-encoded AIR v1 receipt (COSE_Sign1 CBOR bytes).
    /// Present when the server provides an AIR v1 receipt.
    pub air_v1_receipt_b64: Option<String>,
    /// Declares how the AIR v1 model_hash was computed when known.
    pub air_v1_model_hash_scheme: Option<String>,
    /// Human-readable model identity coverage when a signed manifest is authoritative.
    pub model_identity_coverage: Option<BTreeMap<String, bool>>,
    /// S3 URL for the per-inference receipt bundle, when emitted.
    pub bundle_url: Option<String>,
    /// SHA-256 of the compressed per-inference receipt bundle, when emitted.
    pub bundle_sha256: Option<String>,
    /// Model id bound into the worker's attested user_data, when worker mode is used.
    pub attested_worker_model_id: Option<String>,
    /// Model hash bound into the worker's attested user_data, when worker mode is used.
    pub attested_worker_model_hash: Option<[u8; 32]>,
    /// Development-only benchmark timings returned by the backend when enabled.
    pub benchmark: Option<serde_json::Value>,
    /// Development-only client-side SecureChannel AEAD timings.
    pub transport_timings: Option<ClientTransportTimings>,
}

/// Development-only SecureChannel timings measured on the client side.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ClientTransportTimings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_encrypt_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_decrypt_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_plaintext_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_ciphertext_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_ciphertext_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_plaintext_bytes: Option<usize>,
}

fn benchmark_request_mode() -> Option<String> {
    match std::env::var("EPHEMERALML_BENCHMARK_MODE").ok().as_deref() {
        Some("development") => Some("development".to_string()),
        _ => None,
    }
}

fn client_transport_timings(
    enabled: bool,
    request_timing: Option<ChannelTiming>,
    response_timing: Option<ChannelTiming>,
) -> Option<ClientTransportTimings> {
    if !enabled {
        return None;
    }
    let request = request_timing.filter(|t| {
        t.operation == ChannelTimingOperation::Seal
            && t.frame_type == confidential_ml_transport::FrameType::Data
    });
    let response = response_timing.filter(|t| {
        t.operation == ChannelTimingOperation::Open
            && t.frame_type == confidential_ml_transport::FrameType::Data
    });
    Some(ClientTransportTimings {
        request_encrypt_us: request.map(ChannelTiming::elapsed_us),
        response_decrypt_us: response.map(ChannelTiming::elapsed_us),
        request_plaintext_bytes: request.map(|t| t.input_len),
        request_ciphertext_bytes: request.map(|t| t.output_len),
        response_ciphertext_bytes: response.map(|t| t.input_len),
        response_plaintext_bytes: response.map(|t| t.output_len),
    })
}

/// Trait for secure client communication
#[async_trait::async_trait]
pub trait SecureClient {
    /// Establish an attested secure channel with the enclave
    async fn establish_channel(&mut self, addr: &str) -> Result<()>;

    /// Execute inference on a model
    async fn execute_inference(
        &mut self,
        model_id: &str,
        input_tensor: Vec<f32>,
    ) -> Result<InferenceResult>;

    /// Execute inference by sending raw text (UTF-8 bytes).
    ///
    /// The server tokenizes internally — this avoids the lossy `(f32 * 255) as u8`
    /// conversion used by `execute_inference`.
    async fn execute_inference_text(
        &mut self,
        model_id: &str,
        text: &str,
    ) -> Result<InferenceResult>;

    /// Execute autoregressive text generation.
    ///
    /// Sends text to the server and requests generation of up to `max_tokens`
    /// tokens. Returns the generated text and a signed receipt.
    async fn execute_inference_generate(
        &mut self,
        model_id: &str,
        text: &str,
        max_tokens: usize,
    ) -> Result<InferenceResult>;
}

/// One answered request, with the timing of both directions.
struct Exchange {
    response: bytes::Bytes,
    request_timing: Option<ChannelTiming>,
    response_timing: Option<ChannelTiming>,
}

fn channel_not_established() -> ClientError {
    ClientError::Client(EphemeralError::InvalidInput(
        "Channel not established".to_string(),
    ))
}

/// Default implementation of secure enclave client using SecureChannel.
///
/// The `SecureChannel` handles all encryption/decryption and handshake.
/// This client only needs to send/receive plaintext and verify receipts.
pub struct SecureEnclaveClient {
    channel: Option<SecureChannel<TcpStream>>,
    policy_manager: PolicyManager,
    server_receipt_signing_key: Option<[u8; 32]>,
    server_attestation_hash: Option<[u8; 32]>,
    server_platform_evidence_hash: Option<[u8; 32]>,
    server_worker_model_id: Option<String>,
    server_worker_model_hash: Option<[u8; 32]>,
    /// Tracks the last seen sequence number for replay detection
    last_sequence_number: u64,
    /// Maximum allowed receipt age in seconds (default: 5 minutes)
    max_receipt_age_secs: u64,
}

impl SecureEnclaveClient {
    pub fn new(_client_id: String) -> Self {
        Self {
            channel: None,
            policy_manager: PolicyManager::new(),
            server_receipt_signing_key: None,
            server_attestation_hash: None,
            server_platform_evidence_hash: None,
            server_worker_model_id: None,
            server_worker_model_hash: None,
            last_sequence_number: u64::MAX, // sentinel: no receipts seen yet
            max_receipt_age_secs: 300,      // 5 minutes
        }
    }

    /// Create a client with a pre-configured policy manager.
    ///
    /// Preferred for production use — ensures PCR validation has an allowlist
    /// loaded before attestation verification is attempted.
    pub fn with_policy(_client_id: String, policy_manager: PolicyManager) -> Self {
        Self {
            channel: None,
            policy_manager,
            server_receipt_signing_key: None,
            server_attestation_hash: None,
            server_platform_evidence_hash: None,
            server_worker_model_id: None,
            server_worker_model_hash: None,
            last_sequence_number: u64::MAX, // sentinel: no receipts seen yet
            max_receipt_age_secs: 300,
        }
    }

    /// Check whether a policy is loaded.
    pub fn has_policy(&self) -> bool {
        self.policy_manager.current_policy().is_some()
    }

    /// Returns the server's Ed25519 receipt signing public key, if available.
    pub fn server_receipt_signing_key(&self) -> Option<[u8; 32]> {
        self.server_receipt_signing_key
    }

    pub fn server_platform_evidence_hash(&self) -> Option<[u8; 32]> {
        self.server_platform_evidence_hash
    }

    /// Returns the worker model id bound into attestation user_data, if present.
    pub fn server_worker_model_id(&self) -> Option<&str> {
        self.server_worker_model_id.as_deref()
    }

    /// Returns the worker model hash bound into attestation user_data, if present.
    pub fn server_worker_model_hash(&self) -> Option<[u8; 32]> {
        self.server_worker_model_hash
    }

    /// Whether there is a connection that can take the next request.
    ///
    /// `false` before the first `establish_channel`, and after an exchange that
    /// did not end with an answer: it closes the connection. Call
    /// `establish_channel` again in both cases.
    pub fn has_channel(&self) -> bool {
        self.channel.is_some()
    }

    /// Close the connection and forget what was learned from its handshake.
    ///
    /// The receipt counter belongs to the session as well: the server numbers
    /// its receipts from zero in every session.
    fn end_session(&mut self) {
        self.channel = None;
        self.server_attestation_hash = None;
        self.server_receipt_signing_key = None;
        self.server_platform_evidence_hash = None;
        self.server_worker_model_id = None;
        self.server_worker_model_hash = None;
        self.last_sequence_number = u64::MAX;
    }

    /// Send one request and wait for its answer.
    ///
    /// Answers carry no request number: the answer to a request is the next
    /// message on the connection. That holds only while every request that was
    /// sent is also answered and the answer read. So the connection is taken
    /// out for the exchange and put back when the answer is in. An error, an
    /// unexpected message, or this future being dropped part-way closes it.
    async fn exchange(&mut self, request: bytes::Bytes) -> Result<Exchange> {
        let mut channel = self.channel.take().ok_or_else(channel_not_established)?;

        channel.send(request).await.map_err(|e| {
            ClientError::Client(EphemeralError::TransportError(format!(
                "Send failed: {}",
                e
            )))
        })?;
        let request_timing = channel.take_last_timing();

        let response = loop {
            let msg = channel.recv().await.map_err(|e| {
                ClientError::Client(EphemeralError::TransportError(format!(
                    "Recv failed: {}",
                    e
                )))
            })?;
            match msg {
                Message::Heartbeat => continue,
                Message::Data(data) => break data,
                Message::Error(err) => {
                    return Err(ClientError::Client(EphemeralError::InferenceError(
                        format!("Server error: {}", err),
                    )));
                }
                other => {
                    return Err(ClientError::Client(EphemeralError::ProtocolError(format!(
                        "Expected Data response, got {:?}",
                        other
                    ))));
                }
            }
        };
        let response_timing = channel.take_last_timing();

        self.channel = Some(channel);
        Ok(Exchange {
            response,
            request_timing,
            response_timing,
        })
    }

    fn capture_server_user_data(&mut self, user_data_bytes: &[u8]) {
        self.server_receipt_signing_key = None;
        self.server_platform_evidence_hash = None;
        self.server_worker_model_id = None;
        self.server_worker_model_hash = None;

        if let Ok(user_data) = WorkerAttestationUserData::from_cbor(user_data_bytes) {
            self.server_receipt_signing_key = Some(user_data.receipt_signing_pubkey);
            self.server_worker_model_id = Some(user_data.model_id);
            self.server_worker_model_hash = Some(user_data.model_hash);
            return;
        }

        if let Ok(user_data) = EphemeralUserData::from_cbor(user_data_bytes) {
            self.server_receipt_signing_key = Some(user_data.receipt_signing_key);
            self.server_platform_evidence_hash = user_data.platform_evidence_hash;
        }
    }

    fn verify_worker_identity_binding(&self, output: &InferenceHandlerOutput) -> Result<()> {
        if let Some(attested_model_id) = self.server_worker_model_id.as_deref() {
            if output.receipt.model_id != attested_model_id {
                return Err(ClientError::Client(EphemeralError::ValidationError(
                    format!(
                        "Receipt model_id '{}' does not match attested worker model_id '{}'",
                        output.receipt.model_id, attested_model_id
                    ),
                )));
            }
        }

        if let Some(attested_model_hash) = self.server_worker_model_hash {
            let Some(air_b64) = output.air_v1_receipt_b64.as_ref() else {
                return Err(ClientError::Client(EphemeralError::ValidationError(
                    "Worker attested a model_hash but response did not include AIR v1 receipt claims"
                        .to_string(),
                )));
            };

            use base64::Engine as _;
            let air_bytes = base64::engine::general_purpose::STANDARD
                .decode(air_b64.as_bytes())
                .map_err(|e| {
                    ClientError::Client(EphemeralError::SerializationError(format!(
                        "AIR v1 receipt base64 decode failed: {}",
                        e
                    )))
                })?;
            let parsed = ephemeral_ml_common::air_receipt::parse_air_v1(&air_bytes)
                .map_err(ClientError::Client)?;

            if let Some(attested_model_id) = self.server_worker_model_id.as_deref() {
                if parsed.claims.model_id != attested_model_id {
                    return Err(ClientError::Client(EphemeralError::ValidationError(
                        format!(
                            "AIR v1 model_id '{}' does not match attested worker model_id '{}'",
                            parsed.claims.model_id, attested_model_id
                        ),
                    )));
                }
            }

            if parsed.claims.model_hash != attested_model_hash {
                return Err(ClientError::Client(EphemeralError::ValidationError(
                    format!(
                        "AIR v1 model_hash {} does not match attested worker model_hash {}",
                        hex::encode(parsed.claims.model_hash),
                        hex::encode(attested_model_hash)
                    ),
                )));
            }
        }

        Ok(())
    }

    /// Verify an externally-delivered platform evidence bundle against the
    /// attested values captured during the handshake.
    ///
    /// The enclave exports its bundle CBOR alongside the boot attestation
    /// (see `PLATFORM_EVIDENCE_EXPORT_PATH` in the enclave binary). Once an
    /// operator or out-of-band channel delivers those bytes to the client,
    /// this method:
    ///   1. Confirms a handshake has produced an attested hash, receipt
    ///      signing key, and attestation hash.
    ///   2. Recomputes the canonical bundle hash and checks it against the
    ///      value embedded in the server's attested `user_data`.
    ///   3. Cross-checks `binding.receipt_signing_key` against the session value.
    ///   4. For single-attestation profiles, requires
    ///      `binding.base_attestation_hash` to equal the session attestation
    ///      hash. GCP Confidential Space uses a separate boot quote hash as the
    ///      base evidence and commits the bundle hash into each transport
    ///      attestation; for that profile the base hash must be non-zero and is
    ///      returned for callers to compare against the boot quote / AIR ADHASH.
    ///
    /// Returns the decoded bundle on success, or a clear error identifying
    /// the specific mismatch. Must be called after `establish_channel`.
    pub fn verify_platform_evidence(
        &self,
        bundle_bytes: &[u8],
    ) -> Result<ephemeral_ml_common::PlatformEvidenceBundle> {
        let expected_hash = self.server_platform_evidence_hash.ok_or_else(|| {
            ClientError::Client(EphemeralError::AttestationError(
                "No platform_evidence_hash captured — call establish_channel first, \
                 and confirm the server embedded the hash in attestation user_data"
                    .to_string(),
            ))
        })?;
        let expected_signing_key = self.server_receipt_signing_key.ok_or_else(|| {
            ClientError::Client(EphemeralError::AttestationError(
                "No server receipt signing key captured from handshake".to_string(),
            ))
        })?;
        let expected_attestation_hash = self.server_attestation_hash.ok_or_else(|| {
            ClientError::Client(EphemeralError::AttestationError(
                "No server attestation hash captured from handshake".to_string(),
            ))
        })?;
        let bundle = ephemeral_ml_common::PlatformEvidenceBundle::verify_binding(
            bundle_bytes,
            &expected_hash,
            &expected_signing_key,
            &expected_attestation_hash,
        )
        .or_else(|err| {
            let bundle = ephemeral_ml_common::PlatformEvidenceBundle::from_cbor(bundle_bytes)?;
            if bundle.platform_profile != "gcp-cs-tdx" && bundle.platform_profile != "gcp-cvm-tdx" {
                return Err(err);
            }
            if bundle.binding.base_attestation_hash == [0u8; 32] {
                return Err(err);
            }
            ephemeral_ml_common::PlatformEvidenceBundle::verify_binding(
                bundle_bytes,
                &expected_hash,
                &expected_signing_key,
                &bundle.binding.base_attestation_hash,
            )
        })
        .map_err(ClientError::Client)?;
        Ok(bundle)
    }

    /// Fetch the platform evidence bundle over the attested SecureChannel
    /// and verify it against the values captured during the handshake.
    ///
    /// Sends `{"op":"get_platform_evidence"}` as a JSON request (the server
    /// dispatches by envelope, so this does not conflict with an inference
    /// request), awaits the base64-encoded CBOR response, decodes it, and
    /// calls [`verify_platform_evidence`]. Returns the decoded bundle.
    ///
    /// Requires `establish_channel` to have completed successfully.
    pub async fn fetch_and_verify_platform_evidence(
        &mut self,
    ) -> Result<ephemeral_ml_common::PlatformEvidenceBundle> {
        if !self.has_channel() {
            return Err(ClientError::Client(EphemeralError::AttestationError(
                "No SecureChannel established — call establish_channel first".to_string(),
            )));
        }

        let req = serde_json::to_vec(&serde_json::json!({
            "op": "get_platform_evidence",
        }))
        .map_err(|e| {
            ClientError::Client(EphemeralError::SerializationError(format!(
                "Failed to build platform-evidence request: {}",
                e
            )))
        })?;
        let data = self
            .exchange(bytes::Bytes::from(req))
            .await
            .map_err(|e| {
                ClientError::Client(EphemeralError::TransportError(format!(
                    "Platform-evidence request failed: {}",
                    e
                )))
            })?
            .response;

        // Server may return either the success envelope or a
        // `{"error":"..."}` response. Check for error first.
        #[derive(serde::Deserialize)]
        struct ErrorEnvelope<'a> {
            error: &'a str,
        }
        if let Ok(err) = serde_json::from_slice::<ErrorEnvelope>(&data) {
            return Err(ClientError::Client(EphemeralError::AttestationError(
                format!("Server refused platform-evidence request: {}", err.error),
            )));
        }

        #[derive(serde::Deserialize)]
        struct Response {
            platform_evidence_cbor_b64: String,
        }
        let resp: Response = serde_json::from_slice(&data).map_err(|e| {
            ClientError::Client(EphemeralError::SerializationError(format!(
                "Failed to parse platform-evidence response: {}",
                e
            )))
        })?;

        use base64::Engine as _;
        let cbor = base64::engine::general_purpose::STANDARD
            .decode(resp.platform_evidence_cbor_b64.as_bytes())
            .map_err(|e| {
                ClientError::Client(EphemeralError::SerializationError(format!(
                    "Failed to decode platform-evidence base64: {}",
                    e
                )))
            })?;

        self.verify_platform_evidence(&cbor)
    }

    /// Inject session state for tests that need to exercise
    /// `verify_platform_evidence` without setting up a full handshake.
    #[cfg(all(test, feature = "mock"))]
    pub(crate) fn set_session_state_for_test(
        &mut self,
        attestation_hash: [u8; 32],
        receipt_signing_key: [u8; 32],
        platform_evidence_hash: [u8; 32],
    ) {
        self.server_attestation_hash = Some(attestation_hash);
        self.server_receipt_signing_key = Some(receipt_signing_key);
        self.server_platform_evidence_hash = Some(platform_evidence_hash);
    }
}

#[async_trait::async_trait]
impl SecureClient for SecureEnclaveClient {
    async fn establish_channel(&mut self, addr: &str) -> Result<()> {
        // In production mode, fail fast if no policy is loaded
        #[cfg(all(feature = "production", not(feature = "mock")))]
        if !self.has_policy() {
            return Err(ClientError::Client(EphemeralError::InvalidInput(
                "No attestation policy loaded. Call with_policy() or load a policy before establishing a channel.".to_string(),
            )));
        }

        // The old connection goes first. A server that talks to one client at a
        // time does not answer the new connection while the old one is open.
        self.end_session();

        let stream = crate::connection::connect(addr)
            .await
            .map_err(|e| ClientError::Client(EphemeralError::NetworkError(e.to_string())))?;

        // Build verifier bridge based on mode
        #[cfg(feature = "mock")]
        let verifier = crate::attestation_bridge::MockVerifierBridge::new();
        #[cfg(feature = "gcp")]
        let verifier = crate::attestation_bridge::TdxEnvelopeVerifierBridge::new(None)?;
        #[cfg(not(any(feature = "mock", feature = "gcp")))]
        let verifier =
            crate::attestation_bridge::CoseVerifierBridge::new(self.policy_manager.clone());

        // Client-side attestation provider for mutual attestation.
        // The client is not in an enclave, so it uses MockProvider —
        // the server's verifier is configured to accept this.
        let provider = confidential_ml_transport::MockProvider::new();

        let require_mrtd = std::env::var("EPHEMERALML_REQUIRE_MRTD")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(!cfg!(feature = "mock"));

        let config = SessionConfig::builder()
            .security_profile(if require_mrtd {
                confidential_ml_transport::session::SecurityProfile::Production
            } else {
                confidential_ml_transport::session::SecurityProfile::Development
            })
            .build()
            .map_err(|e| ClientError::Client(EphemeralError::TransportError(e.to_string())))?;

        let channel = SecureChannel::connect_with_attestation(stream, &provider, &verifier, config)
            .await
            .map_err(|e| {
                ClientError::Client(EphemeralError::TransportError(format!(
                    "Handshake failed: {}",
                    e
                )))
            })?;

        // Extract server's receipt signing key and attestation hash from peer attestation
        if let Some(attestation) = channel.peer_attestation() {
            self.server_attestation_hash = Some(attestation.document_hash);

            if let Some(ref user_data_bytes) = attestation.user_data {
                self.capture_server_user_data(user_data_bytes);
            }
        }

        self.channel = Some(channel);
        Ok(())
    }

    async fn execute_inference(
        &mut self,
        model_id: &str,
        input_tensor: Vec<f32>,
    ) -> Result<InferenceResult> {
        // Install a drop backstop before any fallible operation so the caller's
        // owned tensor is wiped even when no channel has been established.
        let mut input_tensor = Zeroizing::new(input_tensor);
        if !self.has_channel() {
            return Err(channel_not_established());
        }

        // 1. Build plaintext request
        let input_data: Vec<u8> = input_tensor.iter().map(|&x| (x * 255.0) as u8).collect();
        input_tensor.zeroize();
        let benchmark_mode = benchmark_request_mode();

        let input = InferenceHandlerInput {
            model_id: model_id.to_string(),
            input_data,
            input_shape: None,
            generate: false,
            max_tokens: None,
            temperature: None,
            top_p: None,
            benchmark_mode: benchmark_mode.clone(),
            eat_nonce: None,
        };
        let plaintext = serde_json::to_vec(&input)
            .map_err(|e| ClientError::Client(EphemeralError::SerializationError(e.to_string())))?;

        // Pre-compute request hash before plaintext is moved into Bytes
        let request_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&plaintext).into()
        };

        // 2. Send over SecureChannel (encryption handled by channel)
        // 3. Receive response
        let exchange = self.exchange(bytes::Bytes::from(plaintext)).await?;

        // 4. Parse response
        let output = parse_inference_handler_output(&exchange.response)?;

        // 5. Verify receipt signature
        let signing_pk = self.server_receipt_signing_key.ok_or_else(|| {
            ClientError::Client(EphemeralError::ValidationError(
                "Missing receipt signing key".to_string(),
            ))
        })?;

        let public_key = ed25519_dalek::VerifyingKey::from_bytes(&signing_pk).map_err(|e| {
            ClientError::Client(EphemeralError::ValidationError(format!(
                "Invalid receipt public key: {}",
                e
            )))
        })?;

        if !output
            .receipt
            .verify_signature(&public_key)
            .map_err(ClientError::Client)?
        {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                "Invalid receipt signature".to_string(),
            )));
        }

        // 6. Verify binding to attestation
        // GCP mode: receipt attestation_doc_hash is the boot-time TDX quote hash,
        // which differs from the per-handshake document hash. Verify it's non-zero
        // (hardware-bound). The handshake attestation already proved the channel
        // endpoint is a real TEE.
        // Mock/production mode: compare to handshake hash, skip [0; 32] sentinel.
        if let Some(_attestation_hash) = self.server_attestation_hash {
            #[cfg(feature = "gcp")]
            {
                // GCP mode: receipt attestation_doc_hash is the boot-time TDX quote hash,
                // which differs from the per-handshake document hash. Verify it's non-zero
                // (hardware-bound). The handshake already proved the channel is to a real TEE.
                if output.receipt.attestation_doc_hash == [0u8; 32] {
                    return Err(ClientError::Client(EphemeralError::ValidationError(
                        "Receipt has zero attestation hash (no hardware binding)".to_string(),
                    )));
                }
            }
            #[cfg(not(feature = "gcp"))]
            {
                if output.receipt.attestation_doc_hash != [0u8; 32]
                    && output.receipt.attestation_doc_hash != _attestation_hash
                {
                    return Err(ClientError::Client(EphemeralError::ValidationError(
                        "Receipt not bound to current attestation".to_string(),
                    )));
                }
            }
        }

        // 7. Verify model_id matches the requested model (or an explicitly allowed alias).
        let allowed_receipt_model_id = std::env::var("EPHEMERALML_ACCEPT_RECEIPT_MODEL_ID").ok();
        if output.receipt.model_id != model_id
            && allowed_receipt_model_id.as_deref() != Some(output.receipt.model_id.as_str())
        {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt model_id mismatch: expected '{}', got '{}'",
                    model_id, output.receipt.model_id
                ),
            )));
        }
        self.verify_worker_identity_binding(&output)?;

        // 8. Verify timestamp freshness (reject stale and future timestamps)
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if output.receipt.execution_timestamp > now {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt timestamp is in the future: {} > now {}",
                    output.receipt.execution_timestamp, now
                ),
            )));
        }
        let receipt_age = now - output.receipt.execution_timestamp;
        if receipt_age > self.max_receipt_age_secs {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt too old: {}s (max {}s)",
                    receipt_age, self.max_receipt_age_secs
                ),
            )));
        }

        // 9. Verify sequence number is monotonically increasing (replay detection)
        // First receipt (when no_receipts_seen) is always accepted.
        let no_receipts_seen = self.last_sequence_number == u64::MAX;
        if !no_receipts_seen && output.receipt.sequence_number <= self.last_sequence_number {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt sequence replay: got {}, last seen {}",
                    output.receipt.sequence_number, self.last_sequence_number
                ),
            )));
        }
        self.last_sequence_number = output.receipt.sequence_number;

        // 10. Verify request/response hash binding (computation integrity)
        if output.receipt.request_hash != request_hash {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                "Receipt request_hash does not match sent request".to_string(),
            )));
        }
        {
            use sha2::{Digest, Sha256};
            let expected_response_hash: [u8; 32] = {
                let output_bytes: Vec<u8> = output
                    .output_tensor
                    .iter()
                    .flat_map(|f| f.to_le_bytes())
                    .collect();
                Sha256::digest(&output_bytes).into()
            };
            if output.receipt.response_hash != expected_response_hash {
                return Err(ClientError::Client(EphemeralError::ValidationError(
                    "Receipt response_hash does not match output data".to_string(),
                )));
            }
        }

        Ok(InferenceResult {
            output_tensor: output.output_tensor,
            receipt: output.receipt,
            generated_text: None,
            boot_attestation_b64: output.boot_attestation_b64,
            model_manifest_json: output.model_manifest_json,
            air_v1_receipt_b64: output.air_v1_receipt_b64,
            air_v1_model_hash_scheme: output.air_v1_model_hash_scheme,
            model_identity_coverage: output.model_identity_coverage,
            bundle_url: output.bundle_url,
            bundle_sha256: output.bundle_sha256,
            attested_worker_model_id: self.server_worker_model_id.clone(),
            attested_worker_model_hash: self.server_worker_model_hash,
            benchmark: output.benchmark,
            transport_timings: client_transport_timings(
                benchmark_mode.is_some(),
                exchange.request_timing,
                exchange.response_timing,
            ),
        })
    }

    async fn execute_inference_text(
        &mut self,
        model_id: &str,
        text: &str,
    ) -> Result<InferenceResult> {
        if !self.has_channel() {
            return Err(channel_not_established());
        }

        let benchmark_mode = benchmark_request_mode();

        // Send raw UTF-8 bytes — the server tokenizes internally
        let input = InferenceHandlerInput {
            model_id: model_id.to_string(),
            input_data: text.as_bytes().to_vec(),
            input_shape: None,
            generate: false,
            max_tokens: None,
            temperature: None,
            top_p: None,
            benchmark_mode: benchmark_mode.clone(),
            eat_nonce: None,
        };
        let plaintext = serde_json::to_vec(&input)
            .map_err(|e| ClientError::Client(EphemeralError::SerializationError(e.to_string())))?;

        // Pre-compute request hash before plaintext is moved into Bytes
        let request_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&plaintext).into()
        };

        let exchange = self.exchange(bytes::Bytes::from(plaintext)).await?;

        let output = parse_inference_handler_output(&exchange.response)?;

        // Verify receipt (same checks as execute_inference)
        let signing_pk = self.server_receipt_signing_key.ok_or_else(|| {
            ClientError::Client(EphemeralError::ValidationError(
                "Missing receipt signing key".to_string(),
            ))
        })?;

        let public_key = ed25519_dalek::VerifyingKey::from_bytes(&signing_pk).map_err(|e| {
            ClientError::Client(EphemeralError::ValidationError(format!(
                "Invalid receipt public key: {}",
                e
            )))
        })?;

        if !output
            .receipt
            .verify_signature(&public_key)
            .map_err(ClientError::Client)?
        {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                "Invalid receipt signature".to_string(),
            )));
        }

        if let Some(_attestation_hash) = self.server_attestation_hash {
            #[cfg(feature = "gcp")]
            {
                // GCP mode: receipt attestation_doc_hash is the boot-time TDX quote hash,
                // which differs from the per-handshake document hash. Verify it's non-zero
                // (hardware-bound). The handshake already proved the channel is to a real TEE.
                if output.receipt.attestation_doc_hash == [0u8; 32] {
                    return Err(ClientError::Client(EphemeralError::ValidationError(
                        "Receipt has zero attestation hash (no hardware binding)".to_string(),
                    )));
                }
            }
            #[cfg(not(feature = "gcp"))]
            {
                if output.receipt.attestation_doc_hash != [0u8; 32]
                    && output.receipt.attestation_doc_hash != _attestation_hash
                {
                    return Err(ClientError::Client(EphemeralError::ValidationError(
                        "Receipt not bound to current attestation".to_string(),
                    )));
                }
            }
        }

        let allowed_receipt_model_id = std::env::var("EPHEMERALML_ACCEPT_RECEIPT_MODEL_ID").ok();
        if output.receipt.model_id != model_id
            && allowed_receipt_model_id.as_deref() != Some(output.receipt.model_id.as_str())
        {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt model_id mismatch: expected '{}', got '{}'",
                    model_id, output.receipt.model_id
                ),
            )));
        }
        self.verify_worker_identity_binding(&output)?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if output.receipt.execution_timestamp > now {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt timestamp is in the future: {} > now {}",
                    output.receipt.execution_timestamp, now
                ),
            )));
        }
        let receipt_age = now - output.receipt.execution_timestamp;
        if receipt_age > self.max_receipt_age_secs {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt too old: {}s (max {}s)",
                    receipt_age, self.max_receipt_age_secs
                ),
            )));
        }

        let no_receipts_seen = self.last_sequence_number == u64::MAX;
        if !no_receipts_seen && output.receipt.sequence_number <= self.last_sequence_number {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt sequence replay: got {}, last seen {}",
                    output.receipt.sequence_number, self.last_sequence_number
                ),
            )));
        }
        self.last_sequence_number = output.receipt.sequence_number;

        if output.receipt.request_hash != request_hash {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                "Receipt request_hash does not match sent request".to_string(),
            )));
        }
        {
            use sha2::{Digest, Sha256};
            let expected_response_hash: [u8; 32] = {
                let output_bytes: Vec<u8> = output
                    .output_tensor
                    .iter()
                    .flat_map(|f| f.to_le_bytes())
                    .collect();
                Sha256::digest(&output_bytes).into()
            };
            if output.receipt.response_hash != expected_response_hash {
                return Err(ClientError::Client(EphemeralError::ValidationError(
                    "Receipt response_hash does not match output data".to_string(),
                )));
            }
        }

        Ok(InferenceResult {
            output_tensor: output.output_tensor,
            receipt: output.receipt,
            generated_text: output.generated_text,
            boot_attestation_b64: output.boot_attestation_b64,
            model_manifest_json: output.model_manifest_json,
            air_v1_receipt_b64: output.air_v1_receipt_b64,
            air_v1_model_hash_scheme: output.air_v1_model_hash_scheme,
            model_identity_coverage: output.model_identity_coverage,
            bundle_url: output.bundle_url,
            bundle_sha256: output.bundle_sha256,
            attested_worker_model_id: self.server_worker_model_id.clone(),
            attested_worker_model_hash: self.server_worker_model_hash,
            benchmark: output.benchmark,
            transport_timings: client_transport_timings(
                benchmark_mode.is_some(),
                exchange.request_timing,
                exchange.response_timing,
            ),
        })
    }

    async fn execute_inference_generate(
        &mut self,
        model_id: &str,
        text: &str,
        max_tokens: usize,
    ) -> Result<InferenceResult> {
        if !self.has_channel() {
            return Err(channel_not_established());
        }

        let benchmark_mode = benchmark_request_mode();

        let input = InferenceHandlerInput {
            model_id: model_id.to_string(),
            input_data: text.as_bytes().to_vec(),
            input_shape: None,
            generate: true,
            max_tokens: Some(max_tokens),
            temperature: None,
            top_p: None,
            benchmark_mode: benchmark_mode.clone(),
            eat_nonce: None,
        };
        let plaintext = serde_json::to_vec(&input)
            .map_err(|e| ClientError::Client(EphemeralError::SerializationError(e.to_string())))?;

        // Pre-compute request hash before plaintext is moved into Bytes
        let request_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(&plaintext).into()
        };

        let exchange = self.exchange(bytes::Bytes::from(plaintext)).await?;

        let output = parse_inference_handler_output(&exchange.response)?;

        // Verify receipt (same checks as other methods)
        let signing_pk = self.server_receipt_signing_key.ok_or_else(|| {
            ClientError::Client(EphemeralError::ValidationError(
                "Missing receipt signing key".to_string(),
            ))
        })?;

        let public_key = ed25519_dalek::VerifyingKey::from_bytes(&signing_pk).map_err(|e| {
            ClientError::Client(EphemeralError::ValidationError(format!(
                "Invalid receipt public key: {}",
                e
            )))
        })?;

        if !output
            .receipt
            .verify_signature(&public_key)
            .map_err(ClientError::Client)?
        {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                "Invalid receipt signature".to_string(),
            )));
        }

        if let Some(_attestation_hash) = self.server_attestation_hash {
            #[cfg(feature = "gcp")]
            {
                if output.receipt.attestation_doc_hash == [0u8; 32] {
                    return Err(ClientError::Client(EphemeralError::ValidationError(
                        "Receipt has zero attestation hash (no hardware binding)".to_string(),
                    )));
                }
            }
            #[cfg(not(feature = "gcp"))]
            {
                if output.receipt.attestation_doc_hash != [0u8; 32]
                    && output.receipt.attestation_doc_hash != _attestation_hash
                {
                    return Err(ClientError::Client(EphemeralError::ValidationError(
                        "Receipt not bound to current attestation".to_string(),
                    )));
                }
            }
        }

        let allowed_receipt_model_id = std::env::var("EPHEMERALML_ACCEPT_RECEIPT_MODEL_ID").ok();
        if output.receipt.model_id != model_id
            && allowed_receipt_model_id.as_deref() != Some(output.receipt.model_id.as_str())
        {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt model_id mismatch: expected '{}', got '{}'",
                    model_id, output.receipt.model_id
                ),
            )));
        }
        self.verify_worker_identity_binding(&output)?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if output.receipt.execution_timestamp > now {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt timestamp is in the future: {} > now {}",
                    output.receipt.execution_timestamp, now
                ),
            )));
        }
        let receipt_age = now - output.receipt.execution_timestamp;
        if receipt_age > self.max_receipt_age_secs {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt too old: {}s (max {}s)",
                    receipt_age, self.max_receipt_age_secs
                ),
            )));
        }

        let no_receipts_seen = self.last_sequence_number == u64::MAX;
        if !no_receipts_seen && output.receipt.sequence_number <= self.last_sequence_number {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                format!(
                    "Receipt sequence replay: got {}, last seen {}",
                    output.receipt.sequence_number, self.last_sequence_number
                ),
            )));
        }
        self.last_sequence_number = output.receipt.sequence_number;

        if output.receipt.request_hash != request_hash {
            return Err(ClientError::Client(EphemeralError::ValidationError(
                "Receipt request_hash does not match sent request".to_string(),
            )));
        }
        {
            use sha2::{Digest, Sha256};
            let expected_response_hash: [u8; 32] = {
                let output_bytes: Vec<u8> = output
                    .output_tensor
                    .iter()
                    .flat_map(|f| f.to_le_bytes())
                    .collect();
                Sha256::digest(&output_bytes).into()
            };
            if output.receipt.response_hash != expected_response_hash {
                return Err(ClientError::Client(EphemeralError::ValidationError(
                    "Receipt response_hash does not match output data".to_string(),
                )));
            }
        }

        Ok(InferenceResult {
            output_tensor: output.output_tensor,
            receipt: output.receipt,
            generated_text: output.generated_text,
            boot_attestation_b64: output.boot_attestation_b64,
            model_manifest_json: output.model_manifest_json,
            air_v1_receipt_b64: output.air_v1_receipt_b64,
            air_v1_model_hash_scheme: output.air_v1_model_hash_scheme,
            model_identity_coverage: output.model_identity_coverage,
            bundle_url: output.bundle_url,
            bundle_sha256: output.bundle_sha256,
            attested_worker_model_id: self.server_worker_model_id.clone(),
            attested_worker_model_hash: self.server_worker_model_hash,
            benchmark: output.benchmark,
            transport_timings: client_transport_timings(
                benchmark_mode.is_some(),
                exchange.request_timing,
                exchange.response_timing,
            ),
        })
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;
    use crate::attestation_bridge::MockVerifierBridge;
    use base64::Engine as _;
    use bytes::Bytes;
    use confidential_ml_transport::session::channel::Message;
    use confidential_ml_transport::session::SecurityProfile;
    use confidential_ml_transport::{SecureChannel, SessionConfig};
    use ephemeral_ml_common::air_receipt::{build_air_v1, AirReceiptClaims};
    use ephemeral_ml_common::{EnclaveMeasurements, ReceiptSigningKey, SecurityMode};

    #[test]
    fn captures_worker_user_data_model_identity() {
        let user_data = WorkerAttestationUserData::new([0x11; 32], "stage-0", [0x22; 32])
            .to_cbor()
            .unwrap();
        let mut client = SecureEnclaveClient::new("test-client".to_string());

        client.capture_server_user_data(&user_data);

        assert_eq!(client.server_receipt_signing_key(), Some([0x11; 32]));
        assert_eq!(client.server_worker_model_id(), Some("stage-0"));
        assert_eq!(client.server_worker_model_hash(), Some([0x22; 32]));
        assert_eq!(client.server_platform_evidence_hash(), None);
    }

    fn sample_worker_bound_output(
        receipt_model_id: &str,
        air_model_hash: Option<[u8; 32]>,
    ) -> InferenceHandlerOutput {
        let key = ReceiptSigningKey::generate().unwrap();
        let mut receipt = AttestationReceipt::new(
            uuid::Uuid::new_v4().to_string(),
            1,
            SecurityMode::GatewayOnly,
            EnclaveMeasurements::new(vec![0x01; 48], vec![0x02; 48], vec![0x03; 48]),
            [0x04; 32],
            [0x05; 32],
            [0x06; 32],
            "v1".to_string(),
            1,
            receipt_model_id.to_string(),
            "v1".to_string(),
            7,
            128,
        );
        receipt.sign(&key).unwrap();

        let air_v1_receipt_b64 = air_model_hash.map(|model_hash| {
            let claims = AirReceiptClaims::from_legacy_with_scheme(
                &receipt,
                "issuer.test".to_string(),
                model_hash,
                Some("sha256-manifest".to_string()),
            )
            .unwrap();
            base64::engine::general_purpose::STANDARD.encode(build_air_v1(&claims, &key).unwrap())
        });

        InferenceHandlerOutput {
            output_tensor: vec![1.0],
            receipt,
            generated_text: Some("ok".to_string()),
            boot_attestation_b64: None,
            model_manifest_json: None,
            air_v1_receipt_b64,
            air_v1_model_hash_scheme: Some("sha256-manifest".to_string()),
            model_identity_coverage: None,
            bundle_url: None,
            bundle_sha256: None,
            benchmark: None,
        }
    }

    fn assert_validation_error_contains(err: ClientError, expected: &str) {
        let msg = format!("{}", err);
        assert!(
            msg.contains(expected),
            "expected error to contain '{expected}', got: {msg}"
        );
    }

    #[test]
    fn worker_identity_binding_rejects_receipt_model_id_mismatch() {
        let mut client = SecureEnclaveClient::new("test-client".to_string());
        client.server_worker_model_id = Some("attested-model".to_string());

        let output = sample_worker_bound_output("different-model", None);
        let err = client.verify_worker_identity_binding(&output).unwrap_err();

        assert_validation_error_contains(err, "does not match attested worker model_id");
    }

    #[test]
    fn worker_identity_binding_requires_air_when_model_hash_attested() {
        let mut client = SecureEnclaveClient::new("test-client".to_string());
        client.server_worker_model_id = Some("attested-model".to_string());
        client.server_worker_model_hash = Some([0xAA; 32]);

        let output = sample_worker_bound_output("attested-model", None);
        let err = client.verify_worker_identity_binding(&output).unwrap_err();

        assert_validation_error_contains(err, "did not include AIR v1 receipt claims");
    }

    #[test]
    fn worker_identity_binding_rejects_air_model_hash_mismatch() {
        let mut client = SecureEnclaveClient::new("test-client".to_string());
        client.server_worker_model_id = Some("attested-model".to_string());
        client.server_worker_model_hash = Some([0xAA; 32]);

        let output = sample_worker_bound_output("attested-model", Some([0xBB; 32]));
        let err = client.verify_worker_identity_binding(&output).unwrap_err();

        assert_validation_error_contains(err, "does not match attested worker model_hash");
    }

    #[tokio::test]
    async fn test_full_secure_inference_mock() {
        // Start a mock server that uses SecureChannel
        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!(
                    "skipping test_full_secure_inference_mock: loopback bind not permitted: {}",
                    err
                );
                return;
            }
            Err(err) => panic!(
                "test_full_secure_inference_mock failed to bind loopback listener: {}",
                err
            ),
        };
        let port = listener.local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{}", port);

        // Generate receipt signing key for the server
        let receipt_key = ReceiptSigningKey::generate().unwrap();
        let _receipt_pk_bytes = receipt_key.public_key_bytes();

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();

            // Use mock attestation provider/verifier from cml-transport
            let mock_provider = confidential_ml_transport::MockProvider;
            let mock_verifier = confidential_ml_transport::MockVerifier;
            let config = SessionConfig::builder()
                .security_profile(SecurityProfile::Development)
                .build()
                .unwrap();

            let mut channel = SecureChannel::accept_with_attestation(
                stream,
                &mock_provider,
                &mock_verifier,
                config,
            )
            .await
            .unwrap();

            // Receive inference request
            let msg = channel.recv().await.unwrap();
            if let Message::Data(data) = msg {
                let input: InferenceHandlerInput = serde_json::from_slice(&data).unwrap();
                let output_tensor: Vec<f32> =
                    input.input_data.iter().map(|&x| (x as f32) + 0.1).collect();

                // Compute response hash matching what client will verify
                let output_bytes: Vec<u8> =
                    output_tensor.iter().flat_map(|f| f.to_le_bytes()).collect();
                let response_hash: [u8; 32] = {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(&output_bytes).into()
                };

                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();

                let mut signed_receipt = ephemeral_ml_common::AttestationReceipt::new(
                    input.model_id.clone(), // model_id must match request
                    1,
                    SecurityMode::GatewayOnly,
                    EnclaveMeasurements::new(vec![0x01; 48], vec![0x02; 48], vec![0x03; 48]),
                    [0u8; 32], // attestation_doc_hash — matches mock
                    [0u8; 32],
                    response_hash,
                    "v1".to_string(),
                    now,
                    input.model_id.clone(),
                    "v1".to_string(),
                    0,
                    0,
                );

                signed_receipt.sign(&receipt_key).unwrap();

                let output = InferenceHandlerOutput {
                    output_tensor,
                    receipt: signed_receipt,
                    generated_text: None,
                    boot_attestation_b64: None,
                    model_manifest_json: None,
                    air_v1_receipt_b64: None,
                    air_v1_model_hash_scheme: None,
                    model_identity_coverage: None,
                    bundle_url: None,
                    bundle_sha256: None,
                    benchmark: None,
                };
                let response_bytes = serde_json::to_vec(&output).unwrap();
                channel.send(Bytes::from(response_bytes)).await.unwrap();
            }
        });

        // Client side
        let verifier = MockVerifierBridge::new();
        let client_provider = confidential_ml_transport::MockProvider;
        let stream = TcpStream::connect(&addr).await.unwrap();
        let config = SessionConfig::builder()
            .security_profile(SecurityProfile::Development)
            .build()
            .unwrap();
        let mut channel =
            SecureChannel::connect_with_attestation(stream, &client_provider, &verifier, config)
                .await
                .unwrap();

        // Send inference request
        let input = InferenceHandlerInput {
            model_id: "test-model".to_string(),
            input_data: vec![1, 2, 3],
            input_shape: Some(vec![3]),
            generate: false,
            max_tokens: None,
            temperature: None,
            top_p: None,
            benchmark_mode: benchmark_request_mode(),
            eat_nonce: None,
        };
        let input_bytes = serde_json::to_vec(&input).unwrap();
        channel.send(Bytes::from(input_bytes)).await.unwrap();

        // Receive response
        let msg = channel.recv().await.unwrap();
        if let Message::Data(data) = msg {
            let output: InferenceHandlerOutput = serde_json::from_slice(&data).unwrap();
            assert_eq!(output.output_tensor, vec![1.1, 2.1, 3.1]);
            assert!(output.receipt.signature.is_some());
        } else {
            panic!("Expected Data message");
        }
    }

    #[tokio::test]
    async fn secure_channel_exposes_aead_timing_hooks_locally() {
        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!(
                    "skipping secure_channel_exposes_aead_timing_hooks_locally: loopback bind not permitted: {}",
                    err
                );
                return;
            }
            Err(err) => panic!(
                "secure_channel_exposes_aead_timing_hooks_locally failed to bind loopback listener: {}",
                err
            ),
        };
        let addr = listener.local_addr().unwrap();
        let (server_tx, server_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mock_provider = confidential_ml_transport::MockProvider;
            let mock_verifier = confidential_ml_transport::MockVerifier;
            let config = SessionConfig::builder()
                .security_profile(SecurityProfile::Development)
                .build()
                .unwrap();
            let mut channel = SecureChannel::accept_with_attestation(
                stream,
                &mock_provider,
                &mock_verifier,
                config,
            )
            .await
            .unwrap();

            let msg = channel.recv().await.unwrap();
            let request_open = channel.take_last_timing();
            match msg {
                Message::Data(data) => assert_eq!(&data[..], b"ping"),
                other => panic!("expected Data, got {other:?}"),
            }
            channel.send(Bytes::from_static(b"pong")).await.unwrap();
            let response_seal = channel.take_last_timing();
            server_tx.send((request_open, response_seal)).unwrap();
        });

        let client_provider = confidential_ml_transport::MockProvider;
        let verifier = MockVerifierBridge::new();
        let stream = TcpStream::connect(addr).await.unwrap();
        let config = SessionConfig::builder()
            .security_profile(SecurityProfile::Development)
            .build()
            .unwrap();
        let mut channel =
            SecureChannel::connect_with_attestation(stream, &client_provider, &verifier, config)
                .await
                .unwrap();

        channel.send(Bytes::from_static(b"ping")).await.unwrap();
        let request_seal = channel.take_last_timing();

        let msg = channel.recv().await.unwrap();
        let response_open = channel.take_last_timing();
        match msg {
            Message::Data(data) => assert_eq!(&data[..], b"pong"),
            other => panic!("expected Data, got {other:?}"),
        }

        let (request_open, response_seal) = server_rx.await.unwrap();
        assert_data_timing(
            request_seal,
            ChannelTimingOperation::Seal,
            4,
            "client request seal",
        );
        assert_data_timing(
            request_open,
            ChannelTimingOperation::Open,
            4,
            "server request open",
        );
        assert_data_timing(
            response_seal,
            ChannelTimingOperation::Seal,
            4,
            "server response seal",
        );
        assert_data_timing(
            response_open,
            ChannelTimingOperation::Open,
            4,
            "client response open",
        );
    }

    /// A client that is connected to a mock server which runs `serve`.
    async fn client_of<F, Serving>(serve: F) -> SecureEnclaveClient
    where
        F: FnOnce(SecureChannel<TcpStream>) -> Serving + Send + 'static,
        Serving: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let channel = SecureChannel::accept_with_attestation(
                stream,
                &confidential_ml_transport::MockProvider,
                &confidential_ml_transport::MockVerifier,
                SessionConfig::development(),
            )
            .await
            .unwrap();
            serve(channel).await;
        });

        let mut client = SecureEnclaveClient::new("test-client".to_string());
        client.establish_channel(&addr).await.unwrap();
        client
    }

    #[tokio::test]
    async fn a_heartbeat_is_not_taken_for_the_answer() {
        let mut client = client_of(|mut channel| async move {
            channel.recv().await.unwrap();
            channel.heartbeat().await.unwrap();
            channel.send(Bytes::from_static(b"answer")).await.unwrap();
        })
        .await;

        let exchange = client.exchange(Bytes::from_static(b"request")).await;
        assert_eq!(&exchange.unwrap().response[..], b"answer");
        assert!(client.has_channel());
    }

    #[tokio::test]
    async fn a_request_that_is_given_up_closes_the_connection() {
        let mut client = client_of(|mut channel| async move {
            channel.recv().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let _ = channel.send(Bytes::from_static(b"answer to first")).await;
            let _ = channel.recv().await;
        })
        .await;

        let first = client.exchange(Bytes::from_static(b"first"));
        let patience = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(patience, first).await.is_err());
        assert!(!client.has_channel());

        // The late answer to the first request must not reach the second one.
        let second = client.exchange(Bytes::from_static(b"second")).await;
        let err = second.err().expect("no connection to send it on");
        assert!(err.to_string().contains("Channel not established"), "{err}");
    }

    #[tokio::test]
    async fn anything_else_than_an_answer_closes_the_connection() {
        let mut client = client_of(|mut channel| async move {
            channel.recv().await.unwrap();
            channel.shutdown().await.unwrap();
            let _ = channel.recv().await;
        })
        .await;

        let exchange = client.exchange(Bytes::from_static(b"request")).await;
        let err = exchange.err().expect("a shutdown is no answer");
        assert!(err.to_string().contains("Expected Data response"), "{err}");
        assert!(!client.has_channel());
    }

    fn assert_data_timing(
        timing: Option<ChannelTiming>,
        operation: ChannelTimingOperation,
        plaintext_len: usize,
        label: &str,
    ) {
        let timing = timing.unwrap_or_else(|| panic!("{label} timing missing"));
        assert_eq!(timing.operation, operation, "{label} operation");
        assert_eq!(
            timing.frame_type,
            confidential_ml_transport::FrameType::Data,
            "{label} frame type"
        );
        match operation {
            ChannelTimingOperation::Seal => {
                assert_eq!(timing.input_len, plaintext_len, "{label} plaintext len");
                assert!(
                    timing.output_len >= plaintext_len,
                    "{label} ciphertext shorter than plaintext"
                );
            }
            ChannelTimingOperation::Open => {
                assert_eq!(timing.output_len, plaintext_len, "{label} plaintext len");
                assert!(
                    timing.input_len >= plaintext_len,
                    "{label} ciphertext shorter than plaintext"
                );
            }
        }
    }

    /// Full Phase 1 binding-chain test: build a real bundle on the "server"
    /// side, hash it, simulate the fields the handshake would have captured,
    /// and prove `verify_platform_evidence` accepts matching bundle bytes
    /// and rejects each kind of tamper.
    #[tokio::test]
    async fn verify_platform_evidence_matches_attested_values() {
        use ephemeral_ml_common::{
            CloudEvidenceSummary, CpuEvidenceSummary, EvidenceBinding, EvidenceVerifierSummary,
            MeasurementEntry, PlatformEvidenceBundle, PLATFORM_EVIDENCE_V1,
        };

        let attestation_hash: [u8; 32] = [0x44; 32];
        let signing_key: [u8; 32] = [0x11; 32];

        let bundle = PlatformEvidenceBundle {
            version: PLATFORM_EVIDENCE_V1,
            platform_profile: "gcp-cs-tdx".to_string(),
            generated_at: 1_744_500_000,
            binding: EvidenceBinding {
                receipt_signing_key: signing_key,
                hpke_public_key: Some([0x22; 32]),
                model_id: "stage-0".to_string(),
                model_hash: Some([0x33; 32]),
                base_attestation_hash: attestation_hash,
            },
            cpu: Some(CpuEvidenceSummary {
                tee_type: "tdx".to_string(),
                measurement_type: "tdx-mrtd-rtmr".to_string(),
                measurements: vec![MeasurementEntry {
                    index: 0,
                    value: vec![0xAA; 48],
                }],
            }),
            gpu: None,
            cloud: Some(CloudEvidenceSummary {
                attestation_source: "cs-tdx".to_string(),
                launcher_jwt_sha256: None,
                image_digest: None,
                project_id: Some("p".to_string()),
                zone: None,
            }),
            verifier: EvidenceVerifierSummary {
                cpu_verifier: "cml-transport-tdx".to_string(),
                gpu_verifier: None,
                policy_version: "v1-default".to_string(),
            },
        };
        let bundle_bytes = bundle.to_cbor_deterministic().unwrap();
        let bundle_hash = bundle.document_hash().unwrap();

        let mut client = SecureEnclaveClient::new("test-client".to_string());
        client.set_session_state_for_test(attestation_hash, signing_key, bundle_hash);

        let verified = client.verify_platform_evidence(&bundle_bytes).unwrap();
        assert_eq!(verified.binding.receipt_signing_key, signing_key);
        assert_eq!(verified.binding.base_attestation_hash, attestation_hash);
        assert_eq!(verified.platform_profile, "gcp-cs-tdx");

        // Tamper with an unrelated byte — hash must not match.
        let mut tampered = bundle_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(client.verify_platform_evidence(&tampered).is_err());

        // Inject a bundle with the wrong binding.receipt_signing_key: the
        // canonical hash will also differ (keys are hashed), but the
        // mismatch must still surface via verify_binding.
        let mut wrong_bundle = bundle.clone();
        wrong_bundle.binding.receipt_signing_key = [0x99; 32];
        let wrong_bytes = wrong_bundle.to_cbor_deterministic().unwrap();
        assert!(client.verify_platform_evidence(&wrong_bytes).is_err());
    }

    #[tokio::test]
    async fn verify_platform_evidence_accepts_gcp_boot_hash_distinct_from_transport_hash() {
        use ephemeral_ml_common::{
            CloudEvidenceSummary, CpuEvidenceSummary, EvidenceBinding, EvidenceVerifierSummary,
            MeasurementEntry, PlatformEvidenceBundle, PLATFORM_EVIDENCE_V1,
        };

        let transport_attestation_hash: [u8; 32] = [0x44; 32];
        let boot_attestation_hash: [u8; 32] = [0x55; 32];
        let signing_key: [u8; 32] = [0x11; 32];

        let bundle = PlatformEvidenceBundle {
            version: PLATFORM_EVIDENCE_V1,
            platform_profile: "gcp-cs-tdx".to_string(),
            generated_at: 1_744_500_000,
            binding: EvidenceBinding {
                receipt_signing_key: signing_key,
                hpke_public_key: Some([0x22; 32]),
                model_id: "stage-0".to_string(),
                model_hash: Some([0x33; 32]),
                base_attestation_hash: boot_attestation_hash,
            },
            cpu: Some(CpuEvidenceSummary {
                tee_type: "tdx".to_string(),
                measurement_type: "tdx-mrtd-rtmr".to_string(),
                measurements: vec![MeasurementEntry {
                    index: 0,
                    value: vec![0xAA; 48],
                }],
            }),
            gpu: None,
            cloud: Some(CloudEvidenceSummary {
                attestation_source: "cs-tdx".to_string(),
                launcher_jwt_sha256: None,
                image_digest: None,
                project_id: Some("p".to_string()),
                zone: None,
            }),
            verifier: EvidenceVerifierSummary {
                cpu_verifier: "cml-transport-tdx".to_string(),
                gpu_verifier: None,
                policy_version: "v1-default".to_string(),
            },
        };
        let bundle_bytes = bundle.to_cbor_deterministic().unwrap();
        let bundle_hash = bundle.document_hash().unwrap();

        let mut client = SecureEnclaveClient::new("test-client".to_string());
        client.set_session_state_for_test(transport_attestation_hash, signing_key, bundle_hash);

        let verified = client.verify_platform_evidence(&bundle_bytes).unwrap();
        assert_eq!(
            verified.binding.base_attestation_hash,
            boot_attestation_hash
        );
        assert_eq!(verified.platform_profile, "gcp-cs-tdx");
    }

    #[tokio::test]
    async fn verify_platform_evidence_rejects_non_gcp_distinct_base_hash() {
        use ephemeral_ml_common::{
            CloudEvidenceSummary, CpuEvidenceSummary, EvidenceBinding, EvidenceVerifierSummary,
            MeasurementEntry, PlatformEvidenceBundle, PLATFORM_EVIDENCE_V1,
        };

        let transport_attestation_hash: [u8; 32] = [0x44; 32];
        let boot_attestation_hash: [u8; 32] = [0x55; 32];
        let signing_key: [u8; 32] = [0x11; 32];

        let bundle = PlatformEvidenceBundle {
            version: PLATFORM_EVIDENCE_V1,
            platform_profile: "aws-nitro-enclave".to_string(),
            generated_at: 1_744_500_000,
            binding: EvidenceBinding {
                receipt_signing_key: signing_key,
                hpke_public_key: Some([0x22; 32]),
                model_id: "stage-0".to_string(),
                model_hash: Some([0x33; 32]),
                base_attestation_hash: boot_attestation_hash,
            },
            cpu: Some(CpuEvidenceSummary {
                tee_type: "nitro".to_string(),
                measurement_type: "nitro-pcr".to_string(),
                measurements: vec![MeasurementEntry {
                    index: 0,
                    value: vec![0xAA; 48],
                }],
            }),
            gpu: None,
            cloud: Some(CloudEvidenceSummary {
                attestation_source: "aws-nitro".to_string(),
                launcher_jwt_sha256: None,
                image_digest: None,
                project_id: None,
                zone: None,
            }),
            verifier: EvidenceVerifierSummary {
                cpu_verifier: "nitro-cose".to_string(),
                gpu_verifier: None,
                policy_version: "v1-default".to_string(),
            },
        };
        let bundle_bytes = bundle.to_cbor_deterministic().unwrap();
        let bundle_hash = bundle.document_hash().unwrap();

        let mut client = SecureEnclaveClient::new("test-client".to_string());
        client.set_session_state_for_test(transport_attestation_hash, signing_key, bundle_hash);

        assert!(client.verify_platform_evidence(&bundle_bytes).is_err());
    }

    #[tokio::test]
    async fn verify_platform_evidence_errors_before_handshake() {
        let client = SecureEnclaveClient::new("test-client".to_string());
        let err = client.verify_platform_evidence(b"ignored").unwrap_err();
        // Any error is fine — just prove the method doesn't silently accept
        // untrusted bundles when the session has not been attested yet.
        let msg = format!("{}", err);
        assert!(msg.contains("platform_evidence_hash") || msg.contains("No "));
    }
}
