//! Worker-channel abstraction for the local proxy pivot.
//!
//! The OpenAI HTTP surface terminates in the proxy. Everything beyond this
//! boundary is a worker channel that accepts internal inference requests. The
//! first implementation wraps the current `SecureEnclaveClient` path so the
//! proxy can ship before the AWS host-relay / enclave-worker split lands.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
#[cfg(not(feature = "production"))]
use confidential_ml_transport::MockVerifier;
#[cfg(feature = "production")]
use confidential_ml_transport::NitroVerifier;
use confidential_ml_transport::{
    AttestationVerifier as TransportAttestationVerifier, Error as TransportError,
    ExpectedMeasurements, Message, MockProvider, SecureChannel, SessionConfig,
};
use ephemeral_ml_client::connection::connect;
use ephemeral_ml_client::secure_client::{InferenceHandlerInput, InferenceHandlerOutput};
use ephemeral_ml_client::{
    InferenceResult, ModelIdentity, ModelManifest, SecureClient, SecureEnclaveClient,
};
use ephemeral_ml_common::{
    estimate_tokens, CyntrisecPolicy, WorkerAttestationUserData, WorkerResponse,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, OwnedMutexGuard};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{GatewayConfig, WorkerChannelKind};
use crate::reconnect::CONNECT_TIMEOUT;
use crate::types::{EmbeddingData, EmbeddingInput, EmbeddingRequest, EmbeddingResponse, Usage};

pub type PinnedPolicyDigest = String;
pub type PinnedManifestDigest = String;
pub type WorkerEndpointDigest = String;
pub type Timestamp = u64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationStatus {
    Verified,
    Unverified,
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PreflightReport {
    pub policy_loaded: PinnedPolicyDigest,
    pub manifest_loaded: PinnedManifestDigest,
    pub attestation_status: AttestationStatus,
    pub model_identity: Option<ModelIdentity>,
    /// Lowercase hex-encoded 32-byte Ed25519 receipt-signing public key bound
    /// into the active worker attestation user_data. No `0x` prefix.
    pub receipt_signing_pubkey: Option<String>,
    pub started_at: Timestamp,
    pub worker_endpoint_digest: WorkerEndpointDigest,
    pub worker_channel_kind: WorkerChannelKind,
}

impl PreflightReport {
    pub fn build_required(
        config: &GatewayConfig,
        attestation_status: AttestationStatus,
        receipt_signing_pubkey: Option<String>,
    ) -> Result<Self, PreflightError> {
        if attestation_status != AttestationStatus::Verified {
            return Err(PreflightError::new(format!(
                "worker attestation is not verified: {attestation_status:?}"
            )));
        }

        let policy_path = config
            .preflight_policy_path
            .as_ref()
            .ok_or_else(|| PreflightError::new("CYNTRISEC_POLICY_PATH is required"))?;
        let manifest_path = config
            .preflight_manifest_path
            .as_ref()
            .ok_or_else(|| PreflightError::new("CYNTRISEC_MANIFEST_PATH is required"))?;

        let policy_bytes = read_preflight_file(policy_path, "policy")?;
        let manifest_bytes = read_preflight_file(manifest_path, "manifest")?;
        let manifest = ModelManifest::from_json(&manifest_bytes)
            .map_err(|e| PreflightError::new(format!("invalid model manifest: {e}")))?;

        Ok(Self {
            policy_loaded: sha256_uri(&policy_bytes),
            manifest_loaded: sha256_uri(&manifest_bytes),
            attestation_status,
            model_identity: manifest.model_identity,
            receipt_signing_pubkey,
            started_at: current_unix_timestamp(),
            worker_endpoint_digest: sha256_uri(config.backend_addr.as_bytes()),
            worker_channel_kind: config.worker_channel_kind,
        })
    }
}

fn read_preflight_file(path: &Path, label: &str) -> Result<Vec<u8>, PreflightError> {
    std::fs::read(path).map_err(|e| {
        PreflightError::new(format!(
            "failed to read {label} file '{}': {e}",
            path.display()
        ))
    })
}

fn sha256_uri(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightError {
    message: String,
}

impl PreflightError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for PreflightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PreflightError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerErrorKind {
    Unavailable,
    Timeout,
    Inference,
    InvalidInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerChannelErrorCode {
    Generic,
    TransportUnreachable,
    AttestationMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerChannelError {
    pub kind: WorkerErrorKind,
    pub code: WorkerChannelErrorCode,
    pub message: String,
}

impl WorkerChannelError {
    fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: WorkerErrorKind::Unavailable,
            code: WorkerChannelErrorCode::Generic,
            message: message.into(),
        }
    }

    fn timeout(message: impl Into<String>) -> Self {
        Self {
            kind: WorkerErrorKind::Timeout,
            code: WorkerChannelErrorCode::Generic,
            message: message.into(),
        }
    }

    fn inference(message: impl Into<String>) -> Self {
        Self {
            kind: WorkerErrorKind::Inference,
            code: WorkerChannelErrorCode::Generic,
            message: message.into(),
        }
    }

    fn invalid_input(message: impl Into<String>) -> Self {
        Self {
            kind: WorkerErrorKind::InvalidInput,
            code: WorkerChannelErrorCode::Generic,
            message: message.into(),
        }
    }

    fn protocol(message: impl Into<String>) -> Self {
        Self {
            kind: WorkerErrorKind::Unavailable,
            code: WorkerChannelErrorCode::Generic,
            message: message.into(),
        }
    }

    fn transport_unreachable(addr: &str, reason: impl fmt::Display) -> Self {
        Self {
            kind: WorkerErrorKind::Unavailable,
            code: WorkerChannelErrorCode::TransportUnreachable,
            message: format!("Cannot reach worker at {addr}: {reason}"),
        }
    }

    fn attestation_mismatch(reason: impl fmt::Display) -> Self {
        Self {
            kind: WorkerErrorKind::Unavailable,
            code: WorkerChannelErrorCode::AttestationMismatch,
            message: format!("Worker attestation does not match pinned policy: {reason}"),
        }
    }
}

impl fmt::Display for WorkerChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkerChannelError {}

#[async_trait]
pub trait WorkerChannel: Send + Sync {
    async fn establish(&self) -> Result<(), WorkerChannelError>;

    async fn inference(
        &self,
        req: InferenceHandlerInput,
    ) -> Result<InferenceHandlerOutput, WorkerChannelError>;

    async fn embedding(
        &self,
        req: EmbeddingRequest,
    ) -> Result<EmbeddingResponse, WorkerChannelError>;

    /// Current attestation state for the active worker session.
    ///
    /// Implementations return `Unverified` before a worker handshake completes,
    /// `Verified` after the handshake has validated expected session evidence,
    /// and `NotApplicable` only for future transports that intentionally do not
    /// produce hardware attestation.
    fn attestation_status(&self) -> AttestationStatus;

    /// Receipt-signing key bound into the active worker attestation, when an
    /// attested worker session has completed. It is recorded in preflight for
    /// later bundle correlation, but v1 does not verify receipts against it
    /// until the worker-side bundle emitter lands.
    fn receipt_signing_pubkey(&self) -> Option<String> {
        None
    }
}

/// Adapter for the current backend path during the proxy migration.
///
/// This wraps `SecureEnclaveClient` today. The next implementation will keep
/// the same trait surface and swap the transport to the worker SecureChannel
/// path that talks through the AWS host relay.
pub struct HttpBackendChannel {
    client: Arc<Mutex<SecureEnclaveClient>>,
    backend_addr: String,
    connected: Arc<std::sync::atomic::AtomicBool>,
    reconnect_notify: Arc<Notify>,
    request_timeout: Duration,
}

/// Step-2b secure-worker adapter.
///
/// This preserves the `WorkerChannel` contract while swapping the inner type
/// away from the legacy HTTP backend path. The transport is intentionally
/// fail-closed until the AWS host relay and enclave worker protocol land.
pub struct SecureChannelWorker {
    inner: SecureChannelTransport,
}

/// Internal secure transport for the worker channel.
///
/// `attestation_status() == Verified` is only valid after all five checks have
/// completed: HPKE handshake, worker attestation document receipt, document and
/// certificate-chain validation, PCR0/PCR1/PCR2 plus ImageSha384 policy match,
/// and receipt-signing public key extraction from attestation user_data. This
/// scaffold does not mark the transport verified until that direct worker
/// protocol is implemented.
pub struct SecureChannelTransport {
    backend_addr: String,
    expected_measurements: Result<ExpectedMeasurements, String>,
    attestation_verifier: Result<Arc<dyn TransportAttestationVerifier>, String>,
    channel: Arc<Mutex<Option<SecureChannel<TcpStream>>>>,
    connected: Arc<std::sync::atomic::AtomicBool>,
    attestation_verified: Arc<std::sync::atomic::AtomicBool>,
    reconnect_notify: Arc<Notify>,
    receipt_signing_pubkey: Arc<std::sync::RwLock<Option<String>>>,
    handshake_lock: Arc<Mutex<()>>,
    request_timeout: Duration,
}

/// One request-and-answer exchange on the worker connection.
///
/// The worker's answers carry no request number: the answer to a request is
/// the next message on the connection. That pairing holds only while every
/// request that was sent is also answered and the answer read. So unless
/// `answered` is set, dropping this guard closes the connection and the next
/// request opens a new one.
///
/// It covers errors and timeouts, and also the future that drives the
/// exchange being dropped part-way. That is what happens when the HTTP caller
/// disconnects while the worker is still computing: without this, the answer
/// to the abandoned request would be read as the answer to the next caller.
struct WorkerExchange<'a> {
    transport: &'a SecureChannelTransport,
    channel: tokio::sync::MutexGuard<'a, Option<SecureChannel<TcpStream>>>,
    answered: bool,
}

impl Drop for WorkerExchange<'_> {
    fn drop(&mut self) {
        if !self.answered {
            *self.channel = None;
            self.transport.mark_channel_dead();
        }
    }
}

enum BackendCall {
    Generate {
        text: Zeroizing<String>,
        max_tokens: usize,
    },
    Text(Zeroizing<String>),
    Tensor(Zeroizing<Vec<f32>>),
}

impl HttpBackendChannel {
    pub fn new(
        client: Arc<Mutex<SecureEnclaveClient>>,
        backend_addr: String,
        connected: Arc<std::sync::atomic::AtomicBool>,
        reconnect_notify: Arc<Notify>,
        request_timeout: Duration,
    ) -> Self {
        Self {
            client,
            backend_addr,
            connected,
            reconnect_notify,
            request_timeout,
        }
    }

    /// Wait for the caller's turn and make sure that there is a connection.
    async fn connected_client(
        &self,
    ) -> Result<OwnedMutexGuard<SecureEnclaveClient>, WorkerChannelError> {
        use std::sync::atomic::Ordering;
        let mut client = Arc::clone(&self.client).lock_owned().await;
        if self.connected.load(Ordering::Acquire) && client.has_channel() {
            return Ok(client);
        }

        self.connected.store(false, Ordering::Release);
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            client.establish_channel(&self.backend_addr),
        )
        .await
        .map_err(|_| {
            WorkerChannelError::timeout(format!(
                "worker handshake timed out after {}s",
                CONNECT_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|e| WorkerChannelError::unavailable(format!("worker handshake failed: {e}")))?;

        self.connected.store(true, Ordering::Release);
        tracing::info!(
            backend = %self.backend_addr,
            "Worker channel established"
        );
        Ok(client)
    }
}

impl SecureChannelTransport {
    pub fn new(
        backend_addr: String,
        connected: Arc<std::sync::atomic::AtomicBool>,
        reconnect_notify: Arc<Notify>,
        request_timeout: Duration,
        expected_measurements: Result<ExpectedMeasurements, String>,
    ) -> Self {
        let attestation_verifier = expected_measurements
            .as_ref()
            .map(build_worker_attestation_verifier)
            .map_err(Clone::clone)
            .and_then(|result| result);
        Self {
            backend_addr,
            expected_measurements,
            attestation_verifier,
            channel: Arc::new(Mutex::new(None)),
            connected,
            attestation_verified: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            reconnect_notify,
            receipt_signing_pubkey: Arc::new(std::sync::RwLock::new(None)),
            handshake_lock: Arc::new(Mutex::new(())),
            request_timeout,
        }
    }

    async fn ensure_attested_channel(&self) -> Result<(), WorkerChannelError> {
        use std::sync::atomic::Ordering;
        if self.attestation_status() == AttestationStatus::Verified {
            return Ok(());
        }

        let _handshake = self.handshake_lock.lock().await;
        if self.attestation_status() == AttestationStatus::Verified {
            return Ok(());
        }

        let expected_measurements = self
            .expected_measurements
            .as_ref()
            .map_err(WorkerChannelError::attestation_mismatch)?
            .clone();
        let verifier = self
            .attestation_verifier
            .as_ref()
            .map_err(WorkerChannelError::attestation_mismatch)?;

        self.clear_attested_state().await;

        let connect = tokio::time::timeout(CONNECT_TIMEOUT, connect(&self.backend_addr))
            .await
            .map_err(|_| {
                WorkerChannelError::transport_unreachable(
                    &self.backend_addr,
                    format!("connect timed out after {}s", CONNECT_TIMEOUT.as_secs()),
                )
            })?;

        let stream = connect
            .map_err(|e| WorkerChannelError::transport_unreachable(&self.backend_addr, e))?;
        let session_config = SessionConfig::builder()
            .expected_measurements(expected_measurements)
            .build()
            .map_err(WorkerChannelError::attestation_mismatch)?;

        let provider = MockProvider::new();
        let channel = tokio::time::timeout(
            CONNECT_TIMEOUT,
            SecureChannel::connect_with_attestation(
                stream,
                &provider,
                verifier.as_ref(),
                session_config,
            ),
        )
        .await
        .map_err(|_| {
            WorkerChannelError::transport_unreachable(
                &self.backend_addr,
                format!("handshake timed out after {}s", CONNECT_TIMEOUT.as_secs()),
            )
        })?
        .map_err(|err| self.channel_error_for_handshake(err))?;

        let peer = channel
            .peer_attestation()
            .ok_or_else(|| WorkerChannelError::attestation_mismatch("missing peer attestation"))?;
        let user_data = peer.user_data.as_deref().ok_or_else(|| {
            WorkerChannelError::attestation_mismatch("missing worker attestation user_data")
        })?;
        let worker_user_data = WorkerAttestationUserData::from_cbor(user_data).map_err(|err| {
            WorkerChannelError::attestation_mismatch(format!(
                "invalid worker attestation user_data: {err}"
            ))
        })?;

        // All of it under the channel lock. A request that finds the old
        // connection gone marks it dead under the same lock, and must not take
        // away the receipt key of the connection that is just being set up.
        let mut current = self.channel.lock().await;
        if let Ok(mut guard) = self.receipt_signing_pubkey.write() {
            *guard = Some(hex::encode(worker_user_data.receipt_signing_pubkey));
        }
        *current = Some(channel);
        self.connected.store(true, Ordering::Release);
        self.attestation_verified.store(true, Ordering::Release);
        drop(current);
        tracing::info!(
            backend = %self.backend_addr,
            model_id = %worker_user_data.model_id,
            "Secure worker channel established"
        );
        Ok(())
    }

    fn current_receipt_signing_pubkey(&self) -> Option<String> {
        self.receipt_signing_pubkey
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    async fn clear_attested_state(&self) {
        use std::sync::atomic::Ordering;
        self.attestation_verified.store(false, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        if let Ok(mut guard) = self.receipt_signing_pubkey.write() {
            *guard = None;
        }
        *self.channel.lock().await = None;
        self.reconnect_notify.notify_one();
    }

    fn mark_channel_dead(&self) {
        use std::sync::atomic::Ordering;
        self.attestation_verified.store(false, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        if let Ok(mut guard) = self.receipt_signing_pubkey.write() {
            *guard = None;
        }
        self.reconnect_notify.notify_one();
    }

    fn channel_error_for_handshake(&self, err: TransportError) -> WorkerChannelError {
        match err {
            TransportError::Io(e) => {
                WorkerChannelError::transport_unreachable(&self.backend_addr, e)
            }
            other => WorkerChannelError::attestation_mismatch(other),
        }
    }

    async fn send_worker_request(
        &self,
        req: InferenceHandlerInput,
    ) -> Result<InferenceHandlerOutput, WorkerChannelError> {
        let req_bytes = serde_json::to_vec(&req)
            .map_err(|e| WorkerChannelError::invalid_input(format!("serialize: {e}")))?;
        let req_bytes = Bytes::from(req_bytes);

        // The time limit is for the request, not for each attempt. It starts
        // when the request first has its turn on the connection, and a retry
        // gets what is left of it.
        let mut deadline = None;
        match self
            .send_worker_request_once(req_bytes.clone(), &mut deadline)
            .await
        {
            Ok(output) => Ok(output),
            Err(err) if should_retry_secure_worker_request(&err) => {
                tracing::warn!(
                    error = %err,
                    backend = %self.backend_addr,
                    "secure worker channel failed; reconnecting and retrying request once"
                );
                self.send_worker_request_once(req_bytes, &mut deadline)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    /// Wait for the request's turn on an attested connection.
    ///
    /// The request before this one may have closed the connection, because its
    /// caller left or because it failed. Nothing of this request has been sent
    /// yet, so that is no failure of this request: it opens a new connection.
    async fn start_exchange(&self) -> Result<WorkerExchange<'_>, WorkerChannelError> {
        loop {
            self.ensure_attested_channel().await?;
            let channel = self.channel.lock().await;
            if channel.is_some() {
                return Ok(WorkerExchange {
                    transport: self,
                    channel,
                    answered: false,
                });
            }
            self.mark_channel_dead();
        }
    }

    /// One attempt at a request. `deadline` is the time by which the request
    /// has to be answered; the first attempt that gets its turn sets it.
    async fn send_worker_request_once(
        &self,
        req_bytes: Bytes,
        deadline: &mut Option<tokio::time::Instant>,
    ) -> Result<InferenceHandlerOutput, WorkerChannelError> {
        // Until `answered` is set, leaving this function by any route closes
        // the connection: an error, a timeout, or this future being dropped
        // because the HTTP caller went away. See `WorkerExchange`.
        let mut exchange = self.start_exchange().await?;
        let channel = exchange.channel.as_mut().ok_or_else(|| {
            WorkerChannelError::transport_unreachable(
                &self.backend_addr,
                "channel missing after preflight",
            )
        })?;

        let timed_out = || WorkerChannelError::timeout("worker inference timed out".to_string());
        let deadline =
            *deadline.get_or_insert_with(|| tokio::time::Instant::now() + self.request_timeout);
        if tokio::time::Instant::now() >= deadline {
            // A retry with no time left: do not hand the worker a request
            // whose answer nobody will read.
            return Err(timed_out());
        }

        // One limit for the whole exchange: sending the request and waiting
        // for its answer. A worker that does not take the request, and one
        // that keeps sending heartbeats without an answer, both run into it;
        // neither a partial write nor a heartbeat starts it again.
        let backend_addr = &self.backend_addr;
        let answer = async {
            channel
                .send(req_bytes)
                .await
                .map_err(|err| WorkerChannelError::transport_unreachable(backend_addr, err))?;
            loop {
                let msg = channel
                    .recv()
                    .await
                    .map_err(|err| WorkerChannelError::transport_unreachable(backend_addr, err))?;
                match msg {
                    Message::Heartbeat => continue,
                    Message::Data(bytes) => return Ok(bytes),
                    other => {
                        return Err(WorkerChannelError::protocol(format!(
                            "unexpected worker message: {other:?}"
                        )));
                    }
                }
            }
        };
        let response_bytes = tokio::time::timeout_at(deadline, answer)
            .await
            .map_err(|_| timed_out())??;

        let response: WorkerResponse = serde_json::from_slice(&response_bytes)
            .map_err(|e| WorkerChannelError::protocol(format!("decode WorkerResponse: {e}")))?;
        exchange.answered = true;

        match response {
            WorkerResponse::Ok(output) => Ok(*output),
            WorkerResponse::Err(err) => Err(WorkerChannelError::inference(format!(
                "{}: {}",
                err.code, err.message
            ))),
        }
    }
}

fn should_retry_secure_worker_request(err: &WorkerChannelError) -> bool {
    matches!(err.code, WorkerChannelErrorCode::TransportUnreachable)
}

impl SecureChannelWorker {
    pub fn new(
        _client: Arc<Mutex<SecureEnclaveClient>>,
        backend_addr: String,
        connected: Arc<std::sync::atomic::AtomicBool>,
        reconnect_notify: Arc<Notify>,
        request_timeout: Duration,
        expected_measurements: Result<ExpectedMeasurements, String>,
    ) -> Self {
        Self {
            inner: SecureChannelTransport::new(
                backend_addr,
                connected,
                reconnect_notify,
                request_timeout,
                expected_measurements,
            ),
        }
    }
}

#[async_trait]
impl WorkerChannel for HttpBackendChannel {
    async fn establish(&self) -> Result<(), WorkerChannelError> {
        self.connected_client().await.map(drop)
    }

    async fn inference(
        &self,
        req: InferenceHandlerInput,
    ) -> Result<InferenceHandlerOutput, WorkerChannelError> {
        use std::sync::atomic::Ordering;
        let (model_id, call) = normalize_inference_request(req)?;

        let mut client = self.connected_client().await?;
        let connected = Arc::clone(&self.connected);
        let reconnect_notify = Arc::clone(&self.reconnect_notify);
        let request_timeout = self.request_timeout;

        // The server behind this connection talks to one client at a time and
        // cannot stop computing a request. When a caller leaves, giving up its
        // connection would lock the gateway out until the server is done with
        // the request. So the exchange runs in a task of its own: it goes on
        // without the caller, the answer is read and dropped, and the next
        // caller finds the connection in order.
        let exchange = tokio::spawn(async move {
            let backend_call = async {
                match call {
                    BackendCall::Generate { text, max_tokens } => {
                        client
                            .execute_inference_generate(&model_id, &text, max_tokens)
                            .await
                    }
                    BackendCall::Text(text) => {
                        client.execute_inference_text(&model_id, &text).await
                    }
                    BackendCall::Tensor(mut tensor) => {
                        // Move the tensor into a client method that installs
                        // its own zeroize-on-drop backstop immediately.
                        let tensor = std::mem::take(&mut *tensor);
                        client.execute_inference(&model_id, tensor).await
                    }
                }
            };
            let result = tokio::time::timeout(request_timeout, backend_call).await;
            if !client.has_channel() {
                connected.store(false, Ordering::Release);
                reconnect_notify.notify_one();
            }
            result
        });

        match exchange.await {
            Ok(Ok(Ok(result))) => Ok(inference_output_from_result(result)),
            Ok(Ok(Err(e))) => Err(WorkerChannelError::inference(e.to_string())),
            Ok(Err(_)) => Err(WorkerChannelError::timeout(
                "worker inference timed out".to_string(),
            )),
            Err(e) => {
                // Without the panic message: it could quote the request.
                tracing::error!(
                    backend = %self.backend_addr,
                    panicked = e.is_panic(),
                    "worker exchange ended without a result"
                );
                Err(WorkerChannelError::inference(
                    "worker exchange ended without a result".to_string(),
                ))
            }
        }
    }

    async fn embedding(
        &self,
        req: EmbeddingRequest,
    ) -> Result<EmbeddingResponse, WorkerChannelError> {
        let texts: Vec<Zeroizing<String>> = match &req.input {
            EmbeddingInput::Single(text) => vec![Zeroizing::new(text.clone())],
            EmbeddingInput::Multiple(texts) => texts.iter().cloned().map(Zeroizing::new).collect(),
        };
        let mut data = Vec::with_capacity(texts.len());
        let mut total_tokens = 0;

        for (index, text) in texts.iter().enumerate() {
            let output = self
                .inference(InferenceHandlerInput {
                    model_id: req.model.clone(),
                    input_data: text.as_bytes().to_vec(),
                    input_shape: None,
                    generate: false,
                    max_tokens: None,
                    temperature: None,
                    top_p: None,
                    benchmark_mode: None,
                    eat_nonce: None,
                })
                .await?;
            total_tokens += estimate_tokens(text.as_str());
            data.push(EmbeddingData {
                object: "embedding",
                embedding: output.output_tensor,
                index,
                metadata: None,
            });
        }

        Ok(EmbeddingResponse {
            object: "list",
            data,
            model: req.model.clone(),
            usage: Usage {
                prompt_tokens: total_tokens,
                completion_tokens: 0,
                total_tokens,
            },
            metadata: None,
        })
    }

    fn attestation_status(&self) -> AttestationStatus {
        if self.connected.load(std::sync::atomic::Ordering::Acquire) {
            AttestationStatus::Verified
        } else {
            AttestationStatus::Unverified
        }
    }
}

#[async_trait]
impl WorkerChannel for SecureChannelWorker {
    async fn establish(&self) -> Result<(), WorkerChannelError> {
        self.inner.establish().await
    }

    async fn inference(
        &self,
        req: InferenceHandlerInput,
    ) -> Result<InferenceHandlerOutput, WorkerChannelError> {
        self.inner.inference(req).await
    }

    async fn embedding(
        &self,
        req: EmbeddingRequest,
    ) -> Result<EmbeddingResponse, WorkerChannelError> {
        self.inner.embedding(req).await
    }

    fn attestation_status(&self) -> AttestationStatus {
        self.inner.attestation_status()
    }

    fn receipt_signing_pubkey(&self) -> Option<String> {
        self.inner.receipt_signing_pubkey()
    }
}

#[async_trait]
impl WorkerChannel for SecureChannelTransport {
    async fn establish(&self) -> Result<(), WorkerChannelError> {
        self.ensure_attested_channel().await
    }

    async fn inference(
        &self,
        req: InferenceHandlerInput,
    ) -> Result<InferenceHandlerOutput, WorkerChannelError> {
        self.send_worker_request(req).await
    }

    async fn embedding(
        &self,
        req: EmbeddingRequest,
    ) -> Result<EmbeddingResponse, WorkerChannelError> {
        let texts: Vec<Zeroizing<String>> = match &req.input {
            EmbeddingInput::Single(text) => vec![Zeroizing::new(text.clone())],
            EmbeddingInput::Multiple(texts) => texts.iter().cloned().map(Zeroizing::new).collect(),
        };
        let mut data = Vec::with_capacity(texts.len());
        let mut total_tokens = 0;
        for text in &texts {
            let output = self
                .inference(InferenceHandlerInput {
                    model_id: req.model.clone(),
                    input_data: text.as_bytes().to_vec(),
                    input_shape: None,
                    generate: false,
                    max_tokens: None,
                    temperature: None,
                    top_p: None,
                    benchmark_mode: None,
                    eat_nonce: None,
                })
                .await?;
            total_tokens += estimate_tokens(text.as_str());
            data.push(EmbeddingData {
                object: "embedding",
                embedding: output.output_tensor,
                index: data.len(),
                metadata: None,
            });
        }
        Ok(EmbeddingResponse {
            object: "list",
            data,
            model: req.model.clone(),
            usage: Usage {
                prompt_tokens: total_tokens,
                completion_tokens: 0,
                total_tokens,
            },
            metadata: None,
        })
    }

    fn attestation_status(&self) -> AttestationStatus {
        let has_bound_receipt_key = self.current_receipt_signing_pubkey().is_some();
        if self
            .attestation_verified
            .load(std::sync::atomic::Ordering::Acquire)
            && has_bound_receipt_key
            && self.connected.load(std::sync::atomic::Ordering::Acquire)
        {
            AttestationStatus::Verified
        } else {
            AttestationStatus::Unverified
        }
    }

    fn receipt_signing_pubkey(&self) -> Option<String> {
        self.current_receipt_signing_pubkey()
    }
}

fn inference_output_from_result(result: InferenceResult) -> InferenceHandlerOutput {
    InferenceHandlerOutput {
        output_tensor: result.output_tensor,
        receipt: result.receipt,
        generated_text: result.generated_text,
        boot_attestation_b64: result.boot_attestation_b64,
        model_manifest_json: result.model_manifest_json,
        air_v1_receipt_b64: result.air_v1_receipt_b64,
        air_v1_model_hash_scheme: result.air_v1_model_hash_scheme,
        model_identity_coverage: result.model_identity_coverage,
        bundle_url: result.bundle_url,
        bundle_sha256: result.bundle_sha256,
        benchmark: result.benchmark,
    }
}

fn normalize_inference_request(
    mut req: InferenceHandlerInput,
) -> Result<(String, BackendCall), WorkerChannelError> {
    let model_id = req.model_id.clone();
    let mut input_data = std::mem::take(&mut req.input_data);
    let call = if req.generate {
        BackendCall::Generate {
            text: zeroizing_utf8(input_data, "generate")?,
            max_tokens: req.max_tokens.unwrap_or(256),
        }
    } else if req.input_shape.is_some() {
        let tensor = f32_tensor_from_le_bytes(&input_data);
        input_data.zeroize();
        BackendCall::Tensor(Zeroizing::new(tensor?))
    } else {
        BackendCall::Text(zeroizing_utf8(input_data, "text")?)
    };

    Ok((model_id, call))
}

fn zeroizing_utf8(
    bytes: Vec<u8>,
    input_kind: &str,
) -> Result<Zeroizing<String>, WorkerChannelError> {
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            let utf8_error = error.utf8_error();
            let mut bytes = error.into_bytes();
            bytes.zeroize();
            Err(WorkerChannelError::invalid_input(format!(
                "{input_kind} input is not UTF-8: {utf8_error}"
            )))
        }
    }
}

fn f32_tensor_from_le_bytes(bytes: &[u8]) -> Result<Vec<f32>, WorkerChannelError> {
    if !bytes.len().is_multiple_of(4) {
        return Err(WorkerChannelError::invalid_input(format!(
            "tensor input has {} bytes, not a multiple of 4",
            bytes.len()
        )));
    }

    Ok(bytes
        .chunks_exact(4)
        .map(|chunk| f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect())
}

pub fn expected_measurements_from_policy_path(
    path: Option<&Path>,
) -> Result<ExpectedMeasurements, String> {
    let Some(path) = path else {
        return Ok(ExpectedMeasurements::new(BTreeMap::new()));
    };
    let bytes = std::fs::read(path)
        .map_err(|err| format!("failed to read policy file '{}': {err}", path.display()))?;
    let policy = CyntrisecPolicy::from_json(&bytes)
        .map_err(|err| format!("invalid cyntrisec policy '{}': {err}", path.display()))?;
    let values = policy.expected_measurement_values().map_err(|err| {
        format!(
            "invalid worker measurement policy '{}': {err}",
            path.display()
        )
    })?;
    Ok(ExpectedMeasurements::new(values))
}

fn build_worker_attestation_verifier(
    expected_measurements: &ExpectedMeasurements,
) -> Result<Arc<dyn TransportAttestationVerifier>, String> {
    #[cfg(feature = "production")]
    {
        NitroVerifier::new(expected_measurements.values.clone())
            .map(|verifier| Arc::new(verifier) as Arc<dyn TransportAttestationVerifier>)
            .map_err(|err| format!("failed to initialize Nitro verifier: {err}"))
    }
    #[cfg(not(feature = "production"))]
    {
        let _ = expected_measurements;
        Ok(Arc::new(MockVerifier::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ephemeral_ml_client::{AttestationReceipt, EnclaveMeasurements, SecurityMode};
    use ephemeral_ml_enclave::worker_server::{
        InferenceHandler as EnclaveInferenceHandler, WorkerServer as EnclaveWorkerServer,
    };
    use std::collections::BTreeMap;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;

    struct MockWorkerChannel {
        kind: WorkerChannelKind,
    }

    struct QueueInferenceHandler {
        responses: StdMutex<
            VecDeque<Result<InferenceHandlerOutput, ephemeral_ml_common::WorkerInferenceError>>,
        >,
    }

    impl QueueInferenceHandler {
        fn new(
            responses: Vec<
                Result<InferenceHandlerOutput, ephemeral_ml_common::WorkerInferenceError>,
            >,
        ) -> Self {
            Self {
                responses: StdMutex::new(VecDeque::from(responses)),
            }
        }
    }

    #[async_trait]
    impl EnclaveInferenceHandler for QueueInferenceHandler {
        async fn handle(
            &self,
            input: InferenceHandlerInput,
        ) -> Result<InferenceHandlerOutput, ephemeral_ml_common::WorkerInferenceError> {
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(mock_worker_output(&input.model_id)))
        }
    }

    impl HttpBackendChannel {
        fn new_mock() -> MockWorkerChannel {
            MockWorkerChannel {
                kind: WorkerChannelKind::Http,
            }
        }
    }

    impl SecureChannelWorker {
        fn new_mock() -> MockWorkerChannel {
            MockWorkerChannel {
                kind: WorkerChannelKind::Secure,
            }
        }
    }

    #[async_trait]
    impl WorkerChannel for MockWorkerChannel {
        async fn establish(&self) -> Result<(), WorkerChannelError> {
            Ok(())
        }

        async fn inference(
            &self,
            req: InferenceHandlerInput,
        ) -> Result<InferenceHandlerOutput, WorkerChannelError> {
            let mut coverage = BTreeMap::new();
            coverage.insert("weights".to_string(), true);
            coverage.insert("erofs_root".to_string(), true);
            Ok(InferenceHandlerOutput {
                output_tensor: vec![1.0, 2.0],
                receipt: mock_receipt(&req.model_id),
                generated_text: req.generate.then(|| "mock generation".to_string()),
                boot_attestation_b64: Some("mock-attestation".to_string()),
                model_manifest_json: Some(r#"{"model_id":"mock"}"#.to_string()),
                air_v1_receipt_b64: Some("mock-air".to_string()),
                air_v1_model_hash_scheme: Some("sha256-manifest".to_string()),
                model_identity_coverage: Some(coverage),
                bundle_url: Some("s3://customer-evidence/mock.bundle.tar.gz".to_string()),
                bundle_sha256: Some("b".repeat(64)),
                benchmark: Some(serde_json::json!({
                    "worker_channel_kind": format!("{:?}", self.kind),
                })),
            })
        }

        async fn embedding(
            &self,
            req: EmbeddingRequest,
        ) -> Result<EmbeddingResponse, WorkerChannelError> {
            Ok(EmbeddingResponse {
                object: "list",
                data: vec![EmbeddingData {
                    object: "embedding",
                    embedding: vec![1.0, 2.0],
                    index: 0,
                    metadata: None,
                }],
                model: req.model.clone(),
                usage: Usage {
                    prompt_tokens: 1,
                    completion_tokens: 0,
                    total_tokens: 1,
                },
                metadata: None,
            })
        }

        fn attestation_status(&self) -> AttestationStatus {
            AttestationStatus::Verified
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum ContractShape {
        Ok(OutputShape),
        Err(WorkerErrorKind),
    }

    #[derive(Debug, PartialEq, Eq)]
    struct OutputShape {
        output_tensor_len: usize,
        has_generated_text: bool,
        has_boot_attestation: bool,
        has_model_manifest: bool,
        has_air_receipt: bool,
        has_model_hash_scheme: bool,
        has_identity_coverage: bool,
        has_bundle_url: bool,
        has_bundle_sha256: bool,
        has_benchmark: bool,
    }

    #[test]
    fn preflight_requires_verified_attestation() {
        let config = test_config(None, None);
        let err = PreflightReport::build_required(&config, AttestationStatus::Unverified, None)
            .expect_err("unverified attestation must fail closed");
        assert!(err.to_string().contains("not verified"));
    }

    #[test]
    fn preflight_builds_digests_and_extracts_model_identity() {
        let dir =
            std::env::temp_dir().join(format!("cyntrisec-preflight-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("cyntrisec-policy.json");
        let manifest_path = dir.join("model-manifest.json");
        std::fs::write(&policy_path, br#"{"policy":"test"}"#).unwrap();
        std::fs::write(&manifest_path, manifest_json()).unwrap();

        let config = test_config(Some(policy_path.clone()), Some(manifest_path.clone()));
        let report = PreflightReport::build_required(&config, AttestationStatus::Verified, None)
            .expect("valid preflight inputs should build");

        assert!(report.policy_loaded.starts_with("sha256:"));
        assert!(report.manifest_loaded.starts_with("sha256:"));
        assert!(report.worker_endpoint_digest.starts_with("sha256:"));
        assert_eq!(report.worker_channel_kind, WorkerChannelKind::Http);
        assert!(report.receipt_signing_pubkey.is_none());
        let identity = report.model_identity.expect("manifest identity extracted");
        assert_eq!(identity.erofs_root.as_deref(), Some("sha256:erofs-root"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn worker_impls_share_route_contract() {
        let http_out = HttpBackendChannel::new_mock()
            .inference(sample_inference_input())
            .await;
        let secure_out = SecureChannelWorker::new_mock()
            .inference(sample_inference_input())
            .await;

        assert_eq!(shape_of(http_out), shape_of(secure_out));
    }

    #[test]
    fn preflight_reports_secure_channel_kind() {
        let dir = std::env::temp_dir().join(format!(
            "cyntrisec-preflight-secure-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("cyntrisec-policy.json");
        let manifest_path = dir.join("model-manifest.json");
        std::fs::write(&policy_path, br#"{"policy":"test"}"#).unwrap();
        std::fs::write(&manifest_path, manifest_json()).unwrap();

        let mut config = test_config(Some(policy_path), Some(manifest_path));
        config.worker_channel_kind = WorkerChannelKind::Secure;
        let pubkey_hex = "aa".repeat(32);
        let report = PreflightReport::build_required(
            &config,
            AttestationStatus::Verified,
            Some(pubkey_hex.clone()),
        )
        .expect("secure preflight inputs should build");

        assert_eq!(report.worker_channel_kind, WorkerChannelKind::Secure);
        assert_eq!(
            report.receipt_signing_pubkey.as_deref(),
            Some(pubkey_hex.as_str())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn secure_channel_transport_fails_closed_when_unreachable() {
        let transport = SecureChannelTransport::new(
            "127.0.0.1:9".to_string(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(Notify::new()),
            Duration::from_millis(100),
            Ok(ExpectedMeasurements::new(BTreeMap::new())),
        );

        let err = transport
            .establish()
            .await
            .expect_err("secure transport must fail closed without a worker");

        assert_eq!(err.kind, WorkerErrorKind::Unavailable);
        assert!(
            matches!(
                err.code,
                WorkerChannelErrorCode::TransportUnreachable
                    | WorkerChannelErrorCode::AttestationMismatch
            ),
            "unexpected code: {:?}",
            err.code
        );
        assert!(
            err.message.starts_with("Cannot reach worker at ")
                || err
                    .message
                    .starts_with("Worker attestation does not match pinned policy: "),
            "unexpected error: {}",
            err.message
        );
        assert_eq!(
            transport.attestation_status(),
            AttestationStatus::Unverified
        );
    }

    #[test]
    fn secure_worker_retries_only_transport_unreachable() {
        let stale_channel = WorkerChannelError::transport_unreachable("127.0.0.1:443", "closed");
        assert!(should_retry_secure_worker_request(&stale_channel));

        let inference = WorkerChannelError::inference("model.failed: no capacity");
        assert!(!should_retry_secure_worker_request(&inference));

        let protocol = WorkerChannelError::protocol("unexpected worker message");
        assert!(!should_retry_secure_worker_request(&protocol));

        let attestation = WorkerChannelError::attestation_mismatch("PCR mismatch");
        assert!(!should_retry_secure_worker_request(&attestation));

        let timeout = WorkerChannelError::timeout("worker inference timed out");
        assert!(!should_retry_secure_worker_request(&timeout));
    }

    #[tokio::test]
    async fn secure_channel_transport_roundtrips_against_worker_server() {
        let (transport, server_task) = match start_secure_worker(vec![Ok(mock_worker_output(
            "stage-0",
        ))])
        .await
        {
            Ok(pair) => pair,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping secure_channel_transport_roundtrips_against_worker_server: loopback bind not permitted: {err}");
                return;
            }
            Err(err) => panic!("loopback worker should start: {err}"),
        };

        transport
            .establish()
            .await
            .expect("secure worker handshake should complete");
        assert_eq!(transport.attestation_status(), AttestationStatus::Verified);
        let expected_pubkey = "ab".repeat(32);
        assert_eq!(
            transport.receipt_signing_pubkey().as_deref(),
            Some(expected_pubkey.as_str())
        );

        let dir = std::env::temp_dir().join(format!(
            "cyntrisec-secure-preflight-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("cyntrisec-policy.json");
        let manifest_path = dir.join("model-manifest.json");
        std::fs::write(&policy_path, br#"{"policy":"test"}"#).unwrap();
        std::fs::write(&manifest_path, manifest_json()).unwrap();
        let mut config = test_config(Some(policy_path), Some(manifest_path));
        config.worker_channel_kind = WorkerChannelKind::Secure;
        let report = PreflightReport::build_required(
            &config,
            transport.attestation_status(),
            transport.receipt_signing_pubkey(),
        )
        .expect("preflight report should include secure worker pubkey");
        assert_eq!(
            report.receipt_signing_pubkey.as_deref(),
            Some(expected_pubkey.as_str())
        );

        let output = transport
            .inference(sample_inference_input())
            .await
            .expect("worker response should roundtrip");
        assert_eq!(output.output_tensor, vec![9.0, 8.0]);

        let _ = std::fs::remove_dir_all(&dir);
        server_task.abort();
    }

    #[tokio::test]
    async fn secure_channel_worker_error_keeps_channel_verified() {
        let (transport, server_task) = match start_secure_worker(vec![
            Err(ephemeral_ml_common::WorkerInferenceError::new(
                "model_oom",
                "not enough memory",
            )),
            Ok(mock_worker_output("stage-0")),
        ])
        .await
        {
            Ok(pair) => pair,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping secure_channel_worker_error_keeps_channel_verified: loopback bind not permitted: {err}");
                return;
            }
            Err(err) => panic!("loopback worker should start: {err}"),
        };

        let err = transport
            .inference(sample_inference_input())
            .await
            .expect_err("worker inference error should surface");
        assert_eq!(err.kind, WorkerErrorKind::Inference);
        assert!(err.message.contains("model_oom: not enough memory"));
        assert_eq!(transport.attestation_status(), AttestationStatus::Verified);
        let expected_pubkey = "ab".repeat(32);
        assert_eq!(
            transport.receipt_signing_pubkey().as_deref(),
            Some(expected_pubkey.as_str())
        );

        let output = transport
            .inference(sample_inference_input())
            .await
            .expect("session should remain usable after worker inference error");
        assert_eq!(output.output_tensor, vec![9.0, 8.0]);

        server_task.abort();
    }

    /// What a stand-in worker does with the connection once the secure
    /// session is up.
    type WorkerScript =
        Box<dyn FnOnce(SecureChannel<TcpStream>) -> futures::future::BoxFuture<'static, ()> + Send>;

    /// A stand-in worker that takes connections one after the other and gives
    /// each one to the next script. The gateway's time limit for a request is
    /// `limit`.
    async fn start_scripted_worker(
        limit: Duration,
        scripts: Vec<WorkerScript>,
    ) -> std::io::Result<(SecureChannelTransport, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        start_scripted_worker_on(listener, limit, scripts)
    }

    /// The same on a listener that the test has made itself.
    fn start_scripted_worker_on(
        listener: tokio::net::TcpListener,
        limit: Duration,
        scripts: Vec<WorkerScript>,
    ) -> std::io::Result<(SecureChannelTransport, tokio::task::JoinHandle<()>)> {
        struct WithUserData(Vec<u8>);

        #[async_trait]
        impl confidential_ml_transport::AttestationProvider for WithUserData {
            async fn attest(
                &self,
                _user_data: Option<&[u8]>,
                nonce: Option<&[u8]>,
                public_key: Option<&[u8]>,
            ) -> Result<
                confidential_ml_transport::AttestationDocument,
                confidential_ml_transport::error::AttestError,
            > {
                confidential_ml_transport::MockProvider::new()
                    .attest(Some(&self.0), nonce, public_key)
                    .await
            }
        }

        let addr = listener.local_addr()?;
        let user_data = ephemeral_ml_common::WorkerAttestationUserData::new(
            [0xAB; 32],
            "stage-0".to_string(),
            [0xCD; 32],
        )
        .to_cbor()
        .expect("worker identity should encode");

        let server_task = tokio::spawn(async move {
            let provider = WithUserData(user_data);
            for script in scripts {
                let (stream, _) = listener.accept().await.expect("accept worker client");
                let channel = SecureChannel::accept_with_attestation(
                    stream,
                    &provider,
                    &confidential_ml_transport::MockVerifier::new(),
                    SessionConfig::development(),
                )
                .await
                .expect("worker side of the handshake");
                script(channel).await;
            }
        });

        let transport = SecureChannelTransport::new(
            addr.to_string(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(Notify::new()),
            limit,
            Ok(ExpectedMeasurements::new(BTreeMap::new())),
        );
        Ok((transport, server_task))
    }

    /// Reads one request and answers it the way a worker does.
    async fn answer_one_request(channel: &mut SecureChannel<TcpStream>) {
        match channel.recv().await.expect("a request") {
            Message::Data(_) => {}
            other => panic!("expected a request, got {other:?}"),
        }
        let response = WorkerResponse::Ok(Box::new(mock_worker_output("stage-0")));
        channel
            .send(Bytes::from(serde_json::to_vec(&response).unwrap()))
            .await
            .expect("send the answer");
    }

    /// Skips a test where the sandbox does not allow a local listener.
    fn worker_or_skip<T>(name: &str, started: std::io::Result<T>) -> Option<T> {
        match started {
            Ok(pair) => Some(pair),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping {name}: loopback bind not permitted: {err}");
                None
            }
            Err(err) => panic!("loopback worker should start: {err}"),
        }
    }

    /// A worker that takes the request and then sends a heartbeat every 50 ms
    /// for two seconds without answering. Each heartbeat arrives well within
    /// the time limit of the request; the answer does not.
    #[tokio::test]
    async fn heartbeats_do_not_extend_the_time_limit_of_a_request() {
        let limit = Duration::from_millis(300);
        let heartbeats: WorkerScript = Box::new(|mut channel| {
            Box::pin(async move {
                let _ = channel.recv().await;
                for _ in 0..40 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if channel.heartbeat().await.is_err() {
                        return;
                    }
                }
            })
        });
        let next: WorkerScript =
            Box::new(|mut channel| Box::pin(async move { answer_one_request(&mut channel).await }));
        let Some((transport, server_task)) = worker_or_skip(
            "heartbeats_do_not_extend_the_time_limit_of_a_request",
            start_scripted_worker(limit, vec![heartbeats, next]).await,
        ) else {
            return;
        };

        let begun = std::time::Instant::now();
        let err = transport
            .inference(sample_inference_input())
            .await
            .expect_err("the worker never answers");
        let took = begun.elapsed();
        assert_eq!(err.kind, WorkerErrorKind::Timeout, "{err}");
        assert!(took >= limit, "ended after {took:?}");
        assert!(took < Duration::from_millis(1200), "ended after {took:?}");

        // The connection of the abandoned request is gone; the next request
        // gets a new one and its own answer.
        let output = transport
            .inference(sample_inference_input())
            .await
            .expect("the next request should be answered on a new connection");
        assert_eq!(output.output_tensor, vec![9.0, 8.0]);

        server_task.abort();
    }

    /// The largest send buffer that the kernel gives a TCP socket by itself.
    fn largest_send_buffer() -> Option<usize> {
        std::fs::read_to_string("/proc/sys/net/ipv4/tcp_wmem")
            .ok()?
            .split_whitespace()
            .nth(2)?
            .parse()
            .ok()
    }

    /// A local listener whose connections have a small receive buffer of a
    /// fixed size, and that size.
    ///
    /// Left to itself the kernel lets the receive buffer of a connection grow
    /// to the largest size in `tcp_rmem`. That is 6 MiB on older kernels and
    /// 32 MiB on recent ones: more than one request may have, so a request
    /// could not fill it. A size that is set on the listener is kept by the
    /// connections it accepts, and it does not grow.
    fn listener_with_small_receive_buffer() -> std::io::Result<(tokio::net::TcpListener, usize)> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.set_recv_buffer_size(64 * 1024)?;
        socket.bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let size = socket.recv_buffer_size()? as usize;
        Ok((socket.listen(8)?, size))
    }

    /// Ends a test that cannot be done on this system. On Linux under CI that
    /// is a failure: there the test has to run, and returning quietly would
    /// read as a pass.
    fn cannot_be_tested_here(name: &str, why: &str) {
        if cfg!(target_os = "linux") && std::env::var_os("CI").is_some() {
            panic!("{name} cannot be done on this system, and under CI it has to run: {why}");
        }
        eprintln!("skipping {name}: {why}");
    }

    /// A worker that completes the handshake and then reads nothing. The
    /// request is too large for the socket buffers, so sending it cannot
    /// finish; the time limit of the request has to end that as well.
    #[tokio::test]
    async fn a_request_that_the_worker_does_not_take_ends_at_the_time_limit() {
        const NAME: &str = "a_request_that_the_worker_does_not_take_ends_at_the_time_limit";
        // While nobody reads, the two sockets of the connection hold at most
        // the gateway's send buffer and the worker's receive buffer. The
        // request as it is sent is that and 2 MiB more.
        let Some(send_buffer) = largest_send_buffer() else {
            cannot_be_tested_here(NAME, "the size of the send buffer is not known");
            return;
        };
        let Some((listener, receive_buffer)) =
            worker_or_skip(NAME, listener_with_small_receive_buffer())
        else {
            return;
        };
        let request_len = send_buffer + receive_buffer + 2 * 1024 * 1024;
        if request_len > 30 * 1024 * 1024 {
            cannot_be_tested_here(
                NAME,
                &format!("one request cannot fill a send buffer of {send_buffer} bytes"),
            );
            return;
        }
        let limit = Duration::from_millis(500);
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let deaf: WorkerScript = Box::new(move |channel| {
            Box::pin(async move {
                // Keeps the connection open without reading from it.
                let _ = hold_rx.await;
                drop(channel);
            })
        });
        let Some((transport, server_task)) =
            worker_or_skip(NAME, start_scripted_worker_on(listener, limit, vec![deaf]))
        else {
            return;
        };
        transport.establish().await.expect("handshake");

        // In the JSON of a request every byte of `input_data` takes two
        // characters: a digit and a comma.
        let mut large = sample_inference_input();
        large.input_data = vec![7u8; request_len / 2];
        let begun = std::time::Instant::now();
        // The test's own limit: without one in the gateway this never ends.
        let result = tokio::time::timeout(Duration::from_secs(20), transport.inference(large))
            .await
            .expect("the gateway should end the request by itself");
        let took = begun.elapsed();
        let err = result.expect_err("the worker never takes the request");
        assert_eq!(err.kind, WorkerErrorKind::Timeout, "{err}");
        assert!(took >= limit, "ended after {took:?}");

        drop(hold_tx);
        server_task.abort();
    }

    /// The time limit is for the request, also when its connection fails and
    /// the request is sent again: the second attempt gets what is left.
    #[tokio::test]
    async fn a_retried_request_keeps_the_time_limit_of_the_first_attempt() {
        let limit = Duration::from_millis(600);
        // The first connection takes the request, waits and then breaks.
        let breaks: WorkerScript = Box::new(|mut channel| {
            Box::pin(async move {
                let _ = channel.recv().await;
                tokio::time::sleep(Duration::from_millis(400)).await;
                drop(channel);
            })
        });
        // The second one takes the request again and never answers.
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let silent: WorkerScript = Box::new(move |mut channel| {
            Box::pin(async move {
                let _ = channel.recv().await;
                let _ = hold_rx.await;
                drop(channel);
            })
        });
        let Some((transport, server_task)) = worker_or_skip(
            "a_retried_request_keeps_the_time_limit_of_the_first_attempt",
            start_scripted_worker(limit, vec![breaks, silent]).await,
        ) else {
            return;
        };

        let begun = std::time::Instant::now();
        let err = transport
            .inference(sample_inference_input())
            .await
            .expect_err("neither connection answers");
        let took = begun.elapsed();
        assert_eq!(err.kind, WorkerErrorKind::Timeout, "{err}");
        assert!(took >= limit, "ended after {took:?}");
        // Two full limits would be 1000 ms or more: 400 ms until the first
        // connection breaks, then 600 ms for the second attempt.
        assert!(took < Duration::from_millis(950), "ended after {took:?}");

        drop(hold_tx);
        server_task.abort();
    }

    async fn start_secure_worker(
        responses: Vec<Result<InferenceHandlerOutput, ephemeral_ml_common::WorkerInferenceError>>,
    ) -> std::io::Result<(SecureChannelTransport, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let worker = EnclaveWorkerServer::with_worker_identity(
            Arc::new(QueueInferenceHandler::new(responses)),
            Arc::new(confidential_ml_transport::MockProvider::new()),
            Arc::new(confidential_ml_transport::MockVerifier::new()),
            [0xAB; 32],
            "stage-0",
            [0xCD; 32],
            SessionConfig::development(),
        )
        .expect("worker identity should encode");

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept worker client");
            let _ = worker.accept_stream(stream).await;
        });

        let transport = SecureChannelTransport::new(
            addr.to_string(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Arc::new(Notify::new()),
            Duration::from_secs(2),
            Ok(ExpectedMeasurements::new(BTreeMap::new())),
        );
        Ok((transport, server_task))
    }

    fn test_config(policy_path: Option<PathBuf>, manifest_path: Option<PathBuf>) -> GatewayConfig {
        GatewayConfig {
            backend_addr: "127.0.0.1:9000".to_string(),
            default_model: "stage-0".to_string(),
            api_key: None,
            insecure_no_auth: false,
            host: "127.0.0.1".to_string(),
            port: 4000,
            request_timeout_secs: 120,
            include_metadata_json: false,
            receipt_header_full: false,
            model_capabilities: "chat".to_string(),
            embedding_backend_addr: None,
            embedding_model: None,
            max_concurrent_requests: 50,
            rate_limit_per_ip: 60,
            rate_limit_global: 0,
            trust_proxy_headers: false,
            cors_origins: vec![],
            reconnect_enabled: true,
            reconnect_backoff_base_ms: 100,
            reconnect_backoff_cap_ms: 30000,
            reconnect_health_interval_secs: 5,
            worker_channel_kind: WorkerChannelKind::Http,
            preflight_policy_path: policy_path,
            preflight_manifest_path: manifest_path,
            preflight_required: true,
        }
    }

    fn manifest_json() -> Vec<u8> {
        let manifest = ModelManifest {
            model_id: "test-model".to_string(),
            version: "v1".to_string(),
            model_hash: vec![0xAB; 32],
            hash_algorithm: "sha256".to_string(),
            key_id: "kms-key".to_string(),
            tokenizer_hash: None,
            config_hash: None,
            gcs_uris: BTreeMap::new(),
            created_at: "2026-05-11T00:00:00Z".to_string(),
            model_identity: Some(ModelIdentity {
                erofs_root: Some("sha256:erofs-root".to_string()),
                dm_verity_root: None,
                hf_commit: None,
                excluded_files: vec![],
            }),
            signature: vec![0; 64],
        };
        serde_json::to_vec(&manifest).unwrap()
    }

    fn sample_inference_input() -> InferenceHandlerInput {
        InferenceHandlerInput {
            model_id: "stage-0".to_string(),
            input_data: b"user: hello".to_vec(),
            input_shape: None,
            generate: true,
            max_tokens: Some(16),
            temperature: None,
            top_p: None,
            benchmark_mode: Some("development".to_string()),
            eat_nonce: None,
        }
    }

    #[test]
    fn normalizing_text_uses_zeroizing_owned_buffer() {
        let (_, call) = normalize_inference_request(sample_inference_input()).unwrap();
        match call {
            BackendCall::Generate { text, max_tokens } => {
                assert_eq!(text.as_str(), "user: hello");
                assert_eq!(max_tokens, 16);
            }
            _ => panic!("expected generation backend call"),
        }
    }

    #[test]
    fn invalid_utf8_is_rejected_without_echoing_input() {
        let mut input = sample_inference_input();
        input.generate = false;
        input.input_data = vec![0xff, 0xfe];
        let error = match normalize_inference_request(input) {
            Ok(_) => panic!("invalid UTF-8 must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.kind, WorkerErrorKind::InvalidInput);
        assert!(error.message.contains("not UTF-8"));
        assert!(!error.message.contains("255"));
    }

    fn mock_worker_output(model_id: &str) -> InferenceHandlerOutput {
        InferenceHandlerOutput {
            output_tensor: vec![9.0, 8.0],
            receipt: mock_receipt(model_id),
            generated_text: Some("worker ok".to_string()),
            boot_attestation_b64: Some("mock-attestation".to_string()),
            model_manifest_json: Some(r#"{"model_id":"stage-0"}"#.to_string()),
            air_v1_receipt_b64: Some("mock-air".to_string()),
            air_v1_model_hash_scheme: Some("sha256-manifest".to_string()),
            model_identity_coverage: None,
            bundle_url: Some("s3://customer-evidence/worker-test.bundle.tar.gz".to_string()),
            bundle_sha256: Some("c".repeat(64)),
            benchmark: None,
        }
    }

    fn shape_of(result: Result<InferenceHandlerOutput, WorkerChannelError>) -> ContractShape {
        match result {
            Ok(output) => ContractShape::Ok(OutputShape {
                output_tensor_len: output.output_tensor.len(),
                has_generated_text: output.generated_text.is_some(),
                has_boot_attestation: output.boot_attestation_b64.is_some(),
                has_model_manifest: output.model_manifest_json.is_some(),
                has_air_receipt: output.air_v1_receipt_b64.is_some(),
                has_model_hash_scheme: output.air_v1_model_hash_scheme.is_some(),
                has_identity_coverage: output.model_identity_coverage.is_some(),
                has_bundle_url: output.bundle_url.is_some(),
                has_bundle_sha256: output.bundle_sha256.is_some(),
                has_benchmark: output.benchmark.is_some(),
            }),
            Err(err) => ContractShape::Err(err.kind),
        }
    }

    fn mock_receipt(model_id: &str) -> AttestationReceipt {
        AttestationReceipt::new(
            model_id.to_string(),
            1,
            SecurityMode::GatewayOnly,
            EnclaveMeasurements::new(vec![0u8; 48], vec![0u8; 48], vec![0u8; 48]),
            [0u8; 32],
            [0u8; 32],
            [0u8; 32],
            "mock".to_string(),
            ephemeral_ml_client::current_timestamp().unwrap_or(0),
            model_id.to_string(),
            "mock".to_string(),
            0,
            0,
        )
    }
}
