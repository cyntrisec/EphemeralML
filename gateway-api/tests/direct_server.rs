//! The gateway's default connection and the direct server, together over time.
//!
//! The direct server serves one connection at a time and computes one request
//! at a time. It cannot be told to stop computing. So whatever goes wrong with
//! one request or one connection has to end by itself, or every request after
//! it is lost: a caller who leaves, a request that takes too long, a gateway
//! that is replaced, and the health probes that keep arriving all the while.
//!
//! These tests run the real gateway behind a real HTTP listener and the real
//! direct server, with a model that is built in place. The client library in
//! between checks every receipt against the request and the answer, so a
//! status of 200 means that a caller got the answer to its own request.

#![cfg(feature = "mock")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use confidential_ml_transport::attestation::types::AttestationDocument;
use confidential_ml_transport::error::AttestError;
use confidential_ml_transport::{MockProvider, MockVerifier, SecureChannel, SessionConfig};
use ephemeral_ml_client::{SecureClient, SecureEnclaveClient};
use ephemeral_ml_common::transport_types::EphemeralUserData;
use ephemeral_ml_common::ReceiptSigningKey;
use ephemeral_ml_enclave::attestation::AttestationDocument as EnclaveAttestationDocument;
use ephemeral_ml_enclave::candle_engine::CandleInferenceEngine;
use ephemeral_ml_enclave::mock::MockAttestationProvider;
use ephemeral_ml_enclave::server::run_direct_tcp;
use ephemeral_ml_enclave::{AttestationProvider, PcrMeasurements};
use ephemeralml_gateway::config::{GatewayConfig, WorkerChannelKind};
use ephemeralml_gateway::reconnect::{spawn_reconnect_loop, ReconnectHandle};
use ephemeralml_gateway::state::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const MODEL: &str = "stage-0";

/// No single step of these tests may take longer than this.
const LIMIT: Duration = Duration::from_secs(30);

// --- The server side -------------------------------------------------------

/// A model that needs no file: eight word vectors and no layers on top.
fn tiny_model() -> CandleInferenceEngine {
    const WORDS: usize = 8;
    const WIDTH: usize = 4;
    const POSITIONS: usize = 64;
    let word_vectors = (0..WORDS * WIDTH).map(|i| (i as f32 * 0.7).sin()).collect();
    let tensors: [(&str, Vec<usize>, Vec<f32>); 5] = [
        (
            "embeddings.word_embeddings.weight",
            vec![WORDS, WIDTH],
            word_vectors,
        ),
        (
            "embeddings.position_embeddings.weight",
            vec![POSITIONS, WIDTH],
            vec![0.0; POSITIONS * WIDTH],
        ),
        (
            "embeddings.token_type_embeddings.weight",
            vec![2, WIDTH],
            vec![0.0; 2 * WIDTH],
        ),
        ("embeddings.LayerNorm.weight", vec![WIDTH], vec![1.0; WIDTH]),
        ("embeddings.LayerNorm.bias", vec![WIDTH], vec![0.0; WIDTH]),
    ];

    // The safetensors layout: length of the index, the index, the numbers.
    let mut index = serde_json::Map::new();
    let mut numbers = Vec::new();
    for (name, shape, values) in tensors {
        let start = numbers.len();
        numbers.extend(values.iter().flat_map(|value| value.to_le_bytes()));
        index.insert(
            name.to_string(),
            serde_json::json!({
                "dtype": "F32", "shape": shape, "data_offsets": [start, numbers.len()],
            }),
        );
    }
    let index = serde_json::to_vec(&index).unwrap();
    let mut weights = (index.len() as u64).to_le_bytes().to_vec();
    weights.extend(index);
    weights.extend(numbers);

    let config = serde_json::json!({
        "vocab_size": WORDS, "hidden_size": WIDTH, "num_hidden_layers": 0,
        "num_attention_heads": 1, "intermediate_size": WIDTH, "hidden_act": "gelu",
        "hidden_dropout_prob": 0.0, "max_position_embeddings": POSITIONS,
        "type_vocab_size": 2, "initializer_range": 0.02, "layer_norm_eps": 1e-12,
        "pad_token_id": 0, "position_embedding_type": "absolute", "use_cache": false,
        "classifier_dropout": null, "model_type": "bert",
    });
    let tokenizer = serde_json::json!({
        "version": "1.0", "truncation": null, "padding": null, "added_tokens": [],
        "normalizer": null, "pre_tokenizer": { "type": "Whitespace" },
        "post_processor": null, "decoder": null,
        "model": {
            "type": "WordLevel", "unk_token": "[UNK]",
            "vocab": {
                "[UNK]": 0, "first": 1, "second": 2, "third": 3,
                "fourth": 4, "leaving": 5, "slow": 6, "after": 7,
            },
        },
    });

    let engine = CandleInferenceEngine::new().unwrap();
    engine
        .register_model(
            MODEL,
            &serde_json::to_vec(&config).unwrap(),
            &weights,
            &serde_json::to_vec(&tokenizer).unwrap(),
        )
        .unwrap();
    engine
}

/// The mock platform, with a pause that stands for the time a model takes. The
/// server asks for the measurements once per request, in the same step that
/// computes the answer, and like the computation the pause cannot be cut short.
struct SlowPlatform {
    inner: MockAttestationProvider,
    pause_ms: Arc<AtomicU64>,
}

impl AttestationProvider for SlowPlatform {
    fn generate_attestation(
        &self,
        nonce: &[u8],
        receipt_public_key: [u8; 32],
        platform_evidence_hash: Option<[u8; 32]>,
    ) -> ephemeral_ml_enclave::Result<EnclaveAttestationDocument> {
        self.inner
            .generate_attestation(nonce, receipt_public_key, platform_evidence_hash)
    }

    fn get_pcr_measurements(&self) -> ephemeral_ml_enclave::Result<PcrMeasurements> {
        std::thread::sleep(Duration::from_millis(self.pause_ms.load(Ordering::SeqCst)));
        self.inner.get_pcr_measurements()
    }

    fn get_hpke_public_key(&self) -> [u8; 32] {
        self.inner.get_hpke_public_key()
    }

    fn get_hpke_private_key(&self) -> [u8; 32] {
        self.inner.get_hpke_private_key()
    }

    fn decrypt_hpke(&self, ciphertext: &[u8]) -> ephemeral_ml_enclave::Result<Vec<u8>> {
        self.inner.decrypt_hpke(ciphertext)
    }

    fn decrypt_kms(&self, ciphertext: &[u8]) -> ephemeral_ml_enclave::Result<Vec<u8>> {
        self.inner.decrypt_kms(ciphertext)
    }
}

/// Puts the receipt key into the evidence, as the server binary does.
struct EvidenceWithReceiptKey(Vec<u8>);

#[async_trait::async_trait]
impl confidential_ml_transport::AttestationProvider for EvidenceWithReceiptKey {
    async fn attest(
        &self,
        _user_data: Option<&[u8]>,
        nonce: Option<&[u8]>,
        public_key: Option<&[u8]>,
    ) -> Result<AttestationDocument, AttestError> {
        MockProvider::new()
            .attest(Some(&self.0), nonce, public_key)
            .await
    }
}

/// A port of our own at which nobody listens yet. As long as the socket lives,
/// no other test is given the port, so the server gets it in any case, also
/// when it is started there a second time.
fn reserve_port() -> TcpSocket {
    let port = TcpSocket::new_v4().unwrap();
    port.set_reuseaddr(true).unwrap();
    port.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    port
}

/// The real direct server, on a runtime of its own like a separate machine.
struct Server {
    port: TcpSocket,
    addr: SocketAddr,
    pause_ms: Arc<AtomicU64>,
    stop: oneshot::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Server {
    async fn start() -> Self {
        Self::start_on(reserve_port()).await
    }

    async fn start_on(port: TcpSocket) -> Self {
        let addr = port.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let pause_ms = Arc::new(AtomicU64::new(0));

        let platform = SlowPlatform {
            inner: MockAttestationProvider::new(),
            pause_ms: Arc::clone(&pause_ms),
        };
        let thread = std::thread::spawn(move || {
            let receipt_key = ReceiptSigningKey::generate().unwrap();
            let user_data = EphemeralUserData::new(receipt_key.public_key_bytes(), 1, vec![])
                .to_cbor()
                .unwrap();
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let listen_addr = addr.to_string();
                let evidence = EvidenceWithReceiptKey(user_data);
                let verifier = MockVerifier::new();
                let server = run_direct_tcp(
                    tiny_model(),
                    platform,
                    receipt_key,
                    &listen_addr,
                    &evidence,
                    &verifier,
                    [0u8; 32],
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    "issuer.test".to_string(),
                );
                tokio::select! {
                    ended = server => eprintln!("the direct server ended: {ended:?}"),
                    _ = stopped => {}
                }
            });
        });

        let server = Self {
            port,
            addr,
            pause_ms,
            stop,
            thread,
        };
        server.wait_until_it_listens().await;
        server
    }

    async fn wait_until_it_listens(&self) {
        let start = Instant::now();
        while TcpStream::connect(self.addr).await.is_err() {
            assert!(start.elapsed() < LIMIT, "the server did not start");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// From now on, every request takes this long to compute.
    fn takes(&self, pause: Duration) {
        self.pause_ms
            .store(pause.as_millis() as u64, Ordering::SeqCst);
    }

    fn assert_still_running(&self) {
        assert!(!self.thread.is_finished(), "the direct server has stopped");
    }

    /// Take the server away, together with its connections. Return the port, on
    /// which another one can be started.
    fn stop(self) -> TcpSocket {
        let _ = self.stop.send(());
        self.thread.join().unwrap();
        self.port
    }
}

// --- The gateway side ------------------------------------------------------

/// The real gateway behind a real HTTP listener. Dropping it takes the gateway
/// away, together with its connection to the server.
struct Gateway {
    addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Gateway {
    /// `probe_every` turns on the background loop that probes the server and
    /// reconnects, as `cyntrisec-proxy` runs it by default (every 5 seconds).
    async fn start(server: SocketAddr, waits: Duration, probe_every: Option<Duration>) -> Self {
        let config = GatewayConfig {
            backend_addr: server.to_string(),
            default_model: MODEL.to_string(),
            api_key: None,
            insecure_no_auth: false,
            host: "127.0.0.1".to_string(),
            port: 0,
            request_timeout_secs: waits.as_secs(),
            include_metadata_json: true,
            receipt_header_full: false,
            model_capabilities: "chat,embeddings".to_string(),
            embedding_backend_addr: None,
            embedding_model: None,
            reconnect_enabled: probe_every.is_some(),
            reconnect_backoff_base_ms: 50,
            reconnect_backoff_cap_ms: 200,
            reconnect_health_interval_secs: 5,
            worker_channel_kind: WorkerChannelKind::Http,
            preflight_policy_path: None,
            preflight_manifest_path: None,
            preflight_required: false,
            max_concurrent_requests: 50,
            rate_limit_per_ip: 0,
            rate_limit_global: 0,
            trust_proxy_headers: false,
            cors_origins: vec![],
        };
        let client = SecureEnclaveClient::new("direct-server-test".to_string());
        let state = AppState::new(client, config, None);

        let mut tasks = Vec::new();
        if let Some(health_interval) = probe_every {
            tasks.push(spawn_reconnect_loop(
                ReconnectHandle {
                    backend_name: "main".to_string(),
                    backend_addr: server.to_string(),
                    backoff_base_ms: 50,
                    backoff_cap_ms: 200,
                    health_interval,
                },
                state.client.clone(),
                state.connected.clone(),
                state.reconnect_notify.clone(),
            ));
        }

        let router = ephemeralml_gateway::build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        }));
        Self { addr, tasks }
    }

    /// Send one embeddings request; the answer is read separately.
    async fn send(&self, text: &str) -> TcpStream {
        let body = serde_json::json!({ "model": MODEL, "input": text }).to_string();
        let request = format!(
            "POST /v1/embeddings HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream
    }

    /// Send one request and wait for its answer: the status and the vector, or
    /// what the gateway said instead of a vector.
    async fn ask(&self, text: &str) -> Result<Vec<f64>, String> {
        answer(self.send(text).await).await
    }
}

async fn answer(mut stream: TcpStream) -> Result<Vec<f64>, String> {
    let mut raw = Vec::new();
    tokio::time::timeout(LIMIT, stream.read_to_end(&mut raw))
        .await
        .map_err(|_| "no answer in time".to_string())?
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("not an HTTP answer")?;
    let status = head.lines().next().unwrap_or_default();
    let json = serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
    match json["data"][0]["embedding"].as_array() {
        Some(vector) if status.contains("200") => {
            Ok(vector.iter().filter_map(|n| n.as_f64()).collect())
        }
        _ => Err(format!("{status}: {body}")),
    }
}

/// Connect and hang up, as a TCP health check does. Some say a few bytes in
/// between: the check in the project's own images sends a line break.
async fn health_check(server: SocketAddr, says: &[u8]) -> bool {
    match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(server)).await {
        Ok(Ok(mut stream)) => stream.write_all(says).await.is_ok(),
        _ => false,
    }
}

// --- Tests -----------------------------------------------------------------

/// Control: callers one after another, and different texts give different vectors.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn callers_one_after_another_are_served() {
    let server = Server::start().await;
    let gateway = Gateway::start(server.addr, Duration::from_secs(10), None).await;

    let first = gateway.ask("first").await.unwrap();
    let second = gateway.ask("second").await.unwrap();
    assert_ne!(first, second);
    assert_eq!(gateway.ask("first").await.unwrap(), first);
}

/// The client library without a gateway. A client that connects again has to
/// give its old connection up first, or it waits for itself; and the numbers of
/// the receipts start again in the new session. An answer that says "failed" is
/// an answer too, and does not cost the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_can_connect_again() {
    let server = Server::start().await;
    let addr = server.addr.to_string();
    let mut client = SecureEnclaveClient::new("direct-server-test".to_string());

    for _ in 0..2 {
        let connect = client.establish_channel(&addr);
        let connected = tokio::time::timeout(Duration::from_secs(5), connect).await;
        assert!(matches!(connected, Ok(Ok(()))), "{connected:?}");

        client.execute_inference_text(MODEL, "first").await.unwrap();
        let unknown_model = client.execute_inference_text("stage-1", "second").await;
        assert!(unknown_model.is_err());
        assert!(client.has_channel(), "the server has answered");
        client.execute_inference_text(MODEL, "third").await.unwrap();
    }
}

/// One caller leaves while its request is being computed. The callers after it
/// get their own answers, all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_who_leaves_costs_nobody_else_an_answer() {
    let server = Server::start().await;
    let gateway = Gateway::start(server.addr, Duration::from_secs(10), None).await;
    let second = gateway.ask("second").await.unwrap();
    let third = gateway.ask("third").await.unwrap();

    server.takes(Duration::from_millis(800));
    let leaving = gateway.send("leaving").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(leaving);

    assert_eq!(gateway.ask("second").await, Ok(second));
    assert_eq!(gateway.ask("third").await, Ok(third));
    server.assert_still_running();
}

/// The gateway gives up on a request, and the server is still computing it for
/// longer than the gateway waits for a new connection. Requests sent meanwhile
/// may fail; as soon as the server is free again, they must not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_takes_too_long_does_not_cut_the_gateway_off() {
    let server = Server::start().await;
    let gateway = Gateway::start(server.addr, Duration::from_secs(1), None).await;
    let mut before = Vec::new();
    for text in ["first", "second", "third"] {
        before.push(gateway.ask(text).await.unwrap());
    }

    server.takes(Duration::from_secs(8));
    let sent = Instant::now();
    let slow = gateway.ask("slow").await;
    assert!(slow.as_ref().is_err_and(|e| e.contains("504")), "{slow:?}");
    server.takes(Duration::ZERO);

    if let Ok(vector) = gateway.ask("second").await {
        assert_eq!(vector, before[1]);
    }
    tokio::time::sleep(Duration::from_secs(9).saturating_sub(sent.elapsed())).await;

    assert_eq!(gateway.ask("first").await, Ok(before[0].clone()));
    assert_eq!(gateway.ask("second").await, Ok(before[1].clone()));
    assert_eq!(gateway.ask("third").await, Ok(before[2].clone()));
    server.assert_still_running();
}

/// A connection that breaks while its request is being computed. The answer
/// cannot be delivered. That ends this one session and not the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_breaks_ends_only_its_own_session() {
    let server = Server::start().await;
    server.takes(Duration::from_millis(600));

    let stream = TcpStream::connect(server.addr).await.unwrap();
    stream.set_zero_linger().unwrap(); // dropping it resets the connection
    let mut channel = SecureChannel::connect_with_attestation(
        stream,
        &MockProvider::new(),
        &MockVerifier::new(),
        SessionConfig::development(),
    )
    .await
    .unwrap();
    let request = serde_json::json!({ "model_id": MODEL, "input_data": b"leaving" });
    channel.send(request.to_string().into()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(channel);
    tokio::time::sleep(Duration::from_millis(800)).await;

    server.takes(Duration::ZERO);
    let gateway = Gateway::start(server.addr, Duration::from_secs(10), None).await;
    let first = gateway.ask("first").await;
    assert!(first.is_ok(), "{first:?}");
    server.assert_still_running();
}

/// The server is restarted and the gateway stays. The new server numbers its
/// receipts from zero again, and the gateway must not take them for old ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_gateway_is_served_again_after_a_server_restart() {
    let server = Server::start().await;
    let gateway = Gateway::start(server.addr, Duration::from_secs(10), None).await;
    let first = gateway.ask("first").await.unwrap();
    for _ in 0..3 {
        gateway.ask("second").await.unwrap();
    }

    let server = Server::start_on(server.stop()).await;

    // It may take a failed request to learn that the old connection is gone.
    let _ = gateway.ask("first").await;
    assert_eq!(gateway.ask("first").await, Ok(first));
    server.assert_still_running();
}

/// Health checks on a server that nobody uses yet. The first client is served
/// at once, however many there were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_checks_do_not_delay_the_first_client() {
    let server = Server::start().await;
    for number in 1..=50 {
        for says in [&b""[..], &b"\n"[..]] {
            assert!(
                health_check(server.addr, says).await,
                "health check {number} got no connection"
            );
        }
    }

    let gateway = Gateway::start(server.addr, Duration::from_secs(10), None).await;
    let first = gateway.ask("first").await;
    assert!(first.is_ok(), "{first:?}");
    server.assert_still_running();
}

/// While one gateway is connected, health checks keep opening connections and
/// hanging up. None of them may be left waiting, the connected gateway must not
/// notice, and a gateway that takes its place must be served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_checks_do_not_use_the_server_up() {
    let server = Server::start().await;
    let gateway = Gateway::start(server.addr, Duration::from_secs(10), None).await;
    let first = gateway.ask("first").await.unwrap();

    for number in 1..=300 {
        assert!(
            health_check(server.addr, b"").await,
            "health check {number} got no connection"
        );
    }
    assert_eq!(gateway.ask("first").await, Ok(first.clone()));

    drop(gateway);
    let next = Gateway::start(server.addr, Duration::from_secs(10), None).await;
    assert_eq!(next.ask("first").await, Ok(first));
    server.assert_still_running();
}

/// The gateway's own background loop, which probes the server for as long as
/// the gateway is connected. At the default interval of 5 seconds, 200 probes
/// are less than 17 minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_gateway_stays_connected_under_its_own_probes() {
    let server = Server::start().await;
    let every = Duration::from_millis(5);
    let gateway = Gateway::start(server.addr, Duration::from_secs(10), Some(every)).await;
    let first = gateway.ask("first").await.unwrap();

    // Twice the time that 200 probes need, plus the time the loop waits for a
    // probe that gets no connection.
    tokio::time::sleep(every * 400 + Duration::from_secs(6)).await;

    for _ in 0..3 {
        assert_eq!(gateway.ask("first").await, Ok(first.clone()));
    }
    server.assert_still_running();
}
