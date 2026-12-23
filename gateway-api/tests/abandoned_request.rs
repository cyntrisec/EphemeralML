//! A caller who goes away must not shift the answers of the callers after it.
//!
//! The gateway keeps one encrypted connection to the worker and uses it for
//! one request at a time: it sends a request and takes the next message as the
//! answer. The messages carry no request number, so the pairing holds only
//! while every request that was sent is also read back.
//!
//! An HTTP caller can close its connection while the worker is still
//! computing. The HTTP server then stops the handler where it stands, after
//! the request went out and before the answer came back. If the worker
//! connection stayed in use after that, the answer to the abandoned request
//! would still be on its way, and the next caller would receive it as its own.
//!
//! So the gateway closes the worker connection when that happens. It must also
//! open the next one by itself: `/readyz` answers 503 while there is none, and
//! a load balancer that follows `/readyz` sends no request to a gateway that
//! is not ready. The last tests here are about that.
//!
//! These tests run the real gateway behind a real HTTP listener and the real
//! worker server over a loopback connection.

#![cfg(feature = "mock")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use confidential_ml_transport::{MockProvider, MockVerifier, SessionConfig};
use ephemeral_ml_client::SecureEnclaveClient;
use ephemeral_ml_common::air_receipt::{build_air_v1, AirReceiptClaims};
use ephemeral_ml_common::{
    AttestationReceipt, EnclaveMeasurements, InferenceHandlerInput, InferenceHandlerOutput,
    ModelManifest, ReceiptSigningKey, SecurityMode, WorkerInferenceError,
};
use ephemeral_ml_enclave::worker_server::{InferenceHandler, WorkerServer};
use ephemeralml_gateway::config::{GatewayConfig, WorkerChannelKind};
use ephemeralml_gateway::runtime::spawn_reconnect_tasks;
use ephemeralml_gateway::state::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

/// How long the worker takes over one request. Long enough for a caller to
/// leave while its request is being computed.
const WORK: Duration = Duration::from_millis(700);

/// How long the gateway waits for the worker before it gives up on a request.
const GATEWAY_WAITS: Duration = Duration::from_secs(3);

/// Answers with what it was asked, after a pause: as chat text, and as a
/// vector that spells the same text, one number per byte. A request with the
/// word "slow" in it takes longer than the gateway is willing to wait.
struct SlowEcho;

#[async_trait]
impl InferenceHandler for SlowEcho {
    async fn handle(
        &self,
        input: InferenceHandlerInput,
    ) -> Result<InferenceHandlerOutput, WorkerInferenceError> {
        let asked = String::from_utf8_lossy(&input.input_data).to_string();
        let pause = if asked.contains("slow") {
            GATEWAY_WAITS + WORK * 3
        } else {
            WORK
        };
        tokio::time::sleep(pause).await;
        let mut output = output_saying(&input.model_id, format!("answer to [{asked}]"));
        output.output_tensor = input.input_data.iter().map(|byte| *byte as f32).collect();
        Ok(output)
    }
}

fn output_saying(model_id: &str, text: String) -> InferenceHandlerOutput {
    let key = ReceiptSigningKey::generate().unwrap();
    let mut receipt = AttestationReceipt::new(
        uuid::Uuid::new_v4().to_string(),
        42,
        SecurityMode::GatewayOnly,
        EnclaveMeasurements::new(vec![0; 48], vec![1; 48], vec![2; 48]),
        [0xAA; 32],
        [0xBB; 32],
        [0xCC; 32],
        "v1".to_string(),
        1_700_000_000,
        model_id.to_string(),
        "v1".to_string(),
        7,
        16,
    );
    receipt.attestation_source = Some("nitro-pcr".to_string());
    receipt.sign(&key).unwrap();

    let model_hash = [0xDD; 32];
    let air_claims = AirReceiptClaims::from_legacy_with_scheme(
        &receipt,
        "issuer.test".to_string(),
        model_hash,
        Some("sha256-manifest".to_string()),
    )
    .unwrap();
    let air_cbor = build_air_v1(&air_claims, &key).unwrap();
    let manifest = ModelManifest {
        model_id: model_id.to_string(),
        version: "v1".to_string(),
        model_hash: model_hash.to_vec(),
        hash_algorithm: "sha256".to_string(),
        key_id: "alias/model".to_string(),
        tokenizer_hash: None,
        config_hash: None,
        gcs_uris: BTreeMap::new(),
        created_at: "2026-05-12T00:00:00Z".to_string(),
        model_identity: None,
        signature: vec![0; 64],
    };

    InferenceHandlerOutput {
        output_tensor: vec![1.0, 2.0],
        receipt,
        generated_text: Some(text),
        boot_attestation_b64: Some(
            base64::engine::general_purpose::STANDARD.encode(b"attestation-cbor"),
        ),
        model_manifest_json: Some(serde_json::to_string(&manifest).unwrap()),
        air_v1_receipt_b64: Some(base64::engine::general_purpose::STANDARD.encode(air_cbor)),
        air_v1_model_hash_scheme: Some("sha256-manifest".to_string()),
        model_identity_coverage: None,
        bundle_url: None,
        bundle_sha256: None,
        benchmark: None,
    }
}

/// The real worker server on a loopback port. It serves every connection the
/// gateway opens, so a gateway that reconnects is served again.
async fn start_worker() -> SocketAddr {
    Worker::start().await.addr
}

/// A port of our own at which nobody listens yet: a connection is refused. As
/// long as the socket lives, no other test is given the port, so a server that
/// is stopped can be started there again.
fn reserve_port() -> TcpSocket {
    let port = TcpSocket::new_v4().unwrap();
    port.set_reuseaddr(true).unwrap();
    port.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    port
}

/// The worker server with what a test needs to know of it and do to it.
struct Worker {
    port: TcpSocket,
    addr: SocketAddr,
    /// How many connections it has accepted.
    accepted: Arc<AtomicUsize>,
    server: JoinHandle<()>,
}

impl Worker {
    async fn start() -> Self {
        Self::start_on(reserve_port()).await
    }

    async fn start_on(port: TcpSocket) -> Self {
        let addr = port.local_addr().unwrap();
        let listener = TcpListener::bind(addr).await.unwrap();
        let worker = WorkerServer::with_worker_identity(
            Arc::new(SlowEcho),
            Arc::new(MockProvider::new()),
            Arc::new(MockVerifier::new()),
            [0xAB; 32],
            "stage-0",
            [0xCD; 32],
            SessionConfig::development(),
        )
        .unwrap();

        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let server = tokio::spawn(async move {
            // Goes with this task, and every connection with it.
            let mut connections = JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let worker = worker.clone();
                connections.spawn(async move {
                    let _ = worker.accept_stream(stream).await;
                });
            }
        });
        Self {
            port,
            addr,
            accepted,
            server,
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    /// Stop the server and close everything it has open. Return the port, on
    /// which another one can be started.
    async fn stop(self) -> TcpSocket {
        self.server.abort();
        let _ = self.server.await;
        self.port
    }
}

fn gateway_config(worker_addr: SocketAddr) -> GatewayConfig {
    GatewayConfig {
        backend_addr: worker_addr.to_string(),
        default_model: "stage-0".to_string(),
        api_key: None,
        insecure_no_auth: false,
        host: "127.0.0.1".to_string(),
        port: 0,
        request_timeout_secs: GATEWAY_WAITS.as_secs(),
        include_metadata_json: true,
        receipt_header_full: false,
        model_capabilities: "chat,embeddings".to_string(),
        embedding_backend_addr: None,
        embedding_model: None,
        reconnect_enabled: true,
        reconnect_backoff_base_ms: 100,
        // Shorter than the default of 30 seconds, for the tests' sake.
        reconnect_backoff_cap_ms: 500,
        reconnect_health_interval_secs: 5,
        worker_channel_kind: WorkerChannelKind::Secure,
        preflight_policy_path: None,
        preflight_manifest_path: None,
        preflight_required: false,
        max_concurrent_requests: 50,
        rate_limit_per_ip: 0,
        rate_limit_global: 0,
        trust_proxy_headers: false,
        cors_origins: vec![],
    }
}

async fn start_gateway(worker_addr: SocketAddr) -> SocketAddr {
    serve_gateway(gateway_config(worker_addr)).await
}

/// Run a test with the background reconnect, which is on by default, and once
/// more without it: then it is the next request that connects.
async fn with_and_without_background_reconnect<F, Fut>(test: F)
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    for reconnect_enabled in [true, false] {
        eprintln!("background reconnect: {reconnect_enabled}");
        let gateway = serve_gateway(GatewayConfig {
            reconnect_enabled,
            ..gateway_config(start_worker().await)
        })
        .await;
        test(gateway).await;
    }
}

/// The real gateway behind a real HTTP listener, as in production: only a real
/// connection lets a caller leave in the middle of its request.
async fn serve_gateway(config: GatewayConfig) -> SocketAddr {
    let client = SecureEnclaveClient::new("abandoned-request".to_string());
    let embedding_client = config
        .embedding_backend_addr
        .as_ref()
        .map(|_| SecureEnclaveClient::new("abandoned-request-embedding".to_string()));
    let state = AppState::new(client, config.clone(), embedding_client);
    spawn_reconnect_tasks(&config, &state);
    let router = ephemeralml_gateway::build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

/// What `/readyz` says: the question of a load balancer, which the gateway
/// answers without asking the worker.
async fn is_ready(gateway: SocketAddr) -> bool {
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let status = String::from_utf8_lossy(&raw)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    match status.as_str() {
        "HTTP/1.1 200 OK" => true,
        "HTTP/1.1 503 Service Unavailable" => false,
        other => panic!("unexpected answer to /readyz: {other}"),
    }
}

/// Wait until `condition` holds, asking only `/readyz` and the worker's count
/// of connections, and fail if it does not hold in ten seconds.
async fn soon<F, Fut>(what: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while !condition().await {
        assert!(start.elapsed() < Duration::from_secs(10), "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Open a connection and send one chat request that asks about `subject`.
async fn ask(gateway: SocketAddr, subject: &str) -> TcpStream {
    let body = serde_json::json!({
        "model": "stage-0",
        "messages": [{ "role": "user", "content": subject }],
    });
    post(gateway, "/v1/chat/completions", body).await
}

/// Open a connection and send one embeddings request for `text`.
async fn embed(gateway: SocketAddr, text: &str) -> TcpStream {
    let body = serde_json::json!({ "model": "stage-0", "input": text });
    post(gateway, "/v1/embeddings", body).await
}

async fn post(gateway: SocketAddr, path: &str, body: serde_json::Value) -> TcpStream {
    let body = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

/// Read the whole HTTP answer; return its status line and what it says: the
/// chat text, or the text that the returned vector spells.
async fn answer(mut stream: TcpStream) -> (String, String) {
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), stream.read_to_end(&mut raw))
        .await
        .expect("the gateway answered in time")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").expect("an HTTP answer");
    let status = head.lines().next().unwrap_or_default().to_string();
    let json = serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
    let said = if let Some(text) = json["choices"][0]["message"]["content"].as_str() {
        text.to_string()
    } else if let Some(vector) = json["data"][0]["embedding"].as_array() {
        let bytes: Vec<u8> = vector
            .iter()
            .map(|number| number.as_f64().unwrap_or_default() as u8)
            .collect();
        String::from_utf8_lossy(&bytes).to_string()
    } else {
        format!("<neither chat text nor a vector> {body}")
    };
    (status, said)
}

/// Control: with nobody leaving, each caller gets the answer to its own text.
#[tokio::test]
async fn callers_one_after_another_get_their_own_answers() {
    with_and_without_background_reconnect(|gateway| async move {
        let (status, said) = answer(ask(gateway, "first subject").await).await;
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "answer to [user: first subject]");

        let (status, said) = answer(embed(gateway, "second subject").await).await;
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "second subject");
    })
    .await;
}

/// One caller leaves while its request is being computed. The callers after it
/// must still get the answers to their own requests, never to someone else's.
#[tokio::test]
async fn a_caller_who_leaves_does_not_shift_the_answers_of_the_next_callers() {
    with_and_without_background_reconnect(|gateway| async move {
        // The first caller sends its request and leaves while the worker is busy.
        let leaving = ask(gateway, "subject of the caller who left").await;
        tokio::time::sleep(WORK / 3).await;
        drop(leaving);
        tokio::time::sleep(WORK / 6).await;

        // The next caller must never be handed the answer meant for the first one.
        let (status, said) = answer(ask(gateway, "subject of the second caller").await).await;
        assert!(
            !said.contains("caller who left"),
            "the second caller received the answer to the abandoned request: {said}"
        );
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "answer to [user: subject of the second caller]");

        // And the caller after that must not be handed the second caller's answer.
        let (status, said) = answer(ask(gateway, "subject of the third caller").await).await;
        assert!(
            !said.contains("second caller"),
            "the third caller received the second caller's answer: {said}"
        );
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "answer to [user: subject of the third caller]");
    })
    .await;
}

/// Two callers leave, one after the other, while others wait for their turn.
/// Each time the gateway closes the worker connection. That is not a failure
/// of the requests that are waiting: they were never sent, so all of them must
/// still be served.
#[tokio::test]
async fn callers_waiting_for_their_turn_are_served_when_others_leave() {
    with_and_without_background_reconnect(|gateway| async move {
        let first_to_leave = embed(gateway, "first to leave").await;
        tokio::time::sleep(WORK / 7).await;
        let second_to_leave = embed(gateway, "second to leave").await;
        tokio::time::sleep(WORK / 7).await;
        let mut waiting = Vec::new();
        for text in ["third caller", "fourth caller", "fifth caller"] {
            waiting.push((text, embed(gateway, text).await));
        }
        tokio::time::sleep(WORK / 7).await;

        // The worker is busy with the first request; then with the second one.
        drop(first_to_leave);
        tokio::time::sleep(WORK / 2).await;
        drop(second_to_leave);

        for (text, stream) in waiting {
            let (status, said) = answer(stream).await;
            assert!(status.contains("200"), "{text}: {status} {said}");
            assert_eq!(said, text);
        }
    })
    .await;
}

/// The same for embeddings: the vector a caller gets back must be the vector
/// of its own text, also when the caller before it left without its answer.
#[tokio::test]
async fn a_caller_who_leaves_does_not_shift_the_vectors_of_the_next_callers() {
    with_and_without_background_reconnect(|gateway| async move {
        let leaving = embed(gateway, "text of the caller who left").await;
        tokio::time::sleep(WORK / 3).await;
        drop(leaving);
        tokio::time::sleep(WORK / 6).await;

        let (status, said) = answer(embed(gateway, "text of the second caller").await).await;
        assert!(
            !said.contains("caller who left"),
            "the second caller received the vector of the abandoned request: {said}"
        );
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "text of the second caller");

        let (status, said) = answer(embed(gateway, "text of the third caller").await).await;
        assert!(
            !said.contains("second caller"),
            "the third caller received the second caller's vector: {said}"
        );
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "text of the third caller");
    })
    .await;
}

/// The gateway gives up on a request that the worker is still computing. The
/// answer that arrives late must not reach the callers after it either.
#[tokio::test]
async fn a_request_that_timed_out_does_not_shift_the_answers_of_the_next_callers() {
    with_and_without_background_reconnect(|gateway| async move {
        let (status, said) = answer(ask(gateway, "slow subject of the first caller").await).await;
        assert!(status.contains("504"), "{status} {said}");

        let (status, said) = answer(ask(gateway, "subject of the second caller").await).await;
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "answer to [user: subject of the second caller]");

        let (status, said) = answer(ask(gateway, "subject of the third caller").await).await;
        assert!(status.contains("200"), "{status}");
        assert_eq!(said, "answer to [user: subject of the third caller]");
    })
    .await;
}

/// Nobody asks anything, and the gateway is ready all the same.
#[tokio::test]
async fn the_gateway_gets_ready_without_a_request() {
    let worker = Worker::start().await;
    let gateway = start_gateway(worker.addr).await;

    soon("ready after the start", || is_ready(gateway)).await;
    assert_eq!(worker.accepted(), 1);
}

/// The worker is there later than the gateway.
#[tokio::test]
async fn the_gateway_gets_ready_when_the_worker_comes_later() {
    let port = reserve_port();
    let gateway = start_gateway(port.local_addr().unwrap()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!is_ready(gateway).await);

    let _worker = Worker::start_on(port).await;
    soon("ready once the worker is there", || is_ready(gateway)).await;
}

/// The caller who leaves costs the worker connection. If nobody else comes,
/// the gateway still has a connection again.
#[tokio::test]
async fn the_gateway_is_ready_again_after_a_caller_left_and_nobody_else_came() {
    let worker = Worker::start().await;
    let gateway = start_gateway(worker.addr).await;
    soon("ready after the start", || is_ready(gateway)).await;

    let leaves = ask(gateway, "the one who leaves").await;
    tokio::time::sleep(WORK / 3).await;
    drop(leaves);

    soon("a second connection to the worker", || async {
        worker.accepted() == 2
    })
    .await;
    soon("ready again", || is_ready(gateway)).await;

    let (status, said) = answer(ask(gateway, "the next one").await).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(said, "answer to [user: the next one]");
    assert_eq!(worker.accepted(), 2, "the next one opened no connection");
}

/// The worker is restarted. One request finds out; the gateway is ready again
/// without a second one.
#[tokio::test]
async fn the_gateway_is_ready_again_after_the_worker_was_restarted() {
    let worker = Worker::start().await;
    let gateway = start_gateway(worker.addr).await;
    let (status, _) = answer(ask(gateway, "before").await).await;
    assert_eq!(status, "HTTP/1.1 200 OK");

    let port = worker.stop().await;
    let (status, _) = answer(ask(gateway, "meanwhile").await).await;
    assert_ne!(status, "HTTP/1.1 200 OK");
    assert!(!is_ready(gateway).await);

    let worker = Worker::start_on(port).await;
    soon("ready again", || is_ready(gateway)).await;
    assert_eq!(worker.accepted(), 1);

    let (status, said) = answer(ask(gateway, "after").await).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(said, "answer to [user: after]");
}

/// A dedicated embedding backend has a connection of its own, and both have to
/// be there for the gateway to be ready.
#[tokio::test]
async fn both_backends_are_connected_without_a_request() {
    let chat = Worker::start().await;
    let vectors = Worker::start().await;
    let gateway = serve_gateway(GatewayConfig {
        embedding_backend_addr: Some(vectors.addr.to_string()),
        embedding_model: Some("vectors".to_string()),
        ..gateway_config(chat.addr)
    })
    .await;

    soon("ready after the start", || is_ready(gateway)).await;
    assert_eq!((chat.accepted(), vectors.accepted()), (1, 1));

    let leaves = post(
        gateway,
        "/v1/embeddings",
        serde_json::json!({ "model": "vectors", "input": "the one who leaves" }),
    )
    .await;
    tokio::time::sleep(WORK / 3).await;
    drop(leaves);
    soon("a second connection for the vectors", || async {
        vectors.accepted() == 2
    })
    .await;
    soon("ready again", || is_ready(gateway)).await;
    assert_eq!(chat.accepted(), 1);
}

/// With the background reconnect switched off, the next request connects.
#[tokio::test]
async fn without_the_background_reconnect_a_request_connects() {
    let worker = Worker::start().await;
    let gateway = serve_gateway(GatewayConfig {
        reconnect_enabled: false,
        ..gateway_config(worker.addr)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!is_ready(gateway).await);
    assert_eq!(worker.accepted(), 0);

    let (status, _) = answer(ask(gateway, "the first one").await).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(is_ready(gateway).await);
}
