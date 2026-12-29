//! The ports of a stage server under health checks.
//!
//! The project's images check the server port every 15 seconds: connect, send a
//! line break, hang up. A stage server waits for its orchestrator for as long
//! as that takes, and then talks to this one orchestrator until it ends. The
//! health checks must not wear it out in either phase.
//!
//! The data port is open to the same visitors. The stage takes one connection
//! from it, the upstream stage's or the orchestrator's. It must not take a
//! visitor that came and went for it, and a visitor that stays must not end
//! it.

#![cfg(feature = "mock")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use confidential_ml_pipeline::{
    ActivationDType, ActivationSpec, ForwardOutput, Orchestrator, OrchestratorConfig,
    OrchestratorMsg, PipelineError, PortSpec, RequestId, ShardManifest, StageConfig, StageEndpoint,
    StageError, StageExecutor, StageMsg, StageSpec,
};
use confidential_ml_transport::session::channel::Message;
use confidential_ml_transport::{
    DType, MockProvider, MockVerifier, OwnedTensor, SecureChannel, SessionConfig,
};
use ephemeral_ml_enclave::server::run_stage_tcp;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

struct NoModel;

#[async_trait]
impl StageExecutor for NoModel {
    async fn init(&mut self, _stage_spec: &StageSpec) -> Result<(), StageError> {
        Ok(())
    }

    async fn forward(
        &self,
        _request_id: RequestId,
        _micro_batch: u32,
        inputs: Vec<OwnedTensor>,
    ) -> Result<ForwardOutput, StageError> {
        Ok(ForwardOutput { tensors: inputs })
    }
}

fn free_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn health_checks(addr: SocketAddr, count: usize) {
    for number in 1..=count {
        let check = async { TcpStream::connect(addr).await?.write_all(b"\n").await };
        let result = tokio::time::timeout(Duration::from_secs(2), check).await;
        assert!(
            matches!(result, Ok(Ok(()))),
            "health check {number} failed: {result:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_checks_do_not_wear_out_a_stage_server() {
    let control = free_address();
    let data_in = free_address();
    let data_out = free_address();
    let server = tokio::spawn(async move {
        run_stage_tcp(
            NoModel,
            StageConfig::development(),
            &control.to_string(),
            &data_in.to_string(),
            data_out,
            &MockProvider::new(),
            &MockVerifier::new(),
        )
        .await
    });
    while TcpStream::connect(control).await.is_err() {
        assert!(!server.is_finished(), "the stage server did not start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Before the orchestrator comes.
    health_checks(control, 100).await;
    let connect = async {
        SecureChannel::connect_with_attestation(
            TcpStream::connect(control).await?,
            &MockProvider::new(),
            &MockVerifier::new(),
            SessionConfig::development(),
        )
        .await
    };
    let mut orchestrator = tokio::time::timeout(Duration::from_secs(5), connect)
        .await
        .expect("the stage server answers its orchestrator")
        .unwrap();

    let port = serde_json::json!({ "type": "tcp", "addr": "127.0.0.1:0" });
    let init = OrchestratorMsg::Init {
        stage_spec_json: serde_json::json!({
            "stage_idx": 0, "layer_start": 0, "layer_end": 1,
            "weight_hashes": [], "expected_measurements": {},
            "endpoint": { "control": port, "data_in": port, "data_out": port },
        })
        .to_string(),
        activation_spec_json: serde_json::json!({
            "dtype": "F32", "hidden_dim": 1, "max_seq_len": 1,
        })
        .to_string(),
        num_stages: 1,
    };
    orchestrator.send(init.to_bytes().unwrap()).await.unwrap();
    let Message::Data(answer) = orchestrator.recv().await.unwrap() else {
        panic!("the stage server did not answer with data");
    };
    let answer = StageMsg::from_bytes_checked(&answer, 1024).unwrap();
    assert!(matches!(answer, StageMsg::Ready { stage_idx: 0 }));

    // While it is there.
    health_checks(control, 300).await;
    assert!(!server.is_finished(), "the stage server has stopped");
}

/// Connections that hang up without a word, the way a port check does.
async fn silent_visitors(addr: SocketAddr, count: usize) {
    for number in 1..=count {
        let visit = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr)).await;
        assert!(
            matches!(visit, Ok(Ok(_))),
            "silent visitor {number} could not connect: {visit:?}"
        );
    }
}

fn one_stage_manifest(
    control: SocketAddr,
    data_in: SocketAddr,
    data_out: SocketAddr,
) -> ShardManifest {
    let port = |addr: SocketAddr| PortSpec::Tcp {
        addr: addr.to_string(),
    };
    ShardManifest {
        model_name: "stage-server-test".into(),
        model_version: "1.0".into(),
        total_layers: 1,
        stages: vec![StageSpec {
            stage_idx: 0,
            layer_start: 0,
            layer_end: 1,
            weight_hashes: vec![],
            require_weight_hashes: false,
            expected_measurements: BTreeMap::new(),
            endpoint: StageEndpoint {
                control: port(control),
                data_in: port(data_in),
                data_out: port(data_out),
            },
        }],
        activation_spec: ActivationSpec {
            dtype: ActivationDType::F32,
            hidden_dim: 4,
            max_seq_len: 16,
        },
    }
}

/// How long a step of the stage server may take.
const SOON: Duration = Duration::from_secs(10);

/// A stage server with the orchestrator's end of its three links.
struct Stage {
    server: tokio::task::JoinHandle<Result<(), PipelineError>>,
    control: SocketAddr,
    data_in: SocketAddr,
    /// The stage connects its downstream link to the orchestrator.
    downstream: tokio::net::TcpListener,
}

impl Stage {
    async fn start() -> Self {
        let control = free_address();
        let data_in = free_address();
        let downstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data_out = downstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            run_stage_tcp(
                NoModel,
                StageConfig::development(),
                &control.to_string(),
                &data_in.to_string(),
                data_out,
                &MockProvider::new(),
                &MockVerifier::new(),
            )
            .await
        });
        while TcpStream::connect(control).await.is_err() {
            assert!(!server.is_finished(), "the stage server did not start");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Self {
            server,
            control,
            data_in,
            downstream,
        }
    }

    /// The control phase: the orchestrator connects, and the stage is ready.
    async fn orchestrator(&self) -> Orchestrator<TcpStream> {
        let data_out = self.downstream.local_addr().unwrap();
        let mut orchestrator = Orchestrator::new(
            OrchestratorConfig::development(),
            one_stage_manifest(self.control, self.data_in, data_out),
        )
        .unwrap();
        let control = TcpStream::connect(self.control).await.unwrap();
        tokio::time::timeout(
            SOON,
            orchestrator.init(vec![control], &MockProvider::new(), &MockVerifier::new()),
        )
        .await
        .expect("the stage server answers its orchestrator")
        .unwrap();
        orchestrator
    }

    /// The data phase: the orchestrator is the stage's upstream and its
    /// downstream.
    async fn establish_data_channels(&self, orchestrator: &mut Orchestrator<TcpStream>) {
        orchestrator.send_establish_data_channels().await.unwrap();
        let upstream = TcpStream::connect(self.data_in).await.unwrap();
        let (downstream, _) = tokio::time::timeout(SOON, self.downstream.accept())
            .await
            .expect("the stage server connects downstream")
            .unwrap();
        tokio::time::timeout(
            SOON,
            orchestrator.complete_data_channels(
                upstream,
                downstream,
                vec![],
                &MockProvider::new(),
                &MockVerifier::new(),
            ),
        )
        .await
        .expect("the stage server takes its upstream connection")
        .expect("the data channels are established");
    }

    /// The orchestrator shuts the pipeline down, and the stage server ends.
    async fn shut_down(self, mut orchestrator: Orchestrator<TcpStream>) {
        orchestrator.shutdown().await.unwrap();
        let ended = tokio::time::timeout(SOON, self.server)
            .await
            .expect("the stage server ends after the shutdown")
            .unwrap();
        assert!(ended.is_ok(), "the stage server ended with {ended:?}");
    }
}

/// One request: a tensor goes through the stage and comes back.
async fn send_a_tensor(orchestrator: &mut Orchestrator<TcpStream>) {
    let sent = OwnedTensor {
        name: "input".into(),
        dtype: DType::F32,
        shape: vec![1, 4],
        data: Bytes::from_static(b"past the visitor"),
    };
    let result = tokio::time::timeout(SOON, orchestrator.infer(vec![vec![sent.clone()]], 16))
        .await
        .expect("the stage answers a request")
        .unwrap();
    assert_eq!(result.outputs.len(), 1);
    assert_eq!(result.outputs[0][0].data, sent.data);
}

/// Visitors come to the data port before the orchestrator is there and again
/// when the stage is about to take its upstream connection. The stage still
/// takes the orchestrator's connection, and a tensor goes through it and
/// comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn visitors_on_the_data_port_do_not_end_a_stage_server() {
    let stage = Stage::start().await;

    // Before the orchestrator comes.
    silent_visitors(stage.data_in, 20).await;
    health_checks(stage.data_in, 20).await;
    let mut orchestrator = stage.orchestrator().await;

    // When the stage is about to take its upstream connection.
    silent_visitors(stage.data_in, 20).await;
    health_checks(stage.data_in, 20).await;
    stage.establish_data_channels(&mut orchestrator).await;
    send_a_tensor(&mut orchestrator).await;

    // While it is at work.
    silent_visitors(stage.data_in, 20).await;
    health_checks(stage.data_in, 50).await;
    assert!(!stage.server.is_finished(), "the stage server has stopped");
    send_a_tensor(&mut orchestrator).await;

    stage.shut_down(orchestrator).await;
}

/// Peers that are not the upstream stage send something to the data port and
/// stay connected. They are ahead of the orchestrator in the line. The stage
/// turns them away and takes the orchestrator's connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_that_stay_on_the_data_port_do_not_end_a_stage_server() {
    let stage = Stage::start().await;

    let mut stayers = Vec::new();
    for _ in 0..3 {
        let mut stayer = TcpStream::connect(stage.data_in).await.unwrap();
        stayer
            .write_all(b"GET /health HTTP/1.1\r\nHost: stage\r\n\r\n")
            .await
            .unwrap();
        stayers.push(stayer);
    }

    let mut orchestrator = stage.orchestrator().await;
    stage.establish_data_channels(&mut orchestrator).await;
    send_a_tensor(&mut orchestrator).await;

    stage.shut_down(orchestrator).await;
    drop(stayers);
}
