//! The control port of a stage server under health checks.
//!
//! The project's images check the server port every 15 seconds: connect, send a
//! line break, hang up. A stage server waits for its orchestrator for as long
//! as that takes, and then talks to this one orchestrator until it ends. The
//! health checks must not wear it out in either phase.

#![cfg(feature = "mock")]

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use confidential_ml_pipeline::{
    ForwardOutput, OrchestratorMsg, RequestId, StageConfig, StageError, StageExecutor, StageMsg,
    StageSpec,
};
use confidential_ml_transport::session::channel::Message;
use confidential_ml_transport::{
    MockProvider, MockVerifier, OwnedTensor, SecureChannel, SessionConfig,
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
