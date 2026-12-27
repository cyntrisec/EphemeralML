//! Shared test utilities for the enclave crate.
//!
//! Provides a queue-based mock HTTP server for testing network clients
//! (GcpKmsClient, GcsModelLoader) without real HTTP endpoints, and a mock
//! Confidential Space Launcher socket that hands back the request it got.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A queue-based mock HTTP server for testing.
///
/// Responses are consumed in FIFO order: each incoming HTTP request
/// receives the next `(status_code, body)` from the queue.
#[allow(dead_code)]
pub struct MockHttpServer {
    pub base_url: String,
    _handle: tokio::task::JoinHandle<()>,
}

impl MockHttpServer {
    /// Start a mock server that returns responses in order.
    ///
    /// Each element is `(HTTP status code, JSON response body)`.
    #[allow(dead_code)]
    pub async fn start(responses: Vec<(u16, String)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let queue = queue.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let _ = stream.read(&mut buf).await;

                    let (status, body) = queue
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or((500, r#"{"error":"queue empty"}"#.to_string()));

                    let status_text = match status {
                        200 => "OK",
                        400 => "Bad Request",
                        401 => "Unauthorized",
                        403 => "Forbidden",
                        404 => "Not Found",
                        500 => "Internal Server Error",
                        _ => "Error",
                    };

                    let resp = format!(
                        "HTTP/1.1 {} {}\r\n\
                         Content-Type: application/json\r\n\
                         Content-Length: {}\r\n\
                         Connection: close\r\n\
                         \r\n\
                         {}",
                        status,
                        status_text,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        Self {
            base_url,
            _handle: handle,
        }
    }
}

/// Start a mock Confidential Space Launcher socket that answers one token
/// request with `jwt` and hands back the whole request it received.
#[allow(dead_code)]
pub async fn start_recording_launcher(
    socket_path: &str,
    jwt: &str,
) -> tokio::sync::oneshot::Receiver<String> {
    let listener = tokio::net::UnixListener::bind(socket_path).unwrap();
    let jwt = jwt.to_string();
    let (tx, rx) = tokio::sync::oneshot::channel();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            // The token client closes its sending half after the body.
            let mut request = Vec::new();
            let _ = stream.read_to_end(&mut request).await;
            let _ = tx.send(String::from_utf8_lossy(&request).into_owned());

            let response = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n\
                 {}",
                jwt.len(),
                jwt
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });

    rx
}
