//! The network connection to the worker.

use std::io;
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;

/// A worker that has been unreachable for this long is gone.
const WORKER_GONE_AFTER: Duration = Duration::from_secs(30);

/// Connect to a worker, and notice later when it is gone.
///
/// A worker whose machine was stopped or restarted, or that the network no
/// longer reaches, does not hang up. A request that is waiting for its answer
/// would wait until it times out, and everybody who needs the same connection
/// would wait with it, even if the worker has long been back.
pub async fn connect(addr: &str) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    // Where the system does not support this, the connection works without it.
    let _ = watch(&stream);
    Ok(stream)
}

fn watch(stream: &TcpStream) -> io::Result<()> {
    let socket = SockRef::from(stream);
    // The system asks and answers by itself, also while the worker computes.
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(WORKER_GONE_AFTER / 2)
            .with_interval(WORKER_GONE_AFTER / 6)
            .with_retries(3),
    )?;
    // The same limit for a request that is on its way to such a worker.
    #[cfg(target_os = "linux")]
    socket.set_tcp_user_timeout(Some(WORKER_GONE_AFTER))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn a_worker_that_is_gone_does_not_hold_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stream = connect(&addr).await.unwrap();

        let socket = SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), WORKER_GONE_AFTER / 2);
        #[cfg(target_os = "linux")]
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(WORKER_GONE_AFTER));
    }

    #[tokio::test]
    async fn an_unreachable_worker_is_an_error() {
        assert!(connect("127.0.0.1:1").await.is_err());
    }
}
