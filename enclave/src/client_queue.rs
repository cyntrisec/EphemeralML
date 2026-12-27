//! The waiting line in front of a server that talks to one client at a time.
//!
//! Such a server has no time for new connections while it is busy, but they
//! keep coming: health checks, gateways that probe the port, clients that give
//! up and try again. Left to the kernel they fill its queue (128 places) within
//! minutes, and then nobody gets a connection any more, health checks included.
//! And when the server does turn to them, it has to go through all those that
//! have long hung up before it finds the client behind them.
//!
//! [`ClientQueue`] accepts connections all the time, in a task of its own. In
//! the handshake the client speaks first, so a connection joins the line when
//! it has sent something. A health check that connects and hangs up never
//! reaches the server, and a client that left while it was waiting is skipped.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

/// A connection that says nothing for this long is closed. The handshake
/// allows its first message the same time.
const SILENCE_LIMIT: Duration = Duration::from_secs(30);

/// How many clients may stand in line, and how many connections may be open
/// that have not said anything yet. Further ones are closed at once.
const PLACES: usize = 256;

/// Pause after a failed `accept`, for example when the process has run out of
/// file descriptors.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// A peer that has been unreachable for this long is gone.
const PEER_GONE_AFTER: Duration = Duration::from_secs(60);

type Client = (TcpStream, SocketAddr);

/// Accepts connections in the background and hands out clients one by one.
pub struct ClientQueue {
    line: Arc<Line>,
    accepting: JoinHandle<()>,
}

impl ClientQueue {
    /// Start accepting connections on `listener`.
    pub fn new(listener: TcpListener) -> Self {
        let line = Arc::new(Line::default());
        let accepting = tokio::spawn(accept_all(listener, Arc::clone(&line)));
        Self { line, accepting }
    }

    /// Wait for the next client that is still there.
    pub async fn next(&mut self) -> io::Result<Client> {
        loop {
            if let Some(client) = self.line.first() {
                return Ok(client);
            }
            if self.accepting.is_finished() {
                return Err(io::Error::other("no longer accepting connections"));
            }
            tokio::select! {
                _ = self.line.joined.notified() => {}
                _ = &mut self.accepting => {}
            }
        }
    }
}

impl Drop for ClientQueue {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

#[derive(Default)]
struct Line {
    waiting: Mutex<VecDeque<Client>>,
    joined: Notify,
}

impl Line {
    fn waiting(&self) -> MutexGuard<'_, VecDeque<Client>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn first(&self) -> Option<Client> {
        let mut waiting = self.waiting();
        waiting.retain(|(stream, _)| !has_hung_up(stream));
        waiting.pop_front()
    }

    fn join(&self, client: Client) {
        let mut waiting = self.waiting();
        waiting.retain(|(stream, _)| !has_hung_up(stream));
        if waiting.len() < PLACES {
            waiting.push_back(client);
            self.joined.notify_one();
        } else {
            tracing::warn!(peer = %client.1, "too many clients are waiting, closed one");
        }
    }
}

async fn accept_all(listener: TcpListener, line: Arc<Line>) {
    let silent = Arc::new(Semaphore::new(PLACES));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) => {
                tracing::warn!(error = %err, "failed to accept a connection");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let Ok(place) = Arc::clone(&silent).try_acquire_owned() else {
            tracing::warn!(%peer, "too many silent connections, closed one");
            continue;
        };
        if let Err(err) = configure(&stream) {
            tracing::debug!(%peer, error = %err, "failed to configure a connection");
        }

        let line = Arc::clone(&line);
        tokio::spawn(async move {
            let spoke = has_spoken(&stream).await;
            drop(place);
            if spoke {
                line.join((stream, peer));
            }
        });
    }
}

/// Send small messages at once, and notice when the peer is gone.
///
/// A peer whose machine was stopped, or that the network no longer reaches,
/// does not hang up. A server that talks to one client at a time would wait for
/// it forever.
fn configure(stream: &TcpStream) -> io::Result<()> {
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_tcp_keepalive(
        &TcpKeepalive::new()
            .with_time(PEER_GONE_AFTER / 2)
            .with_interval(PEER_GONE_AFTER / 6)
            .with_retries(3),
    )?;
    // The same limit for an answer that is on its way to such a peer.
    #[cfg(target_os = "linux")]
    socket.set_tcp_user_timeout(Some(PEER_GONE_AFTER))?;
    Ok(())
}

/// Wait until the peer has sent something. `false` if it hangs up first or
/// stays silent for too long.
async fn has_spoken(stream: &TcpStream) -> bool {
    // `peek`, not `ready`: a connection that was just accepted counts as
    // readable until somebody has tried.
    let word = &mut [0u8; 1];
    let peeked = tokio::time::timeout(SILENCE_LIMIT, stream.peek(word)).await;
    matches!(peeked, Ok(Ok(len)) if len > 0)
}

/// Whether the peer has closed the connection, also when there is still
/// something to read from it. For connections that have spoken.
fn has_hung_up(stream: &TcpStream) -> bool {
    let readable = pin!(stream.ready(Interest::READABLE));
    match readable.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Ok(ready)) => ready.is_read_closed(),
        Poll::Ready(Err(_)) => true,
        Poll::Pending => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SOON: Duration = Duration::from_secs(5);

    async fn queue() -> (ClientQueue, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (ClientQueue::new(listener), addr)
    }

    async fn connect(addr: SocketAddr) -> TcpStream {
        tokio::time::timeout(SOON, TcpStream::connect(addr))
            .await
            .expect("the port answers")
            .unwrap()
    }

    /// Connect and say one word.
    async fn client(addr: SocketAddr, word: &[u8]) -> TcpStream {
        let mut stream = connect(addr).await;
        stream.write_all(word).await.unwrap();
        stream
    }

    /// What the next client in line says.
    async fn next_word(queue: &mut ClientQueue) -> String {
        let mut word = [0u8; 16];
        let hear = async {
            let (mut stream, _) = queue.next().await?;
            stream.read(&mut word).await
        };
        let len = tokio::time::timeout(SOON, hear)
            .await
            .expect("a client is waiting and has said something")
            .unwrap();
        String::from_utf8_lossy(&word[..len]).to_string()
    }

    /// Give the background tasks time to notice what the peers did.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    #[tokio::test]
    async fn a_connection_without_a_word_does_not_hold_up_the_next_one() {
        let (mut queue, addr) = queue().await;
        let _silent = connect(addr).await;
        for _ in 0..300 {
            drop(connect(addr).await);
        }

        let _client = client(addr, b"client").await;
        assert_eq!(next_word(&mut queue).await, "client");
    }

    #[tokio::test]
    async fn clients_are_served_in_the_order_in_which_they_spoke() {
        let (mut queue, addr) = queue().await;
        let mut early = connect(addr).await;
        let _first = client(addr, b"first").await;
        settle().await;
        let _second = client(addr, b"second").await;
        settle().await;
        early.write_all(b"third").await.unwrap();

        for word in ["first", "second", "third"] {
            assert_eq!(next_word(&mut queue).await, word);
        }
    }

    /// Clients that give up while the server is busy neither take the places
    /// of those who come later nor the server's time.
    #[tokio::test]
    async fn clients_that_left_the_line_are_skipped() {
        let (mut queue, addr) = queue().await;
        for _ in 0..PLACES + 50 {
            drop(client(addr, b"gone").await);
        }
        settle().await;
        let _client = client(addr, b"client").await;
        settle().await;

        assert_eq!(next_word(&mut queue).await, "client");
        let more = tokio::time::timeout(Duration::from_millis(200), queue.next()).await;
        assert!(more.is_err(), "nobody else is waiting");
    }

    /// With all places taken the port still answers, and the next client is
    /// served once the line has moved on.
    #[tokio::test]
    async fn a_full_line_closes_new_connections_and_recovers() {
        let (mut queue, addr) = queue().await;
        let mut line = Vec::new();
        for _ in 0..PLACES {
            line.push(client(addr, b"waiting").await);
        }
        settle().await;

        let mut refused = client(addr, b"too many").await;
        let closed = tokio::time::timeout(SOON, refused.read(&mut [0u8; 1])).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");

        drop(line);
        settle().await;
        let _client = client(addr, b"client").await;
        assert_eq!(next_word(&mut queue).await, "client");
    }

    #[tokio::test]
    async fn a_peer_that_is_gone_does_not_hold_its_connection_forever() {
        let (mut queue, addr) = queue().await;
        let _client = client(addr, b"client").await;
        let (stream, _) = queue.next().await.unwrap();

        let socket = SockRef::from(&stream);
        assert!(socket.tcp_nodelay().unwrap());
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), PEER_GONE_AFTER / 2);
        #[cfg(target_os = "linux")]
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(PEER_GONE_AFTER));
    }

    #[tokio::test]
    async fn dropping_the_queue_closes_the_port() {
        let (queue, addr) = queue().await;
        drop(connect(addr).await);
        drop(queue);
        settle().await;
        assert!(TcpStream::connect(addr).await.is_err());
    }
}
