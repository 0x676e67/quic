use std::{
    collections::VecDeque,
    fmt::Debug,
    future::poll_fn,
    io,
    net::{SocketAddr, SocketAddrV6},
    ops::Deref,
    pin::pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use compio_buf::{BufResult, bytes::Bytes};
use compio_log::{Instrument, error};
#[cfg(any(
    feature = "aws-lc-rs",
    feature = "aws-lc-rs-fips",
    feature = "ring",
    feature = "btls",
    feature = "btls-prefix-symbols"
))]
use compio_net::ToSocketAddrsAsync;
use compio_net::UdpSocket;
use compio_runtime::{JoinHandle, Runtime as CompioRuntime};
use flume::{Receiver, Sender, bounded, unbounded};
use futures_util::{FutureExt, StreamExt, select, task::AtomicWaker};
use proto::{
    ClientConfig, ConnectError, ConnectionHandle, DatagramEvent, EndpointConfig, EndpointEvent,
    ServerConfig, Transmit, VarInt,
};
use rustc_hash::FxHashMap as HashMap;
use tokio::sync::Notify;

use crate::compio::{
    Connecting, ConnectionError, ConnectionEvent, Incoming, RecvMeta, Socket,
    sync::{
        async_flag::{AsyncFlag, AsyncFlagHandle},
        mutex_blocking::{Mutex, MutexGuard},
        shared::Shared,
    },
    yield_to_executor,
};

#[derive(Debug)]
struct EndpointState {
    endpoint: proto::Endpoint,
    default_client_config: Option<ClientConfig>,
    worker: Option<JoinHandle<()>>,
    response_worker: Option<JoinHandle<()>>,
    connections: HashMap<ConnectionHandle, Sender<ConnectionEvent>>,
    close: Option<(VarInt, Bytes)>,
    stopped: bool,
    receive_error: Option<io::Error>,
    exit_on_idle: bool,
    shutdown_in_progress: bool,
    pending_accepts: usize,
    incoming: VecDeque<proto::Incoming>,
    stats: EndpointStats,
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cumulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cumulative number of Quic handshakes sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cumulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cumulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

impl EndpointState {
    fn accept_error(&self) -> Option<ConnectionError> {
        if self.stopped {
            Some(ConnectionError::endpoint_stopped())
        } else if self.close.is_some() {
            Some(ConnectionError::LocallyClosed)
        } else {
            None
        }
    }

    fn refuse(&mut self, incoming: proto::Incoming, response: &mut Vec<u8>) -> Transmit {
        self.stats.refused_handshakes += 1;
        self.endpoint.refuse(incoming, response)
    }

    fn handle_event(
        &mut self,
        ch: ConnectionHandle,
        event: EndpointEvent,
    ) -> Option<proto::ConnectionEvent> {
        if event.is_drained() {
            self.connections.remove(&ch);
        }
        self.endpoint.handle_event(ch, event)
    }

    fn is_idle(&self) -> bool {
        self.connections.is_empty() && self.pending_accepts == 0
    }

    fn register_connection(&mut self, handle: ConnectionHandle) -> Receiver<ConnectionEvent> {
        let (tx, rx) = unbounded();
        self.connections.insert(handle, tx);
        rx
    }
}

impl Drop for EndpointState {
    fn drop(&mut self) {
        for incoming in self.incoming.drain(..) {
            self.endpoint.ignore(incoming);
        }
    }
}

type ChannelPair<T> = (Sender<T>, Receiver<T>);

fn datagram_stride(len: usize, stride: usize) -> Option<usize> {
    (len != 0).then_some(if stride == 0 { len } else { stride.min(len) })
}

fn is_recoverable_recv_error(error: &io::Error) -> bool {
    #[cfg(windows)]
    if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_PORT_UNREACHABLE as _) {
        return true;
    }
    error.kind() == io::ErrorKind::ConnectionReset || udp::is_msg_size_err(error)
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    state: Mutex<EndpointState>,
    socket: Socket,
    ipv6: bool,
    events: ChannelPair<(ConnectionHandle, EndpointEvent)>,
    responses: ChannelPair<(Vec<u8>, Transmit)>,
    incoming: Notify,
    exit: AsyncFlagHandle,
    done: AtomicWaker,
}

impl EndpointInner {
    fn new(
        socket: UdpSocket,
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        default_client_config: Option<ClientConfig>,
        exit: AsyncFlagHandle,
    ) -> io::Result<Self> {
        let socket = Socket::new(socket)?;
        let ipv6 = socket.local_addr()?.is_ipv6();
        let allow_mtud = !socket.may_fragment();
        let responses = bounded(64);
        let endpoint =
            proto::Endpoint::new(Arc::new(config), server_config.map(Arc::new), allow_mtud);

        Ok(Self {
            state: Mutex::new(EndpointState {
                endpoint,
                default_client_config,
                worker: None,
                response_worker: None,
                connections: HashMap::default(),
                close: None,
                stopped: false,
                receive_error: None,
                exit_on_idle: false,
                shutdown_in_progress: false,
                pending_accepts: 0,
                incoming: VecDeque::new(),
                stats: EndpointStats::default(),
            }),
            socket,
            ipv6,
            events: unbounded(),
            responses,
            incoming: Notify::new(),
            exit,
            done: AtomicWaker::new(),
        })
    }

    fn connect_inner(
        &self,
        remote: SocketAddr,
        server_name: &str,
        config: Option<ClientConfig>,
        runtime: &CompioRuntime,
    ) -> Result<Connecting, ConnectError> {
        let mut state = self.state.lock();
        if state.close.is_some() || state.stopped || state.worker.is_none() {
            return Err(ConnectError::EndpointStopping);
        }
        let config = config
            .or_else(|| state.default_client_config.clone())
            .ok_or(ConnectError::NoDefaultClientConfig)?;
        if remote.ip().to_canonical().is_unspecified() || (remote.is_ipv6() && !self.ipv6) {
            return Err(ConnectError::InvalidRemoteAddress(remote));
        }
        let remote = if self.ipv6 {
            SocketAddr::V6(match remote {
                SocketAddr::V4(addr) => {
                    SocketAddrV6::new(addr.ip().to_ipv6_mapped(), addr.port(), 0, 0)
                }
                SocketAddr::V6(addr) => addr,
            })
        } else {
            remote
        };

        let (handle, conn) = state
            .endpoint
            .connect(Instant::now(), config, remote, server_name)?;
        state.stats.outgoing_handshakes += 1;
        Ok(Connecting::new(
            handle,
            conn,
            self.socket.clone(),
            self.events.0.clone(),
            state.register_connection(handle),
            runtime,
        ))
    }

    fn respond(&self, buf: Vec<u8>, transmit: Transmit) {
        // These packets are stateless replies. Dropping one under sustained pressure is safe
        // because a conforming peer retries the triggering packet.
        let _ = self.responses.0.try_send((buf, transmit));
    }

    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<ServerConfig>,
        runtime: &CompioRuntime,
    ) -> Result<Connecting, ConnectionError> {
        let mut resp_buf = Vec::new();
        let accepting = {
            let mut state = self.state.lock();
            if let Some(error) = state.accept_error() {
                state.stats.ignored_handshakes += 1;
                state.endpoint.ignore(incoming);
                return Err(error);
            }
            match state.endpoint.start_accept(
                incoming,
                Instant::now(),
                &mut resp_buf,
                server_config.map(Arc::new),
            ) {
                Ok(accepting) => {
                    state.pending_accepts += 1;
                    accepting
                }
                Err(error) => {
                    if let Some(transmit) = error.response {
                        self.respond(resp_buf, transmit);
                    }
                    return Err(error.cause.into());
                }
            }
        };

        // TLS session setup and processing the first packet do not require the endpoint lock.
        let accepted = accepting.accept();
        let mut state = self.state.lock();
        state.pending_accepts -= 1;
        let accept_error = state.accept_error();
        let result = match state.endpoint.finish_accept(accepted, &mut resp_buf) {
            Ok((handle, conn)) if accept_error.is_some() => {
                // `finish_accept` must run to release the reservation made by `start_accept`.
                // If the endpoint closed while TLS setup was in progress, immediately retire the
                // route it just registered and preserve the frontend's local close reason.
                let _ = state
                    .endpoint
                    .handle_event(handle, EndpointEvent::drained());
                drop(conn);
                Err(accept_error.expect("checked above"))
            }
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                Ok(Connecting::new(
                    handle,
                    conn,
                    self.socket.clone(),
                    self.events.0.clone(),
                    state.register_connection(handle),
                    runtime,
                ))
            }
            Err(error) => {
                let proto::AcceptError { cause, response } = *error;
                if let Some(transmit) = response {
                    self.respond(resp_buf, transmit);
                }
                Err(accept_error.unwrap_or_else(|| cause.into()))
            }
        };
        let should_exit = state.exit_on_idle && state.is_idle();
        drop(state);
        if should_exit {
            self.exit.clone().notify();
        }
        result
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock();
        let mut resp_buf = Vec::new();
        let transmit = state.refuse(incoming, &mut resp_buf);
        self.respond(resp_buf, transmit);
    }

    #[allow(clippy::result_large_err)]
    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state.lock();
        let mut resp_buf = Vec::new();
        let transmit = state.endpoint.retry(incoming, &mut resp_buf)?;
        self.respond(resp_buf, transmit);
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock();
        state.stats.ignored_handshakes += 1;
        state.endpoint.ignore(incoming);
    }

    async fn handle_data(&self, meta: RecvMeta, buf: &[u8]) -> MutexGuard<'_, EndpointState> {
        let mut state = self.state.lock();
        let Some(buf) = buf.get(..meta.len) else {
            return state;
        };
        let Some(stride) = datagram_stride(meta.len, meta.stride) else {
            return state;
        };
        let now = Instant::now();
        for data in buf.chunks(stride).map(Into::into) {
            let mut resp_buf = Vec::new();
            match state.endpoint.handle(
                now,
                meta.remote,
                meta.local_ip,
                meta.ecn,
                data,
                &mut resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    if state.close.is_none() {
                        state.incoming.push_back(incoming);
                    } else {
                        let transmit = state.refuse(incoming, &mut resp_buf);
                        self.respond(resp_buf, transmit);
                    }
                }
                Some(DatagramEvent::ConnectionEvent(ch, event)) => {
                    if let Some(connection) = state.connections.get(&ch) {
                        let _ = connection.send(ConnectionEvent::Proto(event));
                    }
                }
                Some(DatagramEvent::Response(transmit)) => self.respond(resp_buf, transmit),
                None => {}
            }
        }
        state
    }

    async fn run(&self, exit: AsyncFlag) -> io::Result<()> {
        let mut recv_fut = pin!(
            self.socket
                .recv(Vec::with_capacity(
                    self.state
                        .lock()
                        .endpoint
                        .config()
                        .get_max_udp_payload_size()
                        .min(64 * 1024) as usize
                        * self.socket.max_gro_segments(),
                ))
                .fuse()
        );

        let mut event_stream = self.events.1.stream().ready_chunks(100);
        let mut exit = pin!(exit.wait().fuse());
        let mut receives_since_yield = 0;

        loop {
            let (state, received) = select! {
                () = exit => (self.state.lock(), false),
                BufResult(res, recv_buf) = recv_fut => {
                    let state = match res {
                        Ok(meta) => self.handle_data(meta, &recv_buf).await,
                        Err(e) if is_recoverable_recv_error(&e) => self.state.lock(),
                        Err(e) => break Err(e),
                    };
                    recv_fut.set(self.socket.recv(recv_buf).fuse());
                    (state, true)
                },
                events = event_stream.select_next_some() => {
                    let mut state = self.state.lock();
                    for (ch, event) in events {
                        let Some(event) = state.handle_event(ch, event) else {
                            continue;
                        };
                        if let Some(connection) = state.connections.get(&ch) {
                            let _ = connection.send(ConnectionEvent::Proto(event));
                        }
                    }
                    (state, false)
                },
            };

            if state.exit_on_idle && state.is_idle() {
                break Ok(());
            }
            let notify_incoming = !state.incoming.is_empty();
            drop(state);
            if notify_incoming {
                self.incoming.notify_waiters();
            }
            // Polling backends can complete queued receives synchronously. Bound each executor
            // turn so connection drivers, timers, and application tasks still make progress.
            receives_since_yield += usize::from(received);
            if receives_since_yield == crate::IO_LOOP_BOUND {
                receives_since_yield = 0;
                yield_to_executor().await;
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EndpointRef {
    inner: Shared<EndpointInner>,
    runtime: CompioRuntime,
}

#[derive(Debug)]
struct EndpointDriver(Shared<EndpointInner>);

#[derive(Debug)]
struct EndpointShutdown {
    inner: Option<Shared<EndpointInner>>,
    _runtime: CompioRuntime,
}

impl EndpointShutdown {
    fn new(endpoint: EndpointRef) -> Self {
        let runtime = endpoint.runtime.clone();
        Self {
            inner: Some(endpoint.into_inner()),
            _runtime: runtime,
        }
    }

    fn poll_inner(&mut self, cx: &mut Context<'_>) -> Poll<EndpointInner> {
        let Some(shared) = self.inner.take() else {
            return Poll::Pending;
        };
        let shared = match Shared::try_unwrap(shared) {
            Ok(inner) => return Poll::Ready(inner),
            Err(shared) => shared,
        };

        shared.done.register(cx.waker());

        match Shared::try_unwrap(shared) {
            Ok(inner) => Poll::Ready(inner),
            Err(shared) => {
                self.inner = Some(shared);
                Poll::Pending
            }
        }
    }
}

impl Drop for EndpointShutdown {
    fn drop(&mut self) {
        let Some(inner) = self.inner.as_ref() else {
            return;
        };
        let should_exit = {
            let mut state = inner.state.lock();
            state.shutdown_in_progress = false;
            let should_exit = !state.stopped && Shared::strong_count(inner) == 2;
            state.exit_on_idle = should_exit;
            should_exit
        };
        _ = inner.done.take();
        if should_exit {
            inner.exit.clone().notify();
        }
    }
}

impl EndpointDriver {
    async fn run(&self, exit: AsyncFlag) {
        if let Err(error) = self.0.run(exit).await {
            error!("UDP receive failed: {error:?}");
            self.0.state.lock().receive_error = Some(error);
        }
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let (connections, receive_failure) = {
            let mut state = self.0.state.lock();
            state.stopped = true;
            if let Some(worker) = state.worker.take() {
                worker.detach();
            }
            (
                std::mem::take(&mut state.connections),
                state
                    .receive_error
                    .as_ref()
                    .map(ConnectionError::receive_failed),
            )
        };
        if let Some(reason) = receive_failure {
            for connection in connections.values() {
                let _ = connection.send(ConnectionEvent::EndpointFailed(reason.clone()));
            }
        }
        drop(connections);
        self.0.incoming.notify_waiters();
        self.0.done.wake();
    }
}

impl EndpointRef {
    fn connect(
        &self,
        remote: SocketAddr,
        server_name: &str,
        config: Option<ClientConfig>,
    ) -> Result<Connecting, ConnectError> {
        self.inner
            .connect_inner(remote, server_name, config, &self.runtime)
    }

    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<ServerConfig>,
    ) -> Result<Connecting, ConnectionError> {
        self.inner.accept(incoming, server_config, &self.runtime)
    }

    fn into_inner(self) -> Shared<EndpointInner> {
        let inner = self.inner.clone();
        drop(self);
        inner
    }

    async fn shutdown(self) -> io::Result<()> {
        let (worker, idle) = {
            let mut state = self.inner.state.lock();
            if state.shutdown_in_progress {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "endpoint shutdown is already in progress",
                ));
            }
            state.shutdown_in_progress = true;
            let idle = state.is_idle();
            let worker = if idle {
                state.worker.take()
            } else {
                state.exit_on_idle = true;
                None
            };
            (worker, idle)
        };
        let mut shutdown = EndpointShutdown::new(self);
        if let Some(worker) = worker {
            debug_assert!(idle);
            worker.cancel().await;
        }

        let inner = poll_fn(|cx| shutdown.poll_inner(cx)).await;
        let (response_worker, receive_error) = {
            let mut state = inner.state.lock();
            (state.response_worker.take(), state.receive_error.take())
        };
        if let Some(worker) = response_worker {
            worker.cancel().await;
        }
        let result = inner.socket.close().await;
        drop(shutdown);
        receive_error.map_or(result, Err)
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        if Shared::strong_count(&self.inner) == 2 {
            // There are actually two cases:
            // 1. User dropped the endpoint but the worker is still running.
            self.inner.state.lock().exit_on_idle = true;
            self.inner.exit.clone().notify();
            // 2. User is trying to shutdown the socket.
            self.inner.done.wake();
        }
    }
}

impl Deref for EndpointRef {
    type Target = EndpointInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// A QUIC endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    inner: EndpointRef,
}

impl Endpoint {
    /// Create a QUIC endpoint.
    ///
    /// The endpoint takes ownership of `socket`. On Linux, Android, and Windows it clears the
    /// default UDP segment size so that only explicitly batched sends are segmented.
    ///
    /// Drop any other [`UdpSocket`] clones that share the same underlying socket before calling
    /// [`shutdown`](Self::shutdown), because they keep that socket open independently of the endpoint.
    pub fn new(
        socket: UdpSocket,
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        default_client_config: Option<ClientConfig>,
    ) -> io::Result<Self> {
        let runtime = Self::current_runtime()?;
        Self::new_with_runtime(
            socket,
            config,
            server_config,
            default_client_config,
            runtime,
        )
    }

    fn current_runtime() -> io::Result<CompioRuntime> {
        CompioRuntime::try_current().ok_or_else(|| {
            io::Error::other("a Compio endpoint must be created inside a running Compio runtime")
        })
    }

    fn new_with_runtime(
        socket: UdpSocket,
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        default_client_config: Option<ClientConfig>,
        runtime: CompioRuntime,
    ) -> io::Result<Self> {
        // Only application-side endpoint references retain the runtime, so dropping it can clear
        // parked driver tasks.
        let exit = AsyncFlag::new();
        #[allow(clippy::arc_with_non_send_sync)]
        let inner = Shared::new(EndpointInner::new(
            socket,
            config,
            server_config,
            default_client_config,
            exit.handle(),
        )?);
        let worker = runtime.spawn({
            let driver = EndpointDriver(inner.clone());
            async move { driver.run(exit).await }.in_current_span()
        });
        let response_worker = runtime.spawn({
            let responses = inner.responses.1.clone();
            let socket = inner.socket.clone();
            async move {
                while let Ok((buf, transmit)) = responses.recv_async().await {
                    let BufResult(result, _) = socket.send(buf, &transmit).await;
                    if let Err(error) = result {
                        error!("failed to send stateless endpoint response: {error:?}");
                    }
                }
            }
            .in_current_span()
        });
        let mut state = inner.state.lock();
        state.worker = Some(worker);
        state.response_worker = Some(response_worker);
        drop(state);
        let inner = EndpointRef { inner, runtime };
        Ok(Self { inner })
    }

    /// Helper to construct an endpoint for use with outgoing connections only.
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually
    /// be a wildcard address like `0.0.0.0:0` or `[::]:0`, which allow
    /// communication with any reachable IPv4 or IPv6 address respectively
    /// from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, the socket may dual-stack depending on
    /// the platform, so as to allow communication with both IPv4 and IPv6
    /// addresses. As such, calling this method with the address `[::]:0` is a
    /// reasonable default to maximize the ability to connect to other
    /// address.
    ///
    /// IPv4 client is never dual-stack.
    #[cfg(any(
        feature = "aws-lc-rs",
        feature = "aws-lc-rs-fips",
        feature = "ring",
        feature = "btls",
        feature = "btls-prefix-symbols"
    ))]
    pub async fn client(addr: impl ToSocketAddrsAsync) -> io::Result<Self> {
        let runtime = Self::current_runtime()?;
        // TODO: try to enable dual-stack on all platforms, notably Windows
        let socket = UdpSocket::bind(addr).await?;
        Self::new_with_runtime(socket, EndpointConfig::default(), None, None, runtime)
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing
    /// connections
    ///
    /// Platform defaults for dual-stack sockets vary. For example, any socket
    /// bound to a wildcard IPv6 address on Windows will not by default be
    /// able to communicate with IPv4 addresses. Portable applications
    /// should bind an address that matches the family they wish to
    /// communicate within.
    #[cfg(any(
        feature = "aws-lc-rs",
        feature = "aws-lc-rs-fips",
        feature = "ring",
        feature = "btls",
        feature = "btls-prefix-symbols"
    ))]
    pub async fn server(addr: impl ToSocketAddrsAsync, config: ServerConfig) -> io::Result<Self> {
        let runtime = Self::current_runtime()?;
        let socket = UdpSocket::bind(addr).await?;
        Self::new_with_runtime(
            socket,
            EndpointConfig::default(),
            Some(config),
            None,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    pub fn stats(&self) -> EndpointStats {
        self.inner.state.lock().stats
    }

    /// Connect to a remote endpoint.
    ///
    /// Returns [`ConnectError::EndpointStopping`] once this endpoint is closed or its I/O
    /// worker has stopped.
    ///
    /// Custom crypto and connection-ID providers are invoked synchronously while the endpoint is
    /// locked, and must not call back into this endpoint.
    pub fn connect(
        &self,
        remote: SocketAddr,
        server_name: &str,
        config: Option<ClientConfig>,
    ) -> Result<Connecting, ConnectError> {
        self.inner.connect(remote, server_name, config)
    }

    /// Set the client configuration used when [`connect`](Self::connect) receives no override.
    pub fn set_default_client_config(&self, config: ClientConfig) {
        self.inner.state.lock().default_client_config = Some(config);
    }

    /// Wait for the next incoming connection attempt from a client.
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is
    /// [`close`](Self::close)d or its I/O worker has stopped. [`Incoming`] can be
    /// `await`ed to obtain the final [`Connection`](crate::compio::Connection),
    /// or used to e.g. filter connection attempts or force address validation,
    /// or converted into an intermediate `Connecting` future which can be used
    /// to e.g. send 0.5-RTT data.
    pub async fn wait_incoming(&self) -> Option<Incoming> {
        loop {
            let notified = {
                let mut state = self.inner.state.lock();
                if state.stopped || state.close.is_some() {
                    return None;
                }
                if let Some(incoming) = state.incoming.pop_front() {
                    return Some(Incoming::new(incoming, self.inner.clone()));
                }
                self.inner.incoming.notified()
            };
            notified.await;
        }
    }

    /// Replace the server configuration, affecting new incoming connections
    /// only.
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing
    /// connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .endpoint
            .set_server_config(server_config.map(Arc::new))
    }

    /// Get the local `SocketAddr` the underlying socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.local_addr()
    }

    /// Get the number of connections that are currently open.
    pub fn open_connections(&self) -> usize {
        self.inner.state.lock().connections.len()
    }

    /// Close all of this endpoint's connections immediately and cease accepting
    /// new connections.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`Connection::close()`]: crate::compio::Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut state = self.inner.state.lock();
        if state.close.is_some() {
            return;
        }
        state.close = Some((error_code, reason.clone()));
        let queued_incoming = std::mem::take(&mut state.incoming);
        for conn in state.connections.values() {
            let _ = conn.send(ConnectionEvent::Close(error_code, reason.clone()));
        }
        drop(state);
        for incoming in queued_incoming {
            self.inner.refuse(incoming);
        }
        self.inner.incoming.notify_waiters();
    }

    /// Gracefully shutdown the endpoint.
    ///
    /// Wait for all connections on the endpoint to be cleanly shut down and
    /// close the underlying socket. This will wait for all clones of the
    /// endpoint, all connections and all streams to be dropped before
    /// closing the socket. It also waits for external [`UdpSocket`] clones
    /// that share the socket passed to [`new`](Self::new).
    ///
    /// Waiting for this condition before exiting ensures that a good-faith
    /// effort is made to notify peers of recent connection closes, whereas
    /// exiting immediately could force them to wait out the idle timeout
    /// period.
    ///
    /// On Windows, await this method on the endpoint's owning Compio runtime
    /// to ensure the socket is released when a UDP receive is pending.
    ///
    /// Does not proactively close existing connections. Consider calling
    /// [`close()`] if that is desired.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::WouldBlock`] if another clone is already being
    /// shut down. A surviving clone can retry after the first shutdown is
    /// cancelled.
    /// A fatal UDP receive error is returned after the socket has been closed.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn shutdown(self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "rustls-ring")]
    use std::cell::RefCell;
    use std::{
        future::Future,
        io,
        net::UdpSocket as StdUdpSocket,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
        time::Duration,
    };

    #[cfg(feature = "rustls-ring")]
    use compio_buf::bytes::Bytes;
    #[cfg(feature = "rustls-ring")]
    use compio_io::AsyncWriteExt;
    use compio_net::UdpSocket;
    use compio_runtime::{
        Runtime as CompioRuntime,
        time::{sleep, timeout},
    };
    #[cfg(feature = "rustls-ring")]
    use proto::{
        ConnectError, ConnectionId, TransportErrorCode,
        crypto::{Keys, ServerConfig as ProtoServerConfig, Session, UnsupportedVersion},
        transport_parameters::TransportParameters,
    };
    use proto::{
        EndpointConfig,
        crypto::{CryptoError, HmacKey},
    };

    #[cfg(feature = "rustls-ring")]
    use super::ConnectionEvent;
    use super::{Endpoint, Shared, datagram_stride};
    #[cfg(feature = "rustls-ring")]
    use crate::compio::{ClientBuilder, ConnectionError, ServerBuilder, StoppedError};

    fn idle_endpoint_config() -> EndpointConfig {
        struct UnusedResetKey;

        impl HmacKey for UnusedResetKey {
            fn sign(&self, _: &[u8], _: &mut [u8]) {
                unreachable!("idle endpoint tests do not send stateless resets");
            }

            fn signature_len(&self) -> usize {
                32
            }

            fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), CryptoError> {
                Err(CryptoError)
            }
        }

        EndpointConfig::new(Arc::new(UnusedResetKey))
    }

    #[test]
    fn empty_datagram_has_no_stride() {
        assert_eq!(datagram_stride(0, 0), None);
        assert_eq!(datagram_stride(1200, 0), Some(1200));
        assert_eq!(datagram_stride(2400, 1200), Some(1200));
    }

    #[cfg(windows)]
    #[test]
    fn winsock_message_size_error_does_not_stop_receiving() {
        use windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE;

        let truncated_datagram = io::Error::from_raw_os_error(WSAEMSGSIZE);
        assert!(super::is_recoverable_recv_error(&truncated_datagram));

        let fatal = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(!super::is_recoverable_recv_error(&fatal));
    }

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    #[cfg(feature = "rustls-ring")]
    fn bind_helpers_return_error_outside_runtime() {
        let waker = Waker::from(Arc::new(WakeCounter::default()));
        let mut cx = Context::from_waker(&waker);
        let mut client = Box::pin(Endpoint::client("127.0.0.1:0"));

        let client_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.as_mut().poll(&mut cx)
        }))
        .expect("Endpoint::client panicked outside a Compio runtime");
        assert!(matches!(client_result, Poll::Ready(Err(_))));

        let (server_config, _) = config_pair();
        let mut server = Box::pin(Endpoint::server("127.0.0.1:0", server_config));
        let server_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            server.as_mut().poll(&mut cx)
        }))
        .expect("Endpoint::server panicked outside a Compio runtime");
        assert!(matches!(server_result, Poll::Ready(Err(_))));
    }

    #[cfg(feature = "rustls-ring")]
    fn config_pair() -> (proto::ServerConfig, proto::ClientConfig) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = cert.der().clone();
        let key = signing_key.serialize_der().try_into().unwrap();

        let server = ServerBuilder::new_with_single_cert(vec![cert.clone()], key)
            .unwrap()
            .build()
            .unwrap();
        let client = ClientBuilder::new_with_empty_roots()
            .with_custom_certificate(cert)
            .unwrap()
            .with_no_crls()
            .unwrap()
            .build()
            .unwrap();
        (server, client)
    }

    #[cfg(feature = "rustls-ring")]
    std::thread_local! {
        static REENTRANT_ENDPOINT: RefCell<Option<Endpoint>> = const { RefCell::new(None) };
    }

    #[cfg(feature = "rustls-ring")]
    struct ReentrantServerConfig {
        inner: Arc<dyn ProtoServerConfig>,
        on_start: fn(&Endpoint),
    }

    #[cfg(feature = "rustls-ring")]
    impl ProtoServerConfig for ReentrantServerConfig {
        fn initial_keys(
            &self,
            version: u32,
            dst_cid: ConnectionId,
        ) -> Result<Keys, UnsupportedVersion> {
            self.inner.initial_keys(version, dst_cid)
        }

        fn retry_tag(&self, version: u32, orig_dst_cid: ConnectionId, packet: &[u8]) -> [u8; 16] {
            self.inner.retry_tag(version, orig_dst_cid, packet)
        }

        fn start_session(
            self: Arc<Self>,
            version: u32,
            params: &TransportParameters,
        ) -> Box<dyn Session> {
            REENTRANT_ENDPOINT.with(|endpoint| {
                (self.on_start)(
                    endpoint
                        .borrow()
                        .as_ref()
                        .expect("test endpoint was not installed"),
                );
            });
            self.inner.clone().start_session(version, params)
        }
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn tls_setup_can_reenter_endpoint() {
        let (mut server_config, client_config) = config_pair();
        server_config.crypto = Arc::new(ReentrantServerConfig {
            inner: server_config.crypto,
            on_start: |endpoint| {
                endpoint.stats();
            },
        });
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            socket,
            EndpointConfig::default(),
            Some(server_config),
            Some(client_config),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        REENTRANT_ENDPOINT.with(|slot| *slot.borrow_mut() = Some(endpoint.clone()));

        let (server_connection, client_connection) = timeout(Duration::from_secs(2), async {
            futures_util::join!(
                async { endpoint.wait_incoming().await.unwrap().await.unwrap() },
                async {
                    endpoint
                        .connect(addr, "localhost", None)
                        .unwrap()
                        .await
                        .unwrap()
                }
            )
        })
        .await
        .expect("reentrant TLS setup did not finish handshaking");

        REENTRANT_ENDPOINT.with(|slot| drop(slot.borrow_mut().take()));
        client_connection.close(0u32.into(), b"done");
        server_connection.close(0u32.into(), b"done");
        drop((client_connection, server_connection));
        endpoint.shutdown().await.unwrap();
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn closed_endpoint_rejects_outgoing_connections() {
        let (_, client_config) = config_pair();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = socket.local_addr().unwrap();
        let endpoint = Endpoint::new(socket, EndpointConfig::default(), None, None).unwrap();

        endpoint.close(0u32.into(), b"closed");

        assert!(matches!(
            endpoint.connect(remote, "localhost", Some(client_config)),
            Err(ConnectError::EndpointStopping)
        ));
        assert!(matches!(
            endpoint.connect(remote, "localhost", None),
            Err(ConnectError::EndpointStopping)
        ));
        assert_eq!(endpoint.stats().outgoing_handshakes, 0);
        endpoint.shutdown().await.unwrap();
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn close_rejects_held_and_in_progress_accepts() {
        for close_before_accept in [true, false] {
            let (mut server_config, client_config) = config_pair();
            server_config.crypto = Arc::new(ReentrantServerConfig {
                inner: server_config.crypto,
                on_start: if close_before_accept {
                    |_| panic!("TLS started after the endpoint closed")
                } else {
                    |endpoint| endpoint.close(0u32.into(), b"closed during TLS setup")
                },
            });
            let server = Endpoint::server("127.0.0.1:0", server_config)
                .await
                .unwrap();
            let client = Endpoint::client("127.0.0.1:0").await.unwrap();
            client.set_default_client_config(client_config);
            REENTRANT_ENDPOINT.with(|slot| *slot.borrow_mut() = Some(server.clone()));

            let connecting = client
                .connect(server.local_addr().unwrap(), "localhost", None)
                .unwrap();
            let incoming = timeout(Duration::from_secs(2), server.wait_incoming())
                .await
                .expect("loopback Initial did not reach the endpoint")
                .unwrap();
            if close_before_accept {
                server.close(0u32.into(), b"closed before accept");
            }

            assert!(matches!(
                incoming.accept(),
                Err(ConnectionError::LocallyClosed)
            ));
            assert_eq!(server.stats().accepted_handshakes, 0);
            assert_eq!(server.open_connections(), 0);
            assert_eq!(server.inner.state.lock().pending_accepts, 0);
            REENTRANT_ENDPOINT.with(|slot| drop(slot.borrow_mut().take()));
            drop(connecting);
            timeout(Duration::from_secs(6), async {
                futures_util::try_join!(server.shutdown(), client.shutdown()).unwrap();
            })
            .await
            .expect("an aborted accept prevented endpoint shutdown");
        }
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn close_releases_queued_incoming_attempts() {
        let (server_config, client_config) = config_pair();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server =
            Endpoint::new(socket, EndpointConfig::default(), Some(server_config), None).unwrap();
        let client = Endpoint::new(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            EndpointConfig::default(),
            None,
            Some(client_config),
        )
        .unwrap();
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost", None)
            .unwrap();

        timeout(Duration::from_secs(2), async {
            while server.inner.state.lock().incoming.is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("loopback Initial did not reach the endpoint");
        server.close(0u32.into(), b"closed");

        assert!(server.inner.state.lock().incoming.is_empty());
        let error = timeout(Duration::from_secs(2), connecting)
            .await
            .expect("client did not receive the queued attempt refusal")
            .unwrap_err();
        assert!(matches!(
            &error,
            ConnectionError::ConnectionClosed(close)
                if close.error_code == TransportErrorCode::CONNECTION_REFUSED
        ));
        assert_eq!(server.stats().refused_handshakes, 1);

        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost", None)
            .unwrap();
        let error = timeout(Duration::from_secs(2), connecting)
            .await
            .expect("client did not receive the new attempt refusal")
            .unwrap_err();
        assert!(matches!(
            &error,
            ConnectionError::ConnectionClosed(close)
                if close.error_code == TransportErrorCode::CONNECTION_REFUSED
        ));
        assert_eq!(server.stats().refused_handshakes, 2);

        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
    }

    #[compio_macros::test]
    async fn cancelled_waiter_releases_incoming_registration() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(socket, idle_endpoint_config(), None, None).unwrap();
        let cancelled_counter = Arc::new(WakeCounter::default());
        let cancelled_waker = Waker::from(cancelled_counter.clone());
        let mut cancelled = Box::pin(endpoint.wait_incoming());

        assert!(
            cancelled
                .as_mut()
                .poll(&mut Context::from_waker(&cancelled_waker))
                .is_pending()
        );
        assert!(
            cancelled
                .as_mut()
                .poll(&mut Context::from_waker(&cancelled_waker))
                .is_pending()
        );
        drop(cancelled);

        let first_counter = Arc::new(WakeCounter::default());
        let first_waker = Waker::from(first_counter.clone());
        let mut first = Box::pin(endpoint.wait_incoming());
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending()
        );
        let second_counter = Arc::new(WakeCounter::default());
        let second_waker = Waker::from(second_counter.clone());
        let mut second = Box::pin(endpoint.wait_incoming());
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(&second_waker))
                .is_pending()
        );

        endpoint.inner.incoming.notify_waiters();
        assert_eq!(cancelled_counter.0.load(Ordering::Relaxed), 0);
        assert_eq!(first_counter.0.load(Ordering::Relaxed), 1);
        assert_eq!(second_counter.0.load(Ordering::Relaxed), 1);

        drop(first);
        drop(second);
        endpoint.shutdown().await.unwrap();
    }

    #[compio_macros::test]
    async fn dropping_last_endpoint_releases_idle_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let endpoint = Endpoint::new(socket, idle_endpoint_config(), None, None).unwrap();

        assert_eq!(
            StdUdpSocket::bind(addr).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(endpoint);

        let rebound = timeout(Duration::from_secs(1), async {
            loop {
                match StdUdpSocket::bind(addr) {
                    Ok(socket) => break Ok(socket),
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                        sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => break Err(error),
                }
            }
        })
        .await
        .expect("endpoint worker did not release its UDP socket")
        .unwrap();

        drop(rebound);
    }

    #[compio_macros::test]
    async fn concurrent_shutdown_is_exclusive_and_cancellation_safe() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let endpoint = Endpoint::new(socket, idle_endpoint_config(), None, None).unwrap();
        let first = endpoint.clone();
        let second = endpoint;
        let mut first = Box::pin(first.shutdown());
        let mut second = Box::pin(second.shutdown());
        let waker = Waker::from(Arc::new(WakeCounter::default()));
        let mut cx = Context::from_waker(&waker);

        assert!(first.as_mut().poll(&mut cx).is_pending());
        let error = match second.as_mut().poll(&mut cx) {
            Poll::Ready(Err(error)) => error,
            Poll::Ready(Ok(())) => panic!("concurrent shutdown unexpectedly succeeded"),
            Poll::Pending => panic!("concurrent shutdown did not report contention"),
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

        timeout(Duration::from_secs(1), first)
            .await
            .expect("shutdown owner did not finish after the competing clone returned")
            .unwrap();
        drop(StdUdpSocket::bind(addr).expect("shutdown did not release the UDP socket"));
        drop(second);

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let endpoint = Endpoint::new(socket, idle_endpoint_config(), None, None).unwrap();
        let owner = endpoint.clone();
        let retry = endpoint;
        let mut owner = Box::pin(owner.shutdown());

        assert!(owner.as_mut().poll(&mut cx).is_pending());
        drop(owner);

        timeout(Duration::from_secs(1), retry.shutdown())
            .await
            .expect("surviving clone could not retry a cancelled shutdown")
            .unwrap();
        drop(StdUdpSocket::bind(addr).expect("retried shutdown did not release the UDP socket"));
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn cancelling_shutdown_keeps_active_connections_running() {
        let (server_config, client_config) = config_pair();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            socket,
            EndpointConfig::default(),
            Some(server_config),
            Some(client_config),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (server_connection, client_connection) = timeout(Duration::from_secs(2), async {
            futures_util::join!(
                async { endpoint.wait_incoming().await.unwrap().await.unwrap() },
                async {
                    endpoint
                        .connect(addr, "localhost", None)
                        .unwrap()
                        .await
                        .unwrap()
                }
            )
        })
        .await
        .expect("loopback connections did not finish handshaking");

        let mut shutdown = Box::pin(endpoint.clone().shutdown());
        let waker = Waker::from(Arc::new(WakeCounter::default()));
        assert!(
            shutdown
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(shutdown);
        sleep(Duration::from_millis(10)).await;

        timeout(Duration::from_secs(2), async {
            futures_util::join!(
                async {
                    let mut recv = server_connection.accept_uni().await.unwrap();
                    let (_, data) = recv.read_to_end(Vec::new()).await.unwrap();
                    assert_eq!(data, b"still active");
                },
                async {
                    let mut send = client_connection.open_uni().unwrap();
                    send.write_all(b"still active").await.unwrap();
                    send.finish().unwrap();
                }
            );
        })
        .await
        .expect("cancelled shutdown interrupted active traffic");

        client_connection.close(0u32.into(), b"done");
        server_connection.close(0u32.into(), b"done");
        drop((client_connection, server_connection));
        timeout(Duration::from_secs(2), endpoint.shutdown())
            .await
            .expect("endpoint did not shut down after active traffic")
            .unwrap();
    }

    #[test]
    fn dropping_endpoint_and_runtime_outside_block_on_reclaims_endpoint_state() {
        let runtime = CompioRuntime::new().unwrap();
        let (endpoint, addr) = runtime.block_on(async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let endpoint = Endpoint::new(socket, idle_endpoint_config(), None, None).unwrap();
            (endpoint, addr)
        });
        let inner = Shared::downgrade(&endpoint.inner.inner);

        assert_eq!(
            StdUdpSocket::bind(addr).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(endpoint);
        drop(runtime);

        assert!(inner.upgrade().is_none());

        #[cfg(not(windows))]
        {
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            let rebound = loop {
                match StdUdpSocket::bind(addr) {
                    Ok(socket) => break socket,
                    Err(error)
                        if error.kind() == io::ErrorKind::AddrInUse
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("endpoint leaked its UDP socket: {error}"),
                }
            };
            drop(rebound);
        }
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn endpoint_driver_exit_wakes_waiters_and_rejects_connect() {
        let (_, client_config) = config_pair();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            Endpoint::new(socket, EndpointConfig::default(), None, Some(client_config)).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let wake_counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(wake_counter.clone());
        let mut incoming = Box::pin(endpoint.wait_incoming());
        assert!(
            incoming
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );

        endpoint.inner.state.lock().exit_on_idle = true;
        endpoint.inner.exit.clone().notify();
        timeout(Duration::from_secs(1), async {
            while !endpoint.inner.state.lock().stopped {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("endpoint worker did not mark the endpoint stopped");

        assert_eq!(wake_counter.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            incoming.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Ready(None)
        ));
        assert!(matches!(
            endpoint.connect(addr, "localhost", None),
            Err(ConnectError::EndpointStopping)
        ));

        drop(incoming);
        endpoint.shutdown().await.unwrap();
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn incoming_accept_rejects_after_endpoint_driver_exit() {
        let (server_config, client_config) = config_pair();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            socket,
            EndpointConfig::default(),
            Some(server_config),
            Some(client_config),
        )
        .unwrap();
        let wake_counter = Arc::new(WakeCounter::default());
        let waker = Waker::from(wake_counter);
        let mut incoming = Box::pin(endpoint.wait_incoming());
        assert!(
            incoming
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let connecting = endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost", None)
            .unwrap();
        let accepted = timeout(Duration::from_secs(2), incoming.as_mut())
            .await
            .expect("loopback Initial did not reach the endpoint")
            .unwrap();
        drop(incoming);
        let worker = endpoint.inner.state.lock().worker.take().unwrap();

        worker.cancel().await;
        timeout(Duration::from_secs(1), async {
            while !endpoint.inner.state.lock().stopped {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled endpoint worker did not run its cleanup");

        let accept_error = accepted.accept().unwrap_err();
        assert!(matches!(
            accept_error,
            ConnectionError::TransportError(error)
                if error.code == TransportErrorCode::INTERNAL_ERROR
        ));
        assert_eq!(endpoint.stats().ignored_handshakes, 1);
        let connect_error = timeout(Duration::from_secs(1), connecting)
            .await
            .expect("outgoing connection did not observe endpoint shutdown")
            .unwrap_err();
        assert!(matches!(
            connect_error,
            ConnectionError::TransportError(error)
                if error.code == TransportErrorCode::INTERNAL_ERROR
        ));

        endpoint.shutdown().await.unwrap();
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn cancelling_endpoint_worker_stops_active_connections() {
        let (server_config, client_config) = config_pair();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            socket,
            EndpointConfig::default(),
            Some(server_config),
            Some(client_config),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (server_connection, client_connection) = timeout(Duration::from_secs(2), async {
            futures_util::join!(
                async { endpoint.wait_incoming().await.unwrap().await.unwrap() },
                async {
                    endpoint
                        .connect(addr, "localhost", None)
                        .unwrap()
                        .await
                        .unwrap()
                }
            )
        })
        .await
        .expect("loopback connections did not finish handshaking");
        assert_eq!(endpoint.open_connections(), 2);
        let mut send = client_connection.open_uni().unwrap();
        let stopped_counter = Arc::new(WakeCounter::default());
        let stopped_waker = Waker::from(stopped_counter.clone());
        let mut stopped = Box::pin(send.stopped());
        assert!(
            stopped
                .as_mut()
                .poll(&mut Context::from_waker(&stopped_waker))
                .is_pending()
        );
        let worker = {
            let mut state = endpoint.inner.state.lock();
            state
                .connections
                .values()
                .next()
                .unwrap()
                .send(ConnectionEvent::Close(0u32.into(), Bytes::new()))
                .unwrap();
            state.worker.take().unwrap()
        };

        worker.cancel().await;
        timeout(Duration::from_secs(1), async {
            while !endpoint.inner.state.lock().stopped {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled endpoint worker did not run its cleanup");

        assert!(endpoint.inner.state.lock().stopped);
        assert_eq!(endpoint.open_connections(), 0);
        let (server_error, client_error) = timeout(Duration::from_secs(1), async {
            futures_util::join!(server_connection.closed(), client_connection.closed())
        })
        .await
        .expect("connections did not observe endpoint shutdown");
        assert!(
            [&server_error, &client_error]
                .into_iter()
                .any(|error| matches!(error, ConnectionError::LocallyClosed))
        );
        assert!([server_error, client_error].into_iter().any(|error| {
            matches!(
                error,
                ConnectionError::TransportError(error)
                    if error.code == TransportErrorCode::INTERNAL_ERROR
            )
        }));
        let stopped_error = timeout(Duration::from_secs(1), stopped)
            .await
            .expect("stopped future did not observe endpoint shutdown")
            .unwrap_err();
        assert!(matches!(stopped_error, StoppedError::ConnectionLost(_)));
        assert!(stopped_counter.0.load(Ordering::Relaxed) >= 1);

        drop(send);
        drop((server_connection, client_connection));
        endpoint.shutdown().await.unwrap();
    }

    #[compio_macros::test]
    #[cfg(feature = "rustls-ring")]
    async fn receive_failure_reaches_connections_and_shutdown() {
        let (server_config, client_config) = config_pair();
        let endpoint = Endpoint::server("127.0.0.1:0", server_config)
            .await
            .unwrap();
        endpoint.set_default_client_config(client_config);
        let connecting = endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost", None)
            .unwrap();
        let (server, client) = timeout(Duration::from_secs(2), async {
            futures_util::join!(
                async { endpoint.wait_incoming().await.unwrap().await.unwrap() },
                async { connecting.await.unwrap() },
            )
        })
        .await
        .expect("loopback connections did not finish handshaking");

        // Inject the terminal receive result at the driver cleanup boundary.
        const CAUSE: &str = "injected UDP receive error";
        let worker = {
            let mut state = endpoint.inner.state.lock();
            state.receive_error = Some(io::Error::new(io::ErrorKind::PermissionDenied, CAUSE));
            state.worker.take().unwrap()
        };
        worker.cancel().await;

        timeout(Duration::from_secs(2), async {
            let (server_error, client_error) = futures_util::join!(server.closed(), client.closed());
            for error in [server_error, client_error] {
                assert!(matches!(error, ConnectionError::TransportError(error)
                    if error.code == TransportErrorCode::INTERNAL_ERROR && error.reason.contains(CAUSE)));
            }
            drop((server, client));
            let error = endpoint.shutdown().await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), CAUSE);
        })
        .await
        .expect("endpoint receive failure did not complete connection and socket cleanup");
    }
}
