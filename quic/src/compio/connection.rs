use std::{
    any::Any,
    fmt::Debug,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::{Pin, pin},
    sync::atomic::Ordering,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

#[cfg(feature = "runtime-compio-sync")]
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use compio_buf::{BufResult, bytes::Bytes};
use compio_log::Instrument;
use compio_runtime::{JoinHandle, Runtime as CompioRuntime};
use flume::{Receiver, Sender};
use futures_util::{
    FutureExt, StreamExt,
    future::{Fuse, FusedFuture, LocalBoxFuture},
    select, stream,
};
use proto::{
    ConnectionHandle, ConnectionStats, Dir, EndpointEvent, Side, StreamEvent, StreamId,
    TransportError, TransportErrorCode, VarInt, congestion::Controller,
};
use rustc_hash::FxHashMap as HashMap;
use thiserror::Error;
use tokio::sync::Notify;

use crate::compio::{
    RecvStream, SendStream, Socket,
    sync::{
        atomic::AtomicUsize,
        mutex_blocking::{Mutex, MutexGuard},
        shared::Shared,
    },
    yield_to_executor,
};
use crate::connection::MAX_TRANSMIT_DATAGRAMS;

#[derive(Debug)]
pub(crate) enum ConnectionEvent {
    Close(VarInt, Bytes),
    EndpointFailed(ConnectionError),
    Proto(proto::ConnectionEvent),
}

#[derive(Debug)]
pub(crate) struct ConnectionState {
    pub(crate) conn: proto::Connection,
    pub(crate) error: Option<ConnectionError>,
    connected: bool,
    handshake_confirmed: bool,
    handshake_data_ready: bool,
    worker: Option<JoinHandle<()>>,
    poller: Option<Waker>,
    connecting: Option<Waker>,
    pub(crate) writable: HashMap<StreamId, Waker>,
    pub(crate) readable: HashMap<StreamId, Waker>,
    pub(crate) stopped: HashMap<StreamId, Waker>,
}

impl ConnectionState {
    fn terminate(&mut self, reason: ConnectionError, notifications: &ConnectionNotifications) {
        if self.error.is_some() {
            return;
        }
        self.error = Some(reason);
        self.connected = false;

        notifications.handshake_data.notify_waiters();
        self.notify_connected(notifications);
        notifications.handshake_confirmed.notify_waiters();
        notifications.datagram_received.notify_waiters();
        notifications.datagrams_unblocked.notify_waiters();
        for notification in notifications
            .stream_opened
            .iter()
            .chain(&notifications.stream_available)
        {
            notification.notify_waiters();
        }
        wake_all_streams(&mut self.writable);
        wake_all_streams(&mut self.readable);
        wake_all_streams(&mut self.stopped);
    }

    fn close(
        &mut self,
        error_code: VarInt,
        reason: Bytes,
        notifications: &ConnectionNotifications,
    ) {
        self.conn.close(Instant::now(), error_code, reason);
        self.terminate(ConnectionError::LocallyClosed, notifications);
        self.wake();
    }

    fn notify_connected(&mut self, notifications: &ConnectionNotifications) {
        if let Some(waker) = self.connecting.take() {
            waker.wake();
        }
        notifications.connected.notify_waiters();
    }

    fn recv_datagram(&mut self) -> Result<Option<Bytes>, ConnectionError> {
        if let Some(bytes) = self.conn.datagrams().recv() {
            return Ok(Some(bytes));
        }
        self.error.clone().map_or(Ok(None), Err)
    }

    fn open_stream(&mut self, dir: Dir) -> Result<Option<(StreamId, bool)>, ConnectionError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        let Some(id) = self.conn.streams().open(dir) else {
            // Opening a stream can queue STREAMS_BLOCKED.
            self.wake();
            return Ok(None);
        };
        Ok(Some((
            id,
            self.conn.side().is_client() && self.conn.is_handshaking(),
        )))
    }

    fn accept_stream(&mut self, dir: Dir) -> Result<Option<(StreamId, bool)>, ConnectionError> {
        if let Some(id) = self.conn.streams().accept(dir) {
            self.wake();
            return Ok(Some((id, self.conn.is_handshaking())));
        }
        self.error.clone().map_or(Ok(None), Err)
    }

    pub(crate) fn wake(&mut self) {
        if let Some(waker) = self.poller.take() {
            waker.wake()
        }
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.handshake_data_ready
            .then(|| self.conn.crypto_session().handshake_data())
            .flatten()
    }

    pub(crate) fn check_0rtt(&self) -> bool {
        self.conn.side().is_server() || self.conn.is_handshaking() || self.conn.accepted_0rtt()
    }
}

fn wake_stream(stream: StreamId, wakers: &mut HashMap<StreamId, Waker>) {
    if let Some(waker) = wakers.remove(&stream) {
        waker.wake();
    }
}

async fn wait_for<T, E>(
    notification: &Notify,
    mut try_ready: impl FnMut() -> Result<Option<T>, E>,
) -> Result<T, E> {
    loop {
        // Capture a broadcast before checking readiness so waking during the check is safe.
        let notified = notification.notified();
        if let Some(value) = try_ready()? {
            return Ok(value);
        }
        notified.await;
    }
}

#[derive(Debug, Default)]
struct ConnectionNotifications {
    connected: Notify,
    handshake_confirmed: Notify,
    handshake_data: Notify,
    datagram_received: Notify,
    datagrams_unblocked: Notify,
    stream_opened: [Notify; 2],
    stream_available: [Notify; 2],
}

fn wake_all_streams(wakers: &mut HashMap<StreamId, Waker>) {
    wakers.drain().for_each(|(_, waker)| waker.wake())
}

#[derive(Debug)]
pub(crate) struct ConnectionInner {
    state: Mutex<ConnectionState>,
    application_refs: AtomicUsize,
    handle: ConnectionHandle,
    socket: Socket,
    events_tx: Sender<(ConnectionHandle, EndpointEvent)>,
    events_rx: Receiver<ConnectionEvent>,
    notifications: ConnectionNotifications,
    closed: Notify,
}

impl ConnectionInner {
    fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        socket: Socket,
        events_tx: Sender<(ConnectionHandle, EndpointEvent)>,
        events_rx: Receiver<ConnectionEvent>,
    ) -> Self {
        Self {
            state: Mutex::new(ConnectionState {
                conn,
                connected: false,
                handshake_confirmed: false,
                handshake_data_ready: false,
                error: None,
                worker: None,
                poller: None,
                connecting: None,
                writable: HashMap::default(),
                readable: HashMap::default(),
                stopped: HashMap::default(),
            }),
            application_refs: AtomicUsize::new(1),
            handle,
            socket,
            events_tx,
            events_rx,
            notifications: ConnectionNotifications::default(),
            closed: Notify::new(),
        }
    }

    #[inline]
    pub(crate) fn state(&self) -> MutexGuard<'_, ConnectionState> {
        self.state.lock()
    }

    #[inline]
    pub(crate) fn try_state(&self) -> Result<MutexGuard<'_, ConnectionState>, ConnectionError> {
        let state = self.state();
        if let Some(error) = &state.error {
            Err(error.clone())
        } else {
            Ok(state)
        }
    }

    fn process_events(
        &self,
        events: impl IntoIterator<Item = ConnectionEvent>,
    ) -> (MutexGuard<'_, ConnectionState>, Option<ConnectionError>) {
        let mut state = self.state();
        let mut endpoint_failure = None;
        let process = || {
            for event in events {
                match event {
                    ConnectionEvent::Close(error_code, reason) => {
                        state.close(error_code, reason, &self.notifications);
                        self.closed.notify_waiters();
                    }
                    ConnectionEvent::EndpointFailed(reason) => endpoint_failure = Some(reason),
                    ConnectionEvent::Proto(event) => state.conn.handle_event(event),
                }
            }
        };
        // Catch while the guard remains outside the unwind so driver cleanup can
        // reacquire this lock instead of aborting on a poisoned mutex.
        #[cfg(feature = "runtime-compio-sync")]
        if let Err(payload) = catch_unwind(AssertUnwindSafe(process)) {
            state.terminate(ConnectionError::endpoint_stopped(), &self.notifications);
            self.closed.notify_waiters();
            drop(state);
            resume_unwind(payload);
        }
        #[cfg(not(feature = "runtime-compio-sync"))]
        process();
        (state, endpoint_failure)
    }

    fn handle_timeout(
        &self,
        now: Instant,
    ) -> (MutexGuard<'_, ConnectionState>, Option<ConnectionError>) {
        // An earlier packet can move the idle deadline, even beyond the first batch.
        // Limit this pass to the events already queued when the timer fired.
        let queued = self.events_rx.len();
        let (mut state, failure) = self.process_events(self.events_rx.try_iter().take(queued));
        if failure.is_none() {
            state.conn.handle_timeout(now);
        }
        (state, failure)
    }

    async fn run(&self) {
        let mut poller = stream::poll_fn(|cx| {
            let mut state = self.state();
            let ready = state.poller.is_none();
            match &state.poller {
                Some(waker) if waker.will_wake(cx.waker()) => {}
                _ => state.poller = Some(cx.waker().clone()),
            };
            if ready {
                Poll::Ready(Some(()))
            } else {
                Poll::Pending
            }
        })
        .fuse();

        let mut timer = Timer::new();
        let mut event_stream = self.events_rx.stream().ready_chunks(100);
        let mut send_buf = Some(Vec::with_capacity(self.state().conn.current_mtu() as usize));
        let mut transmit_fut = pin!(Fuse::terminated());
        let mut datagrams_since_yield = 0;

        loop {
            let (mut state, endpoint_failure) = select! {
                _ = poller.select_next_some() => (self.state(), None),
                _ = timer => {
                    timer.reset(None);
                    self.handle_timeout(Instant::now())
                }
                events = event_stream.next().fuse() => {
                    let Some(events) = events else {
                        let mut state = self.state();
                        if state.error.is_none() {
                            state.terminate(ConnectionError::endpoint_stopped(), &self.notifications);
                            self.closed.notify_waiters();
                        }
                        break;
                    };
                    self.process_events(events)
                },
                (BufResult(result, buf), datagrams) = transmit_fut => {
                    if let Err(error) = result {
                        self.state().terminate(
                            ConnectionError::TransportError(TransportError::new(
                                TransportErrorCode::INTERNAL_ERROR,
                                format!("UDP send failed: {error}"),
                            )),
                            &self.notifications,
                        );
                        break;
                    }
                    datagrams_since_yield += datagrams;
                    // The following line is required to avoid "type annotations needed" error
                    let mut buf: Vec<_> = buf;
                    buf.clear();
                    send_buf = Some(buf);
                    (self.state(), None)
                },
            };

            if endpoint_failure.is_none()
                && let Some(mut buf) = send_buf.take()
            {
                let max_segments = self
                    .socket
                    .max_gso_segments(state.conn.current_mtu() as usize);
                if let Some(transmit) =
                    state
                        .conn
                        .poll_transmit(Instant::now(), max_segments, &mut buf)
                {
                    let datagrams = transmit
                        .segment_size
                        .map_or(1, |segment_size| transmit.size.div_ceil(segment_size));
                    transmit_fut.set(
                        async move { (self.socket.send(buf, &transmit).await, datagrams) }.fuse(),
                    );
                } else {
                    send_buf = Some(buf);
                }
            }

            timer.reset(state.conn.poll_timeout());

            while let Some(event) = state.conn.poll_endpoint_events() {
                let _ = self.events_tx.send((self.handle, event));
            }

            while let Some(event) = state.conn.poll() {
                use proto::Event::*;
                match event {
                    HandshakeDataReady => {
                        state.handshake_data_ready = true;
                        self.notifications.handshake_data.notify_waiters();
                    }
                    Connected => {
                        state.connected = true;
                        state.notify_connected(&self.notifications);
                        if state.conn.side().is_client() && !state.conn.accepted_0rtt() {
                            // Wake up rejected 0-RTT streams so they can fail immediately with
                            // `ZeroRttRejected` errors.
                            wake_all_streams(&mut state.writable);
                            wake_all_streams(&mut state.readable);
                            wake_all_streams(&mut state.stopped);
                            self.notifications.datagrams_unblocked.notify_waiters();
                        }
                    }
                    HandshakeConfirmed => {
                        state.handshake_confirmed = true;
                        self.notifications.handshake_confirmed.notify_waiters();
                    }
                    ConnectionLost { reason } => {
                        state.terminate(reason.into(), &self.notifications);
                        self.closed.notify_waiters();
                    }
                    Stream(StreamEvent::Readable { id }) => wake_stream(id, &mut state.readable),
                    Stream(StreamEvent::Writable { id }) => wake_stream(id, &mut state.writable),
                    Stream(StreamEvent::Finished { id }) => wake_stream(id, &mut state.stopped),
                    Stream(StreamEvent::Stopped { id, .. }) => {
                        wake_stream(id, &mut state.stopped);
                        wake_stream(id, &mut state.writable);
                    }
                    Stream(StreamEvent::Available { dir }) => {
                        self.notifications.stream_available[dir as usize].notify_waiters();
                    }
                    Stream(StreamEvent::Opened { dir }) => {
                        self.notifications.stream_opened[dir as usize].notify_waiters();
                    }
                    DatagramReceived => self.notifications.datagram_received.notify_waiters(),
                    DatagramsUnblocked => self.notifications.datagrams_unblocked.notify_waiters(),
                    // The Tokio frontend uses this to drive `RemoteAddressWatcher`.
                    // Compio has no watcher yet; `remote_address()` still reads the
                    // current path straight from the state machine.
                    PathUpdated => {}
                    // `proto::Event` is non-exhaustive.
                    _ => {}
                }
            }

            // Process earlier connection events before applying the final endpoint error.
            if let Some(reason) = endpoint_failure {
                state.terminate(reason, &self.notifications);
                break;
            }
            if state.conn.is_drained() {
                break;
            }
            drop(state);

            // A polling backend can complete consecutive sends without returning Pending.
            if datagrams_since_yield >= MAX_TRANSMIT_DATAGRAMS {
                datagrams_since_yield = 0;
                yield_to_executor().await;
            }
        }
    }
}

/// Owns cleanup that must run whether the connection worker completes or is cancelled.
#[derive(Debug)]
struct ConnectionDriver(Shared<ConnectionInner>);

impl ConnectionDriver {
    async fn run(&self) {
        self.0.run().await;
    }
}

impl Drop for ConnectionDriver {
    fn drop(&mut self) {
        let (worker, drained) = {
            let mut state = self.0.state();
            if state.error.is_none() {
                state.terminate(ConnectionError::endpoint_stopped(), &self.0.notifications);
            }
            (state.worker.take(), state.conn.is_drained())
        };

        if !drained {
            let _ = self
                .0
                .events_tx
                .send((self.0.handle, EndpointEvent::drained()));
        }
        self.0.closed.notify_waiters();
        if let Some(worker) = worker {
            worker.detach();
        }
    }
}

/// A reference held by an application-facing connection or stream handle.
///
/// The connection worker deliberately holds a plain [`Shared`] reference so the last application
/// handle can close the connection without waiting for the worker to release its own reference.
#[derive(Debug)]
pub(crate) struct ConnectionRef(Shared<ConnectionInner>);

impl ConnectionRef {
    fn new(inner: Shared<ConnectionInner>) -> Self {
        Self(inner)
    }

    fn stable_id(&self) -> usize {
        Shared::as_ptr(&self.0) as usize
    }

    fn ptr_eq(&self, other: &Self) -> bool {
        Shared::ptr_eq(&self.0, &other.0)
    }
}

impl Clone for ConnectionRef {
    fn clone(&self) -> Self {
        self.application_refs.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for ConnectionRef {
    fn drop(&mut self) {
        if self.application_refs.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let mut state = self.state();
        if state.error.is_none() {
            state.close(0u32.into(), Bytes::new(), &self.notifications);
        }
    }
}

impl std::ops::Deref for ConnectionRef {
    type Target = ConnectionInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

macro_rules! conn_fn {
    () => {
        /// The side of the connection (client or server)
        pub fn side(&self) -> Side {
            self.0.state().conn.side()
        }

        /// The local IP address which was used when the peer established
        /// the connection.
        ///
        /// This can be different from the address the endpoint is bound to, in case
        /// the endpoint is bound to a wildcard address like `0.0.0.0` or `::`.
        ///
        /// This will return `None` for clients, or when the platform does not
        /// expose this information.
        pub fn local_ip(&self) -> Option<IpAddr> {
            self.0.state().conn.local_ip()
        }

        /// The peer's UDP address.
        ///
        /// Will panic if called after `poll` has returned `Ready`.
        pub fn remote_address(&self) -> SocketAddr {
            self.0.state().conn.remote_address()
        }

        /// Current best estimate of this connection's latency (round-trip-time).
        pub fn rtt(&self) -> Duration {
            self.0.state().conn.rtt()
        }

        /// Connection statistics.
        pub fn stats(&self) -> ConnectionStats {
            self.0.state().conn.stats()
        }

        /// Current state of the congestion control algorithm. (For debugging
        /// purposes)
        pub fn congestion_state(&self) -> Box<dyn Controller> {
            self.0.state().conn.congestion_state().clone_box()
        }

        /// Cryptographic identity of the peer.
        pub fn peer_identity(&self) -> Option<Box<dyn Any>> {
            self.0.state().conn.crypto_session().peer_identity()
        }

        /// A stable identifier for this connection
        ///
        /// Peer addresses and connection IDs can change, but this value will remain
        /// fixed for the lifetime of the connection.
        pub fn stable_id(&self) -> usize {
            self.0.stable_id()
        }

        /// Derive keying material from this connection's TLS session secrets.
        ///
        /// When both peers call this method with the same `label` and `context`
        /// arguments and `output` buffers of equal length, they will get the
        /// same sequence of bytes in `output`. These bytes are cryptographically
        /// strong and pseudorandom, and are suitable for use as keying material.
        ///
        /// This function fails if called with an empty `output` or called prior to
        /// the handshake completing.
        ///
        /// See [RFC5705](https://tools.ietf.org/html/rfc5705) for more information.
        pub fn export_keying_material(
            &self,
            output: &mut [u8],
            label: &[u8],
            context: &[u8],
        ) -> Result<(), proto::crypto::ExportKeyingMaterialError> {
            self.0
                .state()
                .conn
                .crypto_session()
                .export_keying_material(output, label, context)
        }
    };
}

/// In-progress connection attempt future
#[derive(Debug)]
#[must_use = "futures/streams/sinks do nothing unless you `.await` or poll them"]
pub struct Connecting(ConnectionRef);

impl Connecting {
    conn_fn!();

    pub(crate) fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        socket: Socket,
        events_tx: Sender<(ConnectionHandle, EndpointEvent)>,
        events_rx: Receiver<ConnectionEvent>,
        runtime: &CompioRuntime,
    ) -> Self {
        let inner = Shared::new(ConnectionInner::new(
            handle, conn, socket, events_tx, events_rx,
        ));
        let worker = runtime.spawn({
            let driver = ConnectionDriver(inner.clone());
            async move { driver.run().await }.in_current_span()
        });
        inner.state().worker = Some(worker);
        Self(ConnectionRef::new(inner))
    }

    /// Parameters negotiated during the handshake.
    ///
    /// This waits for the peer to provide data for the current handshake. In particular, it does
    /// not return values predicted from a cached 0-RTT session before the peer responds.
    pub async fn handshake_data(&mut self) -> Result<Box<dyn Any>, ConnectionError> {
        wait_for(&self.0.notifications.handshake_data, || {
            Ok(self.0.try_state()?.handshake_data())
        })
        .await
    }

    /// Convert into a 0-RTT or 0.5-RTT connection at the cost of weakened
    /// security.
    ///
    /// Returns `Ok` immediately if the local endpoint is able to attempt
    /// sending 0/0.5-RTT data. If so, the returned [`Connection`] can be used
    /// to send application data without waiting for the rest of the handshake
    /// to complete, at the cost of weakened cryptographic security guarantees.
    /// The [`Connection::accepted_0rtt`] method resolves when the handshake
    /// does complete, at which point subsequently opened streams and written
    /// data will have full cryptographic protection.
    ///
    /// ## Outgoing
    ///
    /// For outgoing connections, the initial attempt to convert to a
    /// [`Connection`] which sends 0-RTT data will proceed if the
    /// [`crypto::ClientConfig`][crate::compio::crypto::ClientConfig] attempts to resume
    /// a previous TLS session. However, **the remote endpoint may not actually
    /// _accept_ the 0-RTT data**--yet still accept the connection attempt in
    /// general. This possibility is conveyed through the
    /// [`Connection::accepted_0rtt`] method--when the handshake completes, it
    /// resolves to true if the 0-RTT data was accepted and false if it was
    /// rejected. If it was rejected, the existence of streams opened and other
    /// application data sent prior to the handshake completing will not be
    /// conveyed to the remote application, and local operations on them will
    /// return `ZeroRttRejected` errors.
    ///
    /// A server may reject 0-RTT data at its discretion, but accepting 0-RTT
    /// data requires the relevant resumption state to be stored in the server,
    /// which servers may limit or lose for various reasons including not
    /// persisting resumption state across server restarts.
    ///
    /// ## Incoming
    ///
    /// For incoming connections, conversion to 0.5-RTT always succeeds.
    /// [`Connection::accepted_0rtt`] returns `Ok(true)` after a successful handshake.
    ///
    /// ## Security
    ///
    /// On outgoing connections, this enables transmission of 0-RTT data, which
    /// is vulnerable to replay attacks, and should therefore never invoke
    /// non-idempotent operations.
    ///
    /// On incoming connections, this enables transmission of 0.5-RTT data,
    /// which may be sent before TLS client authentication has occurred, and
    /// should therefore not be used to send data for which client
    /// authentication is being used.
    pub fn into_0rtt(self) -> Result<Connection, Self> {
        let is_ok = {
            let state = self.0.state();
            state.conn.has_0rtt() || state.conn.side().is_server()
        };
        if is_ok {
            Ok(Connection(self.0.clone()))
        } else {
            Err(self)
        }
    }
}

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0.try_state()?;

        if state.connected {
            return Poll::Ready(Ok(Connection(self.0.clone())));
        }

        if let Some(waker) = &mut state.connecting {
            waker.clone_from(cx.waker());
        } else {
            state.connecting = Some(cx.waker().clone());
        }

        Poll::Pending
    }
}

impl Drop for Connecting {
    fn drop(&mut self) {
        self.0.state().connecting = None;
    }
}

/// A QUIC connection.
///
/// Client [`proto::TokenStore::insert`] callbacks run synchronously while processing peer packets.
/// They must not call methods on this connection.
#[derive(Debug, Clone)]
pub struct Connection(ConnectionRef);

impl Connection {
    conn_fn!();

    /// Wait for the handshake to be confirmed.
    ///
    /// On a client this completes after receiving HANDSHAKE_DONE. On a server it completes after
    /// the peer's TLS Finished message has been processed.
    pub async fn handshake_confirmed(&self) -> Result<(), ConnectionError> {
        wait_for(&self.0.notifications.handshake_confirmed, || {
            Ok(self.0.try_state()?.handshake_confirmed.then_some(()))
        })
        .await
    }

    /// Update traffic keys spontaneously
    ///
    /// This primarily exists for testing purposes.
    pub fn force_key_update(&self) {
        self.0.state().conn.force_key_update()
    }

    /// Parameters negotiated during the handshake.
    ///
    /// Guaranteed to return `Some` on fully established connections or after
    /// [`Connecting::handshake_data()`] succeeds. During 0-RTT, this returns `None` until the peer
    /// provides data for the current handshake rather than exposing cached session values.
    pub fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0.state().handshake_data()
    }

    /// Compute the maximum size of datagrams that may be passed to
    /// [`send_datagram()`](Self::send_datagram).
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled
    /// locally.
    ///
    /// This may change over the lifetime of a connection according to variation
    /// in the path MTU estimate. The peer can also enforce an arbitrarily small
    /// fixed limit, but if the peer's limit is large this is guaranteed to be a
    /// little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.0.state().conn.datagrams().max_size()
    }

    /// Bytes available in the outgoing datagram buffer.
    ///
    /// When greater than zero, calling [`send_datagram()`](Self::send_datagram)
    /// with a datagram of at most this size is guaranteed not to cause older
    /// datagrams to be dropped.
    pub fn datagram_send_buffer_space(&self) -> usize {
        self.0.state().conn.datagrams().send_buffer_space()
    }

    /// Modify the number of remotely initiated unidirectional streams that may
    /// be concurrently open.
    ///
    /// No streams may be opened by the peer unless fewer than `count` are
    /// already open. Large `count`s increase both minimum and worst-case
    /// memory consumption.
    pub fn set_max_concurrent_uni_streams(&self, count: VarInt) {
        let mut state = self.0.state();
        state.conn.set_max_concurrent_streams(Dir::Uni, count);
        // May need to send MAX_STREAMS to make progress
        state.wake();
    }

    /// See [`proto::TransportConfig::send_window()`]
    pub fn set_send_window(&self, send_window: u64) {
        let mut state = self.0.state();
        state.conn.set_send_window(send_window);
        state.wake();
    }

    /// See [`proto::TransportConfig::receive_window()`]
    pub fn set_receive_window(&self, receive_window: VarInt) {
        let mut state = self.0.state();
        state.conn.set_receive_window(receive_window);
        state.wake();
    }

    /// Modify the number of remotely initiated bidirectional streams that may
    /// be concurrently open.
    ///
    /// No streams may be opened by the peer unless fewer than `count` are
    /// already open. Large `count`s increase both minimum and worst-case
    /// memory consumption.
    pub fn set_max_concurrent_bi_streams(&self, count: VarInt) {
        let mut state = self.0.state();
        state.conn.set_max_concurrent_streams(Dir::Bi, count);
        // May need to send MAX_STREAMS to make progress
        state.wake();
    }

    /// Close the connection immediately.
    ///
    /// Pending operations will fail immediately with
    /// [`ConnectionError::LocallyClosed`]. No more data is sent to the peer
    /// and the peer may drop buffered data upon receiving
    /// the CONNECTION_CLOSE frame.
    ///
    /// `error_code` and `reason` are not interpreted, and are provided directly
    /// to the peer.
    ///
    /// `reason` will be truncated to fit in a single packet with overhead; to
    /// improve odds that it is preserved in full, it should be kept under
    /// 1KiB.
    ///
    /// # Gracefully closing a connection
    ///
    /// Only the peer last receiving application data can be certain that all
    /// data is delivered. The only reliable action it can then take is to
    /// close the connection, potentially with a custom error code. The
    /// delivery of the final CONNECTION_CLOSE frame is very likely if both
    /// endpoints stay online long enough, and [`Endpoint::shutdown()`] can
    /// be used to provide sufficient time. Otherwise, the remote peer will
    /// time out the connection, provided that the idle timeout is not
    /// disabled.
    ///
    /// The sending side can not guarantee all stream data is delivered to the
    /// remote application. It only knows the data is delivered to the QUIC
    /// stack of the remote endpoint. Once the local side sends a
    /// CONNECTION_CLOSE frame in response to calling [`close()`] the remote
    /// endpoint may drop any data it received but is as yet undelivered to
    /// the application, including data that was acknowledged as received to
    /// the local endpoint.
    ///
    /// [`ConnectionError::LocallyClosed`]: ConnectionError::LocallyClosed
    /// [`Endpoint::shutdown()`]: crate::compio::Endpoint::shutdown
    /// [`close()`]: Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.0.state().close(
            error_code,
            Bytes::copy_from_slice(reason),
            &self.0.notifications,
        );
        self.0.closed.notify_waiters();
    }

    /// Wait for the connection to be closed for any reason.
    ///
    /// This operation is cancel-safe. Multiple callers can wait concurrently.
    pub async fn closed(&self) -> ConnectionError {
        loop {
            let notified = {
                let state = self.0.state();
                if let Some(error) = &state.error {
                    return error.clone();
                }
                // Register for a broadcast before releasing the state lock.
                self.0.closed.notified()
            };
            notified.await;
        }
    }

    /// If the connection is closed, the reason why.
    ///
    /// Returns `None` if the connection is still open.
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.0.try_state().err()
    }

    /// Try to receive an application datagram.
    ///
    /// Buffered datagrams remain available after the connection closes. When the queue is
    /// empty, this returns the close reason for a closed connection, or `Ok(None)` otherwise.
    pub fn try_recv_datagram(&self) -> Result<Option<Bytes>, ConnectionError> {
        self.0.state().recv_datagram()
    }

    /// Receive an application datagram.
    ///
    /// Buffered datagrams are delivered before the close reason.
    pub async fn recv_datagram(&self) -> Result<Bytes, ConnectionError> {
        wait_for(&self.0.notifications.datagram_received, || {
            self.try_recv_datagram()
        })
        .await
    }

    fn try_send_datagram(
        &self,
        drop_old: bool,
        is_0rtt: bool,
        data: Bytes,
    ) -> Result<(), Result<SendDatagramError, Bytes>> {
        use proto::SendDatagramError::*;
        let mut state = self.0.try_state().map_err(|e| Ok(e.into()))?;
        if is_0rtt && !state.check_0rtt() {
            return Err(Ok(SendDatagramError::ZeroRttRejected));
        }
        match state.conn.datagrams().send(data, drop_old) {
            Ok(()) => {}
            Err(UnsupportedByPeer) => return Err(Ok(SendDatagramError::UnsupportedByPeer)),
            Err(Disabled) => return Err(Ok(SendDatagramError::Disabled)),
            Err(TooLarge) => return Err(Ok(SendDatagramError::TooLarge)),
            Err(Blocked(data)) => {
                if drop_old {
                    // `drop_old` was enabled, so the protocol layer should have made room. QUIC
                    // datagrams are unreliable; if that invariant changes, dropping this datagram
                    // is safer than panicking in application code.
                    return Ok(());
                }
                return Err(Err(data));
            }
        }
        state.wake();
        Ok(())
    }

    /// Transmit `data` as an unreliable, unordered application datagram.
    ///
    /// Application datagrams are a low-level primitive. They may be lost or
    /// delivered out of order, and `data` must both fit inside a single
    /// QUIC packet and be smaller than the maximum dictated by the peer.
    pub fn send_datagram(&self, data: Bytes) -> Result<(), SendDatagramError> {
        match self.try_send_datagram(true, false, data) {
            Ok(()) | Err(Err(_)) => Ok(()),
            Err(Ok(error)) => Err(error),
        }
    }

    /// Transmit `data` as an unreliable, unordered application datagram.
    ///
    /// Unlike [`send_datagram()`], this method will wait for buffer space
    /// during congestion conditions, which effectively prioritizes old
    /// datagrams over new datagrams.
    /// Returns [`SendDatagramError::ZeroRttRejected`] if the send was waiting
    /// for buffer space when the peer rejected its 0-RTT data.
    ///
    /// See [`send_datagram()`] for details.
    ///
    /// [`send_datagram()`]: Connection::send_datagram
    pub async fn send_datagram_wait(&self, data: Bytes) -> Result<(), SendDatagramError> {
        let is_0rtt = {
            let state = self.0.state();
            state.conn.side().is_client() && state.conn.is_handshaking()
        };
        let mut data = data;
        loop {
            let notified = self.0.notifications.datagrams_unblocked.notified();
            match self.try_send_datagram(false, is_0rtt, data) {
                Ok(()) => return Ok(()),
                Err(Ok(error)) => return Err(error),
                Err(Err(blocked)) => {
                    data = blocked;
                    notified.await;
                }
            }
        }
    }

    async fn open_stream_wait(&self, dir: Dir) -> Result<(StreamId, bool), ConnectionError> {
        wait_for(&self.0.notifications.stream_available[dir as usize], || {
            self.0.state().open_stream(dir)
        })
        .await
    }

    /// Initiate a new outgoing unidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open. As a consequence, the peer
    /// won't be notified that a stream has been opened until the stream is
    /// actually used.
    pub fn open_uni(&self) -> Result<SendStream, OpenStreamError> {
        if let Some((stream, is_0rtt)) = self.0.state().open_stream(Dir::Uni)? {
            Ok(SendStream::new(self.0.clone(), stream, is_0rtt))
        } else {
            Err(OpenStreamError::StreamsExhausted)
        }
    }

    /// Initiate a new outgoing unidirectional stream.
    ///
    /// Unlike [`open_uni()`], this method will wait for the connection to allow
    /// a new stream to be opened.
    ///
    /// See [`open_uni()`] for details.
    ///
    /// [`open_uni()`]: crate::compio::Connection::open_uni
    pub async fn open_uni_wait(&self) -> Result<SendStream, ConnectionError> {
        let (stream, is_0rtt) = self.open_stream_wait(Dir::Uni).await?;
        Ok(SendStream::new(self.0.clone(), stream, is_0rtt))
    }

    /// Initiate a new outgoing bidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open. As a consequence, the peer
    /// won't be notified that a stream has been opened until the stream is
    /// actually used.
    pub fn open_bi(&self) -> Result<(SendStream, RecvStream), OpenStreamError> {
        if let Some((stream, is_0rtt)) = self.0.state().open_stream(Dir::Bi)? {
            Ok((
                SendStream::new(self.0.clone(), stream, is_0rtt),
                RecvStream::new(self.0.clone(), stream, is_0rtt),
            ))
        } else {
            Err(OpenStreamError::StreamsExhausted)
        }
    }

    /// Initiate a new outgoing bidirectional stream.
    ///
    /// Unlike [`open_bi()`], this method will wait for the connection to allow
    /// a new stream to be opened.
    ///
    /// See [`open_bi()`] for details.
    ///
    /// [`open_bi()`]: crate::compio::Connection::open_bi
    pub async fn open_bi_wait(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let (stream, is_0rtt) = self.open_stream_wait(Dir::Bi).await?;
        Ok((
            SendStream::new(self.0.clone(), stream, is_0rtt),
            RecvStream::new(self.0.clone(), stream, is_0rtt),
        ))
    }

    async fn accept_stream_wait(&self, dir: Dir) -> Result<(StreamId, bool), ConnectionError> {
        wait_for(&self.0.notifications.stream_opened[dir as usize], || {
            self.0.state().accept_stream(dir)
        })
        .await
    }

    /// Accept the next incoming unidirectional stream.
    ///
    /// Already-received streams remain available after the connection closes.
    pub async fn accept_uni(&self) -> Result<RecvStream, ConnectionError> {
        let (stream, is_0rtt) = self.accept_stream_wait(Dir::Uni).await?;
        Ok(RecvStream::new(self.0.clone(), stream, is_0rtt))
    }

    /// Accept the next incoming bidirectional stream
    ///
    /// Already-received streams remain available after the connection closes.
    ///
    /// **Important Note**: The `Connection` that calls [`open_bi()`] must write
    /// to its [`SendStream`] before the other `Connection` is able to
    /// `accept_bi()`. Calling [`open_bi()`] then waiting on the [`RecvStream`]
    /// without writing anything to [`SendStream`] will never succeed.
    ///
    /// [`accept_bi()`]: crate::compio::Connection::accept_bi
    /// [`open_bi()`]: crate::compio::Connection::open_bi
    /// [`SendStream`]: crate::compio::SendStream
    /// [`RecvStream`]: crate::compio::RecvStream
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let (stream, is_0rtt) = self.accept_stream_wait(Dir::Bi).await?;
        Ok((
            SendStream::new(self.0.clone(), stream, is_0rtt),
            RecvStream::new(self.0.clone(), stream, is_0rtt),
        ))
    }

    /// Wait for the handshake to complete and report the outcome of early data.
    ///
    /// For clients, this returns whether the server accepted 0-RTT. For servers,
    /// this returns `true` after a successful handshake.
    pub async fn accepted_0rtt(&self) -> Result<bool, ConnectionError> {
        wait_for(&self.0.notifications.connected, || {
            let state = self.0.try_state()?;
            Ok(state
                .connected
                .then(|| state.conn.side().is_server() || state.conn.accepted_0rtt()))
        })
        .await
    }

    /// Wait until an incoming connection is proven not to be a replay attack.
    ///
    /// This completes immediately for established 1-RTT connections. For connections obtained
    /// through 0-RTT, it waits until the handshake authenticates the peer's flight.
    pub async fn authenticated(&self) -> Result<(), ConnectionError> {
        wait_for(&self.0.notifications.connected, || {
            Ok(self.0.try_state()?.connected.then_some(()))
        })
        .await
    }
}

impl PartialEq for Connection {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

impl Eq for Connection {}

struct Timer {
    deadline: Option<Instant>,
    fut: Fuse<LocalBoxFuture<'static, ()>>,
}

impl Timer {
    fn new() -> Self {
        Self {
            deadline: None,
            fut: Fuse::terminated(),
        }
    }

    fn reset(&mut self, deadline: Option<Instant>) {
        if let Some(deadline) = deadline {
            if self.deadline.is_none() || self.deadline != Some(deadline) {
                self.fut = compio_runtime::time::sleep_until(deadline)
                    .boxed_local()
                    .fuse();
            }
        } else {
            self.fut = Fuse::terminated();
        }
        self.deadline = deadline;
    }
}

impl Future for Timer {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.fut.poll_unpin(cx)
    }
}

impl FusedFuture for Timer {
    fn is_terminated(&self) -> bool {
        self.fut.is_terminated()
    }
}

/// Reasons why a connection might be lost
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// The peer doesn't implement any supported version
    #[error("peer doesn't implement any supported version")]
    VersionMismatch,
    /// The peer violated the QUIC specification as understood by this
    /// implementation
    #[error(transparent)]
    TransportError(#[from] TransportError),
    /// The peer's QUIC stack aborted the connection automatically
    #[error("aborted by peer: {0}")]
    ConnectionClosed(proto::ConnectionClose),
    /// The peer closed the connection
    #[error("closed by peer: {0}")]
    ApplicationClosed(proto::ApplicationClose),
    /// The peer is unable to continue processing this connection, usually due
    /// to having restarted
    #[error("reset by peer")]
    Reset,
    /// Communication with the peer has lapsed for longer than the negotiated
    /// idle timeout
    ///
    /// If neither side is sending keep-alives, a connection will time out after
    /// a long enough idle period even if the peer is still reachable. See
    /// also [`TransportConfig::max_idle_timeout()`](proto::TransportConfig::max_idle_timeout())
    /// and [`TransportConfig::keep_alive_interval()`](proto::TransportConfig::keep_alive_interval()).
    #[error("timed out")]
    TimedOut,
    /// The local application closed the connection
    #[error("closed")]
    LocallyClosed,
    /// The connection could not be created because not enough of the CID space
    /// is available
    ///
    /// Try using longer connection IDs.
    #[error("CIDs exhausted")]
    CidsExhausted,
}

impl ConnectionError {
    pub(crate) fn receive_failed(error: &io::Error) -> Self {
        Self::TransportError(TransportError::new(
            TransportErrorCode::INTERNAL_ERROR,
            format!("UDP receive failed: {error}"),
        ))
    }

    pub(crate) fn endpoint_stopped() -> Self {
        Self::TransportError(TransportError::new(
            TransportErrorCode::INTERNAL_ERROR,
            "endpoint driver future was dropped".to_string(),
        ))
    }
}

impl From<proto::ConnectionError> for ConnectionError {
    fn from(value: proto::ConnectionError) -> Self {
        use proto::ConnectionError::*;

        match value {
            VersionMismatch => Self::VersionMismatch,
            TransportError(e) => Self::TransportError(e),
            ConnectionClosed(e) => Self::ConnectionClosed(e),
            ApplicationClosed(e) => Self::ApplicationClosed(e),
            Reset => Self::Reset,
            TimedOut => Self::TimedOut,
            LocallyClosed => Self::LocallyClosed,
            CidsExhausted => Self::CidsExhausted,
        }
    }
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the datagram exceeds the path MTU minus overhead, the peer's limit,
    /// or the configured local send buffer capacity.
    #[error("datagram too large")]
    TooLarge,
    /// A pending early-data send was cancelled because the peer rejected 0-RTT.
    #[error("0-RTT rejected")]
    ZeroRttRejected,
    /// The connection was lost
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
}

/// Errors that can arise when trying to open a stream
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum OpenStreamError {
    /// The connection was lost
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
    /// The streams in the given direction are currently exhausted
    #[error("streams exhausted")]
    StreamsExhausted,
}

#[cfg(all(test, feature = "rustls-ring"))]
mod tests {
    use std::time::{Duration, Instant};

    use compio_net::UdpSocket;
    use compio_runtime::time::{sleep, timeout};
    use futures_util::join;
    use proto::DatagramEvent;

    use super::{ConnectionError, ConnectionEvent, ConnectionInner, Socket};
    use crate::compio::{ClientBuilder, ServerBuilder};

    #[compio_macros::test]
    async fn queued_response_precedes_idle_timeout() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = cert.der().clone();
        let key = signing_key.serialize_der().try_into().unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let server_config = proto::ServerConfig::with_single_cert(vec![cert], key).unwrap();
        let client_config = proto::ClientConfig::with_root_certificates(roots.into()).unwrap();
        let mut client = proto::Endpoint::new(Default::default(), None, false);
        let mut server =
            proto::Endpoint::new(Default::default(), Some(server_config.into()), false);
        let socket = Socket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = peer.local_addr().unwrap();
        let local = socket.local_addr().unwrap();

        // The response arrives before the default 30s idle deadline, but the driver runs late.
        let start = Instant::now();
        let received = start + Duration::from_secs(20);
        let (handle, mut conn) = client
            .connect(start, client_config, remote, "localhost")
            .unwrap();
        let mut initial = Vec::new();
        let sent = conn.poll_transmit(start, 1, &mut initial).unwrap();
        let mut buf = Vec::new();
        let Some(DatagramEvent::NewConnection(incoming)) = server.handle(
            received,
            local,
            None,
            sent.ecn,
            initial.as_slice().into(),
            &mut buf,
        ) else {
            panic!("expected client Initial")
        };
        let (_, mut server_conn) = server.accept(incoming, received, &mut buf, None).unwrap();
        let mut response = Vec::new();
        let reply = server_conn
            .poll_transmit(received, 1, &mut response)
            .unwrap();

        let (tx, rx) = flume::unbounded();
        // Fill one batch with packets from an unexpected address. Only the last
        // packet, from the real peer, refreshes the idle timeout.
        for from in std::iter::repeat_n(local, 100).chain([remote]) {
            let Some(DatagramEvent::ConnectionEvent(_, event)) = client.handle(
                received,
                from,
                None,
                reply.ecn,
                response.as_slice().into(),
                &mut buf,
            ) else {
                panic!("expected routed packet")
            };
            tx.send(ConnectionEvent::Proto(event)).unwrap();
        }
        let inner = ConnectionInner::new(handle, conn, socket, flume::unbounded().0, rx);
        let (state, failure) = inner.handle_timeout(start + Duration::from_secs(35));
        assert_eq!(failure, None);
        assert!(!state.conn.is_closed());
        assert_eq!(state.conn.stats().udp_rx.datagrams, 1);
        drop(state);

        // With no further traffic the connection must still expire.
        let (state, _) = inner.handle_timeout(start + Duration::from_secs(600));
        assert!(state.conn.is_drained());
    }

    #[compio_macros::test]
    async fn cancelled_connection_driver_releases_its_endpoint_entry() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = cert.der().clone();
        let key = signing_key.serialize_der().try_into().unwrap();
        let server_endpoint = ServerBuilder::new_with_single_cert(vec![cert.clone()], key)
            .unwrap()
            .bind("127.0.0.1:0")
            .await
            .unwrap();
        let client_endpoint = ClientBuilder::new_with_empty_roots()
            .with_custom_certificate(cert)
            .unwrap()
            .with_no_crls()
            .unwrap()
            .bind("127.0.0.1:0")
            .await
            .unwrap();
        let connecting = client_endpoint
            .connect(server_endpoint.local_addr().unwrap(), "localhost", None)
            .unwrap();

        timeout(Duration::from_secs(5), async {
            let (client, server) = join!(connecting, async {
                server_endpoint.wait_incoming().await.unwrap().await
            });
            let client = client.unwrap();
            let server = server.unwrap();
            assert_eq!(client_endpoint.open_connections(), 1);

            let worker = client.0.state().worker.take().unwrap();
            worker.cancel().await;
            assert_eq!(client.closed().await, ConnectionError::endpoint_stopped());

            while client_endpoint.open_connections() != 0 {
                sleep(Duration::from_millis(1)).await;
            }
            server.close(0u32.into(), b"done");
            drop((client, server));
            client_endpoint.shutdown().await.unwrap();
            server_endpoint.shutdown().await.unwrap();
        })
        .await
        .expect("cancelled connection driver did not drain from the live endpoint");
    }
}
