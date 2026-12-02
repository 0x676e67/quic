use std::{
    io,
    mem::MaybeUninit,
    task::{Context, Poll},
};

use compio_buf::{BufResult, IntoInner, IoBuf, IoBufMut, bytes::Bytes};
use compio_io::AsyncRead;
use futures_util::future::poll_fn;
use proto::{Chunk, Chunks, ClosedStream, ReadableError, StreamId, VarInt};
use thiserror::Error;

use crate::compio::{ConnectionError, ConnectionRef};

/// A stream that can only be used to receive data
///
/// `stop(0)` is implicitly called on drop unless:
/// - A variant of [`ReadError`] has been yielded by a read call
/// - [`stop()`] was called explicitly
///
/// # Cancellation
///
/// A `read` method is said to be *cancel-safe* when dropping its future before
/// the future becomes ready cannot lead to loss of stream data. This is true of
/// methods which succeed immediately when any progress is made, and is not true
/// of methods which might need to perform multiple reads internally before
/// succeeding. Each `read` method documents whether it is cancel-safe.
///
/// # Common issues
///
/// ## Data never received on a locally-opened stream
///
/// Peers are not notified of streams until they or a later-numbered stream are
/// used to send data. If a bidirectional stream is locally opened but never
/// used to send, then the peer may never see it. Application protocols should
/// always arrange for the endpoint which will first transmit on a stream to be
/// the endpoint responsible for opening it.
///
/// ## Data never received on a remotely-opened stream
///
/// Verify that the stream you are receiving is the same one that the server is
/// sending on, e.g. by logging the [`id`] of each. Streams are always accepted
/// in the same order as they are created, i.e. ascending order by [`StreamId`].
/// For example, even if a sender first transmits on bidirectional stream 1, the
/// first stream yielded by [`Connection::accept_bi`] on the receiver
/// will be bidirectional stream 0.
///
/// [`stop()`]: RecvStream::stop
/// [`id`]: RecvStream::id
/// [`Connection::accept_bi`]: crate::compio::Connection::accept_bi
#[derive(Debug)]
pub struct RecvStream {
    conn: ConnectionRef,
    stream: StreamId,
    is_0rtt: bool,
    all_data_read: bool,
    reset: Option<VarInt>,
}

impl RecvStream {
    pub(crate) fn new(conn: ConnectionRef, stream: StreamId, is_0rtt: bool) -> Self {
        Self {
            conn,
            stream,
            is_0rtt,
            all_data_read: false,
            reset: None,
        }
    }

    /// Get the identity of this stream
    pub fn id(&self) -> StreamId {
        self.stream
    }

    /// Check if this stream has been opened during 0-RTT.
    ///
    /// In which case any non-idempotent request should be considered dangerous
    /// at the application level. Because read data is subject to replay
    /// attacks.
    pub fn is_0rtt(&self) -> bool {
        self.is_0rtt
    }

    /// Stop accepting data
    ///
    /// Discards unread data and notifies the peer to stop transmitting. Once
    /// stopped, further attempts to operate on a stream will yield
    /// `ClosedStream` errors.
    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let mut state = self.conn.state();
        if self.is_0rtt && !state.check_0rtt() {
            return Ok(());
        }
        state.conn.recv_stream(self.stream).stop(error_code)?;
        state.wake();
        self.all_data_read = true;
        Ok(())
    }

    /// Completes when the stream has been reset by the peer or otherwise closed
    ///
    /// Yields `Some` with the reset error code when the stream is reset by the
    /// peer. Yields `None` when the stream was previously
    /// [`stop()`](Self::stop)ed, or when the stream was
    /// [`finish()`](crate::compio::SendStream::finish)ed by the peer and the
    /// application has read to the end of the stream.
    /// An observed reset code is retained for later calls.
    ///
    /// This operation is cancel-safe.
    pub async fn received_reset(&mut self) -> Result<Option<VarInt>, ResetError> {
        poll_fn(|cx| {
            let mut state = self.conn.state();

            if self.is_0rtt && !state.check_0rtt() {
                return Poll::Ready(Err(ResetError::ZeroRttRejected));
            }
            if let Some(code) = self.reset {
                return Poll::Ready(Ok(Some(code)));
            }

            match state.conn.recv_stream(self.stream).received_reset() {
                Err(_) => Poll::Ready(Ok(None)),
                Ok(Some(error_code)) => {
                    self.reset = Some(error_code);
                    // Stream state has just now been freed, so the connection may need to issue new
                    // stream ID flow control credit
                    state.wake();
                    Poll::Ready(Ok(Some(error_code)))
                }
                Ok(None) => {
                    if let Some(e) = &state.error {
                        return Poll::Ready(Err(e.clone().into()));
                    }
                    // Resets always notify readers, since a reset is an immediate read error. We
                    // could introduce a dedicated channel to reduce the risk of spurious wakeups,
                    // but that increased complexity is probably not justified, as an application
                    // that is expecting a reset is not likely to receive large amounts of data.
                    state.readable.insert(self.stream, cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Handle common logic related to reading out of a receive stream.
    ///
    /// This takes an `FnMut` closure that takes care of the actual reading
    /// process, matching the detailed read semantics for the calling
    /// function with a particular return type. The closure can read from
    /// the passed `&mut Chunks` and has to return the status after reading:
    /// the amount of data read, and the status after the final read call.
    fn execute_poll_read<F, T>(
        &mut self,
        cx: &mut Context<'_>,
        ordered: bool,
        mut read_fn: F,
    ) -> Poll<Result<Option<T>, ReadError>>
    where
        F: FnMut(&mut Chunks<'_>) -> ReadStatus<T>,
    {
        use proto::ReadError::*;

        if self.all_data_read {
            return Poll::Ready(Ok(None));
        }

        let mut state = self.conn.state();
        if self.is_0rtt && !state.check_0rtt() {
            return Poll::Ready(Err(ReadError::ZeroRttRejected));
        }

        // If we stored an error during a previous call, return it now. This can happen
        // if a `read_fn` both wants to return data and also returns an error in
        // its final stream status.
        let status = match self.reset {
            Some(code) => ReadStatus::Failed(None, Reset(code)),
            None => {
                let mut recv = state.conn.recv_stream(self.stream);
                let mut chunks = recv.read(ordered)?;
                let status = read_fn(&mut chunks);
                if chunks.finalize().should_transmit() {
                    state.wake();
                }
                status
            }
        };

        match status {
            ReadStatus::Readable(read) => Poll::Ready(Ok(Some(read))),
            ReadStatus::Finished(read) => {
                self.all_data_read = true;
                Poll::Ready(Ok(read))
            }
            ReadStatus::Failed(read, Blocked) => match read {
                Some(val) => Poll::Ready(Ok(Some(val))),
                None => {
                    if let Some(error) = &state.error {
                        return Poll::Ready(Err(error.clone().into()));
                    }
                    state.readable.insert(self.stream, cx.waker().clone());
                    Poll::Pending
                }
            },
            ReadStatus::Failed(read, Reset(error_code)) => match read {
                None => {
                    self.all_data_read = true;
                    self.reset = Some(error_code);
                    Poll::Ready(Err(ReadError::Reset(error_code)))
                }
                done => {
                    self.reset = Some(error_code);
                    Poll::Ready(Ok(done))
                }
            },
        }
    }

    pub(crate) fn poll_read_impl(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [MaybeUninit<u8>],
    ) -> Poll<Result<Option<usize>, ReadError>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(Some(0)));
        }

        self.execute_poll_read(cx, true, |chunks| {
            let mut read = 0;
            loop {
                if read >= buf.len() {
                    // We know `read > 0` because `buf` cannot be empty here
                    return ReadStatus::Readable(read);
                }

                match chunks.next(buf.len() - read) {
                    Ok(Some(chunk)) => {
                        let bytes = chunk.bytes;
                        let len = bytes.len();
                        // SAFETY: every initialized `u8` is also a valid `MaybeUninit<u8>`, and
                        // the source slice is limited to the lifetime and length of `bytes`.
                        buf[read..read + len].copy_from_slice(unsafe {
                            std::slice::from_raw_parts(bytes.as_ptr().cast(), len)
                        });
                        read += len;
                    }
                    res => {
                        return (if read == 0 { None } else { Some(read) }, res.err()).into();
                    }
                }
            }
        })
    }

    /// Attempts to read from the stream into the provided buffer
    ///
    /// On success, returns `Poll::Ready(Ok(num_bytes_read))` and places data
    /// into `buf`. If the buffer passed in has non-zero length and a 0 is
    /// returned, that indicates that the remote side has [`finish`]ed the
    /// stream and the local side has already read all bytes.
    ///
    /// If no data is available for reading, this returns `Poll::Pending` and
    /// arranges for the current task (via `cx.waker()`) to be notified when
    /// the stream becomes readable or is closed.
    ///
    /// [`finish`]: crate::compio::SendStream::finish
    pub fn poll_read_uninit(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [MaybeUninit<u8>],
    ) -> Poll<Result<usize, ReadError>> {
        self.poll_read_impl(cx, buf)
            .map(|res| res.map(|n| n.unwrap_or_default()))
    }

    /// Read the next segment of data.
    ///
    /// Yields `None` if the stream was finished. Otherwise, yields a segment of
    /// data and its offset in the stream. If `ordered` is `true`, the chunk's
    /// offset will be immediately after the last data yielded by
    /// [`read()`](Self::read) or [`read_chunk()`](Self::read_chunk). If
    /// `ordered` is `false`, segments may be received in any order, and the
    /// `Chunk`'s `offset` field can be used to determine ordering in the
    /// caller. Unordered reads are less prone to head-of-line blocking within a
    /// stream, but require the application to manage reassembling the original
    /// data.
    ///
    /// Slightly more efficient than `read` due to not copying. Chunk boundaries
    /// do not correspond to peer writes, and hence cannot be used as framing.
    ///
    /// This operation is cancel-safe.
    pub async fn read_chunk(
        &mut self,
        max_length: usize,
        ordered: bool,
    ) -> Result<Option<Chunk>, ReadError> {
        poll_fn(|cx| {
            self.execute_poll_read(cx, ordered, |chunks| match chunks.next(max_length) {
                Ok(Some(chunk)) => ReadStatus::Readable(chunk),
                res => (None, res.err()).into(),
            })
        })
        .await
    }

    /// Read the next segments of data.
    ///
    /// Fills `bufs` with the segments of data beginning immediately after the
    /// last data yielded by `read` or `read_chunk`, or `None` if the stream was
    /// finished.
    ///
    /// Slightly more efficient than `read` due to not copying. Chunk boundaries
    /// do not correspond to peer writes, and hence cannot be used as framing.
    ///
    /// This operation is cancel-safe.
    pub async fn read_chunks(&mut self, bufs: &mut [Bytes]) -> Result<Option<usize>, ReadError> {
        if bufs.is_empty() {
            return Ok(Some(0));
        }

        poll_fn(|cx| {
            self.execute_poll_read(cx, true, |chunks| {
                let mut read = 0;
                loop {
                    if read >= bufs.len() {
                        // We know `read > 0` because `bufs` cannot be empty here
                        return ReadStatus::Readable(read);
                    }

                    match chunks.next(usize::MAX) {
                        Ok(Some(chunk)) => {
                            bufs[read] = chunk.bytes;
                            read += 1;
                        }
                        res => {
                            return (if read == 0 { None } else { Some(read) }, res.err()).into();
                        }
                    }
                }
            })
        })
        .await
    }

    /// Convenience method to read all remaining data into a buffer.
    ///
    /// If unordered reads have already been made, the resulting buffer may have
    /// gaps containing zeros.
    ///
    /// Returns the buffer with [`io::ErrorKind::OutOfMemory`] as soon as the result span,
    /// including any gaps, exceeds the maximum slice length or the buffer cannot grow to fit it.
    ///
    /// This operation is *not* cancel-safe.
    pub async fn read_to_end<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let mut start = u64::MAX;
        let mut end = 0;
        let mut chunks = vec![];
        loop {
            let chunk = match self.read_chunk(usize::MAX, false).await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(e) => return BufResult(Err(e.into()), buf),
            };
            start = start.min(chunk.offset);
            end = end.max(chunk.offset + chunk.bytes.len() as u64);
            if let Err(error) = reserve_read_span(&mut buf, end - start) {
                return BufResult(Err(error), buf);
            }
            chunks.push((chunk.offset, chunk.bytes));
        }
        finish_read_to_end(buf, start, end, chunks)
    }

    /// Convert into an [`futures_util`] compatible stream.
    #[cfg(feature = "futures-io")]
    pub fn into_compat(self) -> CompatRecvStream {
        CompatRecvStream(self)
    }
}

fn reserve_read_span(buf: &mut impl IoBufMut, span: u64) -> io::Result<usize> {
    if span > isize::MAX as u64 {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "stream contents exceed the maximum buffer length",
        ));
    }
    let len = span as usize;
    if len > buf.buf_capacity() {
        let initialized_len = (*buf).buf_len();
        buf.reserve(len - initialized_len)
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
    }
    Ok(len)
}

fn finish_read_to_end<B: IoBufMut>(
    mut buf: B,
    start: u64,
    end: u64,
    chunks: Vec<(u64, Bytes)>,
) -> BufResult<usize, B> {
    if start >= end {
        return BufResult(Ok(0), buf);
    }
    let len = match reserve_read_span(&mut buf, end - start) {
        Ok(len) => len,
        Err(error) => return BufResult(Err(error), buf),
    };

    let mut result = buf.slice(..len);
    let initialized_len = result.buf_len();
    let slice = result.ensure_init();
    // `ensure_init` clears only the uninitialized tail.
    slice[..initialized_len].fill(0);
    for (offset, bytes) in chunks {
        // Each chunk lies within the checked `start..end` span.
        let offset = (offset - start) as usize;
        slice[offset..offset + bytes.len()].copy_from_slice(&bytes);
    }
    let mut buf = result.into_inner();
    // SAFETY: Every byte in the result range was initialized above.
    unsafe { buf.advance_to(len) }
    BufResult(Ok(len), buf)
}

impl Drop for RecvStream {
    fn drop(&mut self) {
        let mut state = self.conn.state();
        // A stream of rejected 0-RTT is gone, and a stream opened since may reuse its ID and waker.
        if self.is_0rtt && !state.check_0rtt() {
            return;
        }

        // clean up any previously registered wakers
        state.readable.remove(&self.stream);

        if state.error.is_some() {
            return;
        }
        if !self.all_data_read {
            // Ignore ClosedStream errors
            let _ = state.conn.recv_stream(self.stream).stop(0u32.into());
            state.wake();
        }
    }
}

enum ReadStatus<T> {
    Readable(T),
    Finished(Option<T>),
    Failed(Option<T>, proto::ReadError),
}

impl<T> From<(Option<T>, Option<proto::ReadError>)> for ReadStatus<T> {
    fn from(status: (Option<T>, Option<proto::ReadError>)) -> Self {
        match status {
            (read, None) => Self::Finished(read),
            (read, Some(e)) => Self::Failed(read, e),
        }
    }
}

/// Errors that arise from reading from a stream.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The peer abandoned transmitting data on this stream.
    ///
    /// Carries an application-defined error code.
    #[error("stream reset by peer: error {0}")]
    Reset(VarInt),
    /// The connection was lost.
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
    /// The stream has already been stopped, finished, or reset.
    #[error("closed stream")]
    ClosedStream,
    /// Attempted an ordered read following an unordered read.
    ///
    /// Performing an unordered read allows discontinuities to arise in the
    /// receive buffer of a stream which cannot be recovered, making further
    /// ordered reads impossible.
    #[error("ordered read after unordered read")]
    IllegalOrderedRead,
    /// This was a 0-RTT stream and the server rejected it.
    ///
    /// Can only occur on clients for 0-RTT streams, which can be opened using
    /// [`Connecting::into_0rtt()`].
    ///
    /// [`Connecting::into_0rtt()`]: crate::compio::Connecting::into_0rtt()
    #[error("0-RTT rejected")]
    ZeroRttRejected,
}

impl From<ReadableError> for ReadError {
    fn from(e: ReadableError) -> Self {
        match e {
            ReadableError::ClosedStream => Self::ClosedStream,
            ReadableError::IllegalOrderedRead => Self::IllegalOrderedRead,
        }
    }
}

impl From<ResetError> for ReadError {
    fn from(e: ResetError) -> Self {
        match e {
            ResetError::ConnectionLost(e) => Self::ConnectionLost(e),
            ResetError::ZeroRttRejected => Self::ZeroRttRejected,
        }
    }
}

impl From<ReadError> for io::Error {
    fn from(x: ReadError) -> Self {
        use self::ReadError::*;
        let kind = match x {
            Reset { .. } | ZeroRttRejected => io::ErrorKind::ConnectionReset,
            ConnectionLost(_) | ClosedStream => io::ErrorKind::NotConnected,
            IllegalOrderedRead => io::ErrorKind::InvalidInput,
        };
        Self::new(kind, x)
    }
}

/// Errors that arise from reading from a stream.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReadExactError {
    /// The stream finished before all bytes were read
    #[error("stream finished early (expected {0} bytes more)")]
    FinishedEarly(usize),
    /// A read error occurred
    #[error(transparent)]
    ReadError(#[from] ReadError),
}

/// Errors that arise while waiting for a stream to be reset
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResetError {
    /// The connection was lost
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
    /// This was a 0-RTT stream and the server rejected it
    ///
    /// Can only occur on clients for 0-RTT streams, which can be opened using
    /// [`Connecting::into_0rtt()`].
    ///
    /// [`Connecting::into_0rtt()`]: crate::compio::Connecting::into_0rtt()
    #[error("0-RTT rejected")]
    ZeroRttRejected,
}

impl From<ResetError> for io::Error {
    fn from(x: ResetError) -> Self {
        use ResetError::*;
        let kind = match x {
            ZeroRttRejected => io::ErrorKind::ConnectionReset,
            ConnectionLost(_) => io::ErrorKind::NotConnected,
        };
        Self::new(kind, x)
    }
}

impl AsyncRead for RecvStream {
    async fn read<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let res = poll_fn(|cx| self.poll_read_uninit(cx, buf.as_uninit()))
            .await
            .inspect(|&n| {
                // SAFETY: `poll_read_uninit` reports only bytes it initialized.
                unsafe { buf.advance_to(n) }
            })
            .map_err(Into::into);
        BufResult(res, buf)
    }
}

#[cfg(feature = "futures-io")]
mod compat {
    use std::{
        ops::{Deref, DerefMut},
        pin::Pin,
        task::ready,
    };

    use compio_buf::{IntoInner, bytes::BufMut};

    use super::*;

    /// A [`futures_util`] compatible receive stream.
    pub struct CompatRecvStream(pub(super) RecvStream);

    impl CompatRecvStream {
        fn poll_read(
            &mut self,
            cx: &mut Context<'_>,
            mut buf: impl BufMut,
        ) -> Poll<Result<Option<usize>, ReadError>> {
            // SAFETY: `BufMut::chunk_mut` exposes writable spare capacity as `MaybeUninit<u8>`.
            self.poll_read_impl(cx, unsafe { buf.chunk_mut().as_uninit_slice_mut() })
                .map(|res| {
                    if let Ok(Some(n)) = &res {
                        // SAFETY: `poll_read_impl` initialized exactly the reported byte count.
                        unsafe { buf.advance_mut(*n) }
                    }
                    res
                })
        }

        /// Read data contiguously from the stream.
        ///
        /// Yields the number of bytes read into `buf` on success, or `None` if
        /// the stream was finished.
        ///
        /// This operation is cancel-safe.
        pub async fn read(&mut self, mut buf: impl BufMut) -> Result<Option<usize>, ReadError> {
            poll_fn(|cx| self.poll_read(cx, &mut buf)).await
        }

        /// Fill all of `buf` with bytes read contiguously from the stream.
        ///
        /// Returns [`ReadExactError::FinishedEarly`] with the number of bytes
        /// still needed if the stream finishes before filling `buf`.
        ///
        /// This operation is *not* cancel-safe.
        pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), ReadExactError> {
            let mut buf = buf;
            poll_fn(|cx| {
                while buf.has_remaining_mut() {
                    if ready!(self.poll_read(cx, &mut buf))?.is_none() {
                        return Poll::Ready(Err(ReadExactError::FinishedEarly(
                            buf.remaining_mut(),
                        )));
                    }
                }
                Poll::Ready(Ok(()))
            })
            .await
        }
    }

    impl IntoInner for CompatRecvStream {
        type Inner = RecvStream;

        fn into_inner(self) -> Self::Inner {
            self.0
        }
    }

    impl Deref for CompatRecvStream {
        type Target = RecvStream;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl DerefMut for CompatRecvStream {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    impl futures_util::AsyncRead for CompatRecvStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            // SAFETY: buf is valid
            self.get_mut()
                .poll_read_uninit(cx, unsafe {
                    std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast(), buf.len())
                })
                .map_err(Into::into)
        }
    }
}

#[cfg(feature = "futures-io")]
pub use compat::CompatRecvStream;

#[cfg(test)]
mod tests {
    use compio_buf::{BufResult, bytes::Bytes};

    use super::finish_read_to_end;

    #[test]
    fn read_to_end_zeros_gaps_in_a_reused_buffer() {
        let chunks = vec![
            (14, Bytes::from_static(b"e")),
            (10, Bytes::from_static(b"a")),
        ];

        let BufResult(result, buf) = finish_read_to_end(vec![0xff; 6], 10, 15, chunks);

        assert_eq!(result.unwrap(), 5);
        assert_eq!(buf, b"a\0\0\0e\xff");
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn read_to_end_rejects_a_span_that_wraps_usize() {
        let start = 10;
        let last = start + (1u64 << 32) + 2;
        let chunks = vec![
            (last, Bytes::from_static(b"z")),
            (start, Bytes::from_static(b"a")),
        ];
        let BufResult(result, buf) = finish_read_to_end(vec![0xff; 4], start, last + 1, chunks);

        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::OutOfMemory);
        assert_eq!(buf, [0xff; 4]);
    }
}
