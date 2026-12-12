//! Simple wrapper around UDP socket with advanced features useful for QUIC,
//! ported from [`quinn-udp`]
//!
//! Differences from [`quinn-udp`]:
//! - [quinn-rs/quinn#1516] is not implemented
//! - `recvmmsg` is not available
//!
//! [`quinn-udp`]: https://docs.rs/quinn-udp
//! [quinn-rs/quinn#1516]: https://github.com/quinn-rs/quinn/pull/1516

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::atomic::Ordering,
};

use compio_buf::{BufResult, IntoInner, IoBuf, IoBufMut, buf_try};
use compio_io::ancillary::{AncillaryBuf, AncillaryIter, CodecError, ReturnFlags};
use compio_net::UdpSocket;
use proto::{EcnCodepoint, Transmit};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock;

use crate::compio::sync::{atomic::AtomicBool, shared::Shared};

/// Metadata for a single buffer filled with bytes received from the network
///
/// This associated buffer can contain one or more datagrams, see [`stride`].
///
/// [`stride`]: RecvMeta::stride
#[derive(Debug)]
pub(crate) struct RecvMeta {
    /// The source address of the datagram(s) contained in the buffer
    pub remote: SocketAddr,
    /// The number of bytes the associated buffer has
    pub len: usize,
    /// The size of a single datagram in the associated buffer
    ///
    /// When GRO (Generic Receive Offload) is used this indicates the size of a
    /// single datagram inside the buffer. If the buffer is larger, that is
    /// if [`len`] is greater then this value, then the individual datagrams
    /// contained have their boundaries at `stride` increments from the
    /// start. The last datagram could be smaller than `stride`.
    ///
    /// [`len`]: RecvMeta::len
    pub stride: usize,
    /// The Explicit Congestion Notification bits for the datagram(s) in the
    /// buffer
    pub ecn: Option<EcnCodepoint>,
    /// The destination IP address which was encoded in this datagram
    ///
    /// Populated on platforms: Windows, Linux, Android, FreeBSD, OpenBSD,
    /// NetBSD, macOS, and iOS.
    pub local_ip: Option<IpAddr>,
}

const CMSG_LEN: usize = 128;

#[cfg(apple)]
// Matches quinn-udp's workaround for macOS sendmsg calls with ancillary data near SO_SNDBUF.
// https://feedbackassistant.apple.com/feedback/23671230
const MIN_SAFE_SNDBUF: usize = u16::MAX as usize + CMSG_LEN;

#[cfg(any(linux_all, test))]
// Linux checks the whole batch against the IPv4 UDP payload limit before segmentation.
// https://github.com/torvalds/linux/blob/ffc253263a1375a65fa6c9f62a893e9767fbebfa/tools/testing/selftests/net/udpgso.c#L124-L137
const MAX_GSO_PAYLOAD: usize = 65_507;

#[cfg(any(linux_all, test))]
fn constrain_gso_segments(max_segments: usize, segment_size: usize) -> usize {
    max_segments
        .min(crate::connection::MAX_TRANSMIT_SEGMENTS)
        .min(MAX_GSO_PAYLOAD / segment_size.max(1))
        .max(1)
}

#[cfg(any(apple, test))]
fn send_exceeds_buffer_limit(
    payload_len: usize,
    control_len: usize,
    send_buffer_size: usize,
) -> bool {
    payload_len.saturating_add(control_len) > send_buffer_size
}

#[cfg(unix)]
fn message_size_error() -> io::Error {
    io::Error::from_raw_os_error(libc::EMSGSIZE)
}

#[cfg(windows)]
fn message_size_error() -> io::Error {
    io::Error::from_raw_os_error(WinSock::WSAEMSGSIZE)
}

#[cfg(not(any(unix, windows)))]
fn message_size_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "UDP message was truncated")
}

fn check_recv_flags(flags: ReturnFlags) -> io::Result<()> {
    #[cfg(not(target_os = "horizon"))]
    if flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) {
        return Err(message_size_error());
    }
    #[cfg(target_os = "horizon")]
    let _ = flags;
    Ok(())
}

fn codec_error_to_io(error: CodecError) -> io::Error {
    match error {
        CodecError::BufferTooSmall => {
            io::Error::new(io::ErrorKind::InvalidData, "cmsg_len is too small")
        }
        CodecError::Other(error) => io::Error::other(error),
    }
}

fn is_permanent_send_error(error: &io::Error) -> bool {
    // Surface local configuration errors. Network feedback is still treated as packet loss so
    // QUIC's normal retransmission and path validation can recover from it.
    if matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported | io::ErrorKind::AddrNotAvailable
    ) {
        return true;
    }

    #[cfg(unix)]
    return error.raw_os_error() == Some(libc::EAFNOSUPPORT);
    #[cfg(windows)]
    return error.raw_os_error() == Some(WinSock::WSAEAFNOSUPPORT);
    #[cfg(not(any(unix, windows)))]
    return false;
}

#[cfg(windows)]
fn ecn_error_is_unsupported(error: &io::Error) -> bool {
    error_is_unsupported(error) || error.raw_os_error() == Some(WinSock::WSAEOPNOTSUPP)
}

#[cfg(windows)]
fn enable_ecn(socket: &UdpSocket, level: i32, name: i32) -> io::Result<bool> {
    // SAFETY: the Winsock ECN receive options use an `i32` boolean value.
    match unsafe { socket.set_socket_option(level, name, &1i32) } {
        Ok(()) => Ok(true),
        Err(error) if ecn_error_is_unsupported(&error) => {
            compio_log::debug!(level, name, "ECN receive option is unsupported: {error}");
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
fn should_encode_ecn(
    destination: SocketAddr,
    ecn_v4_supported: bool,
    ecn_v6_supported: bool,
) -> bool {
    if destination.ip().to_canonical().is_ipv4() {
        ecn_v4_supported
    } else {
        ecn_v6_supported
    }
}

#[inline]
fn error_is_unsupported(e: &io::Error) -> bool {
    if matches!(
        e.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
    ) {
        return true;
    }
    let Some(raw) = e.raw_os_error() else {
        return false;
    };
    #[cfg(unix)]
    {
        matches!(raw, libc::ENOPROTOOPT | libc::EAFNOSUPPORT)
    }
    #[cfg(windows)]
    {
        matches!(raw, WinSock::WSAENOPROTOOPT | WinSock::WSAEAFNOSUPPORT)
    }
}

macro_rules! set_socket_option {
    ($socket:expr, $level:expr, $name:expr, $value:expr $(,)?) => {
        // SAFETY: every invocation below pairs the OS option with its documented value type and
        // the socket remains valid for the duration of the call.
        match unsafe { $socket.set_socket_option($level, $name, $value) } {
            Ok(()) => true,
            Err(e) if error_is_unsupported(&e) => false,
            Err(e) => {
                compio_log::warn!(
                    level = stringify!($level),
                    name = stringify!($name),
                    "failed to set socket option: {}",
                    e
                );
                return Err(e);
            }
        }
    };
}

fn fragmentation_may_occur(dont_fragment_supported: bool) -> bool {
    !dont_fragment_supported
}

fn decode_control_messages(
    control: &AncillaryBuf<CMSG_LEN>,
    len: usize,
) -> Result<(u8, Option<IpAddr>, usize), CodecError> {
    let mut ecn_bits = 0u8;
    let mut local_ip = None;
    #[allow(unused_mut)]
    let mut stride = len;

    if control.is_empty() {
        return Ok((ecn_bits, local_ip, stride));
    }

    // SAFETY: a successful recvmsg operation initialized the nonempty control buffer, and
    // `check_recv_flags` rejects truncated control data before this function is called.
    for cmsg in unsafe { AncillaryIter::new(control) } {
        #[cfg(windows)]
        const UDP_COALESCED_INFO: i32 = WinSock::UDP_COALESCED_INFO as i32;

        match (cmsg.level(), cmsg.ty()) {
            // ECN
            #[cfg(unix)]
            (libc::IPPROTO_IP, libc::IP_TOS) => ecn_bits = cmsg.data::<u8>()?,
            #[cfg(all(unix, not(any(non_freebsd, solarish))))]
            (libc::IPPROTO_IP, libc::IP_RECVTOS) => ecn_bits = cmsg.data::<u8>()?,
            #[cfg(unix)]
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                // NOTE: It's OK to use `c_int` instead of `u8` on Apple systems
                ecn_bits = cmsg.data::<libc::c_int>()? as u8
            }
            #[cfg(windows)]
            (WinSock::IPPROTO_IP, WinSock::IP_ECN) | (WinSock::IPPROTO_IPV6, WinSock::IPV6_ECN) => {
                ecn_bits = cmsg.data::<i32>()? as u8
            }

            // pktinfo / destination address
            #[cfg(linux_all)]
            (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                let pktinfo = cmsg.data::<libc::in_pktinfo>()?;
                local_ip = Some(IpAddr::from(pktinfo.ipi_addr.s_addr.to_ne_bytes()));
            }
            #[cfg(any(bsd, solarish, apple))]
            (libc::IPPROTO_IP, libc::IP_RECVDSTADDR) => {
                let in_addr = cmsg.data::<libc::in_addr>()?;
                local_ip = Some(IpAddr::from(in_addr.s_addr.to_ne_bytes()));
            }
            #[cfg(windows)]
            (WinSock::IPPROTO_IP, WinSock::IP_PKTINFO) => {
                let pktinfo = cmsg.data::<WinSock::IN_PKTINFO>()?;
                local_ip = Some(IpAddr::from(
                    // SAFETY: S_addr is a valid representation of the union for IPv4 addresses.
                    unsafe { pktinfo.ipi_addr.S_un.S_addr }.to_ne_bytes(),
                ));
            }
            #[cfg(unix)]
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                let pktinfo = cmsg.data::<libc::in6_pktinfo>()?;
                local_ip = Some(IpAddr::from(pktinfo.ipi6_addr.s6_addr));
            }
            #[cfg(windows)]
            (WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO) => {
                let pktinfo = cmsg.data::<WinSock::IN6_PKTINFO>()?;
                // SAFETY: Byte is a valid representation of the union for IPv6 addresses.
                local_ip = Some(IpAddr::from(unsafe { pktinfo.ipi6_addr.u.Byte }));
            }

            // GRO
            #[cfg(linux_all)]
            (libc::SOL_UDP, libc::UDP_GRO) => stride = cmsg.data::<libc::c_int>()? as usize,
            #[cfg(windows)]
            (WinSock::IPPROTO_UDP, UDP_COALESCED_INFO) => stride = cmsg.data::<u32>()? as usize,

            _ => {}
        }
    }

    Ok((ecn_bits, local_ip, stride))
}

#[derive(Debug)]
pub(crate) struct Socket {
    inner: UdpSocket,
    max_gro_segments: usize,
    max_gso_segments: usize,
    may_fragment: bool,
    has_gso_error: Shared<AtomicBool>,
    #[cfg(linux_all)]
    sendmsg_einval: Shared<AtomicBool>,
    #[cfg(windows)]
    ecn_v4_supported: bool,
    #[cfg(windows)]
    ecn_v6_supported: bool,
    #[cfg(apple)]
    send_buffer_size: usize,
    #[cfg(freebsd)]
    encode_src_ip_v4: bool,
}

impl Socket {
    pub(crate) fn new(socket: UdpSocket) -> io::Result<Self> {
        let is_ipv6 = socket.local_addr()?.is_ipv6();
        let only_v6 = is_ipv6 && socket2::SockRef::from(&socket).only_v6()?;
        let is_ipv4 = socket.local_addr()?.is_ipv4() || !only_v6;

        #[cfg(windows)]
        let mut ecn_v4_supported = false;
        #[cfg(windows)]
        let mut ecn_v6_supported = false;

        // ECN
        if is_ipv4 {
            #[cfg(all(unix, not(any(non_freebsd, solarish))))]
            set_socket_option!(socket, libc::IPPROTO_IP, libc::IP_RECVTOS, &1);
            #[cfg(windows)]
            {
                ecn_v4_supported = enable_ecn(&socket, WinSock::IPPROTO_IP, WinSock::IP_RECVECN)?;
            }
        }
        if is_ipv6 {
            #[cfg(unix)]
            set_socket_option!(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, &1);
            #[cfg(windows)]
            {
                ecn_v6_supported =
                    enable_ecn(&socket, WinSock::IPPROTO_IPV6, WinSock::IPV6_RECVECN)?;
            }
        }

        // pktinfo / destination address
        if is_ipv4 {
            #[cfg(linux_all)]
            set_socket_option!(socket, libc::IPPROTO_IP, libc::IP_PKTINFO, &1);
            #[cfg(any(bsd, solarish, apple))]
            set_socket_option!(socket, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, &1);
            #[cfg(windows)]
            set_socket_option!(socket, WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, &1);
        }
        if is_ipv6 {
            #[cfg(unix)]
            set_socket_option!(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, &1);
            #[cfg(windows)]
            set_socket_option!(socket, WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, &1);
        }

        // RFC 8899 section 3 requires IPv4 probes to set DF and avoid source fragmentation.
        // https://www.rfc-editor.org/rfc/rfc8899#section-3
        #[allow(unused_mut)]
        let mut may_fragment = false;
        if is_ipv4 {
            #[cfg(linux_all)]
            {
                may_fragment |= fragmentation_may_occur(set_socket_option!(
                    socket,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    &libc::IP_PMTUDISC_PROBE,
                ));
            }
            #[cfg(any(aix, freebsd, solarish, apple))]
            {
                may_fragment |= fragmentation_may_occur(set_socket_option!(
                    socket,
                    libc::IPPROTO_IP,
                    libc::IP_DONTFRAG,
                    &1,
                ));
            }
            #[cfg(not(any(linux_all, aix, freebsd, solarish, apple, windows)))]
            {
                may_fragment = true;
            }
            #[cfg(windows)]
            {
                may_fragment |= fragmentation_may_occur(set_socket_option!(
                    socket,
                    WinSock::IPPROTO_IP,
                    WinSock::IP_DONTFRAGMENT,
                    &1,
                ));
            }
        }
        if is_ipv6 {
            #[cfg(linux_all)]
            {
                may_fragment |= fragmentation_may_occur(set_socket_option!(
                    socket,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    &libc::IPV6_PMTUDISC_PROBE,
                ));
            }
            #[cfg(unix)]
            {
                may_fragment |= fragmentation_may_occur(set_socket_option!(
                    socket,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_DONTFRAG,
                    &1,
                ));
            }
            #[cfg(windows)]
            {
                may_fragment |= fragmentation_may_occur(set_socket_option!(
                    socket,
                    WinSock::IPPROTO_IPV6,
                    WinSock::IPV6_DONTFRAG,
                    &1,
                ));
            }
            #[cfg(not(any(unix, windows)))]
            {
                may_fragment = true;
            }
        }

        // GRO
        #[allow(unused_mut)]
        let mut max_gro_segments = 1;
        #[cfg(linux_all)]
        if set_socket_option!(socket, libc::SOL_UDP, libc::UDP_GRO, &1) {
            max_gro_segments = 64;
        }
        #[cfg(all(windows, feature = "windows-gro"))]
        if set_socket_option!(
            socket,
            WinSock::IPPROTO_UDP,
            WinSock::UDP_RECV_MAX_COALESCED_SIZE,
            &(u16::MAX as u32),
        ) {
            max_gro_segments = 64;
        }

        // Clear any inherited segment size so only sends with a GSO control message are split.
        #[allow(unused_mut)]
        let mut max_gso_segments = 1;
        #[cfg(linux_all)]
        if set_socket_option!(socket, libc::SOL_UDP, libc::UDP_SEGMENT, &0) {
            max_gso_segments = 32;
        }
        #[cfg(windows)]
        if set_socket_option!(
            socket,
            WinSock::IPPROTO_UDP,
            WinSock::UDP_SEND_MSG_SIZE,
            &0u32,
        ) {
            max_gso_segments = 512;
        }

        #[cfg(apple)]
        let send_buffer_size = {
            let socket = socket2::SockRef::from(&socket);
            if socket
                .send_buffer_size()
                .is_ok_and(|size| size < MIN_SAFE_SNDBUF)
            {
                let _ = socket.set_send_buffer_size(MIN_SAFE_SNDBUF);
            }
            socket.send_buffer_size().unwrap_or(usize::MAX)
        };

        #[cfg(freebsd)]
        let encode_src_ip_v4 =
            socket.local_addr()?.ip() == IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

        Ok(Self {
            inner: socket,
            max_gro_segments,
            max_gso_segments,
            may_fragment,
            has_gso_error: Shared::new(AtomicBool::new(false)),
            #[cfg(linux_all)]
            sendmsg_einval: Shared::new(AtomicBool::new(false)),
            #[cfg(windows)]
            ecn_v4_supported,
            #[cfg(windows)]
            ecn_v6_supported,
            #[cfg(apple)]
            send_buffer_size,
            #[cfg(freebsd)]
            encode_src_ip_v4,
        })
    }

    #[inline]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    #[inline]
    pub(crate) fn may_fragment(&self) -> bool {
        self.may_fragment
    }

    #[inline]
    pub(crate) fn max_gro_segments(&self) -> usize {
        self.max_gro_segments
    }

    #[inline]
    pub(crate) fn max_gso_segments(&self, segment_size: usize) -> usize {
        if self.has_gso_error.load(Ordering::Relaxed) {
            return 1;
        }

        #[cfg(linux_all)]
        return constrain_gso_segments(self.max_gso_segments, segment_size);
        #[cfg(not(linux_all))]
        {
            let _ = segment_size;
            self.max_gso_segments
                .min(crate::connection::MAX_TRANSMIT_SEGMENTS)
        }
    }

    pub(crate) async fn recv<T: IoBufMut>(&self, buffer: T) -> BufResult<RecvMeta, T> {
        let control = AncillaryBuf::<CMSG_LEN>::new();

        let BufResult(res, (buffer, control)) = self.inner.recv_msg(buffer, control).await;
        let ((len, _, remote, flags), buffer) = buf_try!(res, buffer);
        let ((), buffer) = buf_try!(BufResult(check_recv_flags(flags), buffer));
        let ((ecn_bits, local_ip, stride), buffer) = buf_try!(BufResult(
            decode_control_messages(&control, len).map_err(codec_error_to_io),
            buffer,
        ));

        let meta = RecvMeta {
            remote,
            len,
            stride,
            ecn: EcnCodepoint::from_bits(ecn_bits),
            local_ip,
        };
        BufResult(Ok(meta), buffer)
    }

    fn construct_control_message(
        &self,
        transmit: &Transmit,
        omit_ipv4_ecn: bool,
    ) -> Result<AncillaryBuf<CMSG_LEN>, CodecError> {
        let is_ipv4 = transmit.destination.ip().to_canonical().is_ipv4();
        let ecn = transmit.ecn.map_or(0, |x| x as u8);

        let mut control = AncillaryBuf::new();
        let mut builder = control.builder();

        // ECN
        #[cfg(unix)]
        if is_ipv4 {
            if !omit_ipv4_ecn {
                #[cfg(not(any(freebsd, netbsd)))]
                builder.push(libc::IPPROTO_IP, libc::IP_TOS, &(ecn as libc::c_int))?;
                #[cfg(freebsd)]
                builder.push(libc::IPPROTO_IP, libc::IP_TOS, &(ecn as libc::c_uchar))?;
            }
        } else {
            builder.push(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &(ecn as libc::c_int))?;
        }
        #[cfg(not(unix))]
        let _ = omit_ipv4_ecn;
        #[cfg(windows)]
        if should_encode_ecn(
            transmit.destination,
            self.ecn_v4_supported,
            self.ecn_v6_supported,
        ) {
            if is_ipv4 {
                builder.push(WinSock::IPPROTO_IP, WinSock::IP_ECN, &(ecn as i32))?;
            } else {
                builder.push(WinSock::IPPROTO_IPV6, WinSock::IPV6_ECN, &(ecn as i32))?;
            }
        }

        // pktinfo / destination address
        match transmit.src_ip {
            Some(IpAddr::V4(ip)) => {
                let addr = u32::from_ne_bytes(ip.octets());
                #[cfg(linux_all)]
                {
                    let pktinfo = libc::in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: libc::in_addr { s_addr: addr },
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    };
                    builder.push(libc::IPPROTO_IP, libc::IP_PKTINFO, &pktinfo)?;
                }
                #[cfg(apple)]
                {
                    // compio-io has no Darwin in_pktinfo codec. Only the source address is set.
                    const SPEC_DST: usize = std::mem::offset_of!(libc::in_pktinfo, ipi_spec_dst);
                    let mut pktinfo = [0_u8; size_of::<libc::in_pktinfo>()];
                    pktinfo[SPEC_DST..SPEC_DST + 4].copy_from_slice(&addr.to_ne_bytes());
                    builder.push(libc::IPPROTO_IP, libc::IP_PKTINFO, &pktinfo)?;
                }
                #[cfg(any(bsd, solarish))]
                {
                    #[cfg(freebsd)]
                    let encode_src_ip_v4 = self.encode_src_ip_v4;
                    #[cfg(any(non_freebsd, solarish))]
                    let encode_src_ip_v4 = true;

                    if encode_src_ip_v4 {
                        let addr = libc::in_addr { s_addr: addr };
                        builder.push(libc::IPPROTO_IP, libc::IP_RECVDSTADDR, &addr)?;
                    }
                }
                #[cfg(windows)]
                {
                    let pktinfo = WinSock::IN_PKTINFO {
                        ipi_addr: WinSock::IN_ADDR {
                            S_un: WinSock::IN_ADDR_0 { S_addr: addr },
                        },
                        ipi_ifindex: 0,
                    };
                    builder.push(WinSock::IPPROTO_IP, WinSock::IP_PKTINFO, &pktinfo)?;
                }
            }
            Some(IpAddr::V6(ip)) => {
                #[cfg(unix)]
                {
                    let pktinfo = libc::in6_pktinfo {
                        ipi6_ifindex: 0,
                        ipi6_addr: libc::in6_addr {
                            s6_addr: ip.octets(),
                        },
                    };
                    builder.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &pktinfo)?;
                }
                #[cfg(windows)]
                {
                    let pktinfo = WinSock::IN6_PKTINFO {
                        ipi6_addr: WinSock::IN6_ADDR {
                            u: WinSock::IN6_ADDR_0 { Byte: ip.octets() },
                        },
                        ipi6_ifindex: 0,
                    };
                    builder.push(WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO, &pktinfo)?;
                }
            }
            None => {}
        }

        // GSO
        if let Some(segment_size) = transmit.segment_size
            && segment_size < transmit.size
        {
            #[cfg(linux_all)]
            builder.push(libc::SOL_UDP, libc::UDP_SEGMENT, &(segment_size as u16))?;
            #[cfg(windows)]
            builder.push(
                WinSock::IPPROTO_UDP,
                WinSock::UDP_SEND_MSG_SIZE,
                &(segment_size as u32),
            )?;
            #[cfg(not(any(linux_all, windows)))]
            let _ = segment_size;
        }

        Ok(control)
    }

    pub(crate) async fn send<T: IoBuf>(&self, buffer: T, transmit: &Transmit) -> BufResult<(), T> {
        #[cfg(linux_all)]
        let mut omit_ipv4_ecn = self.sendmsg_einval.load(Ordering::Relaxed);
        #[cfg(not(linux_all))]
        let omit_ipv4_ecn = false;

        let mut control = match self.construct_control_message(transmit, omit_ipv4_ecn) {
            Ok(control) => control,
            Err(error) => return BufResult(Err(codec_error_to_io(error)), buffer),
        };

        #[cfg(apple)]
        if send_exceeds_buffer_limit(transmit.size, control.len(), self.send_buffer_size) {
            compio_log::debug!(
                "dropping {}-byte UDP send with {} bytes of control data: exceeds SO_SNDBUF ({})",
                transmit.size,
                control.len(),
                self.send_buffer_size,
            );
            return BufResult(Ok(()), buffer);
        }

        let mut buffer = buffer.slice(0..transmit.size);

        let result = loop {
            let res;
            BufResult(res, (buffer, control)) = self
                .inner
                .send_msg(buffer, control, transmit.destination)
                .await;

            match res {
                Ok(_) => {
                    #[cfg(linux_all)]
                    if omit_ipv4_ecn {
                        self.sendmsg_einval.store(true, Ordering::Relaxed);
                    }
                    break Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if udp::is_msg_size_err(&error) => break Ok(()),
                Err(error) => {
                    #[cfg(linux_all)]
                    if matches!(error.raw_os_error(), Some(libc::EIO) | Some(libc::EINVAL))
                        && transmit
                            .segment_size
                            .is_some_and(|size| size < transmit.size)
                    {
                        // Other connections may still have segmented sends in flight.
                        if !self.has_gso_error.swap(true, Ordering::Relaxed) {
                            compio_log::info!(
                                "UDP GSO failed; disabling segmentation offload: {error:?}"
                            );
                        }
                        break Ok(());
                    }

                    #[cfg(linux_all)]
                    if error.raw_os_error() == Some(libc::EINVAL)
                        && !omit_ipv4_ecn
                        && transmit.destination.ip().to_canonical().is_ipv4()
                    {
                        // Linux before 3.13 rejects the IPv4 IP_TOS control message. Retry this
                        // datagram once without ECN. A successful retry remembers the fallback
                        // for future sends, while an unrelated EINVAL leaves ECN enabled.
                        omit_ipv4_ecn = true;
                        control = match self.construct_control_message(transmit, omit_ipv4_ecn) {
                            Ok(control) => control,
                            Err(error) => break Err(codec_error_to_io(error)),
                        };
                        continue;
                    }

                    if is_permanent_send_error(&error) {
                        break Err(error);
                    }
                    compio_log::info!("failed to send UDP datagram: {error:?}, {transmit:?}");
                    break Ok(());
                }
            }
        };

        BufResult(result, buffer.into_inner())
    }

    pub(crate) fn close(self) -> impl Future<Output = io::Result<()>> {
        self.inner.close()
    }
}

impl Clone for Socket {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            may_fragment: self.may_fragment,
            max_gro_segments: self.max_gro_segments,
            max_gso_segments: self.max_gso_segments,
            has_gso_error: self.has_gso_error.clone(),
            #[cfg(linux_all)]
            sendmsg_einval: self.sendmsg_einval.clone(),
            #[cfg(windows)]
            ecn_v4_supported: self.ecn_v4_supported,
            #[cfg(windows)]
            ecn_v6_supported: self.ecn_v6_supported,
            #[cfg(apple)]
            send_buffer_size: self.send_buffer_size,
            #[cfg(freebsd)]
            encode_src_ip_v4: self.encode_src_ip_v4,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use compio_driver::AsRawFd;
    use socket2::{Domain, Protocol, Socket as Socket2, Type};

    use super::*;

    #[test]
    fn mtud_requires_dont_fragment_support() {
        assert!(!fragmentation_may_occur(true));
        assert!(fragmentation_may_occur(false));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn address_family_error_means_socket_option_is_unsupported() {
        #[cfg(unix)]
        let error = io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        #[cfg(windows)]
        let error = io::Error::from_raw_os_error(WinSock::WSAEAFNOSUPPORT);

        assert!(error_is_unsupported(&error));
    }

    #[test]
    fn empty_and_truncated_ancillary_data_are_safe() {
        let control = AncillaryBuf::<CMSG_LEN>::new();
        let (ecn_bits, local_ip, stride) = decode_control_messages(&control, 123).unwrap();
        assert_eq!((ecn_bits, local_ip, stride), (0, None, 123));

        for flags in [ReturnFlags::TRUNC, ReturnFlags::CTRUNC] {
            let error = check_recv_flags(flags).unwrap_err();
            assert!(udp::is_msg_size_err(&error));
        }
    }

    #[test]
    fn send_size_limits_prevent_impossible_operations() {
        assert_eq!(constrain_gso_segments(32, 1200), 10);
        assert_eq!(constrain_gso_segments(32, 8190), 7);
        assert_eq!(constrain_gso_segments(32, 8192), 7);
        assert_eq!(constrain_gso_segments(32, usize::MAX), 1);

        assert!(!send_exceeds_buffer_limit(65_000, CMSG_LEN, 65_535));
        assert!(send_exceeds_buffer_limit(65_500, CMSG_LEN, 65_535));
        assert!(send_exceeds_buffer_limit(usize::MAX, 1, usize::MAX - 1));
    }

    #[cfg(linux_all)]
    #[compio_macros::test]
    async fn legacy_linux_fallback_omits_ipv4_tos() {
        let socket = Socket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
        let transmit = Transmit {
            destination: "127.0.0.1:443".parse().unwrap(),
            ecn: Some(EcnCodepoint::Ect0),
            size: 1,
            segment_size: None,
            src_ip: None,
        };
        let normal = socket.construct_control_message(&transmit, false).unwrap();
        assert!(!normal.is_empty());

        let fallback = socket.construct_control_message(&transmit, true).unwrap();
        assert!(fallback.is_empty());
    }

    #[cfg(apple)]
    #[compio_macros::test]
    async fn ipv4_source_address_uses_pktinfo() {
        let socket = Socket::new(UdpSocket::bind("0.0.0.0:0").await.unwrap()).unwrap();
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let transmit = Transmit {
            destination: "127.0.0.1:443".parse().unwrap(),
            ecn: None,
            size: 1,
            segment_size: None,
            src_ip: Some(source.into()),
        };
        let control = socket.construct_control_message(&transmit, false).unwrap();
        // SAFETY: the builder initialized the control messages in the aligned ancillary buffer.
        let pktinfo = unsafe { AncillaryIter::new(&control) }
            .find(|msg| msg.level() == libc::IPPROTO_IP && msg.ty() == libc::IP_PKTINFO)
            .expect("missing IPv4 source address");
        // Darwin's in_pktinfo contains ipi_ifindex, ipi_spec_dst, and ipi_addr, in that order.
        assert_eq!(
            pktinfo.data::<[u32; 3]>().unwrap(),
            [0, u32::from_ne_bytes(source.octets()), 0]
        );
    }

    #[test]
    fn only_permanent_local_send_errors_are_propagated() {
        for kind in [
            io::ErrorKind::InvalidInput,
            io::ErrorKind::Unsupported,
            io::ErrorKind::AddrNotAvailable,
        ] {
            assert!(is_permanent_send_error(&io::Error::from(kind)));
        }

        #[cfg(unix)]
        let address_family_error = io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        #[cfg(windows)]
        let address_family_error = io::Error::from_raw_os_error(WinSock::WSAEAFNOSUPPORT);
        assert!(is_permanent_send_error(&address_family_error));

        assert!(!is_permanent_send_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused,
        )));
        assert!(!is_permanent_send_error(&message_size_error()));
    }

    #[cfg(windows)]
    #[test]
    fn windows_ecn_capability_is_selected_per_address_family() {
        let ipv4 = "127.0.0.1:443".parse().unwrap();
        let mapped_ipv4 = "[::ffff:127.0.0.1]:443".parse().unwrap();
        let ipv6 = "[::1]:443".parse().unwrap();

        assert!(should_encode_ecn(ipv4, true, false));
        assert!(should_encode_ecn(mapped_ipv4, true, false));
        assert!(should_encode_ecn(ipv6, false, true));
        assert!(!should_encode_ecn(ipv4, false, true));
        assert!(!should_encode_ecn(ipv6, true, false));

        let error = io::Error::from_raw_os_error(WinSock::WSAEOPNOTSUPP);
        assert!(ecn_error_is_unsupported(&error));
    }

    #[cfg(windows)]
    #[compio_macros::test]
    async fn permanent_send_failure_is_returned() {
        use std::time::Duration;

        let socket = Socket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
        let transmit = Transmit {
            destination: "[::1]:443".parse().unwrap(),
            ecn: None,
            size: 1,
            segment_size: None,
            src_ip: None,
        };

        let BufResult(result, _) =
            compio_runtime::time::timeout(Duration::from_secs(2), socket.send([0], &transmit))
                .await
                .expect("permanent UDP send did not complete");
        assert!(is_permanent_send_error(&result.unwrap_err()));
    }

    async fn test_send_recv<T: IoBuf>(
        passive: Socket,
        active: Socket,
        content: T,
        transmit: Transmit,
    ) {
        let passive_addr = passive.local_addr().unwrap();
        let active_addr = active.local_addr().unwrap();

        let ((), content) = active.send(content, &transmit).await.unwrap();

        let segment_size = transmit.segment_size.unwrap_or(transmit.size);
        let expected_datagrams = transmit.size / segment_size;
        let mut datagrams = 0;
        while datagrams < expected_datagrams {
            let (meta, buf) = passive
                .recv(Vec::with_capacity(u16::MAX as usize))
                .await
                .unwrap();
            let segments = meta.len / meta.stride;
            for i in 0..segments {
                assert_eq!(
                    &content.as_init()
                        [(datagrams + i) * segment_size..(datagrams + i + 1) * segment_size],
                    &buf[(i * meta.stride)..((i + 1) * meta.stride)]
                );
            }
            datagrams += segments;

            assert_eq!(meta.ecn, transmit.ecn);

            assert_eq!(meta.remote.port(), active_addr.port());
            for addr in [meta.remote.ip(), meta.local_ip.unwrap()] {
                match (active_addr.is_ipv6(), passive_addr.is_ipv6()) {
                    (_, false) => assert_eq!(addr, Ipv4Addr::LOCALHOST),
                    (false, true) => assert!(
                        addr == Ipv4Addr::LOCALHOST || addr == Ipv4Addr::LOCALHOST.to_ipv6_mapped()
                    ),
                    (true, true) => assert!(
                        addr == Ipv6Addr::LOCALHOST || addr == Ipv4Addr::LOCALHOST.to_ipv6_mapped()
                    ),
                }
            }
        }
        assert_eq!(datagrams, expected_datagrams);
    }

    /// Helper function to create dualstack udp socket.
    /// This is only used for testing.
    fn bind_udp_dualstack() -> io::Result<UdpSocket> {
        #[cfg(unix)]
        use std::os::fd::{FromRawFd, IntoRawFd};
        #[cfg(windows)]
        use std::os::windows::io::{FromRawSocket, IntoRawSocket};

        let socket = Socket2::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).into())?;

        compio_runtime::Runtime::with_current(|r| r.attach(socket.as_raw_fd()))?;
        #[cfg(unix)]
        // SAFETY: `into_raw_fd` transfers the sole ownership of this valid UDP socket descriptor.
        unsafe {
            Ok(UdpSocket::from_raw_fd(socket.into_raw_fd()))
        }
        #[cfg(windows)]
        // SAFETY: `into_raw_socket` transfers the sole ownership of this valid UDP socket handle.
        unsafe {
            Ok(UdpSocket::from_raw_socket(socket.into_raw_socket()))
        }
    }

    #[compio_macros::test]
    async fn basic() {
        let passive = Socket::new(UdpSocket::bind("[::1]:0").await.unwrap()).unwrap();
        let active = Socket::new(UdpSocket::bind("[::1]:0").await.unwrap()).unwrap();
        let content = b"hello";
        let transmit = Transmit {
            destination: passive.local_addr().unwrap(),
            ecn: None,
            size: content.len(),
            segment_size: None,
            src_ip: None,
        };
        test_send_recv(passive, active, content, transmit).await;
    }

    #[compio_macros::test]
    #[cfg_attr(any(non_freebsd, solarish), ignore)]
    async fn ecn_v4() {
        let passive = Socket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
        let active = Socket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
        for ecn in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
            let content = b"hello";
            let transmit = Transmit {
                destination: passive.local_addr().unwrap(),
                ecn: Some(ecn),
                size: content.len(),
                segment_size: None,
                src_ip: None,
            };
            test_send_recv(passive.clone(), active.clone(), content, transmit).await;
        }
    }

    #[compio_macros::test]
    async fn ecn_v6() {
        let passive = Socket::new(UdpSocket::bind("[::1]:0").await.unwrap()).unwrap();
        let active = Socket::new(UdpSocket::bind("[::1]:0").await.unwrap()).unwrap();
        for ecn in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
            let content = b"hello";
            let transmit = Transmit {
                destination: passive.local_addr().unwrap(),
                ecn: Some(ecn),
                size: content.len(),
                segment_size: None,
                src_ip: None,
            };
            test_send_recv(passive.clone(), active.clone(), content, transmit).await;
        }
    }

    #[compio_macros::test]
    #[cfg_attr(non_freebsd, ignore)]
    async fn ecn_dualstack() {
        let passive = Socket::new(bind_udp_dualstack().unwrap()).unwrap();

        let mut dst_v4 = passive.local_addr().unwrap();
        dst_v4.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mut dst_v6 = dst_v4;
        dst_v6.set_ip(IpAddr::V6(Ipv6Addr::LOCALHOST));

        for (src, dst) in [("[::1]:0", dst_v6), ("127.0.0.1:0", dst_v4)] {
            let active = Socket::new(UdpSocket::bind(src).await.unwrap()).unwrap();

            for ecn in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
                let content = b"hello";
                let transmit = Transmit {
                    destination: dst,
                    ecn: Some(ecn),
                    size: content.len(),
                    segment_size: None,
                    src_ip: None,
                };
                test_send_recv(passive.clone(), active.clone(), content, transmit).await;
            }
        }
    }

    #[compio_macros::test]
    #[cfg_attr(any(non_freebsd, solarish), ignore)]
    async fn ecn_v4_mapped_v6() {
        let passive = Socket::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap();
        let active = Socket::new(bind_udp_dualstack().unwrap()).unwrap();

        let mut dst_addr = passive.local_addr().unwrap();
        dst_addr.set_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()));

        for ecn in [EcnCodepoint::Ect0, EcnCodepoint::Ect1] {
            let content = b"hello";
            let transmit = Transmit {
                destination: dst_addr,
                ecn: Some(ecn),
                size: content.len(),
                segment_size: None,
                src_ip: None,
            };
            test_send_recv(passive.clone(), active.clone(), content, transmit).await;
        }
    }

    #[cfg(any(linux_all, windows))]
    #[compio_macros::test]
    async fn inherited_gso_size_does_not_split_single_datagrams() -> io::Result<()> {
        use std::time::Duration;

        let sender = UdpSocket::bind("127.0.0.1:0").await?;
        #[cfg(linux_all)]
        let supported = set_socket_option!(sender, libc::SOL_UDP, libc::UDP_SEGMENT, &1000);
        #[cfg(windows)]
        let supported = set_socket_option!(
            sender,
            WinSock::IPPROTO_UDP,
            WinSock::UDP_SEND_MSG_SIZE,
            &1000u32,
        );
        if !supported {
            return Ok(());
        }

        let sender = Socket::new(sender)?;
        assert!(sender.max_gso_segments(1200) > 1);
        let receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let transmit = Transmit {
            destination: receiver.local_addr()?,
            ecn: None,
            size: 1200,
            segment_size: None,
            src_ip: None,
        };
        sender.send([0; 1200], &transmit).await.unwrap();
        let ((len, _), _) =
            compio_runtime::time::timeout(Duration::from_secs(2), receiver.recv_from([0; 1200]))
                .await
                .expect("no UDP datagram received")
                .unwrap();
        assert_eq!(len, 1200);
        Ok(())
    }

    #[compio_macros::test]
    #[cfg_attr(not(any(linux, windows)), ignore)]
    async fn gso() {
        let passive = Socket::new(UdpSocket::bind("[::1]:0").await.unwrap()).unwrap();
        let active = Socket::new(UdpSocket::bind("[::1]:0").await.unwrap()).unwrap();

        const SEGMENT_SIZE: usize = 128;
        let max_segments = active.max_gso_segments(SEGMENT_SIZE);
        let content = vec![0xAB; SEGMENT_SIZE * max_segments];

        let transmit = Transmit {
            destination: passive.local_addr().unwrap(),
            ecn: None,
            size: content.len(),
            segment_size: Some(SEGMENT_SIZE),
            src_ip: None,
        };
        test_send_recv(passive, active, content, transmit).await;
    }
}
