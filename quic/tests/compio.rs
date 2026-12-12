use std::{future::Future, io, sync::Arc, time::Duration};

use compio_io::AsyncWriteExt;
use futures_util::join;
use quic::compio::{
    ClientBuilder, ClientConfig as CompioClientConfig, Endpoint, SendDatagramError, ServerBuilder,
    ServerConfig, crypto::rustls::QuicServerConfig,
};
use quic::{EndpointConfig, TransportConfig};

fn config_pair(transport: TransportConfig) -> (ServerConfig, CompioClientConfig) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = cert.der().clone();
    let key = signing_key.serialize_der().try_into().unwrap();

    let transport = Arc::new(transport);
    let mut server = ServerBuilder::new_with_single_cert(vec![cert.clone()], key)
        .unwrap()
        .build()
        .unwrap();
    server.transport_config(transport.clone());
    let mut client = ClientBuilder::new_with_empty_roots()
        .with_custom_certificate(cert)
        .unwrap()
        .with_no_crls()
        .unwrap()
        .build()
        .unwrap();
    client.transport_config(transport);
    (server, client)
}

fn zero_rtt_config_pair(
    transport: TransportConfig,
) -> (ServerConfig, ServerConfig, CompioClientConfig) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = cert.der().clone();
    let key = signing_key.serialize_der().try_into().unwrap();

    let mut accepting_tls =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
    accepting_tls.max_early_data_size = u32::MAX;
    let mut rejecting_tls = accepting_tls.clone();
    rejecting_tls.max_early_data_size = 0;

    let transport = Arc::new(transport);
    let mut accepting =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(accepting_tls).unwrap()));
    accepting.transport_config(transport.clone());
    let mut rejecting =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(rejecting_tls).unwrap()));
    rejecting.transport_config(transport.clone());

    let mut client = ClientBuilder::new_with_empty_roots()
        .with_custom_certificate(cert)
        .unwrap()
        .with_no_crls()
        .unwrap()
        .build()
        .unwrap();
    client.transport_config(transport);
    (accepting, rejecting, client)
}

fn compio_config(config: quic::ClientConfig) -> CompioClientConfig {
    config
}

#[compio_macros::test]
async fn loopback_uses_the_local_protocol_state_machine() {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        task::{Context, Poll, Wake, Waker},
    };

    struct ResetWake(AtomicBool);

    impl Wake for ResetWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let mut transport = TransportConfig::default();
    transport.enable_initial_rtt(true);
    let (server_config, client_config) = config_pair(transport);
    let reset_code = 42u32.into();

    // This only compiles when both frontends expose the exact same local quic-proto type.
    let client_config = compio_config(client_config);

    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);

    join!(
        async {
            let first = endpoint.wait_incoming().await.unwrap();
            assert!(first.may_retry());
            first.retry().unwrap();
            let incoming = endpoint.wait_incoming().await.unwrap();
            assert!(incoming.remote_address_validated());
            let connection = incoming
                .accept()
                .unwrap()
                .into_0rtt()
                .expect("the server should be able to use 0.5-RTT");
            assert!(connection.accepted_0rtt().await.unwrap());
            connection.handshake_confirmed().await.unwrap();
            let mut reset_stream = connection.accept_uni().await.unwrap();
            assert_eq!(
                reset_stream.received_reset().await.unwrap(),
                Some(reset_code)
            );
            assert_eq!(
                reset_stream.received_reset().await.unwrap(),
                Some(reset_code)
            );
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let (_, request) = recv.read_to_end(Vec::new()).await.unwrap();
            assert_eq!(request, b"ping");
            send.write_all(b"pong").await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
        },
        async {
            let connection = endpoint
                .connect(endpoint.local_addr().unwrap(), "localhost", None)
                .unwrap()
                .await
                .unwrap();
            connection.handshake_confirmed().await.unwrap();
            let mut reset_stream = connection.open_uni().unwrap();
            let was_woken = Arc::new(ResetWake(AtomicBool::new(false)));
            let waker = Waker::from(was_woken.clone());
            let mut cx = Context::from_waker(&waker);
            assert!(reset_stream.poll_stopped(&mut cx).is_pending());
            reset_stream.reset(reset_code).unwrap();
            assert!(was_woken.0.load(Ordering::Relaxed));
            assert_eq!(reset_stream.poll_stopped(&mut cx), Poll::Ready(Ok(None)));

            let (mut send, mut recv) = connection.open_bi().unwrap();
            send.write_all(b"ping").await.unwrap();
            send.finish().unwrap();
            assert_eq!(
                std::future::poll_fn(|cx| send.poll_stopped(cx))
                    .await
                    .unwrap(),
                None
            );
            let (_, response) = recv.read_to_end(Vec::new()).await.unwrap();
            assert_eq!(response, b"pong");
        }
    );

    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
async fn read_to_end_reports_a_full_fixed_buffer_before_fin() {
    let (server_config, client_config) = config_pair(TransportConfig::default());
    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);
    let (stopped_tx, stopped_rx) = flume::bounded(1);

    compio_runtime::time::timeout(Duration::from_secs(3), async {
        join!(
            async {
                let connection = endpoint.wait_incoming().await.unwrap().await.unwrap();
                let mut send = connection.open_uni().unwrap();
                send.write_all(b"hello").await.unwrap();
                // Keep the stream open until the receiver stops it.
                assert_eq!(send.stopped().await.unwrap(), Some(0u32.into()));
                stopped_tx.send_async(()).await.unwrap();
            },
            async {
                let connection = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .await
                    .unwrap();
                let mut recv = connection.accept_uni().await.unwrap();
                let compio_buf::BufResult(result, buffer) = recv.read_to_end([0xff; 4]).await;
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::OutOfMemory);
                assert_eq!(buffer, [0xff; 4]);
                drop(recv);
                stopped_rx.recv_async().await.unwrap();
            }
        );
    })
    .await
    .expect("read_to_end did not return before FIN");

    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
#[cfg(feature = "futures-io")]
async fn compat_read_exact_leaves_following_bytes_on_the_stream() {
    const TARGET: &[u8] = b"four";
    const FOLLOWING: &[u8] = b"unique-following-payload";

    let (server_config, client_config) = config_pair(TransportConfig::default());
    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);

    let (server, client) = compio_runtime::time::timeout(Duration::from_secs(3), async {
        join!(
            async {
                let connection = endpoint.wait_incoming().await.unwrap().await.unwrap();
                let mut send = connection.open_uni().unwrap();
                send.write_all(TARGET).await.unwrap();
                send.write_all(FOLLOWING).await.unwrap();
                send.finish().unwrap();
                connection
            },
            async {
                let connection = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .await
                    .unwrap();
                let mut recv = connection.accept_uni().await.unwrap().into_compat();

                let mut target = vec![0; TARGET.len()];
                recv.read_exact(&mut target).await.unwrap();
                assert_eq!(target, TARGET);

                let mut following = vec![0; FOLLOWING.len()];
                recv.read_exact(&mut following).await.unwrap();
                assert_eq!(following, FOLLOWING);
                connection
            }
        )
    })
    .await
    .expect("futures adapter did not finish reading the stream");

    client.close(0u32.into(), b"done");
    server.close(0u32.into(), b"done");
    drop((client, server));
    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
async fn connection_drains_received_streams_and_datagrams_after_peer_closes() {
    let (server_config, client_config) = config_pair(TransportConfig::default());
    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);
    let (received_tx, received_rx) = flume::bounded(1);

    compio_runtime::time::timeout(Duration::from_secs(5), async {
        join!(
            async {
                let connection = endpoint.wait_incoming().await.unwrap().await.unwrap();
                let mut send = connection.open_uni().unwrap();
                send.write_all(b"stream").await.unwrap();
                send.finish().unwrap();
                connection.send_datagram(b"one".as_slice().into()).unwrap();
                connection.send_datagram(b"two".as_slice().into()).unwrap();
                assert_eq!(send.stopped().await.unwrap(), None);
                received_rx.recv_async().await.unwrap();
                connection.close(1u32.into(), b"done");
            },
            async {
                let connection = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .await
                    .unwrap();
                while connection.stats().frame_rx.datagram < 2 {
                    compio_runtime::time::sleep(Duration::from_millis(1)).await;
                }
                received_tx.send_async(()).await.unwrap();
                let close = connection.closed().await;
                assert!(matches!(
                    close,
                    quic::compio::ConnectionError::ApplicationClosed(_)
                ));
                connection.close(0u32.into(), b"cleanup");
                assert_eq!(connection.close_reason(), Some(close.clone()));

                let mut recv = connection.accept_uni().await.unwrap();
                let (_, payload) = recv.read_to_end(Vec::new()).await.unwrap();
                assert_eq!(payload, b"stream");
                assert_eq!(connection.accept_uni().await.unwrap_err(), close);

                let mut datagrams = [
                    connection.try_recv_datagram().unwrap().unwrap(),
                    connection.recv_datagram().await.unwrap(),
                ];
                datagrams.sort();
                assert_eq!(&datagrams[0][..], b"one");
                assert_eq!(&datagrams[1][..], b"two");
                assert_eq!(connection.try_recv_datagram().unwrap_err(), close);
                assert_eq!(connection.recv_datagram().await.unwrap_err(), close);
            }
        );
    })
    .await
    .expect("test peer did not deliver queued traffic and close");

    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
async fn repeated_polls_register_one_waker_per_connection_wait() {
    use std::task::{Context, Poll, Wake, Waker};

    struct TrackedWake(Waker);

    impl Wake for TrackedWake {
        fn wake(self: Arc<Self>) {
            self.0.wake_by_ref();
        }
    }

    async fn assert_single_registration(wait: impl Future) {
        let mut wait = Box::pin(wait);
        let tracked = std::future::poll_fn(|cx| {
            let tracked = Arc::new(TrackedWake(cx.waker().clone()));
            let waker = Waker::from(tracked.clone());
            let mut context = Context::from_waker(&waker);
            let initial_references = Arc::strong_count(&tracked);

            for _ in 0..4 {
                assert!(wait.as_mut().poll(&mut context).is_pending());
            }

            assert_eq!(Arc::strong_count(&tracked), initial_references + 1);
            Poll::Ready(tracked)
        })
        .await;

        drop(wait);
        assert_eq!(Arc::strong_count(&tracked), 1);
    }

    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_uni_streams(0u32.into())
        .datagram_send_buffer_size(128);
    let (server_config, client_config) = config_pair(transport);
    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);

    compio_runtime::time::timeout(Duration::from_secs(5), async {
        join!(
            async {
                let connection = endpoint.wait_incoming().await.unwrap().await.unwrap();
                connection.closed().await;
            },
            async {
                let connection = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .await
                    .unwrap();
                connection.handshake_confirmed().await.unwrap();

                assert_single_registration(connection.recv_datagram()).await;
                assert_single_registration(connection.accept_uni()).await;
                assert_single_registration(connection.open_uni_wait()).await;
                let capacity = connection.datagram_send_buffer_space();
                assert!(capacity > 0);
                connection
                    .send_datagram(vec![b'a'; capacity].into())
                    .unwrap();
                assert_single_registration(connection.send_datagram_wait(b"b".as_slice().into()))
                    .await;
                connection.close(0u32.into(), b"done");
            }
        );
    })
    .await
    .unwrap();

    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
async fn blocked_write_drives_stream_data_blocked_frame() {
    const STREAM_WINDOW: usize = 8;

    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window((STREAM_WINDOW as u32).into())
        .mtu_discovery_config(None);
    let (server_config, client_config) = config_pair(transport);
    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);
    let (accepted_tx, accepted_rx) = flume::bounded(1);

    compio_runtime::time::timeout(Duration::from_secs(5), async {
        join!(
            async {
                let connection = endpoint.wait_incoming().await.unwrap().await.unwrap();
                let mut recv = connection.accept_uni().await.unwrap();
                accepted_tx.send_async(()).await.unwrap();

                while connection.stats().frame_rx.stream_data_blocked == 0 {
                    compio_runtime::time::sleep(Duration::from_millis(1)).await;
                }
                let (_, payload) = recv.read_to_end(Vec::new()).await.unwrap();
                assert_eq!(payload, b"12345678x");
            },
            async {
                let connection = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .await
                    .unwrap();
                connection.handshake_confirmed().await.unwrap();
                let mut send = connection.open_uni().unwrap();
                send.write_all(b"12345678").await.unwrap();
                accepted_rx.recv_async().await.unwrap();
                loop {
                    let before = connection.stats();
                    compio_runtime::time::sleep(Duration::from_millis(50)).await;
                    let after = connection.stats();
                    if before.udp_tx.datagrams == after.udp_tx.datagrams
                        && before.udp_rx.datagrams == after.udp_rx.datagrams
                    {
                        break;
                    }
                }

                // This is a separate write after the driver sent the data that filled the window.
                // It must wake the driver to transmit the newly queued STREAM_DATA_BLOCKED frame.
                let mut blocked_write = Box::pin(send.write_all(b"x"));
                std::future::poll_fn(|cx| match blocked_write.as_mut().poll(cx) {
                    std::task::Poll::Pending => std::task::Poll::Ready(()),
                    std::task::Poll::Ready(result) => {
                        panic!("write completed before blocking: {result:?}")
                    }
                })
                .await;
                compio_runtime::time::timeout(Duration::from_secs(1), async {
                    while connection.stats().frame_tx.stream_data_blocked == 0 {
                        compio_runtime::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("client did not transmit: {:?}", connection.stats()));
                blocked_write.await.unwrap();
                send.finish().unwrap();
                assert_eq!(send.stopped().await.unwrap(), None);
                connection.close(0u32.into(), b"done");
            }
        );
    })
    .await
    .expect("blocked write did not drive STREAM_DATA_BLOCKED");

    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
async fn closed_observers_survive_cancellation_and_run_concurrently() {
    const TIMEOUT: Duration = Duration::from_secs(2);

    let (server_config, client_config) = config_pair(TransportConfig::default());
    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);
    let (ready_tx, ready_rx) = flume::bounded(1);

    compio_runtime::time::timeout(TIMEOUT, async {
        join!(
            async {
                let connection = endpoint.wait_incoming().await.unwrap().await.unwrap();
                let mut cancelled = Box::pin(connection.closed());
                struct CancelledObserver;
                impl std::task::Wake for CancelledObserver {
                    fn wake(self: Arc<Self>) {
                        panic!("cancelled closed observer was woken");
                    }
                }
                let observer = Arc::new(CancelledObserver);
                let waker = std::task::Waker::from(observer.clone());
                assert!(
                    cancelled
                        .as_mut()
                        .poll(&mut std::task::Context::from_waker(&waker))
                        .is_pending()
                );
                drop(cancelled);
                drop(waker);
                assert_eq!(Arc::strong_count(&observer), 1);
                ready_tx.send_async(()).await.unwrap();

                let (first, second) = join!(connection.closed(), connection.closed());
                assert_eq!(first, second);
            },
            async {
                let connection = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .await
                    .unwrap();
                ready_rx.recv_async().await.unwrap();
                connection.close(7u32.into(), b"done");
            }
        );
    })
    .await
    .expect("closed observers did not all complete");

    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
async fn rejected_0rtt_handles_do_not_touch_streams_that_reuse_their_id() {
    use futures_util::future::poll_fn;

    const TIMEOUT: Duration = Duration::from_secs(5);

    let mut transport = TransportConfig::default();
    transport
        .stream_receive_window(8u32.into())
        .datagram_send_buffer_size(128);
    let (accepting_server, rejecting_server, client_config) = zero_rtt_config_pair(transport);
    let endpoint = Endpoint::server("127.0.0.1:0", accepting_server)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);
    let (server_read_tx, server_read_rx) = flume::bounded(1);

    compio_runtime::time::timeout(TIMEOUT, async {
        join!(
            async {
                let first = endpoint.wait_incoming().await.unwrap().await.unwrap();
                let (mut send, mut recv) = first.accept_bi().await.unwrap();
                let (_, request) = recv.read_to_end(Vec::new()).await.unwrap();
                assert_eq!(request, b"ticket");
                send.write_all(b"ready").await.unwrap();
                send.finish().unwrap();
                let _ = first.closed().await;

                let second = endpoint.wait_incoming().await.unwrap().await.unwrap();
                server_read_rx.recv_async().await.unwrap();
                let (mut send, mut recv) = second.accept_bi().await.unwrap();
                let (_, request) = recv.read_to_end(Vec::new()).await.unwrap();
                assert_eq!(request, [7; 64]);
                send.write_all(request).await.unwrap();
                send.finish().unwrap();
                let _ = second.closed().await;
            },
            async {
                let first = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .await
                    .unwrap();
                let (mut send, mut recv) = first.open_bi().unwrap();
                send.write_all(b"ticket").await.unwrap();
                send.finish().unwrap();
                let (_, response) = recv.read_to_end(Vec::new()).await.unwrap();
                assert_eq!(response, b"ready");
                first.close(0u32.into(), b"done");

                endpoint.set_server_config(Some(rejecting_server));
                let connection = endpoint
                    .connect(endpoint.local_addr().unwrap(), "localhost", None)
                    .unwrap()
                    .into_0rtt()
                    .expect("the client should have received a resumption ticket");
                let datagram_capacity = connection.datagram_send_buffer_space();
                assert!(datagram_capacity > 0);
                connection
                    .send_datagram(vec![0; datagram_capacity].into())
                    .unwrap();
                let mut waiting_datagram = Box::pin(
                    connection.send_datagram_wait(b"pending early data".as_slice().into()),
                );
                poll_fn(|cx| match waiting_datagram.as_mut().poll(cx) {
                    std::task::Poll::Pending => std::task::Poll::Ready(()),
                    std::task::Poll::Ready(result) => {
                        panic!("0-RTT datagram did not wait for buffer space: {result:?}")
                    }
                })
                .await;
                let (mut rejected_send, mut rejected_recv) = connection.open_bi().unwrap();
                rejected_send.write_all(b"0-rtt").await.unwrap();
                rejected_recv.stop(0u32.into()).unwrap();
                assert!(!connection.accepted_0rtt().await.unwrap());
                assert_eq!(
                    waiting_datagram.await,
                    Err(SendDatagramError::ZeroRttRejected)
                );

                let (mut send, mut recv) = connection.open_bi().unwrap();
                assert_eq!(send.id(), rejected_send.id());
                assert_eq!(recv.id(), rejected_recv.id());
                let (registered_tx, registered_rx) = flume::unbounded();
                let write_registered = registered_tx.clone();
                let write_task = compio_runtime::spawn(async move {
                    let mut write = Box::pin(send.write_all(vec![7; 64]));
                    poll_fn(|cx| match write.as_mut().poll(cx) {
                        std::task::Poll::Pending => std::task::Poll::Ready(()),
                        std::task::Poll::Ready(_) => {
                            panic!("the flow-controlled write completed before it could block")
                        }
                    })
                    .await;
                    write_registered.send(()).unwrap();
                    write.as_mut().await.unwrap();
                    drop(write);
                    send.finish().unwrap();
                });
                let read_task = compio_runtime::spawn(async move {
                    let mut read = Box::pin(recv.read_to_end(Vec::new()));
                    poll_fn(|cx| match read.as_mut().poll(cx) {
                        std::task::Poll::Pending => std::task::Poll::Ready(()),
                        std::task::Poll::Ready(_) => {
                            panic!("the response read completed before the server was released")
                        }
                    })
                    .await;
                    registered_tx.send(()).unwrap();
                    let (_, response) = read.as_mut().await.unwrap();
                    response
                });
                registered_rx.recv_async().await.unwrap();
                registered_rx.recv_async().await.unwrap();

                assert!(rejected_send.finish().is_err());
                assert!(rejected_send.set_priority(1).is_err());
                assert!(rejected_send.priority().is_err());
                drop((rejected_send, rejected_recv));
                server_read_tx.send_async(()).await.unwrap();

                write_task.await.unwrap();
                assert_eq!(read_task.await.unwrap(), [7; 64]);
                connection.close(0u32.into(), b"done");
            }
        );
    })
    .await
    .expect("1-RTT streams stalled after rejected 0-RTT handles were dropped");

    endpoint.shutdown().await.unwrap();
}

#[compio_macros::test]
async fn last_stream_reference_implicitly_closes_the_connection() {
    const TIMEOUT: Duration = Duration::from_secs(2);

    let (server_config, client_config) = config_pair(TransportConfig::default());
    let endpoint = Endpoint::server("127.0.0.1:0", server_config)
        .await
        .unwrap();
    endpoint.set_default_client_config(client_config);
    let (server_ready_tx, server_ready_rx) = flume::unbounded();

    compio_runtime::time::timeout(TIMEOUT, async {
        join!(
            async {
                for _ in 0..2 {
                    let connection = endpoint.wait_incoming().await.unwrap().await.unwrap();
                    server_ready_tx.send(()).unwrap();
                    assert!(matches!(
                        connection.closed().await,
                        quic::compio::ConnectionError::ApplicationClosed(_)
                    ));
                }
            },
            async {
                for keep_send_half in [true, false] {
                    let connection = endpoint
                        .connect(endpoint.local_addr().unwrap(), "localhost", None)
                        .unwrap()
                        .await
                        .unwrap();
                    server_ready_rx.recv_async().await.unwrap();
                    let (send, recv) = connection.open_bi().unwrap();
                    if keep_send_half {
                        drop(recv);
                        drop(connection);
                        drop(send);
                    } else {
                        drop(send);
                        drop(connection);
                        drop(recv);
                    }
                }
            }
        );
    })
    .await
    .expect("dropping the last stream reference did not close the connection");

    endpoint.shutdown().await.unwrap();
}

#[test]
fn endpoint_creation_outside_runtime_returns_an_error() {
    let runtime = compio_runtime::Runtime::new().unwrap();
    let socket = runtime
        .block_on(compio_net::UdpSocket::bind("127.0.0.1:0"))
        .unwrap();

    let error = Endpoint::new(socket, EndpointConfig::default(), None, None).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
}

#[test]
fn dropping_the_owner_runtime_wakes_connection_closed() {
    const TIMEOUT: Duration = Duration::from_secs(2);

    struct ClosedWake(std::sync::atomic::AtomicBool);

    impl std::task::Wake for ClosedWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let (server_config, client_config) = config_pair(TransportConfig::default());
    let owner_runtime = compio_runtime::Runtime::new().unwrap();
    let (endpoint, server_connection, client_connection) = owner_runtime.block_on(async {
        let endpoint = Endpoint::server("127.0.0.1:0", server_config)
            .await
            .unwrap();
        endpoint.set_default_client_config(client_config);
        let (server_connection, client_connection) =
            compio_runtime::time::timeout(TIMEOUT, async {
                join!(
                    async { endpoint.wait_incoming().await.unwrap().await.unwrap() },
                    async {
                        endpoint
                            .connect(endpoint.local_addr().unwrap(), "localhost", None)
                            .unwrap()
                            .await
                            .unwrap()
                    }
                )
            })
            .await
            .expect("loopback handshake timed out");
        let (server_confirmed, client_confirmed) = join!(
            server_connection.handshake_confirmed(),
            client_connection.handshake_confirmed()
        );
        server_confirmed.unwrap();
        client_confirmed.unwrap();
        (endpoint, server_connection, client_connection)
    });

    let mut closed = Box::pin(client_connection.closed());
    let wake = Arc::new(ClosedWake(std::sync::atomic::AtomicBool::new(false)));
    let waker = std::task::Waker::from(wake.clone());
    assert!(
        closed
            .as_mut()
            .poll(&mut std::task::Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);

    drop(endpoint);
    drop(owner_runtime);
    assert!(
        wake.0.load(std::sync::atomic::Ordering::SeqCst),
        "dropping the connection driver did not wake closed()"
    );

    let observer_runtime = compio_runtime::Runtime::new().unwrap();
    let reason = observer_runtime.block_on(async {
        compio_runtime::time::timeout(TIMEOUT, closed)
            .await
            .expect("closed() remained pending after its driver was dropped")
    });
    match reason {
        quic::compio::ConnectionError::TransportError(error) => {
            assert_eq!(error.code, quic::TransportErrorCode::INTERNAL_ERROR);
            assert_eq!(error.reason, "endpoint driver future was dropped");
        }
        other => panic!("unexpected driver-drop close reason: {other}"),
    }

    drop(server_connection);
}

#[cfg(feature = "runtime-tokio")]
#[test]
fn compio_client_interoperates_with_tokio_server() -> anyhow::Result<()> {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::mpsc,
        thread,
        time::Duration,
    };

    use anyhow::{Context, anyhow, ensure};

    const TIMEOUT: Duration = Duration::from_secs(10);

    let mut transport = TransportConfig::default();
    transport.enable_initial_rtt(true);
    let (server_config, client_config) = config_pair(transport);
    let (address_tx, address_rx) = mpsc::sync_channel::<SocketAddr>(1);

    let server_thread = thread::spawn(move || -> anyhow::Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async move {
                let endpoint = quic::Endpoint::server(
                    server_config,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                )?;
                address_tx
                    .send(endpoint.local_addr()?)
                    .map_err(|_| anyhow!("Compio client dropped the server address channel"))?;

                let exchange_result = tokio::time::timeout(TIMEOUT, async {
                    let incoming = endpoint
                        .accept()
                        .await
                        .context("Tokio server endpoint closed before accepting the client")?;
                    let connection = incoming.await?;
                    let (mut send, mut recv) = connection.accept_bi().await?;
                    let request = recv.read_to_end(64).await?;
                    ensure!(
                        request == b"ping",
                        "Tokio server received an invalid request"
                    );
                    send.write_all(b"pong").await?;
                    send.finish()?;
                    let _ = send.stopped().await?;
                    anyhow::Ok(())
                })
                .await
                .map_err(|_| anyhow!("Tokio server exchange timed out"))
                .and_then(|result| result);

                endpoint.close(0u32.into(), b"done");
                let idle_result = tokio::time::timeout(TIMEOUT, endpoint.wait_idle())
                    .await
                    .map_err(|_| anyhow!("Tokio server shutdown timed out"));

                idle_result?;
                exchange_result
            })
    });

    let server_addr = match address_rx.recv_timeout(TIMEOUT) {
        Ok(address) => address,
        Err(error) => {
            let server_result = server_thread.join();
            return Err(anyhow!(
                "Tokio server did not publish its address: {error}; server result: {server_result:?}"
            ));
        }
    };

    let runtime = compio_runtime::Runtime::new()?;
    let client_result = runtime.block_on(async move {
        let endpoint = Endpoint::client((Ipv4Addr::LOCALHOST, 0)).await?;
        endpoint.set_default_client_config(client_config);

        let exchange_result = compio_runtime::time::timeout(TIMEOUT, async {
            let connection = endpoint.connect(server_addr, "localhost", None)?.await?;
            connection.handshake_confirmed().await?;
            let (mut send, mut recv) = connection.open_bi_wait().await?;

            let (write_result, _) = send.write_all(b"ping").await.into();
            write_result?;
            send.finish()?;

            let (read_result, response) = recv
                .read_to_end(Vec::with_capacity(b"pon".len()))
                .await
                .into();
            read_result?;
            ensure!(
                response == b"pong",
                "Compio client received an invalid response"
            );
            let _ = send.stopped().await?;
            anyhow::Ok(())
        })
        .await
        .map_err(|_| anyhow!("Compio client exchange timed out"))
        .and_then(|result| result);

        endpoint.close(0u32.into(), b"done");
        let shutdown_result = compio_runtime::time::timeout(TIMEOUT, endpoint.shutdown())
            .await
            .map_err(|_| anyhow!("Compio client shutdown timed out"))
            .and_then(|result| result.map_err(Into::into));

        shutdown_result?;
        exchange_result
    });

    let server_result = server_thread
        .join()
        .map_err(|_| anyhow!("Tokio server thread panicked"));
    client_result?;
    server_result??;
    Ok(())
}
