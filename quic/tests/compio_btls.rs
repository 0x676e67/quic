//! Compio handshake regressions for the btls crypto backend.

use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use compio_runtime::time::{sleep, timeout};
use futures_util::join;
use quic::compio::{
    ClientConfig, Connection, Endpoint, ServerConfig,
    btls::{
        pkey::{PKey, Private},
        ssl::{SslContextBuilder, SslMethod, SslSession},
        x509::X509,
    },
    crypto::btls::{
        HandshakeData, QuicClientConfig, QuicServerConfig, SessionCache, SimpleCache, Zeroizing,
    },
};

#[compio_macros::test]
async fn resumed_handshake_data_waits_for_the_current_alpn() {
    timeout(Duration::from_secs(10), async {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = X509::from_der(cert.der()).unwrap();
        let key = PKey::private_key_from_pem(signing_key.serialize_pem().as_bytes()).unwrap();

        // Separate contexts use separate ticket keys. A session from the h3 endpoint can start
        // 0-RTT to the hq endpoint, but that endpoint rejects the session and selects hq.
        let h3 = server_endpoint(&cert, &key, b"\x02h3").await;
        let hq = server_endpoint(&cert, &key, b"\x02hq").await;

        let (async_client, async_cache) = client_endpoint(&cert).await;
        prime_session(&async_client, &h3, &async_cache).await;
        let mut connecting = async_client
            .connect(hq.local_addr().unwrap(), "localhost", None)
            .unwrap();
        let (server_connection, (client_connection, data)) = join!(accept_one(&hq), async {
            let data = connecting.handshake_data().await.unwrap();
            (connecting.await.unwrap(), handshake_data(data))
        });
        assert_eq!(data.protocol.as_deref(), Some(&b"hq"[..]));
        close_pair(client_connection, server_connection);

        let (sync_client, sync_cache) = client_endpoint(&cert).await;
        prime_session(&sync_client, &h3, &sync_cache).await;
        let client_connection = sync_client
            .connect(hq.local_addr().unwrap(), "localhost", None)
            .unwrap()
            .into_0rtt()
            .expect("cached session should enable 0-RTT");
        assert!(
            client_connection.handshake_data().is_none(),
            "0-RTT connection exposed the cached session's ALPN"
        );
        let (server_connection, accepted) =
            join!(accept_one(&hq), client_connection.accepted_0rtt(),);
        assert!(!accepted.unwrap());
        let data = handshake_data(client_connection.handshake_data().unwrap());
        assert_eq!(data.protocol.as_deref(), Some(&b"hq"[..]));
        close_pair(client_connection, server_connection);

        async_client.shutdown().await.unwrap();
        sync_client.shutdown().await.unwrap();
        h3.shutdown().await.unwrap();
        hq.shutdown().await.unwrap();
    })
    .await
    .expect("Compio btls resumption test timed out");
}

async fn server_endpoint(cert: &X509, key: &PKey<Private>, alpn: &[u8]) -> Endpoint {
    let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
    builder.set_early_data_enabled(true);
    builder.set_alpn_protos(alpn).unwrap();
    builder.set_certificate(cert).unwrap();
    builder.set_private_key(key).unwrap();
    let crypto = QuicServerConfig::try_from(builder).unwrap();
    Endpoint::server("127.0.0.1:0", ServerConfig::with_crypto(Arc::new(crypto)))
        .await
        .unwrap()
}

async fn client_endpoint(cert: &X509) -> (Endpoint, Arc<TrackingCache>) {
    let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
    builder.set_early_data_enabled(true);
    builder.cert_store_mut().add_cert(cert.clone()).unwrap();
    builder.set_alpn_protos(b"\x02h3\x02hq").unwrap();
    let cache = Arc::new(TrackingCache::default());
    let mut crypto = QuicClientConfig::try_from(builder).unwrap();
    crypto.set_session_cache(cache.clone());
    let endpoint = Endpoint::client("127.0.0.1:0").await.unwrap();
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(crypto)));
    (endpoint, cache)
}

async fn prime_session(client: &Endpoint, server: &Endpoint, cache: &TrackingCache) {
    let (server_connection, client_connection) = join!(accept_one(server), async {
        client
            .connect(server.local_addr().unwrap(), "localhost", None)
            .unwrap()
            .await
            .unwrap()
    });
    while cache.sessions.load(Ordering::Acquire) == 0 {
        sleep(Duration::from_millis(1)).await;
    }
    close_pair(client_connection, server_connection);
}

async fn accept_one(endpoint: &Endpoint) -> Connection {
    endpoint
        .wait_incoming()
        .await
        .expect("server stopped before receiving the Initial")
        .await
        .unwrap()
}

fn close_pair(client: Connection, server: Connection) {
    client.close(0u32.into(), b"done");
    server.close(0u32.into(), b"done");
}

fn handshake_data(data: Box<dyn std::any::Any>) -> Box<HandshakeData> {
    data.downcast::<HandshakeData>().unwrap()
}

struct TrackingCache {
    inner: SimpleCache,
    sessions: AtomicUsize,
}

impl Default for TrackingCache {
    fn default() -> Self {
        Self {
            inner: SimpleCache::new(NonZeroUsize::MIN),
            sessions: AtomicUsize::new(0),
        }
    }
}

impl SessionCache for TrackingCache {
    fn put(&self, key: Bytes, value: Zeroizing<Vec<u8>>, session: SslSession) {
        self.inner.put(key, value, session);
        self.sessions.fetch_add(1, Ordering::Release);
    }

    fn take(&self, key: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.inner.take(key)
    }

    fn remove(&self, key: &[u8]) {
        self.inner.remove(key);
    }

    fn clear(&self) {
        self.inner.clear();
    }
}
