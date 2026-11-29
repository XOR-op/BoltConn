//! HTTP/3 interception: the client's QUIC connection is terminated with a certificate signed
//! by the MitM CA, and its requests are forwarded over a QUIC connection of our own through
//! the outbound. Both QUIC endpoints run over the session's packet channels.

use crate::adapter::AddrConnector;
use crate::common::create_tls_client_config;
use crate::common::utils::IdGenerator;
use crate::intercept::modifier::Modifier;
use crate::intercept::{HyperBody, ModifierContext, sign_site_cert};
use crate::proxy::error::InterceptError;
use crate::proxy::{ConnHandle, NetworkAddr};
use boltapi::{ConnResultCode, ConnStage};
use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use http::{HeaderMap, Request, Response};
use http_body::Frame;
use http_body_util::BodyExt;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpPoller};
use rcgen::Certificate as CaCertificate;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc::error::{SendError, TrySendError};
use tokio::sync::mpsc::{self, OwnedPermit};
use tokio::task::JoinSet;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{ClientConfig, ServerConfig};

const ALPN_H3: &[u8] = b"h3";

pub struct H3Intercept {
    cert: Vec<CertificateDer<'static>>,
    priv_key: PrivateKeyDer<'static>,
    server_name: String,
    client_addr: SocketAddr,
    /// The address the client sent to, which upstream packets are sent to as well.
    server_addr: NetworkAddr,
    modifier: Arc<dyn Modifier>,
    conn_info: ConnHandle,
    upstream_tls: ClientConfig,
}

impl H3Intercept {
    pub fn new(
        ca_cert: &CaCertificate,
        server_name: String,
        client_addr: SocketAddr,
        server_addr: NetworkAddr,
        modifier: Arc<dyn Modifier>,
        conn_info: ConnHandle,
    ) -> Result<Self, InterceptError> {
        let (cert, priv_key) = sign_site_cert(server_name.as_str(), ca_cert)?;
        Ok(Self {
            cert,
            priv_key,
            server_name,
            client_addr,
            server_addr,
            modifier,
            conn_info,
            upstream_tls: create_tls_client_config(vec![ALPN_H3.to_vec()]),
        })
    }

    /// `client` carries the client's packets, and `upstream` is relayed by the outbound.
    pub async fn run(self, client: AddrConnector, upstream: AddrConnector) {
        let conn_info = self.conn_info.clone();
        if let Err(err) = self.serve(client, upstream).await {
            tracing::warn!("[H3] interception failed: {}", err);
            conn_info.finish(
                ConnResultCode::HandshakeError,
                Some(ConnStage::Handshaking),
                Some(crate::proxy::bounded_error_detail(&err.to_string())),
            );
        }
    }

    /// Fails only before the client's connection is established.
    async fn serve(
        self,
        client: AddrConnector,
        upstream: AddrConnector,
    ) -> Result<(), InterceptError> {
        let mut tls = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(self.cert, self.priv_key)?;
        tls.alpn_protocols = vec![ALPN_H3.to_vec()];
        let server_config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        let local = match &self.server_addr {
            NetworkAddr::Socket { address } => *address,
            NetworkAddr::Domain { port, .. } => {
                SocketAddr::new(unspecified(self.client_addr.ip()), *port)
            }
        };
        let server = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_config),
            Arc::new(FlowSocket::new(
                client,
                local,
                self.client_addr,
                self.server_addr.clone(),
            )),
            Arc::new(TokioRuntime),
        )
        .map_err(InterceptError::QuicEndpoint)?;
        let Some(incoming) = server.accept().await else {
            return Ok(());
        };
        let client_conn = incoming.await?;

        // quinn needs a socket address for the server, though a domain is what gets sent to.
        let remote = match &self.server_addr {
            NetworkAddr::Socket { address } => *address,
            NetworkAddr::Domain { port, .. } => {
                SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), *port)
            }
        };
        let upstream = Arc::new(Upstream {
            endpoint: Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                None,
                Arc::new(FlowSocket::new(
                    upstream,
                    SocketAddr::new(unspecified(remote.ip()), 0),
                    remote,
                    self.server_addr,
                )),
                Arc::new(TokioRuntime),
            )
            .map_err(InterceptError::QuicEndpoint)?,
            config: quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(
                self.upstream_tls,
            )?)),
            remote,
            server_name: self.server_name,
            current: AsyncMutex::new(None),
        });

        let mut h3_conn =
            match h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(client_conn))
                .await
            {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::debug!("[H3] client connection failed: {}", err);
                    return Ok(());
                }
            };
        let id_gen = IdGenerator::default();
        // Dropping the set aborts requests in flight if the session is torn down.
        let mut requests = JoinSet::new();
        loop {
            match h3_conn.accept().await {
                Ok(Some(resolver)) => {
                    let ctx = ModifierContext {
                        tag: id_gen.get(),
                        conn_info: self.conn_info.clone(),
                    };
                    let upstream = upstream.clone();
                    let modifier = self.modifier.clone();
                    requests.spawn(async move {
                        if let Err(err) = handle_request(resolver, upstream, modifier, ctx).await {
                            tracing::debug!("[H3] request failed: {}", err);
                        }
                    });
                }
                Ok(None) => break,
                Err(err) => {
                    tracing::debug!("[H3] client connection closed: {}", err);
                    break;
                }
            }
            while requests.try_join_next().is_some() {}
        }
        // The client connection closes once `h3_conn` is dropped.
        while requests.join_next().await.is_some() {}
        Ok(())
    }
}

fn unspecified(family: IpAddr) -> IpAddr {
    match family {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

type SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type UpstreamStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

struct Upstream {
    endpoint: Endpoint,
    config: quinn::ClientConfig,
    remote: SocketAddr,
    server_name: String,
    current: AsyncMutex<Option<(quinn::Connection, SendRequest)>>,
}

impl Upstream {
    /// Connects on the first request, as HTTPS interception does, and again once the origin
    /// has closed the connection or sent GOAWAY.
    async fn send_request(&self, req: Request<()>) -> Result<UpstreamStream, InterceptError> {
        let (parts, ()) = req.into_parts();
        let copy = || {
            let mut req = Request::new(());
            *req.method_mut() = parts.method.clone();
            *req.uri_mut() = parts.uri.clone();
            *req.version_mut() = parts.version;
            *req.headers_mut() = parts.headers.clone();
            req
        };
        let (id, mut sender) = self.sender(None).await?;
        match sender.send_request(copy()).await {
            // Refused before anything is sent, so the request is safe to retry.
            Err(StreamError::RemoteClosing { .. }) => {
                let (_, mut sender) = self.sender(Some(id)).await?;
                Ok(sender.send_request(copy()).await?)
            }
            result => Ok(result?),
        }
    }

    /// The current connection's sender and its `stable_id`, connecting if there is no usable
    /// connection. `refused` is a connection the origin has sent GOAWAY on.
    async fn sender(&self, refused: Option<usize>) -> Result<(usize, SendRequest), InterceptError> {
        let mut current = self.current.lock().await;
        if let Some((conn, sender)) = current.as_ref()
            && conn.close_reason().is_none()
            && Some(conn.stable_id()) != refused
        {
            return Ok((conn.stable_id(), sender.clone()));
        }
        let conn = self
            .endpoint
            .connect_with(self.config.clone(), self.remote, &self.server_name)?
            .await?;
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
        tokio::spawn(async move {
            let err = driver.wait_idle().await;
            tracing::debug!("[H3] upstream connection closed: {}", err);
        });
        let id = conn.stable_id();
        if let Some((old, old_sender)) = current.replace((conn, sender.clone())) {
            // Dropping the last sender closes the connection, which would cut off responses
            // still arriving on it; keep it until the origin closes it instead.
            tokio::spawn(async move {
                old.closed().await;
                drop(old_sender);
            });
        }
        Ok((id, sender))
    }
}

async fn handle_request(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    upstream: Arc<Upstream>,
    modifier: Arc<dyn Modifier>,
    ctx: ModifierContext,
) -> Result<(), InterceptError> {
    let (req, stream) = resolver.resolve_request().await?;
    let (mut client_send, client_recv) = stream.split();
    // Not needing the rest of a request is no error (RFC 9114, section 4.1).
    let (body, body_failed) = recv_body(client_recv, Code::H3_NO_ERROR);
    let (resp, resp_failed) = match forward(
        req.map(|()| body),
        body_failed,
        &upstream,
        modifier.as_ref(),
        &ctx,
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            client_send.stop_stream(Code::H3_INTERNAL_ERROR);
            return Err(err);
        }
    };
    let (parts, body) = resp.into_parts();
    client_send
        .send_response(Response::from_parts(parts, ()))
        .await?;
    send_body(client_send, body, resp_failed).await
}

/// The response to a request, and whether its body was cut short.
async fn forward(
    req: Request<HyperBody>,
    body_failed: Arc<AtomicBool>,
    upstream: &Upstream,
    modifier: &dyn Modifier,
    ctx: &ModifierContext,
) -> Result<(Response<HyperBody>, Arc<AtomicBool>), InterceptError> {
    let (req, fake_resp) = modifier.modify_request(req, ctx).await?;
    if let Some(resp) = fake_resp {
        return Ok((resp, Arc::default()));
    }
    let (parts, body) = req.into_parts();
    let (upstream_send, mut upstream_recv) = upstream
        .send_request(Request::from_parts(parts, ()))
        .await?
        .split();
    tokio::spawn(async move {
        if let Err(err) = send_body(upstream_send, body, body_failed).await {
            tracing::debug!("[H3] request body failed: {}", err);
        }
    });
    // Informational (1xx) responses come before the final one; they are dropped.
    let resp = loop {
        let resp = upstream_recv.recv_response().await?;
        if !resp.status().is_informational() {
            break resp;
        }
    };
    let (body, failed) = recv_body(upstream_recv, Code::H3_REQUEST_CANCELLED);
    let resp = modifier.modify_response(resp.map(|()| body), ctx).await?;
    Ok((resp, failed))
}

/// Stream a received body. The flag is set if the stream failed before its end, which the
/// body cannot report itself. If the body is dropped before its end, the stream is stopped
/// with `unwanted`.
fn recv_body(mut stream: impl H3Recv, unwanted: Code) -> (HyperBody, Arc<AtomicBool>) {
    let failed = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel(8);
    let failed_tx = failed.clone();
    tokio::spawn(async move {
        let result = async {
            while let Some(data) = stream.recv_data().await? {
                if tx.send(Frame::data(data)).await.is_err() {
                    // Noticed only here, as h3-quinn panics when a stream with a read in
                    // progress is stopped. Dropping it instead would stop it with code 0.
                    stream.stop_sending(unwanted);
                    return Ok(());
                }
            }
            if let Some(trailers) = stream.recv_trailers().await? {
                let _ = tx.send(Frame::trailers(trailers)).await;
            }
            Ok::<_, StreamError>(())
        }
        .await;
        if result.is_err() {
            // Set before `tx` drops, so the body's end is never seen without it.
            failed_tx.store(true, Ordering::Release);
        }
    });
    (ChannelBody(rx).boxed(), failed)
}

/// Send a body, resetting the stream instead of finishing it if the body's source failed.
async fn send_body(
    mut stream: impl H3Send,
    mut body: HyperBody,
    source_failed: Arc<AtomicBool>,
) -> Result<(), InterceptError> {
    let result = async {
        while let Some(frame) = body.frame().await {
            match frame.map_err(InterceptError::WaitResponse)?.into_data() {
                Ok(data) => stream.send_data(data).await?,
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        stream.send_trailers(trailers).await?;
                    }
                }
            }
        }
        Ok::<_, InterceptError>(())
    }
    .await;
    match result {
        Ok(()) if !source_failed.load(Ordering::Acquire) => Ok(stream.finish().await?),
        result => {
            stream.stop_stream(Code::H3_INTERNAL_ERROR);
            result
        }
    }
}

struct ChannelBody(mpsc::Receiver<Frame<Bytes>>);

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        self.0.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

/// The receiving half of a request stream, on either side.
trait H3Recv: Send + 'static {
    fn recv_data(&mut self) -> impl Future<Output = Result<Option<Bytes>, StreamError>> + Send;
    fn recv_trailers(
        &mut self,
    ) -> impl Future<Output = Result<Option<HeaderMap>, StreamError>> + Send;
    fn stop_sending(&mut self, code: Code);
}

/// The sending half of a request stream, on either side.
trait H3Send: Send + 'static {
    fn send_data(&mut self, data: Bytes) -> impl Future<Output = Result<(), StreamError>> + Send;
    fn send_trailers(
        &mut self,
        trailers: HeaderMap,
    ) -> impl Future<Output = Result<(), StreamError>> + Send;
    fn finish(&mut self) -> impl Future<Output = Result<(), StreamError>> + Send;
    fn stop_stream(&mut self, code: Code);
}

macro_rules! impl_h3_halves {
    ($side:ident) => {
        impl H3Recv for h3::$side::RequestStream<h3_quinn::RecvStream, Bytes> {
            async fn recv_data(&mut self) -> Result<Option<Bytes>, StreamError> {
                Ok(h3::$side::RequestStream::recv_data(self)
                    .await?
                    .map(|mut data| data.copy_to_bytes(data.remaining())))
            }

            async fn recv_trailers(&mut self) -> Result<Option<HeaderMap>, StreamError> {
                h3::$side::RequestStream::recv_trailers(self).await
            }

            fn stop_sending(&mut self, code: Code) {
                h3::$side::RequestStream::stop_sending(self, code)
            }
        }

        impl H3Send for h3::$side::RequestStream<h3_quinn::SendStream<Bytes>, Bytes> {
            async fn send_data(&mut self, data: Bytes) -> Result<(), StreamError> {
                h3::$side::RequestStream::send_data(self, data).await
            }

            async fn send_trailers(&mut self, trailers: HeaderMap) -> Result<(), StreamError> {
                h3::$side::RequestStream::send_trailers(self, trailers).await
            }

            async fn finish(&mut self) -> Result<(), StreamError> {
                h3::$side::RequestStream::finish(self).await
            }

            fn stop_stream(&mut self, code: Code) {
                h3::$side::RequestStream::stop_stream(self, code)
            }
        }
    };
}

impl_h3_halves!(server);
impl_h3_halves!(client);

/// A quinn socket over one relayed UDP flow, whose only peer is `peer`.
#[derive(Debug)]
struct FlowSocket {
    tx: mpsc::Sender<(Bytes, NetworkAddr)>,
    rx: Mutex<mpsc::Receiver<(Bytes, NetworkAddr)>>,
    local: SocketAddr,
    peer: SocketAddr,
    /// Where packets on the flow are sent to, or replied from.
    flow_addr: NetworkAddr,
}

impl FlowSocket {
    fn new(
        flow: AddrConnector,
        local: SocketAddr,
        peer: SocketAddr,
        flow_addr: NetworkAddr,
    ) -> Self {
        Self {
            tx: flow.tx,
            rx: Mutex::new(flow.rx),
            local,
            peer,
            flow_addr,
        }
    }
}

impl AsyncUdpSocket for FlowSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(FlowPoller {
            tx: self.tx.clone(),
            reserve: Mutex::new(None),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let packet = (
            Bytes::copy_from_slice(transmit.contents),
            self.flow_addr.clone(),
        );
        match self.tx.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            // The flow is gone, which receiving reports.
            Err(TrySendError::Closed(_)) => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().unwrap();
        let Some((data, _)) = ready!(rx.poll_recv(cx)) else {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        };
        let capacity = bufs.len().min(meta.len());
        let mut count = 0;
        let mut next = Some(data);
        while let Some(data) = next.take() {
            let len = data.len().min(bufs[count].len());
            bufs[count][..len].copy_from_slice(&data[..len]);
            meta[count] = RecvMeta {
                addr: self.peer,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            count += 1;
            if count < capacity {
                next = rx.try_recv().ok().map(|(data, _)| data);
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

type Reserve =
    Pin<Box<dyn Future<Output = Result<OwnedPermit<(Bytes, NetworkAddr)>, SendError<()>>> + Send>>;

/// Wakes quinn once the flow has room again after `try_send` reported it full.
struct FlowPoller {
    tx: mpsc::Sender<(Bytes, NetworkAddr)>,
    /// Only ever accessed through `&mut`; the mutex makes the poller `Sync`.
    reserve: Mutex<Option<Reserve>>,
}

impl fmt::Debug for FlowPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlowPoller")
    }
}

impl UdpPoller for FlowPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let FlowPoller { tx, reserve } = self.get_mut();
        let reserve = reserve.get_mut().unwrap();
        let fut = reserve.get_or_insert_with(|| Box::pin(tx.clone().reserve_owned()));
        let result = ready!(fut.as_mut().poll(cx));
        *reserve = None;
        // The permit only shows there is room; dropping it frees the slot for `try_send`.
        Poll::Ready(
            result
                .map(drop)
                .map_err(|_| io::ErrorKind::BrokenPipe.into()),
        )
    }
}
