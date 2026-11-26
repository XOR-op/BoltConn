use crate::adapter::{
    AddrConnector, Connector, Outbound, OutboundType, established_tcp, established_udp, lookup,
};
use crate::common::StreamOutboundTrait;
use crate::network::dns::Dns;
use crate::network::egress::Egress;
use crate::proxy::error::{DnsError, TransportError};
use crate::proxy::{ConnAbortHandle, ConnHandle, NetworkAddr};
use crate::transport::{UdpDomainPins, UdpSocketAdapter};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

#[derive(Clone)]
pub struct DirectOutbound {
    iface_name: String,
    dst: NetworkAddr,
    resolved_dst: Option<SocketAddr>,
    dns: Arc<Dns>,
}

impl DirectOutbound {
    pub fn new(
        iface_name: &str,
        dst: NetworkAddr,
        resolved_dst: Option<SocketAddr>,
        dns: Arc<Dns>,
    ) -> Self {
        Self {
            iface_name: iface_name.into(),
            dst,
            resolved_dst,
            dns,
        }
    }

    async fn run_tcp(
        self,
        inbound: Connector,
        abort_handle: ConnAbortHandle,
        conn: Option<ConnHandle>,
    ) -> Result<(), TransportError> {
        let dst_addr = if let Some(dst) = self.resolved_dst {
            dst
        } else {
            if let Some(conn) = &conn {
                conn.set_state(boltapi::ConnState::Resolving);
                conn.set_resolution(boltapi::DestinationResolution::InProgress);
            }
            match lookup(
                self.dns.as_ref(),
                &self.dst,
                boltapi::DnsLookupPurpose::Destination,
                conn.as_ref(),
            )
            .await
            {
                Ok(address) => {
                    if let Some(conn) = &conn {
                        conn.set_resolution(boltapi::DestinationResolution::Resolved { address });
                        conn.set_state(boltapi::ConnState::Connecting);
                    }
                    address
                }
                Err(_) => {
                    if let Some(conn) = &conn {
                        conn.set_resolution(boltapi::DestinationResolution::Failed);
                    }
                    return Err(TransportError::Dns(DnsError::ResolveDomain(
                        self.dst.to_string(),
                    )));
                }
            }
        };
        let outbound = Egress::new(&self.iface_name).tcp_stream(dst_addr).await?;

        established_tcp(self.id(), inbound, outbound, abort_handle, conn).await;
        Ok(())
    }

    async fn run_udp(
        self,
        inbound: AddrConnector,
        abort_handle: ConnAbortHandle,
        conn: Option<ConnHandle>,
    ) -> Result<(), TransportError> {
        let outbound = Arc::new(Egress::new(&self.iface_name).udpv4_socket().await?);
        established_udp(
            self.id(),
            inbound,
            DirectUdpAdapter(
                outbound,
                self.dns.clone(),
                conn.clone(),
                UdpDomainPins::default(),
            ),
            None,
            abort_handle,
            conn,
        )
        .await;
        Ok(())
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn id(&self) -> String {
        "DIRECT".to_string()
    }

    fn outbound_type(&self) -> OutboundType {
        OutboundType::Direct
    }

    fn spawn_tcp(
        &self,
        inbound: Connector,
        abort_handle: ConnAbortHandle,
        conn: Option<ConnHandle>,
    ) -> JoinHandle<Result<(), TransportError>> {
        tokio::spawn(self.clone().run_tcp(inbound, abort_handle, conn))
    }

    async fn spawn_tcp_with_outbound(
        &self,
        _inbound: Connector,
        _tcp_outbound: Option<Box<dyn StreamOutboundTrait>>,
        _udp_outbound: Option<Box<dyn UdpSocketAdapter>>,
        _abort_handle: ConnAbortHandle,
        _conn: Option<ConnHandle>,
    ) -> Result<bool, TransportError> {
        tracing::error!("spawn_tcp_with_outbound() should not be called with DirectOutbound");
        Err(TransportError::Internal("Invalid outbound"))
    }

    fn spawn_udp(
        &self,
        inbound: AddrConnector,
        abort_handle: ConnAbortHandle,
        _tunnel_only: bool,
        conn: Option<ConnHandle>,
    ) -> JoinHandle<Result<(), TransportError>> {
        tokio::spawn(self.clone().run_udp(inbound, abort_handle, conn))
    }

    async fn spawn_udp_with_outbound(
        &self,
        _inbound: AddrConnector,
        _tcp_outbound: Option<Box<dyn StreamOutboundTrait>>,
        _udp_outbound: Option<Box<dyn UdpSocketAdapter>>,
        _abort_handle: ConnAbortHandle,
        _tunnel_only: bool,
        _conn: Option<ConnHandle>,
    ) -> Result<bool, TransportError> {
        tracing::error!("spawn_udp_with_outbound() should not be called with DirectOutbound");
        Err(TransportError::Internal("Invalid outbound"))
    }
}

struct DirectUdpAdapter(Arc<UdpSocket>, Arc<Dns>, Option<ConnHandle>, UdpDomainPins);

#[async_trait]
impl UdpSocketAdapter for DirectUdpAdapter {
    async fn send_to(&self, data: &[u8], addr: NetworkAddr) -> Result<(), TransportError> {
        let addr = match addr {
            NetworkAddr::Socket { address: s } => s,
            NetworkAddr::Domain { name, port } => {
                let domain = (name, port);
                match self.3.get(&domain) {
                    Some(addr) => addr,
                    None => {
                        let Ok(Some(ip)) = self
                            .1
                            .genuine_lookup_for(
                                domain.0.as_str(),
                                boltapi::DnsLookupPurpose::Destination,
                                self.2.as_ref(),
                            )
                            .await
                        else {
                            // drop
                            return Ok(());
                        };
                        let addr = SocketAddr::new(ip, port);
                        self.3.pin(domain, addr);
                        addr
                    }
                }
            }
        };
        self.0.send_to(data, addr).await?;
        Ok(())
    }

    async fn recv_from(&self, data: &mut [u8]) -> Result<(usize, NetworkAddr), TransportError> {
        let (len, addr) = self.0.recv_from(data).await?;
        Ok((len, self.3.reply_source(addr)))
    }
}
