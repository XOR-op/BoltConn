use crate::proxy::NetworkAddr;
use crate::proxy::error::TransportError;
use async_trait::async_trait;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

pub mod anytls;
pub mod smol;
pub mod ssh;
pub mod trojan;
pub mod wireguard;

#[async_trait]
pub trait UdpSocketAdapter: Send + Sync {
    async fn send_to(&self, data: &[u8], addr: NetworkAddr) -> Result<(), TransportError>;

    // @return: <length>, <if addr matches target>
    async fn recv_from(&self, data: &mut [u8]) -> Result<(usize, NetworkAddr), TransportError>;
}

pub enum AdapterOrSocket {
    Adapter(Arc<dyn UdpSocketAdapter>),
    Socket(tokio::net::UdpSocket),
}

/// The address each domain destination of one UDP session resolved to, for outbounds that
/// resolve locally.
///
/// Packets to a domain keep going to the address it first resolved to, as a TCP connection
/// would, and replies from that address are reported under the domain, as a proxy server
/// would. Otherwise a client that sent to a fake IP sees replies from the real IP, which
/// connected sockets (e.g. QUIC) discard.
#[derive(Default)]
pub struct UdpDomainPins(Mutex<UdpDomainPinsInner>);

#[derive(Default)]
struct UdpDomainPinsInner {
    by_domain: HashMap<(String, u16), SocketAddr>,
    by_addr: HashMap<SocketAddr, (String, u16)>,
}

impl UdpDomainPins {
    /// Beyond this many destinations per session, new domains are resolved per packet and
    /// their replies are reported by address, as before.
    const MAX_PINS: usize = 32;

    pub fn get(&self, domain: &(String, u16)) -> Option<SocketAddr> {
        self.0.lock().unwrap().by_domain.get(domain).copied()
    }

    pub fn pin(&self, domain: (String, u16), addr: SocketAddr) {
        let mut inner = self.0.lock().unwrap();
        if inner.by_domain.len() >= Self::MAX_PINS {
            return;
        }
        // Two domains sharing one address cannot be told apart by their replies; keep the
        // first so replies to an established flow keep coming from its domain.
        if let Entry::Vacant(entry) = inner.by_addr.entry(addr) {
            entry.insert(domain.clone());
        }
        inner.by_domain.insert(domain, addr);
    }

    /// The source to report for a reply from `addr`: the domain pinned to `addr` if there is
    /// one, otherwise `addr` itself.
    pub fn reply_source(&self, addr: SocketAddr) -> NetworkAddr {
        match self.0.lock().unwrap().by_addr.get(&addr) {
            Some((name, port)) => NetworkAddr::Domain {
                name: name.clone(),
                port: *port,
            },
            None => NetworkAddr::Socket { address: addr },
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub enum InterfaceAddress {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    DualStack(Ipv4Addr, Ipv6Addr),
}

impl InterfaceAddress {
    pub fn from_dual(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Option<Self> {
        Some(match (v4, v6) {
            (Some(v4), None) => Self::Ipv4(v4),
            (None, Some(v6)) => Self::Ipv6(v6),
            (Some(v4), Some(v6)) => Self::DualStack(v4, v6),
            (None, None) => None?,
        })
    }

    pub fn matched_if_addr(&self, addr: IpAddr) -> Option<IpAddr> {
        Some(match (self, addr) {
            (Self::Ipv4(addr), IpAddr::V4(_)) => (*addr).into(),
            (Self::Ipv6(addr), IpAddr::V6(_)) => (*addr).into(),
            (Self::DualStack(addr, _), IpAddr::V4(_)) => (*addr).into(),
            (Self::DualStack(_, addr), IpAddr::V6(_)) => (*addr).into(),
            _ => None?,
        })
    }
}
