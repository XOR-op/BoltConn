use crate::adapter::{AddrConnector, AddrConnectorWrapper, Connector};

use crate::common::duplex_chan::DuplexChan;
use crate::common::{MAX_PKT_SIZE, mut_buf};
use crate::config::DnsPreference;
use crate::network::dns::GenericDns;
use crate::proxy::{ConnAbortHandle, ConnHandle, NetworkAddr};
use crate::transport::{InterfaceAddress, UdpDomainPins};
use boltapi::{ConnResultCode, ConnStage, ConnTermination};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use flume::TryRecvError;
use hickory_resolver::net::runtime::{
    RuntimeProvider, TokioHandle, TokioTime, iocompat::AsyncIoTokioAsStd,
};
use rand::Rng;
use smoltcp::iface::{Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{
    tcp::Socket as SmolTcpSocket, udp::PacketBuffer as UdpSocketBuffer,
    udp::PacketMetadata as UdpPacketMetadata, udp::Socket as SmolUdpSocket,
};
use smoltcp::socket::{tcp::SocketBuffer as TcpSocketBuffer, tcp::State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, IpEndpoint};
use std::future::Future;
use std::io;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Add;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, mpsc};

struct TcpTuning {
    estimated_rtt: Duration,
    last_time: Instant,
    accum_bytes: usize,
    // saturated usage of bandwidth in recent RTTs
    recent_business: u32,
}
impl TcpTuning {
    pub const TCP_REV_BUF_INIT: usize = 128 * 1024;
    pub const TCP_RCV_BUF_MAX: usize = 4 * 1024 * 1024;
    pub const TCP_SND_BUF_INIT: usize = 128 * 1024;
    pub const DEFAULT_WINDOW_SCALE: u8 = 8;
    const MULTI_GROW_THRESHOLD: usize = 1024 * 1024;
    const LINEAR_GROW_STEP: usize = 1024 * 1024;
    const RECENCY_THRESHOLD: u32 = 6;

    /// Based on current size and usage, compute whether there is a need to increase the buffer.
    pub fn increase_tcp_rev_buf(
        &mut self,
        transferred_bytes: usize,
        recv_win_size: usize,
    ) -> Option<usize> {
        let elapsed = Instant::now() - self.last_time;
        let last_rtt_usage = self.accum_bytes + transferred_bytes;
        if elapsed < self.estimated_rtt && last_rtt_usage < recv_win_size {
            self.accum_bytes += transferred_bytes;
            return None;
        }

        self.accum_bytes = 0;
        self.last_time = Instant::now();

        // (1)  Update estimated RTT
        //      We only decrease the estimated RTT here since the estimation from DRS is a lower-bound.
        if elapsed < self.estimated_rtt {
            debug_assert!(last_rtt_usage >= recv_win_size);
            // smooth the RTT estimation
            self.estimated_rtt = self.estimated_rtt.mul_f32(0.3) + elapsed.mul_f32(0.7);
        }

        // (2)  Update receive window size
        if recv_win_size < Self::MULTI_GROW_THRESHOLD {
            //  (2.1) if buffer is small enough, grow it by 2x
            if 3 * last_rtt_usage > recv_win_size {
                let new_size = recv_win_size * 2;
                return Some(new_size);
            }
        } else if recv_win_size < Self::TCP_RCV_BUF_MAX {
            if last_rtt_usage + Self::LINEAR_GROW_STEP > recv_win_size
                && self.recent_business > Self::RECENCY_THRESHOLD
            {
                //  (2.2) if buffer is large enough, grow it only by 1MB instead of 2x
                let new_size = recv_win_size + Self::LINEAR_GROW_STEP;
                self.recent_business = 0;
                return Some(new_size);
            } else if last_rtt_usage * 2 > recv_win_size {
                //  (2.3) enough bandwidth usage means higher possibility of heavy traffic
                if self.recent_business < (Self::RECENCY_THRESHOLD + 2) {
                    self.recent_business += 1;
                }
            } else {
                self.recent_business = self.recent_business.saturating_sub(3);
            }
        }
        None
    }

    pub fn new(rtt: Duration) -> Self {
        Self {
            estimated_rtt: rtt,
            last_time: Instant::now(),
            accum_bytes: 0,
            recent_business: 0,
        }
    }
}

#[derive(Debug, Copy, Clone)]
enum SmolError {
    Disconnected,
    Aborted,
}

struct TcpConnTask {
    back_tx: mpsc::Sender<Bytes>,
    rx: flume::Receiver<Bytes>,
    handle: SocketHandle,
    abort_handle: ConnAbortHandle,
    remain_to_send: Option<(Bytes, usize)>, // buffer, start_offset
    start_timestamp: Instant,
    half_close_timeout: Option<Instant>,
    tcp_tuning: TcpTuning,
}

impl TcpConnTask {
    pub fn new(
        connector: Connector,
        handle: SocketHandle,
        abort_handle: ConnAbortHandle,
        notify: Arc<Notify>,
    ) -> Self {
        let Connector {
            tx: back_tx,
            rx: mut back_rx,
        } = connector;
        let (tx, rx) = flume::bounded(4096);
        // notify smol when new message comes
        tokio::spawn(async move {
            while let Some(buf) = back_rx.recv().await {
                if tx.send_async(buf).await.is_err() {
                    return;
                }
                notify.notify_one();
            }
        });
        Self {
            back_tx,
            rx,
            handle,
            abort_handle,
            remain_to_send: None,
            start_timestamp: Instant::now(),
            half_close_timeout: None,
            tcp_tuning: TcpTuning::new(Duration::from_millis(200)),
        }
    }

    pub fn try_send(&mut self, socket: &mut SmolTcpSocket<'_>) -> Result<bool, SmolError> {
        let mut has_activity = false;
        // Send data
        while socket.can_send() {
            if let Some((buf, start)) = self.remain_to_send.take() {
                if let Ok(sent) = socket.send_slice(&buf.as_ref()[start..]) {
                    // successfully sent
                    has_activity = true;
                    if start + sent < buf.len() {
                        self.remain_to_send = Some((buf, sent + start));
                    }
                } else {
                    return Err(SmolError::Aborted);
                }
            } else {
                // fetch new data
                match self.rx.try_recv() {
                    Ok(buf) => {
                        if let Ok(sent) = socket.send_slice(buf.as_ref()) {
                            // successfully sent
                            has_activity = true;
                            if sent < buf.len() {
                                self.remain_to_send = Some((buf, sent));
                            }
                        } else {
                            return Err(SmolError::Aborted);
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return Err(SmolError::Disconnected),
                }
            }
        }
        Ok(has_activity)
    }

    pub async fn try_recv(&mut self, socket: &mut SmolTcpSocket<'_>) -> bool {
        // Receive data
        let mut has_activity = false;
        let mut accum_bytes = 0;
        while socket.can_recv() && !self.back_tx.is_closed() && self.back_tx.capacity() > 0 {
            let mut buf = BytesMut::with_capacity(MAX_PKT_SIZE);
            if let Ok(size) = socket.recv_slice(unsafe { mut_buf(&mut buf) }) {
                unsafe { buf.advance_mut(size) };
                // must not fail because there is only 1 sender
                assert!(self.back_tx.capacity() > 0); // otherwise DashMap would deadlock
                let _ = self.back_tx.send(buf.freeze()).await;
                accum_bytes += size;
                has_activity = true;
            }
        }
        if has_activity {
            // try to increase rcv_buf size when possibilities of full buffer become significant
            let cur_capacity = socket.recv_capacity();
            if let Some(new_cap) = self
                .tcp_tuning
                .increase_tcp_rev_buf(accum_bytes, cur_capacity)
            {
                let new_buf = vec![0u8; new_cap];
                if socket
                    .replace_recv_buffer(TcpSocketBuffer::new(new_buf))
                    .is_err()
                {
                    tracing::warn!(
                        "smol failed to increase TCP recv buffer size: old={}, new={}, window_scale={}",
                        cur_capacity,
                        new_cap,
                        socket.local_recv_win_scale()
                    );
                }
            }
        }

        has_activity
    }
}

impl Drop for TcpConnTask {
    fn drop(&mut self) {
        self.abort_handle.cancel(ConnTermination::new(
            ConnResultCode::LinkLost,
            ConnStage::Closing,
            Some("smoltcp TCP task dropped with its link".to_string()),
        ));
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
enum IPVersion {
    V4,
    V6,
}

impl IPVersion {
    pub fn from_addr(addr: &IpAddr) -> Self {
        match addr {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

struct UdpConnTask {
    back_tx: mpsc::Sender<(Bytes, NetworkAddr)>,
    rx: flume::Receiver<(Bytes, SocketAddr)>,
    handle: SocketHandle,
    abort_handle: ConnAbortHandle,
    last_active: Instant,
    socket_version: IPVersion,
    pins: Arc<UdpDomainPins>,
}

impl UdpConnTask {
    pub fn new(
        connector: AddrConnector,
        handle: SocketHandle,
        abort_handle: ConnAbortHandle,
        dns: Arc<GenericDns<SmolDnsProvider>>,
        notify: Arc<Notify>,
        socket_version: IPVersion,
        conn: Option<ConnHandle>,
    ) -> Self {
        let AddrConnector {
            tx: back_tx,
            rx: mut back_rx,
        } = connector;
        let (tx, rx) = flume::bounded(4096);
        let pins = Arc::new(UdpDomainPins::default());
        let send_pins = pins.clone();
        tokio::spawn(async move {
            while let Some((buf, dst)) = back_rx.recv().await {
                if let Some(dst) = match dst {
                    NetworkAddr::Socket { address: s } => {
                        if (s.is_ipv4() && socket_version == IPVersion::V4)
                            || (s.is_ipv6() && socket_version == IPVersion::V6)
                        {
                            Some(s)
                        } else {
                            tracing::warn!(
                                "smol: {} sent from mismatched IP version: {:?}",
                                s,
                                socket_version
                            );
                            None
                        }
                    }
                    NetworkAddr::Domain { name, port } => {
                        let domain = (name, port);
                        match send_pins.get(&domain) {
                            Some(addr) => Some(addr),
                            None => match dns
                                .genuine_lookup_with_for(
                                    domain.0.as_str(),
                                    match socket_version {
                                        IPVersion::V4 => DnsPreference::Ipv4Only,
                                        IPVersion::V6 => DnsPreference::Ipv6Only,
                                    },
                                    boltapi::DnsLookupPurpose::Destination,
                                    conn.as_ref(),
                                )
                                .await
                            {
                                Ok(Some(ip)) => {
                                    let addr = SocketAddr::new(ip, port);
                                    send_pins.pin(domain, addr);
                                    Some(addr)
                                }
                                Ok(None) => None,
                                Err(_) => return,
                            },
                        }
                    }
                } {
                    if tx.send_async((buf, dst)).await.is_err() {
                        return;
                    }
                    notify.notify_one();
                }
            }
        });
        Self {
            back_tx,
            rx,
            handle,
            abort_handle,
            last_active: Instant::now(),
            socket_version,
            pins,
        }
    }

    pub fn try_send(&mut self, socket: &mut SmolUdpSocket<'_>) -> Result<bool, SmolError> {
        let mut has_activity = false;
        // Send data
        while socket.can_send() {
            // fetch new data
            match self.rx.try_recv() {
                // todo: full-cone NAT
                Ok((buf, addr)) => {
                    has_activity = true;
                    if IPVersion::from_addr(&addr.ip()) != self.socket_version {
                        tracing::warn!(
                            "smol: {} sent from mismatched IP version: {:?}",
                            addr,
                            self.socket_version
                        );
                        continue;
                    }
                    match socket.send_slice(buf.as_ref(), IpEndpoint::from(addr)) {
                        Ok(_) => self.last_active = Instant::now(),
                        Err(smoltcp::socket::udp::SendError::BufferFull) => {
                            // drop the packet
                            break;
                        }
                        Err(smoltcp::socket::udp::SendError::Unaddressable) => {
                            tracing::warn!("UdpConnTask: socket.send_slice failed: unaddressable");
                            return Err(SmolError::Aborted);
                        }
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return Err(SmolError::Disconnected),
            }
        }
        Ok(has_activity)
    }

    pub async fn try_recv(&mut self, socket: &mut SmolUdpSocket<'_>) -> bool {
        // Receive data
        let mut has_activity = false;
        while socket.can_recv() && self.back_tx.capacity() > 0 {
            let mut buf = BytesMut::with_capacity(MAX_PKT_SIZE);
            if let Ok((size, ep)) = socket.recv_slice(unsafe { mut_buf(&mut buf) }) {
                unsafe { buf.advance_mut(size) };
                self.last_active = Instant::now();
                let src_addr = self
                    .pins
                    .reply_source(SocketAddr::new(ep.endpoint.addr.into(), ep.endpoint.port));
                // must not fail because there is only 1 sender
                assert!(self.back_tx.capacity() > 0); // otherwise DashMap would deadlock
                let _ = self.back_tx.send((buf.freeze(), src_addr)).await;
                has_activity = true;
                // discard mismatched packet
            }
        }
        has_activity
    }
}

impl Drop for UdpConnTask {
    fn drop(&mut self) {
        self.abort_handle.cancel(ConnTermination::new(
            ConnResultCode::LinkLost,
            ConnStage::Closing,
            Some("smoltcp UDP task dropped with its link".to_string()),
        ));
    }
}

//          Program -- TCP/UDP -> SmolStack -> IP -- Internet
//                   \ TCP/UDP <- SmolStack <- IP /
pub struct SmolStack {
    name: String,
    tcp_conn: DashMap<u16, TcpConnTask>,
    udp_conn: DashMap<u16, UdpConnTask>,
    ip_addr: InterfaceAddress,
    ip_device: VirtualIpDevice,
    iface: Interface,
    dns: Arc<GenericDns<SmolDnsProvider>>,
    socket_set: SocketSet<'static>,
    udp_timeout: Duration,
}

impl SmolStack {
    pub fn new(
        name: &str,
        iface_ip: InterfaceAddress,
        mut ip_device: VirtualIpDevice,
        dns: Arc<GenericDns<SmolDnsProvider>>,
        udp_timeout: Duration,
    ) -> Self {
        let config = smoltcp::iface::Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut ip_device, smoltcp::time::Instant::now());
        iface.update_ip_addrs(|v| match iface_ip {
            InterfaceAddress::Ipv4(addr) => {
                let _ = v.insert(0, IpCidr::new(addr.into(), 32));
            }
            InterfaceAddress::Ipv6(addr) => {
                let _ = v.insert(0, IpCidr::new(addr.into(), 128));
            }
            InterfaceAddress::DualStack(v4, v6) => {
                let _ = v.insert(0, IpCidr::new(v4.into(), 32));
                let _ = v.insert(1, IpCidr::new(v6.into(), 128));
            }
        });
        Self {
            name: name.to_string(),
            tcp_conn: Default::default(),
            udp_conn: Default::default(),
            ip_addr: iface_ip,
            ip_device,
            iface,
            dns,
            socket_set: SocketSet::new(vec![]),
            udp_timeout,
        }
    }

    pub fn drive_iface(&mut self) -> PollResult {
        self.iface.poll(
            SmolInstant::now(),
            &mut self.ip_device,
            &mut self.socket_set,
        )
    }

    pub fn suggested_wait_time(&mut self) -> Option<Duration> {
        self.iface
            .poll_delay(SmolInstant::now(), &self.socket_set)
            .map(|du| Duration::from_micros(du.total_micros()))
    }

    pub fn get_dns(&self) -> Arc<GenericDns<SmolDnsProvider>> {
        self.dns.clone()
    }

    pub fn open_tcp(
        &mut self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        connector: Connector,
        abort_handle: ConnAbortHandle,
        notify: Arc<Notify>,
    ) -> io::Result<()> {
        let choose_a_local_port = local_addr.port() == 0;
        for _ in 0..10 {
            let local_port = if choose_a_local_port {
                rand::thread_rng().gen_range(32768..65534)
            } else {
                local_addr.port()
            };
            return match self.tcp_conn.entry(local_port) {
                Entry::Occupied(_) => {
                    if choose_a_local_port {
                        continue;
                    }
                    Err(ErrorKind::AddrInUse.into())
                }
                Entry::Vacant(e) => {
                    let handle = Self::open_tcp_inner(
                        &mut self.iface,
                        &mut self.socket_set,
                        self.ip_addr
                            .matched_if_addr(remote_addr.ip())
                            .ok_or::<io::Error>(ErrorKind::AddrNotAvailable.into())?,
                        local_addr.port(),
                        remote_addr,
                    )?;
                    e.insert(TcpConnTask::new(connector, handle, abort_handle, notify));
                    Ok(())
                }
            };
        }
        Err(ErrorKind::AddrNotAvailable.into())
    }

    fn open_tcp_inner(
        iface: &mut Interface,
        socket_set: &mut SocketSet<'static>,
        ip_addr: IpAddr,
        local_port: u16,
        remote_addr: SocketAddr,
    ) -> io::Result<SocketHandle> {
        // create socket resource
        let tx_buf = TcpSocketBuffer::new(vec![0u8; TcpTuning::TCP_SND_BUF_INIT]);
        let rx_buf = TcpSocketBuffer::new(vec![0u8; TcpTuning::TCP_REV_BUF_INIT]);
        let mut client_socket = SmolTcpSocket::new(rx_buf, tx_buf);
        // Since we are behind kernel's TCP/IP stack, no second Nagle is needed.
        client_socket.set_nagle_enabled(false);
        client_socket.set_ack_delay(None);

        client_socket
            .set_local_recv_win_scale(TcpTuning::DEFAULT_WINDOW_SCALE)
            .expect("set_local_recv_win_scale");

        // connect to remote
        client_socket
            .connect(
                iface.context(),
                remote_addr,
                SocketAddr::new(ip_addr, local_port),
            )
            .map_err(|_| io::Error::from(ErrorKind::ConnectionRefused))?;

        Ok(socket_set.add(client_socket))
    }

    pub fn open_udp(
        &mut self,
        local_addr: SocketAddr,
        connector: AddrConnector,
        abort_handle: ConnAbortHandle,
        notify: Arc<Notify>,
    ) -> io::Result<()> {
        self.open_udp_extended_inner(local_addr, connector, abort_handle, notify, 256, None)
    }

    pub fn open_udp_tracked(
        &mut self,
        local_addr: SocketAddr,
        connector: AddrConnector,
        abort_handle: ConnAbortHandle,
        notify: Arc<Notify>,
        conn: Option<ConnHandle>,
    ) -> io::Result<()> {
        self.open_udp_extended_inner(local_addr, connector, abort_handle, notify, 256, conn)
    }

    pub fn open_udp_extended(
        &mut self,
        local_addr: SocketAddr,
        connector: AddrConnector,
        abort_handle: ConnAbortHandle,
        notify: Arc<Notify>,
        buffer_packet_cnt: usize,
    ) -> io::Result<()> {
        self.open_udp_extended_inner(
            local_addr,
            connector,
            abort_handle,
            notify,
            buffer_packet_cnt,
            None,
        )
    }

    fn open_udp_extended_inner(
        &mut self,
        local_addr: SocketAddr,
        connector: AddrConnector,
        abort_handle: ConnAbortHandle,
        notify: Arc<Notify>,
        buffer_packet_cnt: usize,
        conn: Option<ConnHandle>,
    ) -> io::Result<()> {
        // todo: IPv6 support when local_addr is a V4 address
        let choose_a_local_port = local_addr.port() == 0;

        for _ in 0..10 {
            let port = if choose_a_local_port {
                rand::thread_rng().gen_range(32768..65534)
            } else {
                local_addr.port()
            };
            return match self.udp_conn.entry(port) {
                Entry::Occupied(_) => {
                    if choose_a_local_port {
                        continue;
                    }
                    Err(ErrorKind::AddrInUse.into())
                }
                Entry::Vacant(e) => {
                    let handle = Self::open_udp_inner(
                        &mut self.socket_set,
                        self.ip_addr
                            .matched_if_addr(local_addr.ip())
                            .ok_or::<io::Error>(ErrorKind::AddrNotAvailable.into())?,
                        local_addr.port(),
                        buffer_packet_cnt,
                    )?;
                    e.insert(UdpConnTask::new(
                        connector,
                        handle,
                        abort_handle,
                        self.dns.clone(),
                        notify,
                        IPVersion::from_addr(&local_addr.ip()),
                        conn,
                    ));
                    Ok(())
                }
            };
        }
        Err(ErrorKind::AddrNotAvailable.into())
    }

    fn open_udp_inner(
        socket_set: &mut SocketSet<'static>,
        ip_addr: IpAddr,
        local_port: u16,
        buffer_packet_cnt: usize,
    ) -> io::Result<SocketHandle> {
        // create socket resource
        const UDP_PACKET_SIZE: usize = 1536;
        let tx_buf = UdpSocketBuffer::new(
            vec![UdpPacketMetadata::EMPTY; buffer_packet_cnt],
            vec![0u8; buffer_packet_cnt * UDP_PACKET_SIZE],
        );
        let rx_buf = UdpSocketBuffer::new(
            vec![UdpPacketMetadata::EMPTY; buffer_packet_cnt],
            vec![0u8; buffer_packet_cnt * UDP_PACKET_SIZE],
        );
        let mut client_socket = SmolUdpSocket::new(rx_buf, tx_buf);

        client_socket
            .bind(IpEndpoint::new(ip_addr.into(), local_port))
            .map_err(|_| io::Error::from(ErrorKind::ConnectionRefused))?;
        Ok(socket_set.add(client_socket))
    }

    pub async fn poll_all_tcp(&mut self) -> bool {
        let mut has_activity = false;
        // no double entry here, so theoretically there is no deadlock related to DashMap
        for mut item in self.tcp_conn.iter_mut() {
            let socket = self.socket_set.get_mut::<SmolTcpSocket>(item.handle);
            if socket.may_send() || socket.state() == TcpState::SynSent {
                match item.try_send(socket) {
                    Ok(v) => has_activity |= v,
                    Err(SmolError::Disconnected) => {
                        socket.close();
                    }
                    Err(SmolError::Aborted) => {
                        socket.close();
                        item.abort_handle.cancel(ConnTermination::new(
                            ConnResultCode::TransferError,
                            ConnStage::Transferring,
                            Some("smoltcp failed to forward client data".to_string()),
                        ));
                    }
                }
            } else if socket.may_recv() && item.half_close_timeout.is_none() {
                item.half_close_timeout = Some(Instant::now().add(Duration::from_secs(30)));
            }

            if socket.may_recv() {
                // this async is a channel operation, and guaranteed not to change to other task;
                // otherwise, there will be a deadlock for DashMap
                has_activity |= item.try_recv(socket).await;
            } else if socket.may_send() && item.half_close_timeout.is_none() {
                item.half_close_timeout = Some(Instant::now().add(Duration::from_secs(30)));
            }
        }
        has_activity
    }

    pub async fn poll_all_udp(&mut self) -> bool {
        let mut has_activity = false;
        for mut item in self.udp_conn.iter_mut() {
            let socket = self.socket_set.get_mut::<SmolUdpSocket>(item.handle);
            if socket.is_open() {
                match item.try_send(socket) {
                    Ok(v) => has_activity |= v,
                    Err(SmolError::Aborted) => {
                        socket.close();
                        item.abort_handle.cancel(ConnTermination::new(
                            ConnResultCode::TransferError,
                            ConnStage::Transferring,
                            Some("smoltcp failed to forward a UDP datagram".to_string()),
                        ));
                    }
                    Err(SmolError::Disconnected) => {
                        // send side has closed
                        // if we don't receive any data in 30s, close the socket
                        if item.last_active.elapsed() > Duration::from_secs(30) {
                            socket.close();
                            item.abort_handle.cancel(ConnTermination::new(
                                ConnResultCode::ClientClosed,
                                ConnStage::Closing,
                                None,
                            ));
                        }
                    }
                }
                // this async is a channel operation, and guaranteed not to change to other task;
                // otherwise, there will be a deadlock for DashMap
                has_activity |= item.try_recv(socket).await;
            }
        }
        has_activity
    }

    pub fn purge_invalid_tcp(&mut self) {
        self.tcp_conn.retain(|_port, task| {
            let socket = self.socket_set.get_mut::<SmolTcpSocket>(task.handle);
            let connect_timed_out = socket.state() == TcpState::SynSent
                && task.start_timestamp.elapsed() > Duration::from_secs(30);
            if socket.state() == TcpState::Closed
                // half close timeout
                || task
                    .half_close_timeout
                    .as_ref()
                    .is_some_and(|deadline| Instant::now().ge(deadline))
                // syn but no response
                || connect_timed_out
            {
                let reason = if connect_timed_out {
                    ConnTermination::new(
                        ConnResultCode::ConnectTimeout,
                        ConnStage::Connecting,
                        Some("smoltcp TCP handshake timed out".to_string()),
                    )
                } else {
                    ConnTermination::new(ConnResultCode::Completed, ConnStage::Closing, None)
                };
                self.socket_set.remove(task.handle);
                task.abort_handle.cancel(reason);
                false
            } else {
                true
            }
        });
    }

    pub fn purge_timeout_udp(&mut self) {
        self.udp_conn.retain(|_port, task| {
            let socket = self.socket_set.get_mut::<SmolUdpSocket>(task.handle);
            if !socket.is_open() || task.last_active.elapsed() > self.udp_timeout {
                self.socket_set.remove(task.handle);
                task.abort_handle.cancel(ConnTermination::new(
                    ConnResultCode::Completed,
                    ConnStage::Closing,
                    None,
                ));
                false
            } else {
                true
            }
        });
    }

    /// Terminate all connections with fatal errors
    pub fn terminate_all(&mut self) {
        self.tcp_conn.clear();
        self.udp_conn.clear();
    }
}

// -----------------------------------------------------------------------------------

pub enum IpPacketBatch {
    Single(BytesMut),
    Multiple(Vec<BytesMut>),
}

impl IpPacketBatch {
    pub const CAPACITY: usize = 16;

    pub fn push(&mut self, packet: BytesMut) {
        match self {
            Self::Single(first) => {
                let mut packets = Vec::with_capacity(Self::CAPACITY);
                packets.push(std::mem::take(first));
                packets.push(packet);
                *self = Self::Multiple(packets);
            }
            Self::Multiple(packets) => packets.push(packet),
        }
    }
}

/// Virtual IP device
pub struct VirtualIpDevice {
    mtu: usize,
    outbound: flume::Sender<BytesMut>,
    packet_queue: flume::Receiver<IpPacketBatch>,
    pending: std::vec::IntoIter<BytesMut>,
}

impl VirtualIpDevice {
    pub fn new(
        mtu: usize,
        inbound: flume::Receiver<IpPacketBatch>,
        outbound: flume::Sender<BytesMut>,
    ) -> Self {
        Self {
            mtu,
            outbound,
            packet_queue: inbound,
            pending: Vec::new().into_iter(),
        }
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        loop {
            let packet = match self.pending.next() {
                Some(packet) => packet,
                None => match self.packet_queue.try_recv().ok()? {
                    IpPacketBatch::Single(packet) => packet,
                    IpPacketBatch::Multiple(packets) => {
                        self.pending = packets.into_iter();
                        continue;
                    }
                },
            };
            return Some((
                VirtualRxToken { buf: packet },
                VirtualTxToken {
                    sender: &self.outbound,
                    mtu: self.mtu,
                },
            ));
        }
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self
            .outbound
            .capacity()
            .map_or(self.outbound.len() < 4096, |cap| cap > self.outbound.len())
        {
            Some(VirtualTxToken {
                sender: &self.outbound,
                mtu: self.mtu,
            })
        } else {
            tracing::trace!("smol: VirtIP Device allocate TxToken failed");
            None
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut cap = DeviceCapabilities::default();
        cap.medium = Medium::Ip;
        cap.max_transmission_unit = self.mtu;
        cap
    }
}

pub struct VirtualRxToken {
    buf: BytesMut,
}

impl RxToken for VirtualRxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.buf)
    }
}

pub struct VirtualTxToken<'a> {
    sender: &'a flume::Sender<BytesMut>,
    mtu: usize,
}

impl TxToken for VirtualTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        debug_assert!(len <= self.mtu);
        // Most received packets do not need an immediate reply. Allocate only
        // when smoltcp actually consumes the companion transmit token.
        let mut buf = BytesMut::with_capacity(len);
        // Safety: f exactly writes _len_ bytes, so all bytes are initialized.
        unsafe {
            buf.set_len(len);
        }
        let r = f(&mut buf);
        let send_result = self.sender.try_send(buf);
        if send_result.is_err() {
            tracing::trace!("smol: VirtIP Device Tx send failed");
        }
        r
    }
}

#[derive(Clone)]
pub struct SmolDnsProvider {
    handle: TokioHandle,
    smol: std::sync::Weak<Mutex<SmolStack>>,
    abort_handle: ConnAbortHandle,
    notify: Arc<Notify>,
}

impl SmolDnsProvider {
    pub fn new(
        smol: std::sync::Weak<Mutex<SmolStack>>,
        abort_handle: ConnAbortHandle,
        notify: Arc<Notify>,
    ) -> Self {
        Self {
            handle: Default::default(),
            smol,
            abort_handle,
            notify,
        }
    }
}

impl RuntimeProvider for SmolDnsProvider {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = AddrConnectorWrapper;
    type Tcp = AsyncIoTokioAsStd<DuplexChan>;

    fn create_handle(&self) -> Self::Handle {
        self.handle.clone()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        _bind_addr: Option<SocketAddr>,
        _timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let smol = self.smol.upgrade();
        let handle = self.abort_handle.clone();
        let notify = self.notify.clone();
        let (inbound, outbound) = Connector::new_pair(10);
        Box::pin(async move {
            let smol = smol.ok_or_else(|| io::Error::from(ErrorKind::ConnectionReset))?;
            let mut x = smol.lock().await;
            x.open_tcp(
                SocketAddr::new(
                    match &server_addr {
                        SocketAddr::V4(_) => Ipv4Addr::new(0, 0, 0, 0).into(),
                        SocketAddr::V6(_) => Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0).into(),
                    },
                    0,
                ),
                server_addr,
                inbound,
                handle,
                notify,
            )?;
            Ok(AsyncIoTokioAsStd(DuplexChan::new(outbound)))
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        _server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        let smol = self.smol.upgrade();
        let notify = self.notify.clone();
        let handle = self.abort_handle.clone();
        let (inbound, outbound) = AddrConnector::new_pair(10);
        Box::pin(async move {
            let smol = smol.ok_or_else(|| io::Error::from(ErrorKind::ConnectionReset))?;
            let mut x = smol.lock().await;
            x.open_udp_extended(local_addr, inbound, handle, notify, 8)?;
            let outbound = AddrConnectorWrapper::from(outbound);
            Ok(outbound)
        })
    }
}

#[cfg(test)]
mod packet_batch_tests {
    use super::*;

    #[test]
    fn device_preserves_packet_order_and_drains_batches_after_disconnect() {
        let (tx, rx) = flume::bounded(4);
        let (outbound, _outbound_rx) = flume::unbounded();
        let mut device = VirtualIpDevice::new(1500, rx, outbound);
        let mut expected = vec![BytesMut::from(&b"first"[..])];
        tx.send(IpPacketBatch::Single(expected[0].clone())).unwrap();
        tx.send(IpPacketBatch::Multiple(Vec::new())).unwrap();
        let mut batch = IpPacketBatch::Single(BytesMut::from(&b"second"[..]));
        expected.push(BytesMut::from(&b"second"[..]));
        for index in 1..IpPacketBatch::CAPACITY {
            let packet = BytesMut::from(vec![index as u8; index * 73].as_slice());
            expected.push(packet.clone());
            batch.push(packet);
        }
        tx.send(batch).unwrap();
        drop(tx);

        let mut actual = Vec::new();
        while let Some((rx, _tx)) = device.receive(SmolInstant::from_millis(0)) {
            actual.push(rx.consume(|bytes| BytesMut::from(bytes)));
        }
        assert_eq!(actual, expected);
    }
}
