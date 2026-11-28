use thiserror::Error;

#[derive(Error, Debug)]
pub enum RuntimeError {
    #[error("Transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("Intercept error: {0}")]
    Intercept(#[from] InterceptError),
    #[error("System error: {0}")]
    System(#[from] SystemError),
    #[error("Latency test: {0}")]
    LatencyTest(&'static str),
}

#[derive(Error, Debug)]
pub enum SystemError {
    #[error("Controller error: {0}")]
    Controller(std::io::Error),
    #[error("Instrument server error: {0}")]
    InstrumentServer(std::io::Error),
}

#[derive(Error, Debug)]
pub enum TransportError {
    #[error("Internal error: {0}")]
    Internal(&'static str),
    #[error("Internal error: {0}")]
    InternalExtra(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),
    #[error("ShadowSocks error: {0}")]
    ShadowSocks(String),
    #[error("HTTP proxy error: {0}")]
    Http(&'static str),
    #[error("Socks5 error: {0}")]
    Socks5(#[from] fast_socks5::SocksError),
    #[error("Socks5 error: {0}")]
    Socks5Extra(&'static str),
    #[error("Trojan error: {0}")]
    Trojan(&'static str),
    #[error("AnyTLS error: {0}")]
    Anytls(&'static str),
    #[error("WireGuard error: {0}")]
    WireGuard(&'static str),
    #[error("SSH error: {0}")]
    Ssh(#[from] russh::Error),
    #[error("Timeout: {0}")]
    Timeout(&'static str),
    #[error("Handshake error: {0}")]
    Handshake(String),
}

#[derive(Error, Debug)]
pub enum DnsError {
    #[error("Missing bootstrap DNS server for {0}")]
    MissingBootstrap(String),
    #[error("Failed to resolve dns server: {0}")]
    ResolveServer(String),
    #[error("Failed to resolve domain name: {0}")]
    ResolveDomain(String),
    #[error("Failed to retrieve DNS server from DHCP: {0}")]
    DhcpNameServer(&'static str),
}

#[derive(Error, Debug)]
pub enum InterceptError {
    #[error("No corresponding id: {0}")]
    NoCorrespondingId(u64),
    #[error("Wait response: {0}")]
    WaitResponse(hyper::Error),
    #[error("Invalid data")]
    InvalidData,
    #[error("Tls connect error: {0}")]
    TlsConnect(std::io::Error),
    #[error("Handshake error: {0}")]
    Handshake(hyper::Error),
    #[error("Send request error: {0}")]
    SendRequest(hyper::Error),
    #[error("Certificate error: {0}")]
    Certificate(#[from] CertificateError),
    #[error("TLS config error: {0}")]
    TlsConfig(#[from] tokio_rustls::rustls::Error),
    #[error("QUIC TLS config error: {0}")]
    QuicTlsConfig(#[from] quinn::crypto::rustls::NoInitialCipherSuite),
    #[error("QUIC endpoint error: {0}")]
    QuicEndpoint(std::io::Error),
    #[error("QUIC connect error: {0}")]
    QuicConnect(#[from] quinn::ConnectError),
    #[error("QUIC connection error: {0}")]
    QuicConnection(#[from] quinn::ConnectionError),
    #[error("HTTP/3 connection error: {0}")]
    H3Connection(#[from] h3::error::ConnectionError),
    #[error("HTTP/3 stream error: {0}")]
    H3Stream(#[from] h3::error::StreamError),
}

#[derive(Error, Debug)]
pub enum CertificateError {
    #[error("No generated private key available")]
    NoPrivateKey,
    #[error("No generated certificate available")]
    NoCert,
    #[error("RcGen error: {0}")]
    RcGen(#[from] rcgen::Error),
    #[error("PemFile error: {0}")]
    PemFile(std::io::Error),
}
