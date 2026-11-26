//! SNI from a client's QUIC Initial packets. Their keys derive from the connection ID the
//! client picked (RFC 9001 §5.2), so reading them needs no QUIC stack.

use super::hostname_parse::parse_client_hello_sni;
use tokio_rustls::rustls::Side;
use tokio_rustls::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
use tokio_rustls::rustls::quic::{DirectionalKeys, Keys, Version};

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

/// The QUIC version if `datagram` starts with a client Initial packet.
pub(crate) fn initial_version(datagram: &[u8]) -> Option<Version> {
    let first = *datagram.first()?;
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    // Long header with the fixed bit set; the Initial type is 0 in v1 but 1 in v2.
    match (first & 0xf0, version) {
        (0xc0, QUIC_V1) => Some(Version::V1),
        (0xd0, QUIC_V2) => Some(Version::V2),
        _ => None,
    }
}

pub(crate) enum QuicSni {
    Found(String),
    /// The SNI lies beyond the ClientHello bytes received so far.
    Incomplete,
    /// The ClientHello is complete without an SNI.
    Absent,
}

/// Reassembles the ClientHello from the CRYPTO frames of a client's Initial packets.
///
/// A ClientHello with a post-quantum key share exceeds one Initial packet, and some clients
/// split and reorder CRYPTO frames, so frames are placed by offset.
pub(crate) struct QuicSniffer {
    keys: DirectionalKeys,
    /// Contiguous ClientHello bytes from offset 0.
    hello: Vec<u8>,
    /// Received frames that start beyond `hello`.
    pending: Vec<(usize, Vec<u8>)>,
}

impl QuicSniffer {
    /// Start from the first datagram of a flow; `None` unless it is a readable QUIC Initial.
    pub(crate) fn new(first: &[u8]) -> Option<Self> {
        // If not QUIC, it returns immediately to avoid blocking non-QUIC packets.
        let version = initial_version(first)?;
        let dcid_len = *first.get(5)? as usize;
        let dcid = first.get(6..6 + dcid_len)?;
        let suite = TLS13_AES_128_GCM_SHA256.tls13()?;
        // As the server would: its remote keys are the client's.
        let keys = Keys::initial(version, suite, suite.quic?, dcid, Side::Server).remote;
        let mut sniffer = Self {
            keys,
            hello: Vec::new(),
            pending: Vec::new(),
        };
        let payload = sniffer.decrypt(first)?;
        sniffer.read_frames(&payload);
        Some(sniffer)
    }

    /// Take a later datagram of the flow; anything but an Initial for the same connection ID
    /// fails to decrypt and is ignored.
    pub(crate) fn feed(&mut self, datagram: &[u8]) {
        if let Some(payload) = self.decrypt(datagram) {
            self.read_frames(&payload);
        }
    }

    pub(crate) fn sni(&self) -> QuicSni {
        if let Some(sni) = parse_client_hello_sni(&self.hello) {
            return QuicSni::Found(sni);
        }
        let complete = self.hello.get(1..4).is_some_and(|len| {
            let len =
                (usize::from(len[0]) << 16) | (usize::from(len[1]) << 8) | usize::from(len[2]);
            self.hello.len() >= 4 + len
        });
        if complete {
            QuicSni::Absent
        } else {
            QuicSni::Incomplete
        }
    }

    /// Payload of the first packet in `datagram`; a client may coalesce 0-RTT packets after it.
    fn decrypt(&self, datagram: &[u8]) -> Option<Vec<u8>> {
        initial_version(datagram)?;
        let dcid_len = *datagram.get(5)? as usize;
        let scid_at = 6 + dcid_len;
        let mut pos = scid_at + 1 + *datagram.get(scid_at)? as usize;
        let (token_len, n) = varint(datagram.get(pos..)?)?;
        pos += n + usize::try_from(token_len).ok()?;
        let (length, n) = varint(datagram.get(pos..)?)?;
        let pn_offset = pos + n;
        let end = pn_offset.checked_add(usize::try_from(length).ok()?)?;
        let mut packet = datagram.get(..end)?.to_vec();

        // The sample is taken as if the packet number were 4 bytes long.
        let sample_len = self.keys.header.sample_len();
        let sample = packet
            .get(pn_offset + 4..pn_offset + 4 + sample_len)?
            .to_vec();
        let (first, rest) = packet.split_first_mut()?;
        self.keys
            .header
            .decrypt_in_place(&sample, first, &mut rest[pn_offset - 1..pn_offset + 3])
            .ok()?;
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        let payload_at = pn_offset + pn_len;
        // The first packets of a connection are numbered from 0, so the truncated number is
        // the full one.
        let pn = packet[pn_offset..payload_at]
            .iter()
            .fold(0, |pn, b| (pn << 8) | u64::from(*b));
        let (header, payload) = packet.split_at_mut(payload_at);
        let len = self
            .keys
            .packet
            .decrypt_in_place(pn, header, payload)
            .ok()?
            .len();
        Some(packet[payload_at..payload_at + len].to_vec())
    }

    fn read_frames(&mut self, mut payload: &[u8]) {
        while let Some((&frame_type, rest)) = payload.split_first() {
            payload = rest;
            match frame_type {
                // PADDING, PING
                0x00 | 0x01 => {}
                // CRYPTO
                0x06 => {
                    let Some((offset, n)) = varint(payload) else {
                        return;
                    };
                    payload = &payload[n..];
                    let Some((len, n)) = varint(payload) else {
                        return;
                    };
                    payload = &payload[n..];
                    let (Ok(offset), Ok(len)) = (usize::try_from(offset), usize::try_from(len))
                    else {
                        return;
                    };
                    let Some(data) = payload.get(..len) else {
                        return;
                    };
                    self.add_crypto(offset, data);
                    payload = &payload[len..];
                }
                // Nothing else is expected before the server replies.
                _ => return,
            }
        }
    }

    fn add_crypto(&mut self, offset: usize, data: &[u8]) {
        self.pending.push((offset, data.to_vec()));
        while let Some(i) = self.pending.iter().position(|(offset, data)| {
            *offset <= self.hello.len() && offset + data.len() > self.hello.len()
        }) {
            let (offset, data) = self.pending.swap_remove(i);
            let start = self.hello.len() - offset;
            self.hello.extend_from_slice(&data[start..]);
        }
        let received = self.hello.len();
        self.pending
            .retain(|(offset, data)| offset + data.len() > received);
    }
}

fn varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1 << (first >> 6);
    let rest = buf.get(1..len)?;
    let value = rest
        .iter()
        .fold(u64::from(first & 0x3f), |v, b| (v << 8) | u64::from(*b));
    Some((value, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello whose key share is as large as X25519MLKEM768's and comes before the
    /// SNI, as randomized extension order can arrange.
    fn client_hello(sni: &str) -> Vec<u8> {
        let mut extensions = vec![0x00, 0x33];
        extensions.extend(1220u16.to_be_bytes());
        extensions.resize(extensions.len() + 1220, 0);
        let name = sni.as_bytes();
        extensions.extend([0x00, 0x00]);
        extensions.extend((name.len() as u16 + 5).to_be_bytes());
        extensions.extend((name.len() as u16 + 3).to_be_bytes());
        extensions.push(0x00);
        extensions.extend((name.len() as u16).to_be_bytes());
        extensions.extend(name);
        let mut body = vec![0x03, 0x03];
        body.extend([0; 32]);
        // Empty session ID, one cipher suite, null compression.
        body.extend([0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut hello = vec![0x01, 0x00];
        hello.extend((body.len() as u16).to_be_bytes());
        hello.extend(body);
        hello
    }

    fn crypto(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend((0x4000 | offset as u16).to_be_bytes());
        frame.extend((0x4000 | data.len() as u16).to_be_bytes());
        frame.extend(data);
        frame
    }

    /// A client Initial packet with a 1-byte packet number, padded to a 1200-byte datagram.
    fn initial(version: Version, dcid: &[u8], pn: u8, frames: &[u8]) -> Vec<u8> {
        let suite = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
        let keys = Keys::initial(version, suite, suite.quic.unwrap(), dcid, Side::Client).local;
        let (first, version) = match version {
            Version::V2 => (0xd0, QUIC_V2),
            _ => (0xc0, QUIC_V1),
        };
        let mut packet = vec![first];
        packet.extend(version.to_be_bytes());
        packet.push(dcid.len() as u8);
        packet.extend(dcid);
        // No source connection ID, no token.
        packet.extend([0, 0]);
        let mut payload = frames.to_vec();
        payload.resize(1150, 0);
        packet.extend((0x4000 | (1 + payload.len() + 16) as u16).to_be_bytes());
        let pn_offset = packet.len();
        packet.push(pn);
        let tag = keys
            .packet
            .encrypt_in_place(u64::from(pn), &packet, &mut payload)
            .unwrap();
        packet.extend(payload);
        packet.extend(tag.as_ref());
        let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
        let (first, rest) = packet.split_first_mut().unwrap();
        keys.header
            .encrypt_in_place(&sample, first, &mut rest[pn_offset - 1..pn_offset])
            .unwrap();
        packet
    }

    #[test]
    fn sni_from_a_client_hello_split_across_initial_packets() {
        let hello = client_hello("example.com");
        let (head, tail) = hello.split_at(1000);
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        for version in [Version::V1, Version::V2] {
            // Frames within a packet may arrive out of order and mixed with PINGs.
            let frames = [
                crypto(600, &head[600..]),
                vec![0x01],
                crypto(0, &head[..600]),
            ];
            let mut sniffer =
                QuicSniffer::new(&initial(version, &dcid, 0, &frames.concat())).unwrap();
            assert!(matches!(sniffer.sni(), QuicSni::Incomplete));
            sniffer.feed(&initial(version, &dcid, 1, &crypto(1000, tail)));
            assert!(matches!(sniffer.sni(), QuicSni::Found(sni) if sni == "example.com"));
        }
    }
}
