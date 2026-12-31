//! The moving code: a public key as an endless series of QR codes.
//!
//! A quantum-resistant key is far too big for one QR code. The key is cut into
//! pieces, and RaptorQ (RFC 6330) turns those into as many different frames as
//! needed. Any frames will do, in any order, as long as there are enough of
//! them, so a frame that the camera misses never has to be waited for.
//!
//! A frame is text in base 45, which QR codes store tightly. Inside it:
//! `VK`, format 1, contents 1 (public key), length (3 bytes), the first 8 bytes
//! of the SHA-256 of the whole, then a RaptorQ packet.

use std::collections::HashSet;

use qrcodegen::{QrCode, QrCodeEcc, QrSegment, Version};
use raptorq::{Decoder, EncodingPacket, ObjectTransmissionInformation, SourceBlockEncoder};
use sha2::{Digest, Sha256};

use crate::engine::{Error, Result};

const MAGIC: [u8; 4] = [b'V', b'K', 1, 1];
const HEADER: usize = 15;
const PACKET_ID: usize = 4;
/// Bigger keys have to be sent as a file.
pub const MAX_BYTES: usize = 64 * 1024;
/// After this many frames the series starts over.
const ROUND: u32 = 1 << 16;

/// Fine codes hold more. Coarse ones are easier for an old or shaky camera.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grain {
    Fine,
    Coarse,
}

impl Grain {
    fn piece(self) -> u16 {
        match self {
            Grain::Fine => 480,
            Grain::Coarse => 240,
        }
    }
    fn version(self) -> Version {
        Version::new(match self {
            Grain::Fine => 15,
            Grain::Coarse => 10,
        })
    }
}

fn plan(length: usize, piece: u16) -> ObjectTransmissionInformation {
    ObjectTransmissionInformation::new(length as u64, piece, 1, 1, 8)
}

fn short_hash(data: &[u8]) -> [u8; 8] {
    Sha256::digest(data)[..8].try_into().expect("8 of 32 bytes")
}

pub struct Sender {
    header: [u8; HEADER],
    grain: Grain,
    source: Vec<EncodingPacket>,
    encoder: SourceBlockEncoder,
}

impl Sender {
    pub fn new(data: &[u8], grain: Grain) -> Result<Self> {
        if data.is_empty() {
            return Err(Error::Malformed);
        }
        if data.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        let mut header = [0u8; HEADER];
        header[..4].copy_from_slice(&MAGIC);
        header[4..7].copy_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
        header[7..].copy_from_slice(&short_hash(data));
        let encoder = raptorq::Encoder::new(data, plan(data.len(), grain.piece()))
            .get_block_encoders()
            .first()
            .ok_or(Error::Engine)?
            .clone();
        Ok(Self { header, grain, source: encoder.source_packets(), encoder })
    }

    /// The fewest frames that can carry the whole key.
    pub fn parts(&self) -> u32 {
        self.source.len() as u32
    }

    pub fn text(&self, index: u32) -> String {
        let index = index % ROUND;
        let packet = match self.source.get(index as usize) {
            Some(p) => p.serialize(),
            None => self.encoder.repair_packets(index - self.parts(), 1)[0].serialize(),
        };
        to_base45(&[&self.header[..], &packet].concat())
    }

    /// The code's width, and one byte for each square: 1 is dark.
    pub fn frame(&self, index: u32) -> Result<(usize, Vec<u8>)> {
        let segment = QrSegment::make_alphanumeric(&self.text(index));
        let version = self.grain.version();
        let code = QrCode::encode_segments_advanced(
            &[segment],
            QrCodeEcc::Low,
            version,
            version,
            None,
            false,
        )
        .map_err(|_| Error::Engine)?;
        let size = code.size();
        let squares = (0..size)
            .flat_map(|y| (0..size).map(move |x| (x, y)))
            .map(|(x, y)| code.get_module(x, y) as u8)
            .collect();
        Ok((size as usize, squares))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// Some other QR code, or a damaged frame.
    NotOurs,
    /// Different frames so far, and how many it takes at least.
    Progress(u32, u32),
    Done,
}

struct Transfer {
    header: [u8; HEADER],
    piece: u16,
    decoder: Decoder,
    seen: HashSet<Vec<u8>>,
    need: u32,
}

/// Puts the key together again from whatever frames the camera sees.
#[derive(Default)]
pub struct Collector {
    transfer: Option<Transfer>,
    finished: Option<Vec<u8>>,
}

impl Collector {
    pub fn add(&mut self, text: &[u8]) -> Heard {
        if self.finished.is_some() {
            return Heard::Done;
        }
        let Some(frame) = from_base45(text) else {
            return Heard::NotOurs;
        };
        if frame.len() <= HEADER + PACKET_ID || frame[..4] != MAGIC {
            return Heard::NotOurs;
        }
        let header: [u8; HEADER] = frame[..HEADER].try_into().expect("length was checked");
        let length = u32::from_be_bytes([0, header[4], header[5], header[6]]) as usize;
        let packet = &frame[HEADER..];
        let piece = (packet.len() - PACKET_ID) as u16;
        if length == 0
            || length > MAX_BYTES
            || (piece != Grain::Fine.piece() && piece != Grain::Coarse.piece())
            // Everything is in block 0, so any other number is not from us.
            || packet[0] != 0
        {
            return Heard::NotOurs;
        }
        // A different key, or the same one drawn differently: start over.
        if self.transfer.as_ref().is_none_or(|t| t.header != header || t.piece != piece) {
            self.transfer = Some(Transfer {
                header,
                piece,
                decoder: Decoder::new(plan(length, piece)),
                seen: HashSet::new(),
                need: length.div_ceil(piece as usize) as u32,
            });
        }
        let transfer = self.transfer.as_mut().expect("just set");
        if !transfer.seen.insert(packet[..PACKET_ID].to_vec()) {
            return Heard::Progress(transfer.seen.len() as u32, transfer.need);
        }
        if let Some(data) = transfer.decoder.decode(EncodingPacket::deserialize(packet)) {
            let good = data.len() == length && short_hash(&data) == header[7..];
            self.transfer = None;
            if good {
                self.finished = Some(data);
                return Heard::Done;
            }
            return Heard::NotOurs;
        }
        // Give up on a transfer that makes no sense, so memory can't fill up.
        if transfer.seen.len() as u32 > transfer.need * 4 + 100 {
            self.transfer = None;
            return Heard::NotOurs;
        }
        Heard::Progress(transfer.seen.len() as u32, transfer.need)
    }

    pub fn take(&mut self) -> Option<Vec<u8>> {
        self.finished.take()
    }
}

const ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// RFC 9285.
fn to_base45(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 3 / 2 + 2);
    for pair in data.chunks(2) {
        let (mut n, digits) = match *pair {
            [a, b] => (a as usize * 256 + b as usize, 3),
            [a] => (a as usize, 2),
            _ => unreachable!(),
        };
        for _ in 0..digits {
            out.push(ALPHABET[n % 45] as char);
            n /= 45;
        }
    }
    out
}

fn from_base45(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() > 4096 || text.len() % 3 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 2 / 3);
    for group in text.chunks(3) {
        let mut n = 0usize;
        for &c in group.iter().rev() {
            n = n * 45 + ALPHABET.iter().position(|&a| a == c)?;
        }
        if group.len() == 3 {
            out.extend_from_slice(&u16::try_from(n).ok()?.to_be_bytes());
        } else {
            out.push(u8::try_from(n).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base45_matches_the_standard() {
        for (plain, coded) in [("AB", "BB8"), ("Hello!!", "%69 VD92EX0"), ("base-45", "UJCLQE7W581"), ("ietf!", "QED8WEX0")] {
            assert_eq!(to_base45(plain.as_bytes()), coded);
            assert_eq!(from_base45(coded.as_bytes()).unwrap(), plain.as_bytes());
        }
        for bad in ["GGW", "::", "A", "ab8", "BB8\n"] {
            assert_eq!(from_base45(bad.as_bytes()), None, "{bad}");
        }
    }
}
