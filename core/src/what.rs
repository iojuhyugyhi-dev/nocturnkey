//! Telling what kind of PGP data something is, before doing anything with it.

use pgp::{
    composed::{Deserializable, DetachedSignature},
    types::Tag,
};

use crate::{certs, engine};

/// The numbers are part of the C interface. Never reuse one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum What {
    Unknown = 0,
    PublicKey = 1,
    PrivateKey = 2,
    /// A message that has to be opened with a private key.
    Locked = 3,
    /// Readable by anyone. It may be signed.
    Open = 4,
    /// Only the signature. The file that it belongs to is somewhere else.
    Signature = 5,
}

const BEGIN: &[u8] = b"-----BEGIN PGP ";
const END: &[u8] = b"-----END PGP ";
const DASHES: &[u8] = b"-----";

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Cuts a PGP block out of the text around it, because people copy more than
/// they need to. Gives back everything when there is no block.
pub fn trim(bytes: &[u8]) -> &[u8] {
    // The first bit is always set in binary data and never in text.
    if bytes.first().is_none_or(|b| b & 0x80 != 0) {
        return bytes;
    }
    let near = &bytes[..bytes.len().min(64 * 1024)];
    let Some(start) = find(near, BEGIN) else { return bytes };
    let block = &bytes[start..];
    // A signed text has two parts, and the signature comes last.
    let from = if is_signed_text(block) {
        match find(block, b"\n-----BEGIN PGP SIGNATURE-----") {
            Some(at) => at,
            None => return block,
        }
    } else {
        0
    };
    let Some(end) = find(&block[from..], END).map(|at| at + from + END.len()) else { return block };
    match find(&block[end..], DASHES) {
        Some(at) => &block[..end + at + DASHES.len()],
        None => block,
    }
}

/// Text that anyone can read, with a signature under it.
pub fn is_signed_text(block: &[u8]) -> bool {
    block.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----")
}

struct Outline {
    first: Tag,
    /// The packets fill the file exactly.
    is_whole: bool,
}

/// Walks over the packet headers, without looking at what's in them. Gives
/// nothing if this can't be PGP data.
fn outline(bytes: &[u8]) -> Option<Outline> {
    let mut first = None;
    let mut at = 0;
    while at < bytes.len() {
        let head = bytes[at];
        if head & 0x80 == 0 {
            return None;
        }
        at += 1;
        let is_new = head & 0x40 != 0;
        let tag = Tag::from(if is_new { head & 0x3f } else { (head >> 2) & 0x0f });
        let mut start = None;
        let is_complete = if is_new {
            loop {
                let Some((length, is_last)) = new_length(bytes, &mut at) else { break false };
                start = start.or(Some(at));
                at = at.saturating_add(length);
                if at > bytes.len() {
                    break false;
                }
                if is_last {
                    break true;
                }
            }
        } else {
            let size = match head & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => 0,
            };
            match bytes.get(at..at + size) {
                None => false,
                Some(length) => {
                    at += size;
                    start = Some(at);
                    // Without a length, the packet goes on to the end.
                    at = if size == 0 {
                        bytes.len()
                    } else {
                        at.saturating_add(length.iter().fold(0, |n, b| n << 8 | usize::from(*b)))
                    };
                    at <= bytes.len()
                }
            }
        };
        if first.is_none() {
            if !starts_right(tag, bytes.get(start?..).unwrap_or_default()) {
                return None;
            }
            first = Some(tag);
        }
        if !is_complete {
            return first.map(|first| Outline { first, is_whole: false });
        }
    }
    first.map(|first| Outline { first, is_whole: true })
}

/// One length in the newer style, and whether it's the last one of its packet.
fn new_length(bytes: &[u8], at: &mut usize) -> Option<(usize, bool)> {
    let one = usize::from(*bytes.get(*at)?);
    let (size, length, is_last) = match one {
        0..=191 => (1, one, true),
        192..=223 => (2, ((one - 192) << 8) + usize::from(*bytes.get(*at + 1)?) + 192, true),
        224..=254 => (1, 1 << (one & 0x1f), false),
        _ => {
            let four = bytes.get(*at + 1..*at + 5)?;
            (5, four.iter().fold(0, |n, b| n << 8 | usize::from(*b)), true)
        }
    };
    *at += size;
    Some((length, is_last))
}

/// Whether the inside of a packet starts the way it should.
fn starts_right(tag: Tag, body: &[u8]) -> bool {
    let Some(&first) = body.first() else { return false };
    match tag {
        Tag::PublicKeyEncryptedSessionKey | Tag::OnePassSignature => matches!(first, 3 | 6),
        Tag::SymKeyEncryptedSessionKey => matches!(first, 4..=6),
        Tag::Signature => matches!(first, 2..=6),
        Tag::PublicKey | Tag::SecretKey => matches!(first, 2..=6),
        // The kind of compression.
        Tag::CompressedData => first <= 3,
        // The kind of text.
        Tag::LiteralData => matches!(first, b'b' | b't' | b'u' | b'l' | b'1' | b'm'),
        Tag::Marker => body.starts_with(b"PGP"),
        _ => false,
    }
}

pub fn identify(bytes: &[u8]) -> What {
    let block = trim(bytes);
    if is_signed_text(block) {
        return What::Open;
    }
    if let Some(kind) = block.strip_prefix(BEGIN) {
        if kind.starts_with(b"PUBLIC KEY") {
            return What::PublicKey;
        }
        if kind.starts_with(b"PRIVATE KEY") {
            return What::PrivateKey;
        }
        if kind.starts_with(b"SIGNATURE") {
            return What::Signature;
        }
    } else {
        // Binary. Any file can end up here, and the library is made to skip what
        // it doesn't know, so it would find "messages" in photos. This looks at
        // the outline first.
        let Some(outline) = outline(block) else { return What::Unknown };
        let whole = outline.is_whole;
        match outline.first {
            Tag::PublicKey if certs::parse_public(block).is_ok() => return What::PublicKey,
            Tag::SecretKey if certs::parse_secret(block).is_ok() => return What::PrivateKey,
            Tag::Signature if whole && DetachedSignature::from_bytes(block).is_ok() => {
                return What::Signature;
            }
            // A locked message that was cut short still counts as one, so that
            // the user hears that it's damaged.
            Tag::PublicKeyEncryptedSessionKey | Tag::SymKeyEncryptedSessionKey => {}
            Tag::Signature
            | Tag::OnePassSignature
            | Tag::CompressedData
            | Tag::LiteralData
            | Tag::Marker
                if whole => {}
            _ => return What::Unknown,
        }
    }
    match engine::parse_message(block) {
        Ok(m) if m.is_encrypted() => What::Locked,
        Ok(_) => What::Open,
        Err(_) => What::Unknown,
    }
}
