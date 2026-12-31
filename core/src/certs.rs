//! Which public keys may be used, and for what.

use pgp::{
    composed::{Deserializable, SignedPublicKey, SignedPublicSubKey, SignedSecretKey},
    crypto::public_key::PublicKeyAlgorithm as Alg,
    packet::{Signature, SignatureType},
    types::{
        ExpirationDuration, KeyDetails, KeyVersion, PublicParams, Tag, Timestamp, VerifyingKey,
    },
};

use pgp::ser::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    engine::{Error, Result},
    passwords, what,
};

/// Facts about a key that the app shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub name: String,
    pub fingerprint: String,
    pub created: u32,
    pub version: u8,
    /// Messages to this key resist quantum computers.
    pub quantum_encryption: bool,
    /// Signatures by this key resist quantum computers.
    pub quantum_signing: bool,
    pub can_encrypt: bool,
    pub expired: bool,
    pub revoked: bool,
}

impl KeyInfo {
    /// Only a key that is quantum-resistant for both jobs earns the label.
    pub fn quantum_resistant(&self) -> bool {
        self.quantum_encryption && self.quantum_signing
    }
}

/// Real keys are at most a few dozen kilobytes. Flooded ones can be huge.
const MAX_KEY_BYTES: usize = 2 * 1024 * 1024;

pub fn parse_public(bytes: &[u8]) -> Result<SignedPublicKey> {
    owners_view(read_public(bytes)?)
}

fn read_public(bytes: &[u8]) -> Result<SignedPublicKey> {
    if bytes.len() > MAX_KEY_BYTES {
        return Err(Error::TooLarge);
    }
    let (cert, _) = SignedPublicKey::from_reader_single(what::trim(bytes)).map_err(|_| Error::Malformed)?;
    Ok(cert)
}

/// Joins two copies of the same key. Nothing the owner signed gets lost, so a
/// retired key stays retired even when an older copy arrives later.
pub fn merge(old: &[u8], new: &[u8]) -> Result<SignedPublicKey> {
    fn add<T: PartialEq + Clone>(to: &mut Vec<T>, from: &[T]) {
        for item in from {
            if !to.contains(item) {
                to.push(item.clone());
            }
        }
    }
    let (mut cert, other) = (read_public(old)?, read_public(new)?);
    if cert.primary_key.fingerprint() != other.primary_key.fingerprint() {
        return Err(Error::DifferentKey);
    }
    add(&mut cert.details.revocation_signatures, &other.details.revocation_signatures);
    add(&mut cert.details.direct_signatures, &other.details.direct_signatures);
    for user in &other.details.users {
        match cert.details.users.iter_mut().find(|u| u.id.id() == user.id.id()) {
            Some(mine) => add(&mut mine.signatures, &user.signatures),
            None => cert.details.users.push(user.clone()),
        }
    }
    for sub in &other.public_subkeys {
        let print = sub.key.fingerprint();
        match cert.public_subkeys.iter_mut().find(|s| s.key.fingerprint() == print) {
            Some(mine) => add(&mut mine.signatures, &sub.signatures),
            None => cert.public_subkeys.push(sub.clone()),
        }
    }
    owners_view(cert)
}

/// Twelve words that stand for a key, 132 bits in all, for reading out loud.
///
/// They are the first 132 bits of the SHA-256 of the text below, the key's
/// version, and the body of its main public key packet, cut into 11-bit
/// numbers from the front. Each number picks a word from the BIP 39 list.
pub fn safety_words(cert: &SignedPublicKey) -> Result<Vec<&'static str>> {
    let mut hash = Sha256::new();
    hash.update(b"Nocturnkey safety words 1");
    hash.update([u8::from(cert.primary_key.version())]);
    hash.update(cert.primary_key.to_bytes().map_err(|_| Error::Engine)?);
    let hash = hash.finalize();
    let words = passwords::list();
    Ok((0..12)
        .map(|i| {
            let index = (i * 11..(i + 1) * 11)
                .fold(0usize, |n, bit| n << 1 | (hash[bit / 8] >> (7 - bit % 8) & 1) as usize);
            words[index]
        })
        .collect())
}

pub fn parse_secret(bytes: &[u8]) -> Result<SignedSecretKey> {
    if bytes.len() > MAX_KEY_BYTES {
        return Err(Error::TooLarge);
    }
    let (key, _) = SignedSecretKey::from_reader_single(bytes).map_err(|_| Error::Malformed)?;
    owners_view(key.to_public_key())?;
    Ok(key)
}

/// Keeps only what the owner of the key really signed. Anyone can attach extra
/// signatures or names to a public key, so everything else is ignored: it
/// can't add anything, and it can't make a good key unusable either.
fn owners_view(mut cert: SignedPublicKey) -> Result<SignedPublicKey> {
    let owner = cert.primary_key.clone();
    let details = &mut cert.details;
    details.revocation_signatures.retain(|s| s.verify_key(&owner).is_ok());
    details.direct_signatures.retain(|s| s.verify_key(&owner).is_ok());
    details.user_attributes.clear();
    details.users.retain_mut(|user| {
        let id = &user.id;
        user.signatures.retain(|s| s.verify_certification(&owner, Tag::UserId, id).is_ok());
        let withdrawn =
            user.signatures.iter().any(|s| s.typ() == Some(SignatureType::CertRevocation));
        !withdrawn && !user.signatures.is_empty()
    });
    cert.public_subkeys.retain_mut(|sub| {
        let key = &sub.key;
        sub.signatures.retain(|s| {
            if s.verify_subkey_binding(&owner, key).is_err() {
                return false;
            }
            // A signing subkey has to agree that it belongs here.
            let signs = s.typ() == Some(SignatureType::SubkeyBinding) && s.key_flags().sign();
            !signs
                || s.embedded_signature()
                    .is_some_and(|back| back.verify_primary_key_binding(key, &owner).is_ok())
        });
        !sub.signatures.is_empty()
    });
    cert.verify_bindings().map_err(|_| Error::Malformed)?;
    Ok(cert)
}

fn is_quantum_encryption(alg: Alg) -> bool {
    matches!(alg, Alg::MlKem768X25519 | Alg::MlKem1024X448)
}

fn is_quantum_signing(alg: Alg) -> bool {
    matches!(
        alg,
        Alg::MlDsa65Ed25519
            | Alg::MlDsa87Ed448
            | Alg::SlhDsaShake128s
            | Alg::SlhDsaShake128f
            | Alg::SlhDsaShake256s
    )
}

fn newest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| s.created().map(Timestamp::as_secs).unwrap_or(0))
}

/// The self-signature whose settings (expiry, features) apply to the whole key.
fn primary_settings(cert: &SignedPublicKey) -> Option<&Signature> {
    let direct = newest(
        cert.details.direct_signatures.iter().filter(|s| s.typ() == Some(SignatureType::Key)),
    );
    if cert.primary_key.version() == KeyVersion::V6 {
        return direct;
    }
    let users = newest(
        cert.details
            .users
            .iter()
            .flat_map(|u| u.signatures.iter())
            .filter(|s| s.is_certification()),
    );
    newest(direct.into_iter().chain(users))
}

fn past_expiry(created: Timestamp, sig: Option<&Signature>, now: u32) -> bool {
    match sig.and_then(|s| s.key_expiration_time()) {
        Some(ExpirationDuration::Expiring { duration }) => {
            now >= created.as_secs().saturating_add(duration.get())
        }
        _ => false,
    }
}

fn revoked(cert: &SignedPublicKey) -> bool {
    // Only real ones are left after `owners_view`.
    !cert.details.revocation_signatures.is_empty()
}

fn expired(cert: &SignedPublicKey, now: u32) -> bool {
    past_expiry(cert.primary_key.created_at(), primary_settings(cert), now)
}

fn subkey_binding(sub: &SignedPublicSubKey) -> Option<&Signature> {
    if sub.signatures.iter().any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)) {
        return None;
    }
    newest(sub.signatures.iter().filter(|s| s.typ() == Some(SignatureType::SubkeyBinding)))
}

/// RSA keys under 2048 bits and algorithms that nobody should use today.
fn too_weak(params: &PublicParams) -> bool {
    match params {
        PublicParams::RSA(rsa) => {
            // Encoded as modulus then exponent, with about 7 bytes besides the modulus.
            (rsa.write_len().saturating_sub(7)) * 8 < 2040
        }
        PublicParams::DSA(_) | PublicParams::Elgamal(_) | PublicParams::Unknown { .. } => true,
        _ => false,
    }
}

/// The subkey to lock a message with. Quantum-resistant ones come first.
pub fn encryption_subkey(cert: &SignedPublicKey, now: u32) -> Result<&SignedPublicSubKey> {
    if revoked(cert) {
        return Err(Error::KeyRevoked);
    }
    if expired(cert, now) {
        return Err(Error::KeyExpired);
    }
    let mut saw_expired = false;
    let mut best: Option<(&SignedPublicSubKey, u32)> = None;
    for sub in &cert.public_subkeys {
        let Some(binding) = subkey_binding(sub) else { continue };
        let flags = binding.key_flags();
        if !(flags.encrypt_comms() || flags.encrypt_storage())
            || !sub.key.algorithm().can_encrypt()
            || too_weak(sub.key.public_params())
        {
            continue;
        }
        if past_expiry(sub.key.created_at(), Some(binding), now) {
            saw_expired = true;
            continue;
        }
        let created = sub.key.created_at().as_secs();
        let better = match best {
            None => true,
            Some((old, old_created)) => {
                let (a, b) = (
                    is_quantum_encryption(sub.key.algorithm()),
                    is_quantum_encryption(old.key.algorithm()),
                );
                (a && !b) || (a == b && created > old_created)
            }
        };
        if better {
            best = Some((sub, created));
        }
    }
    match best {
        Some((sub, _)) => Ok(sub),
        None if saw_expired => Err(Error::KeyExpired),
        None => Err(Error::CannotEncryptTo),
    }
}

pub fn accepts_modern_container(cert: &SignedPublicKey) -> bool {
    primary_settings(cert).and_then(|s| s.features()).is_some_and(|f| f.seipd_v2())
}

/// Every key on this cert that may have made a signature: the main one, and
/// any signing subkey whose owner also signed it back.
pub fn verifying_keys(cert: &SignedPublicKey) -> Vec<&dyn VerifyingKey> {
    let mut keys: Vec<&dyn VerifyingKey> = Vec::new();
    // Very old keys don't say what they are for. Then the main key may sign.
    let primary_signs = primary_settings(cert).is_none_or(|s| {
        let f = s.key_flags();
        f.sign() || !(f.certify() || f.encrypt_comms() || f.encrypt_storage())
    });
    if primary_signs && !too_weak(cert.primary_key.public_params()) {
        keys.push(&cert.primary_key);
    }
    for sub in &cert.public_subkeys {
        let ok = subkey_binding(sub)
            .is_some_and(|b| b.key_flags().sign() && b.embedded_signature().is_some());
        if ok && !too_weak(sub.key.public_params()) {
            keys.push(&sub.key);
        }
    }
    keys
}

pub fn info(cert: &SignedPublicKey, now: u32) -> KeyInfo {
    let sub = encryption_subkey(cert, now);
    // For labels, look at the best subkey even when the key has expired.
    let quantum_encryption = match &sub {
        Ok(s) => is_quantum_encryption(s.key.algorithm()),
        Err(_) => false,
    };
    let name = cert
        .details
        .users
        .iter()
        .find(|u| u.is_primary())
        .or(cert.details.users.first())
        .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
        .unwrap_or_default();
    KeyInfo {
        name,
        fingerprint: cert.primary_key.fingerprint().to_string(),
        created: cert.primary_key.created_at().as_secs(),
        version: cert.primary_key.version().into(),
        quantum_encryption,
        quantum_signing: is_quantum_signing(cert.primary_key.algorithm()),
        can_encrypt: sub.is_ok(),
        expired: expired(cert, now) || matches!(sub, Err(Error::KeyExpired)),
        revoked: revoked(cert),
    }
}
