//! Making keys, locking, opening, signing and checking.

use std::io::Read;

use pgp::{
    composed::{
        ArmorOptions, CleartextSignedMessage, Deserializable, DetachedSignature, EncryptionCaps,
        KeyType, Message, MessageBuilder, SecretKeyParamsBuilder, SignedPublicKey,
        SignedSecretKey, SubkeyParamsBuilder, SubpacketConfig,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        ecc_curve::ECCCurve,
        hash::HashAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    packet::{
        RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
    },
    ser::Serialize,
    types::{
        Fingerprint, KeyDetails, KeyVersion, Password, S2kParams, SecretParams, SigningKey, StringToKey,
        Timestamp,
    },
};
use rand::Rng;
use zeroize::Zeroizing;

use crate::{
    certs::{self, KeyInfo},
    passwords, what,
};

/// The numbers are part of the C interface. Never reuse one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    Malformed = 1,
    WrongPassword = 2,
    NotForYou = 3,
    Altered = 4,
    Unsupported = 5,
    Engine = 6,
    TooLarge = 7,
    KeyExpired = 8,
    KeyRevoked = 9,
    CannotEncryptTo = 10,
    NotEncrypted = 11,
    Panic = 12,
    WeakPassword = 13,
    DifferentKey = 14,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Quantum,
    Classic,
}

#[derive(Debug)]
pub struct NewKey {
    pub secret: Zeroizing<Vec<u8>>,
    pub public: Vec<u8>,
}

/// Who signed something, if anyone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signed {
    No,
    /// Position of the signer in the list of known keys.
    By(usize),
    /// Signed, but by a key that wasn't in the list.
    ByUnknown,
}

#[derive(Debug)]
pub struct Opened {
    /// Empty when a separate signature was checked.
    pub data: Zeroizing<Vec<u8>>,
    pub signed: Signed,
    /// When the signer says it was signed. 0 if nobody did.
    pub signed_at: u32,
    /// The signer wrote it for somebody else, who then passed it on.
    pub for_others: bool,
}

/// Whole messages are held in memory. Bigger files get streamed in a later step.
pub const MAX_BYTES: u64 = 256 * 1024 * 1024;
/// 2^19 KiB is 512 MiB. A key file that asks for more could crash the phone.
const MAX_ARGON_EXP: u8 = 19;
pub const DEFAULT_ARGON_EXP: u8 = 16;

pub fn now() -> u32 {
    Timestamp::now().as_secs()
}

fn password(bytes: &[u8]) -> Password {
    bytes.into()
}

fn argon(exp: u8) -> S2kParams {
    let mut rng = rand::rng();
    let mut nonce = vec![0u8; 15];
    rng.fill_bytes(&mut nonce);
    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    S2kParams::Aead {
        sym_alg: SymmetricKeyAlgorithm::AES256,
        aead_mode: AeadAlgorithm::Ocb,
        s2k: StringToKey::Argon2 { salt, t: 3, p: 4, m_enc: exp },
        nonce: nonce.into(),
    }
}

/// `argon_exp` is the memory used to stretch the password: 2^exp KiB.
pub fn make_key(name: &str, pw: &[u8], kind: Kind, argon_exp: u8) -> Result<NewKey> {
    if !(DEFAULT_ARGON_EXP..=MAX_ARGON_EXP).contains(&argon_exp) || pw.is_empty() {
        return Err(Error::Unsupported);
    }
    if !passwords::strong_enough(pw, name) {
        return Err(Error::WeakPassword);
    }
    let mut rng = rand::rng();
    let (version, signing, encryption) = match kind {
        Kind::Quantum => (KeyVersion::V6, KeyType::MlDsa65Ed25519, KeyType::MlKem768X25519),
        Kind::Classic => (
            KeyVersion::V4,
            KeyType::Ed25519Legacy,
            KeyType::ECDH(ECCCurve::Curve25519Legacy),
        ),
    };
    let subkey = SubkeyParamsBuilder::default()
        .version(version)
        .key_type(encryption)
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false)
        .build()
        .map_err(|_| Error::Engine)?;
    let mut params = SecretKeyParamsBuilder::default();
    params
        .version(version)
        .key_type(signing)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(name.to_owned())
        // Without these, GnuPG 2.4 falls back to SHA-1 when it answers.
        .preferred_symmetric_algorithms(vec![SymmetricKeyAlgorithm::AES256].into())
        .preferred_hash_algorithms(vec![HashAlgorithm::Sha512, HashAlgorithm::Sha256].into())
        .subkeys(vec![subkey]);
    let mut key = params
        .build()
        .map_err(|_| Error::Engine)?
        .generate(&mut rng)
        .map_err(|_| Error::Engine)?;
    let public = key.to_public_key().to_bytes().map_err(|_| Error::Engine)?;

    let secret = lock_key(&mut key, pw, || argon(argon_exp))?;
    Ok(NewKey { secret, public })
}

/// Each part of the key gets its own salt, so `params` is asked again for each.
fn lock_key(
    key: &mut SignedSecretKey,
    pw: &[u8],
    params: impl Fn() -> S2kParams,
) -> Result<Zeroizing<Vec<u8>>> {
    let pw = password(pw);
    key.primary_key.set_password_with_s2k(&pw, params()).map_err(|_| Error::Engine)?;
    for sub in &mut key.secret_subkeys {
        sub.key.set_password_with_s2k(&pw, params()).map_err(|_| Error::Engine)?;
    }
    Ok(Zeroizing::new(key.to_bytes().map_err(|_| Error::Engine)?))
}

/// Changes the password. Also used to bring in a key from another program, so
/// that it gets the same strong password lock as the keys made here.
pub fn relock(secret: &[u8], old: &[u8], new: &[u8], argon_exp: u8) -> Result<Zeroizing<Vec<u8>>> {
    if !(DEFAULT_ARGON_EXP..=MAX_ARGON_EXP).contains(&argon_exp) {
        return Err(Error::Unsupported);
    }
    let mut key = unlock(secret, old)?;
    let name = certs::info(&key.to_public_key(), now()).name;
    if !passwords::strong_enough(new, &name) {
        return Err(Error::WeakPassword);
    }
    lock_key(&mut key, new, || argon(argon_exp))
}

/// The public key with a signed statement that nobody should use it any more.
/// `planned` is for a key that is simply being replaced. Otherwise the notice
/// gives no reason, which tells programs to distrust everything it ever signed.
pub fn retire(secret: &[u8], pw: &[u8], planned: bool) -> Result<Vec<u8>> {
    let key = unlock(secret, pw)?;
    let mut rng = rand::rng();
    let mut config =
        SignatureConfig::from_key(&mut rng, &key.primary_key, SignatureType::KeyRevocation)
            .map_err(|_| Error::Engine)?;
    let (code, words) = if planned {
        (RevocationCode::KeyRetired, "This key is no longer used.")
    } else {
        (RevocationCode::NoReason, "Do not use this key.")
    };
    let mut details = vec![
        SubpacketData::SignatureCreationTime(Timestamp::now()),
        SubpacketData::IssuerFingerprint(key.primary_key.fingerprint()),
        SubpacketData::RevocationReason(code, words.as_bytes().to_vec().into()),
    ];
    if key.primary_key.version() == KeyVersion::V4 {
        details.push(SubpacketData::IssuerKeyId(key.primary_key.legacy_key_id()));
    }
    config.hashed_subpackets = details
        .into_iter()
        .map(|d| Subpacket::regular(d).map_err(|_| Error::Engine))
        .collect::<Result<_>>()?;
    let mut public = key.to_public_key();
    let notice = config
        .sign_key(&key.primary_key, &Password::empty(), &public.primary_key)
        .map_err(|_| Error::Engine)?;
    public.details.revocation_signatures.push(notice);
    let bytes = public.to_bytes().map_err(|_| Error::Engine)?;
    // Never hand out a notice that wouldn't work.
    if !inspect(&bytes, now())?.revoked {
        return Err(Error::Engine);
    }
    Ok(bytes)
}

/// The private key as text, still locked. `older_software` swaps the password
/// lock for one that GnuPG can read, which is easier to guess against.
pub fn export_secret(secret: &[u8], pw: &[u8], older_software: bool) -> Result<Zeroizing<Vec<u8>>> {
    let mut key = unlock(secret, pw)?;
    let locked = if older_software {
        if key.primary_key.version() != KeyVersion::V4 {
            return Err(Error::Unsupported);
        }
        lock_key(&mut key, pw, || {
            let mut iv = vec![0u8; 16];
            let mut rng = rand::rng();
            rng.fill_bytes(&mut iv);
            S2kParams::Cfb {
                sym_alg: SymmetricKeyAlgorithm::AES256,
                s2k: StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, 255),
                iv: iv.into(),
            }
        })?
    } else {
        Zeroizing::new(secret.to_vec())
    };
    let key = certs::parse_secret(&locked)?;
    let text = key.to_armored_bytes(ArmorOptions::default()).map_err(|_| Error::Engine)?;
    Ok(Zeroizing::new(text))
}

/// True for a file that holds a private key.
pub fn holds_secret(bytes: &[u8]) -> bool {
    certs::parse_secret(bytes).is_ok()
}

fn check_stretching(params: &SecretParams) -> Result<()> {
    if let SecretParams::Encrypted(enc) = params
        && let S2kParams::Aead { s2k, .. }
        | S2kParams::Cfb { s2k, .. }
        | S2kParams::MalleableCfb { s2k, .. } = enc.string_to_key_params()
        && let StringToKey::Argon2 { m_enc, .. } = s2k
        && *m_enc > MAX_ARGON_EXP
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

/// Opens every part of a private key, so later steps can't mistake a wrong
/// password for some other problem.
fn unlock(bytes: &[u8], pw: &[u8]) -> Result<SignedSecretKey> {
    let mut key = certs::parse_secret(bytes)?;
    check_stretching(key.primary_key.secret_params())?;
    for sub in &key.secret_subkeys {
        check_stretching(sub.key.secret_params())?;
    }
    let pw = password(pw);
    let locked = matches!(key.primary_key.secret_params(), SecretParams::Encrypted(_))
        || key.secret_subkeys.iter().any(|s| matches!(s.key.secret_params(), SecretParams::Encrypted(_)));
    if !locked {
        return Ok(key);
    }
    key.primary_key.remove_password(&pw).map_err(|_| Error::WrongPassword)?;
    for sub in &mut key.secret_subkeys {
        sub.key.remove_password(&pw).map_err(|_| Error::WrongPassword)?;
    }
    Ok(key)
}

pub fn check_password(secret: &[u8], pw: &[u8]) -> Result<()> {
    unlock(secret, pw).map(|_| ())
}

pub fn public_part(secret: &[u8]) -> Result<Vec<u8>> {
    certs::parse_secret(secret)?.to_public_key().to_bytes().map_err(|_| Error::Engine)
}

/// Works for public and private keys, in text or binary form.
pub fn inspect(bytes: &[u8], now: u32) -> Result<KeyInfo> {
    match certs::parse_public(bytes) {
        Ok(cert) => Ok(certs::info(&cert, now)),
        Err(_) => Ok(certs::info(&certs::parse_secret(bytes)?.to_public_key(), now)),
    }
}

pub struct Encrypt<'a> {
    pub recipients: &'a [&'a [u8]],
    /// Private key and password. `None` sends the message unsigned.
    pub signer: Option<(&'a [u8], &'a [u8])>,
    pub hide_recipients: bool,
    pub armor: bool,
}

pub fn encrypt(data: &[u8], how: &Encrypt, now: u32) -> Result<Vec<u8>> {
    if data.len() as u64 > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    if how.recipients.is_empty() {
        return Err(Error::CannotEncryptTo);
    }
    let certs: Vec<SignedPublicKey> =
        how.recipients.iter().map(|r| certs::parse_public(r)).collect::<Result<_>>()?;
    let keys = certs
        .iter()
        .map(|c| certs::encryption_subkey(c, now))
        .collect::<Result<Vec<_>>>()?;
    let signer = how.signer.map(|(key, pw)| unlock(key, pw)).transpose()?;
    let modern = certs.iter().all(certs::accepts_modern_container);
    // The signature names who the message is for, so that nobody can pass it on
    // as if it had been written to someone else. When recipients are hidden,
    // they shouldn't learn about each other either.
    let named: Vec<Fingerprint> = if how.hide_recipients && certs.len() > 1 {
        Vec::new()
    } else {
        certs.iter().map(|c| c.primary_key.fingerprint()).collect()
    };

    let mut rng = rand::rng();
    // The file name inside the message is always left empty.
    let start = MessageBuilder::from_bytes("", data.to_vec());
    macro_rules! finish {
        ($builder:expr) => {{
            let mut builder = $builder;
            for key in &keys {
                let added = if how.hide_recipients {
                    builder.encrypt_to_key_anonymous(&mut rng, &key.key).map(|_| ())
                } else {
                    builder.encrypt_to_key(&mut rng, &key.key).map(|_| ())
                };
                added.map_err(|_| Error::Engine)?;
            }
            if let Some(signer) = &signer {
                let hash = signer.primary_key.hash_alg();
                let details = signature_details(signer, &named)?;
                builder.sign_with_subpackets(
                    &signer.primary_key,
                    Password::empty(),
                    hash,
                    details,
                );
            }
            if how.armor {
                builder
                    .to_armored_string(&mut rng, ArmorOptions::default())
                    .map(String::into_bytes)
            } else {
                builder.to_vec(&mut rng)
            }
            .map_err(|_| Error::Engine)
        }};
    }
    if modern {
        finish!(start.seipd_v2(
            &mut rng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::C64KiB
        ))
    } else {
        finish!(start.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256))
    }
}

fn signature_details(
    signer: &SignedSecretKey,
    recipients: &[Fingerprint],
) -> Result<SubpacketConfig> {
    let key = &signer.primary_key;
    let mut hashed = vec![
        SubpacketData::IssuerFingerprint(key.fingerprint()),
        SubpacketData::SignatureCreationTime(Timestamp::now()),
    ];
    hashed.extend(recipients.iter().cloned().map(SubpacketData::IntendedRecipientFingerprint));
    let mut unhashed = Vec::new();
    if key.version() == KeyVersion::V4 {
        unhashed.push(SubpacketData::IssuerKeyId(key.legacy_key_id()));
    }
    let pack = |list: Vec<SubpacketData>| {
        list.into_iter()
            .map(|d| Subpacket::regular(d).map_err(|_| Error::Engine))
            .collect::<Result<Vec<_>>>()
    };
    Ok(SubpacketConfig::UserDefined { hashed: pack(hashed)?, unhashed: pack(unhashed)? })
}

pub(crate) fn parse_message(bytes: &[u8]) -> Result<Message<'_>> {
    let bytes = what::trim(bytes);
    // The first bit is always set in a binary message and never in text.
    let parsed = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        Message::from_bytes(bytes)
    } else {
        Message::from_armor(bytes).map(|(m, _)| m)
    };
    parsed.map_err(|_| Error::Malformed)
}

/// Opens a message. Any doubt about it means an error and no content.
pub fn decrypt(message: &[u8], key: &[u8], pw: &[u8], known: &[&[u8]]) -> Result<Opened> {
    // Password first: from here on, a failure is about the message.
    let key = unlock(key, pw)?;
    let message = parse_message(message)?;
    if !message.is_encrypted() {
        return Err(Error::NotEncrypted);
    }
    let opened = match message.decrypt(&Password::empty(), &key) {
        Ok(m) => m,
        Err(pgp::errors::Error::MissingKey) => return Err(Error::NotForYou),
        Err(_) => return Err(Error::Altered),
    };
    read_and_check(opened, known, Some(&key.primary_key.fingerprint()))
}

/// Reads something that isn't locked, and checks who signed it.
pub fn open_signed(message: &[u8], known: &[&[u8]]) -> Result<Opened> {
    let block = what::trim(message);
    if !what::is_signed_text(block) {
        let message = parse_message(block)?;
        return read_and_check(message, known, None);
    }
    if block.len() as u64 > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let (message, _) =
        CleartextSignedMessage::from_armor(block).map_err(|_| Error::Malformed)?;
    // Only the part that the signature covers is ever shown.
    let text = message.signed_text();
    let signatures: Vec<&Signature> = message.signatures().iter().collect();
    let found = check_signatures(&signatures, text.as_bytes(), known)?;
    Ok(Opened {
        data: Zeroizing::new(text.replace("\r\n", "\n").into_bytes()),
        signed: found.signed,
        signed_at: found.at,
        for_others: false,
    })
}

/// `me` is the key that opened the message, if it was locked.
fn read_and_check(
    mut message: Message<'_>,
    known: &[&[u8]],
    me: Option<&Fingerprint>,
) -> Result<Opened> {
    if message.is_encrypted() {
        return Err(Error::Unsupported);
    }
    if message.is_compressed() {
        message = message.decompress().map_err(|_| Error::Altered)?;
        if message.is_compressed() {
            return Err(Error::Unsupported);
        }
    }
    let mut data = Zeroizing::new(Vec::new());
    (&mut message).take(MAX_BYTES + 1).read_to_end(&mut data).map_err(|_| Error::Altered)?;
    if data.len() as u64 > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let found = who_signed(&message, known)?;
    Ok(Opened {
        data,
        signed: found.signed,
        signed_at: found.at,
        for_others: !found.meant_for.is_empty()
            && me.is_none_or(|me| !found.meant_for.contains(me)),
    })
}

struct Found {
    signed: Signed,
    at: u32,
    meant_for: Vec<Fingerprint>,
}

impl Found {
    const NOBODY: Found = Found { signed: Signed::No, at: 0, meant_for: Vec::new() };

    fn new(signed: Signed, sig: Option<&Signature>) -> Self {
        let details = sig.and_then(|s| s.config()).map(|c| &c.hashed_subpackets[..]);
        let meant_for = details
            .unwrap_or_default()
            .iter()
            .filter_map(|d| match &d.data {
                SubpacketData::IntendedRecipientFingerprint(f) => Some(f.clone()),
                _ => None,
            })
            .collect();
        let at = sig.and_then(|s| s.created()).map_or(0, |t| t.as_secs());
        Found { signed, at, meant_for }
    }
}

fn made_by(sig: &Signature, cert: &SignedPublicKey) -> bool {
    let mut ids = vec![(cert.primary_key.fingerprint(), cert.primary_key.legacy_key_id())];
    ids.extend(cert.public_subkeys.iter().map(|s| (s.key.fingerprint(), s.key.legacy_key_id())));
    let prints = sig.issuer_fingerprint();
    let key_ids = sig.issuer_key_id();
    ids.iter().any(|(f, i)| prints.contains(&f) || key_ids.contains(&i))
}

fn who_signed(message: &Message<'_>, known: &[&[u8]]) -> Result<Found> {
    let Message::Signed { reader, .. } = message else {
        return Ok(Found::NOBODY);
    };
    let certs: Vec<SignedPublicKey> =
        known.iter().map(|k| certs::parse_public(k)).collect::<Result<_>>()?;
    let count = reader.num_signatures().map_err(|_| Error::Altered)?;
    let mut claims_known = false;
    let mut last = None;
    for index in 0..count {
        let sig = reader.signature(index).map_err(|_| Error::Altered)?;
        last = sig;
        for (position, cert) in certs.iter().enumerate() {
            let valid = sig.is_some_and(|s| !too_old_hash(s))
                && certs::verifying_keys(cert)
                    .into_iter()
                    .any(|k| message.verify_nested_explicit(index, k).is_ok());
            if valid {
                return Ok(Found::new(Signed::By(position), sig));
            }
            claims_known |= sig.is_some_and(|s| made_by(s, cert));
        }
    }
    // It names someone we know, but the signature doesn't hold up.
    if claims_known { Err(Error::Altered) } else { Ok(Found::new(Signed::ByUnknown, last)) }
}

/// Text that anyone can read, with a signature under it.
pub fn sign_text(text: &str, key: &[u8], pw: &[u8]) -> Result<Vec<u8>> {
    let key = unlock(key, pw)?;
    let text = without_trailing_spaces(text);
    CleartextSignedMessage::sign(&mut rand::rng(), &text, &key.primary_key, &Password::empty())
        .and_then(|m| m.to_armored_bytes(ArmorOptions::default()))
        .map_err(|_| Error::Engine)
}

/// Spaces and tabs at the end of a line don't count in signed text (RFC 9580,
/// section 7.2). rPGP 0.23 only leaves them out when it checks a signature, so
/// without this, a text with a space at the end could never be verified.
fn without_trailing_spaces(text: &str) -> String {
    let lines = text.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = lines.split('\n').map(|l| l.trim_end_matches([' ', '\t'])).collect();
    lines.join("\n")
}

/// A separate signature file for `data`.
pub fn sign_detached(data: &[u8], key: &[u8], pw: &[u8]) -> Result<Vec<u8>> {
    let key = unlock(key, pw)?;
    let hash = key.primary_key.hash_alg();
    let sig = DetachedSignature::sign_binary_data(
        &mut rand::rng(),
        &key.primary_key,
        &Password::empty(),
        hash,
        data,
    )
    .map_err(|_| Error::Engine)?;
    sig.to_armored_bytes(ArmorOptions::default()).map_err(|_| Error::Engine)
}

pub fn verify_detached(data: &[u8], signature: &[u8], known: &[&[u8]]) -> Result<Opened> {
    let (sig, _) = DetachedSignature::from_reader_single(what::trim(signature))
        .map_err(|_| Error::Malformed)?;
    let found = check_signatures(&[&sig.signature], data, known)?;
    Ok(Opened {
        data: Zeroizing::new(Vec::new()),
        signed: found.signed,
        signed_at: found.at,
        for_others: !found.meant_for.is_empty(),
    })
}

fn check_signatures(signatures: &[&Signature], data: &[u8], known: &[&[u8]]) -> Result<Found> {
    let certs: Vec<SignedPublicKey> =
        known.iter().map(|k| certs::parse_public(k)).collect::<Result<_>>()?;
    let mut claims_known = false;
    for sig in signatures {
        let usable = !too_old_hash(sig) && sig.typ().is_some_and(is_document);
        for (position, cert) in certs.iter().enumerate() {
            let valid = usable
                && certs::verifying_keys(cert).into_iter().any(|k| sig.verify(&Dyn(k), data).is_ok());
            if valid {
                return Ok(Found::new(Signed::By(position), Some(sig)));
            }
            claims_known |= made_by(sig, cert);
        }
    }
    match signatures.last() {
        None => Ok(Found::NOBODY),
        Some(_) if claims_known => Err(Error::Altered),
        Some(sig) => Ok(Found::new(Signed::ByUnknown, Some(sig))),
    }
}

fn is_document(t: SignatureType) -> bool {
    matches!(t, SignatureType::Binary | SignatureType::Text)
}

fn too_old_hash(sig: &Signature) -> bool {
    matches!(
        sig.hash_alg(),
        None | Some(HashAlgorithm::Md5 | HashAlgorithm::Sha1 | HashAlgorithm::Ripemd160)
    )
}

/// Lets a `&dyn VerifyingKey` be used where the engine wants a sized type.
#[derive(Debug)]
struct Dyn<'a>(&'a dyn pgp::types::VerifyingKey);

impl KeyDetails for Dyn<'_> {
    fn version(&self) -> KeyVersion {
        self.0.version()
    }
    fn fingerprint(&self) -> pgp::types::Fingerprint {
        self.0.fingerprint()
    }
    fn legacy_key_id(&self) -> pgp::types::KeyId {
        self.0.legacy_key_id()
    }
    fn algorithm(&self) -> pgp::crypto::public_key::PublicKeyAlgorithm {
        self.0.algorithm()
    }
    fn created_at(&self) -> Timestamp {
        self.0.created_at()
    }
    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.0.legacy_v3_expiration_days()
    }
    fn public_params(&self) -> &pgp::types::PublicParams {
        self.0.public_params()
    }
}

impl pgp::types::VerifyingKey for Dyn<'_> {
    fn verify(
        &self,
        hash: HashAlgorithm,
        data: &[u8],
        sig: &pgp::types::SignatureBytes,
    ) -> pgp::errors::Result<()> {
        self.0.verify(hash, data, sig)
    }
}

/// Text form of a key, for pasting or saving as a file.
pub fn armor_public(public: &[u8]) -> Result<Vec<u8>> {
    let cert = certs::parse_public(public)?;
    cert.to_armored_bytes(ArmorOptions::default()).map_err(|_| Error::Engine)
}

/// Someone else's public key, ready to store: only what its owner signed.
/// Refuses private keys, because nobody should be sending those around.
pub fn contact_key(bytes: &[u8]) -> Result<Vec<u8>> {
    certs::parse_public(bytes)?.to_bytes().map_err(|_| Error::Engine)
}

/// Updates a stored key with a newer copy of the same key.
pub fn merge_keys(old: &[u8], new: &[u8]) -> Result<Vec<u8>> {
    certs::merge(old, new)?.to_bytes().map_err(|_| Error::Engine)
}

/// The twelve words for a key, separated by spaces.
pub fn safety_words(key: &[u8]) -> Result<String> {
    Ok(certs::safety_words(&certs::parse_public(key)?)?.join(" "))
}
