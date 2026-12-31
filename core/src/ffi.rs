//! The C interface that Swift calls. The matching header is include/vantakey.h.
//!
//! Rules for every function here:
//! * The return value is 0, or one of the numbers in `engine::Error`.
//! * Nothing is written to an output unless the return value is 0.
//! * Every `VkBuf` handed out must go back through `vk_free`, which wipes it.
//! * A panic is caught and reported as `Error::Panic`. It never crosses over.

use std::{ptr, slice, sync::Arc, thread};

use pgp::crypto::quantum_hook::{self, QuantumProvider};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    engine::{self, Encrypt, Error, Kind, Opened, Result, Signed},
    moving::{Collector, Grain, Heard, Sender},
    passwords, selftest, what,
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VkSlice {
    pub ptr: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct VkBuf {
    pub ptr: *mut u8,
    pub len: usize,
}

#[repr(C)]
pub struct VkKeyInfo {
    pub name: VkBuf,
    pub fingerprint: VkBuf,
    pub created: u32,
    pub version: u8,
    pub quantum_encryption: bool,
    pub quantum_signing: bool,
    pub can_encrypt: bool,
    pub expired: bool,
    pub revoked: bool,
    pub holds_secret: bool,
}

/// What was inside a message, and who signed it.
#[repr(C)]
pub struct VkOpened {
    pub data: VkBuf,
    /// Position in the list of known keys, or one of the numbers below.
    pub signer: i32,
    /// Seconds since 1970, or 0.
    pub signed_at: u32,
    pub for_others: bool,
}

/// `signer` when nobody signed.
pub const VK_UNSIGNED: i32 = -1;
/// `signer` when the key that signed isn't among the known ones.
pub const VK_UNKNOWN_SIGNER: i32 = -2;

/// Apple's quantum code. Each function returns 0 for success.
/// `dsa_verify` returns 0 for a good signature, 1 for a bad one.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VkQuantumProvider {
    pub kem_public: unsafe extern "C" fn(seed: *const u8, public: *mut u8) -> i32,
    pub kem_encapsulate:
        unsafe extern "C" fn(public: *const u8, ciphertext: *mut u8, shared: *mut u8) -> i32,
    pub kem_decapsulate:
        unsafe extern "C" fn(seed: *const u8, ciphertext: *const u8, shared: *mut u8) -> i32,
    pub dsa_public: unsafe extern "C" fn(seed: *const u8, public: *mut u8) -> i32,
    pub dsa_sign: unsafe extern "C" fn(
        seed: *const u8,
        message: *const u8,
        message_len: usize,
        signature: *mut u8,
    ) -> i32,
    pub dsa_verify: unsafe extern "C" fn(
        public: *const u8,
        message: *const u8,
        message_len: usize,
        signature: *const u8,
    ) -> i32,
}

pub(crate) struct External(pub VkQuantumProvider);

impl QuantumProvider for External {
    fn kem_public(&self, seed: &[u8; 64]) -> Option<Box<[u8; 1184]>> {
        let mut out = Box::new([0u8; 1184]);
        (unsafe { (self.0.kem_public)(seed.as_ptr(), out.as_mut_ptr()) } == 0).then_some(out)
    }
    fn kem_encapsulate(
        &self,
        public: &[u8; 1184],
    ) -> Option<(Box<[u8; 1088]>, Zeroizing<[u8; 32]>)> {
        let (mut ct, mut ss) = (Box::new([0u8; 1088]), Zeroizing::new([0u8; 32]));
        let code = unsafe {
            (self.0.kem_encapsulate)(public.as_ptr(), ct.as_mut_ptr(), ss.as_mut_ptr())
        };
        (code == 0).then_some((ct, ss))
    }
    fn kem_decapsulate(&self, seed: &[u8; 64], ct: &[u8; 1088]) -> Option<Zeroizing<[u8; 32]>> {
        let mut ss = Zeroizing::new([0u8; 32]);
        let code =
            unsafe { (self.0.kem_decapsulate)(seed.as_ptr(), ct.as_ptr(), ss.as_mut_ptr()) };
        (code == 0).then_some(ss)
    }
    fn dsa_public(&self, seed: &[u8; 32]) -> Option<Box<[u8; 1952]>> {
        let mut out = Box::new([0u8; 1952]);
        (unsafe { (self.0.dsa_public)(seed.as_ptr(), out.as_mut_ptr()) } == 0).then_some(out)
    }
    fn dsa_sign(&self, seed: &[u8; 32], message: &[u8]) -> Option<Box<[u8; 3309]>> {
        let mut out = Box::new([0u8; 3309]);
        let code = unsafe {
            (self.0.dsa_sign)(seed.as_ptr(), message.as_ptr(), message.len(), out.as_mut_ptr())
        };
        (code == 0).then_some(out)
    }
    fn dsa_verify(&self, public: &[u8; 1952], message: &[u8], sig: &[u8; 3309]) -> Option<bool> {
        match unsafe {
            (self.0.dsa_verify)(public.as_ptr(), message.as_ptr(), message.len(), sig.as_ptr())
        } {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        }
    }
}

/// Quantum signatures need a lot of stack, and iOS background threads have only
/// 512 KB. So the work happens on its own thread, while the caller waits.
/// A panic ends that thread and comes back here as `None`.
fn on_own_thread<T>(work: impl FnOnce() -> T) -> Option<T> {
    struct Carry<T>(T);
    // The caller is blocked until the work is done, so everything the work
    // points to stays valid and nobody else touches it.
    unsafe impl<T> Send for Carry<T> {}

    let work = Carry(work);
    thread::scope(|scope| {
        thread::Builder::new()
            .name("vantakey-engine".into())
            .stack_size(8 * 1024 * 1024)
            .spawn_scoped(scope, move || {
                let work = work;
                Carry((work.0)())
            })
            .ok()?
            .join()
            .ok()
            .map(|done| done.0)
    })
}

fn guard(work: impl FnOnce() -> Result<()>) -> i32 {
    match on_own_thread(work) {
        Some(Ok(())) => 0,
        Some(Err(e)) => e as i32,
        None => Error::Panic as i32,
    }
}

unsafe fn bytes<'a>(s: VkSlice) -> &'a [u8] {
    if s.ptr.is_null() || s.len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(s.ptr, s.len) }
    }
}

unsafe fn list<'a>(items: *const VkSlice, count: usize) -> Vec<&'a [u8]> {
    if items.is_null() || count == 0 {
        return Vec::new();
    }
    unsafe { slice::from_raw_parts(items, count) }.iter().map(|s| unsafe { bytes(*s) }).collect()
}

fn give(data: &[u8]) -> VkBuf {
    // Copied once into an exact-size box, so no stray copy is left in spare capacity.
    let boxed: Box<[u8]> = data.into();
    let len = boxed.len();
    VkBuf { ptr: Box::into_raw(boxed) as *mut u8, len }
}

fn opened(result: Opened) -> VkOpened {
    VkOpened {
        data: give(&result.data),
        signer: signer_number(result.signed),
        signed_at: result.signed_at,
        for_others: result.for_others,
    }
}

fn signer_number(signed: Signed) -> i32 {
    match signed {
        Signed::No => VK_UNSIGNED,
        Signed::By(i) => i as i32,
        Signed::ByUnknown => VK_UNKNOWN_SIGNER,
    }
}

/// # Safety
/// `buf` must have come from this library and must not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_free(buf: VkBuf) {
    if !buf.ptr.is_null() {
        let mut boxed =
            unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buf.ptr, buf.len)) };
        boxed.zeroize();
    }
}

/// Use Apple's quantum code for everything from here on. NULL goes back to the
/// built-in code.
///
/// # Safety
/// The functions must stay valid for as long as the app runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_set_quantum_provider(provider: *const VkQuantumProvider) {
    let provider = unsafe { provider.as_ref() }.map(|p| Arc::new(External(*p)) as Arc<_>);
    quantum_hook::set_provider(provider);
}

/// `kind`: 0 quantum-resistant, 1 classic. `argon_exp`: 16 is 64 MB, 17 is 128 MB, 18 is 256 MB.
///
/// # Safety
/// Slices must be readable and outputs writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_make_key(
    name: VkSlice,
    password: VkSlice,
    kind: i32,
    argon_exp: u8,
    secret_out: *mut VkBuf,
    public_out: *mut VkBuf,
) -> i32 {
    guard(|| {
        let name = std::str::from_utf8(unsafe { bytes(name) }).map_err(|_| Error::Malformed)?;
        let kind = match kind {
            0 => Kind::Quantum,
            1 => Kind::Classic,
            _ => return Err(Error::Unsupported),
        };
        let key = engine::make_key(name, unsafe { bytes(password) }, kind, argon_exp)?;
        unsafe {
            secret_out.write(give(&key.secret));
            public_out.write(give(&key.public));
        }
        Ok(())
    })
}

/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_check_password(secret: VkSlice, password: VkSlice) -> i32 {
    guard(|| engine::check_password(unsafe { bytes(secret) }, unsafe { bytes(password) }))
}

/// Changes the password on a private key.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_relock(
    secret: VkSlice,
    old_password: VkSlice,
    new_password: VkSlice,
    argon_exp: u8,
    out: *mut VkBuf,
) -> i32 {
    guard(|| {
        let locked = engine::relock(
            unsafe { bytes(secret) },
            unsafe { bytes(old_password) },
            unsafe { bytes(new_password) },
            argon_exp,
        )?;
        unsafe { out.write(give(&locked)) };
        Ok(())
    })
}

/// The public key with a notice that it must not be used any more.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_retire(
    secret: VkSlice,
    password: VkSlice,
    planned: bool,
    out: *mut VkBuf,
) -> i32 {
    guard(|| {
        let notice =
            engine::retire(unsafe { bytes(secret) }, unsafe { bytes(password) }, planned)?;
        unsafe { out.write(give(&notice)) };
        Ok(())
    })
}

/// The private key as text, still locked with its password.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_export_secret(
    secret: VkSlice,
    password: VkSlice,
    older_software: bool,
    out: *mut VkBuf,
) -> i32 {
    guard(|| {
        let text = engine::export_secret(
            unsafe { bytes(secret) },
            unsafe { bytes(password) },
            older_software,
        )?;
        unsafe { out.write(give(&text)) };
        Ok(())
    })
}

/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_public_part(secret: VkSlice, out: *mut VkBuf) -> i32 {
    guard(|| {
        let public = engine::public_part(unsafe { bytes(secret) })?;
        unsafe { out.write(give(&public)) };
        Ok(())
    })
}

/// Words picked at random, joined with dashes.
#[unsafe(no_mangle)]
pub extern "C" fn vk_random_words(count: usize) -> VkBuf {
    give(passwords::random_words(count.min(24)).as_bytes())
}

/// How many guesses a password would take, as a power of ten.
///
/// # Safety
/// Slices must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_rate_password(password: VkSlice, about: VkSlice) -> f64 {
    let about = String::from_utf8_lossy(unsafe { bytes(about) });
    let password = unsafe { bytes(password) };
    on_own_thread(|| passwords::rate(password, &about)).unwrap_or(0.0)
}

/// Passwords rated under this are refused.
#[unsafe(no_mangle)]
pub extern "C" fn vk_weakest_allowed() -> f64 {
    passwords::WEAKEST_ALLOWED
}

/// # Safety
/// As for `vk_make_key`. Free both buffers inside `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_inspect(key: VkSlice, out: *mut VkKeyInfo) -> i32 {
    guard(|| {
        let key = unsafe { bytes(key) };
        let i = engine::inspect(key, engine::now())?;
        unsafe {
            out.write(VkKeyInfo {
                name: give(i.name.as_bytes()),
                fingerprint: give(i.fingerprint.as_bytes()),
                created: i.created,
                version: i.version,
                quantum_encryption: i.quantum_encryption,
                quantum_signing: i.quantum_signing,
                can_encrypt: i.can_encrypt,
                expired: i.expired,
                revoked: i.revoked,
                holds_secret: engine::holds_secret(key),
            })
        };
        Ok(())
    })
}

/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_armor_public(key: VkSlice, out: *mut VkBuf) -> i32 {
    guard(|| {
        let text = engine::armor_public(unsafe { bytes(key) })?;
        unsafe { out.write(give(&text)) };
        Ok(())
    })
}

/// An empty `signer_key` sends the message unsigned.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_encrypt(
    data: VkSlice,
    recipients: *const VkSlice,
    recipient_count: usize,
    signer_key: VkSlice,
    signer_password: VkSlice,
    hide_recipients: bool,
    armor: bool,
    out: *mut VkBuf,
) -> i32 {
    guard(|| {
        let recipients = unsafe { list(recipients, recipient_count) };
        let signer = unsafe { bytes(signer_key) };
        let how = Encrypt {
            recipients: &recipients,
            signer: (!signer.is_empty()).then(|| (signer, unsafe { bytes(signer_password) })),
            hide_recipients,
            armor,
        };
        let message = engine::encrypt(unsafe { bytes(data) }, &how, engine::now())?;
        unsafe { out.write(give(&message)) };
        Ok(())
    })
}

/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_decrypt(
    message: VkSlice,
    secret: VkSlice,
    password: VkSlice,
    known: *const VkSlice,
    known_count: usize,
    out: *mut VkOpened,
) -> i32 {
    guard(|| {
        let known = unsafe { list(known, known_count) };
        let result = engine::decrypt(
            unsafe { bytes(message) },
            unsafe { bytes(secret) },
            unsafe { bytes(password) },
            &known,
        )?;
        unsafe { out.write(opened(result)) };
        Ok(())
    })
}

/// What kind of PGP data this is. See `what::What` for the numbers.
///
/// # Safety
/// `data` must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_identify(data: VkSlice) -> i32 {
    on_own_thread(|| what::identify(unsafe { bytes(data) }) as i32)
        .unwrap_or(what::What::Unknown as i32)
}

/// Reads a message that isn't locked, and checks its signature.
///
/// # Safety
/// As for `vk_make_key`. Free the data inside `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_open_signed(
    message: VkSlice,
    known: *const VkSlice,
    known_count: usize,
    out: *mut VkOpened,
) -> i32 {
    guard(|| {
        let known = unsafe { list(known, known_count) };
        let result = engine::open_signed(unsafe { bytes(message) }, &known)?;
        unsafe { out.write(opened(result)) };
        Ok(())
    })
}

/// Text that stays readable, with a signature under it.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_sign_text(
    text: VkSlice,
    secret: VkSlice,
    password: VkSlice,
    out: *mut VkBuf,
) -> i32 {
    guard(|| {
        let text = std::str::from_utf8(unsafe { bytes(text) }).map_err(|_| Error::Malformed)?;
        let signed =
            engine::sign_text(text, unsafe { bytes(secret) }, unsafe { bytes(password) })?;
        unsafe { out.write(give(&signed)) };
        Ok(())
    })
}

/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_sign(
    data: VkSlice,
    secret: VkSlice,
    password: VkSlice,
    out: *mut VkBuf,
) -> i32 {
    guard(|| {
        let sig = engine::sign_detached(
            unsafe { bytes(data) },
            unsafe { bytes(secret) },
            unsafe { bytes(password) },
        )?;
        unsafe { out.write(give(&sig)) };
        Ok(())
    })
}

/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_verify(
    data: VkSlice,
    signature: VkSlice,
    known: *const VkSlice,
    known_count: usize,
    out: *mut VkOpened,
) -> i32 {
    guard(|| {
        let known = unsafe { list(known, known_count) };
        let result =
            engine::verify_detached(unsafe { bytes(data) }, unsafe { bytes(signature) }, &known)?;
        unsafe { out.write(opened(result)) };
        Ok(())
    })
}

/// Someone else's public key, ready to store. Refuses private keys.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_contact_key(key: VkSlice, out: *mut VkBuf) -> i32 {
    guard(|| {
        let key = engine::contact_key(unsafe { bytes(key) })?;
        unsafe { out.write(give(&key)) };
        Ok(())
    })
}

/// Joins two copies of the same public key.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_merge_keys(old: VkSlice, new: VkSlice, out: *mut VkBuf) -> i32 {
    guard(|| {
        let key = engine::merge_keys(unsafe { bytes(old) }, unsafe { bytes(new) })?;
        unsafe { out.write(give(&key)) };
        Ok(())
    })
}

/// Twelve words for a public key, separated by spaces.
///
/// # Safety
/// As for `vk_make_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_safety_words(key: VkSlice, out: *mut VkBuf) -> i32 {
    guard(|| {
        let words = engine::safety_words(unsafe { bytes(key) })?;
        unsafe { out.write(give(words.as_bytes())) };
        Ok(())
    })
}

/// Starts a moving code. `parts_out` is the fewest frames that carry it all.
///
/// # Safety
/// As for `vk_make_key`. Give `out` back through `vk_sender_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_sender_new(
    data: VkSlice,
    coarse: bool,
    out: *mut *mut Sender,
    parts_out: *mut u32,
) -> i32 {
    guard(|| {
        let grain = if coarse { Grain::Coarse } else { Grain::Fine };
        let sender = Sender::new(unsafe { bytes(data) }, grain)?;
        unsafe {
            parts_out.write(sender.parts());
            out.write(Box::into_raw(Box::new(sender)));
        }
        Ok(())
    })
}

/// One frame: `squares_out` has `width` times `width` bytes, 1 for dark.
///
/// # Safety
/// `sender` must come from `vk_sender_new`. Outputs must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_sender_frame(
    sender: *const Sender,
    index: u32,
    squares_out: *mut VkBuf,
    width_out: *mut u32,
) -> i32 {
    guard(|| {
        let sender = unsafe { sender.as_ref() }.ok_or(Error::Engine)?;
        let (width, squares) = sender.frame(index)?;
        unsafe {
            width_out.write(width as u32);
            squares_out.write(give(&squares));
        }
        Ok(())
    })
}

/// # Safety
/// `sender` must come from `vk_sender_new` and must not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_sender_free(sender: *mut Sender) {
    if !sender.is_null() {
        drop(unsafe { Box::from_raw(sender) });
    }
}

/// `vk_collector_add`: some other QR code, or a damaged frame.
pub const VK_NOT_OURS: i32 = -1;

#[unsafe(no_mangle)]
pub extern "C" fn vk_collector_new() -> *mut Collector {
    Box::into_raw(Box::default())
}

/// Hands over the text of one QR code. Returns 1 when the key is complete, 0
/// when more frames are needed, or `VK_NOT_OURS`. `have` and `need` are only
/// written for 0.
///
/// # Safety
/// `collector` must come from `vk_collector_new`, and only one thread at a time
/// may use it. Outputs must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_collector_add(
    collector: *mut Collector,
    text: VkSlice,
    have: *mut u32,
    need: *mut u32,
) -> i32 {
    let Some(collector) = (unsafe { collector.as_mut() }) else {
        return VK_NOT_OURS;
    };
    match on_own_thread(|| collector.add(unsafe { bytes(text) })) {
        Some(Heard::Done) => 1,
        Some(Heard::Progress(seen, least)) => {
            unsafe {
                have.write(seen);
                need.write(least);
            }
            0
        }
        Some(Heard::NotOurs) => VK_NOT_OURS,
        None => {
            // A frame made to break the decoder. Forget it and start fresh.
            *collector = Collector::default();
            VK_NOT_OURS
        }
    }
}

/// The complete key, once. After that the collector can be used again.
///
/// # Safety
/// As for `vk_collector_add`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_collector_take(collector: *mut Collector, out: *mut VkBuf) -> i32 {
    let data = unsafe { collector.as_mut() }.and_then(Collector::take);
    match data {
        Some(data) => {
            unsafe { out.write(give(&data)) };
            0
        }
        None => Error::Malformed as i32,
    }
}

/// # Safety
/// `collector` must come from `vk_collector_new` and must not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_collector_free(collector: *mut Collector) {
    if !collector.is_null() {
        drop(unsafe { Box::from_raw(collector) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn vk_selftest_count() -> usize {
    selftest::CHECKS.len()
}

/// The check's title, as text.
#[unsafe(no_mangle)]
pub extern "C" fn vk_selftest_title(index: usize) -> VkBuf {
    give(selftest::CHECKS.get(index).map_or("", |c| c.title).as_bytes())
}

/// Runs one check with the given provider. Returns true for a pass, and always
/// writes a short note to `note`. Puts the provider back to `provider` after.
///
/// # Safety
/// `provider` must be valid or NULL, and `note` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vk_selftest_run(
    index: usize,
    provider: *const VkQuantumProvider,
    note: *mut VkBuf,
) -> bool {
    let provider = unsafe { provider.as_ref() }.copied();
    let outcome = on_own_thread(|| selftest::run(index, provider))
        .unwrap_or_else(|| Err("The engine stopped unexpectedly".into()));
    quantum_hook::set_provider(provider.map(|p| Arc::new(External(p)) as Arc<_>));
    let (passed, text) = match outcome {
        Ok(text) => (true, text),
        Err(text) => (false, text),
    };
    unsafe { note.write(give(text.as_bytes())) };
    passed
}
