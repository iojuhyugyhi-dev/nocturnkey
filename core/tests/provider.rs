//! The C bridge, driven the way the phone drives it. The stand-in for Apple's
//! code counts its calls, so the test can prove that it was really used.

use std::{
    ptr, slice,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

use pgp::crypto::quantum_hook::{BuiltIn, QuantumProvider};
use vantakey_core::ffi::*;

static CALLS: [AtomicUsize; 6] = [const { AtomicUsize::new(0) }; 6];

unsafe fn arr<'a, const N: usize>(p: *const u8) -> &'a [u8; N] {
    unsafe { &*(p as *const [u8; N]) }
}
unsafe fn put(p: *mut u8, bytes: &[u8]) -> i32 {
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
    0
}
unsafe extern "C" fn kem_public(seed: *const u8, out: *mut u8) -> i32 {
    CALLS[0].fetch_add(1, SeqCst);
    unsafe { put(out, &BuiltIn.kem_public(arr(seed)).unwrap()[..]) }
}
unsafe extern "C" fn kem_enc(public: *const u8, ct: *mut u8, ss: *mut u8) -> i32 {
    CALLS[1].fetch_add(1, SeqCst);
    let (c, s) = BuiltIn.kem_encapsulate(unsafe { arr(public) }).unwrap();
    unsafe { put(ct, &c[..]) + put(ss, &s[..]) }
}
unsafe extern "C" fn kem_dec(seed: *const u8, ct: *const u8, ss: *mut u8) -> i32 {
    CALLS[2].fetch_add(1, SeqCst);
    unsafe { put(ss, &BuiltIn.kem_decapsulate(arr(seed), arr(ct)).unwrap()[..]) }
}
unsafe extern "C" fn dsa_public(seed: *const u8, out: *mut u8) -> i32 {
    CALLS[3].fetch_add(1, SeqCst);
    unsafe { put(out, &BuiltIn.dsa_public(arr(seed)).unwrap()[..]) }
}
unsafe extern "C" fn dsa_sign(seed: *const u8, m: *const u8, len: usize, out: *mut u8) -> i32 {
    CALLS[4].fetch_add(1, SeqCst);
    let m = unsafe { slice::from_raw_parts(m, len) };
    unsafe { put(out, &BuiltIn.dsa_sign(arr(seed), m).unwrap()[..]) }
}
unsafe extern "C" fn dsa_verify(pk: *const u8, m: *const u8, len: usize, sig: *const u8) -> i32 {
    CALLS[5].fetch_add(1, SeqCst);
    let m = unsafe { slice::from_raw_parts(m, len) };
    if BuiltIn.dsa_verify(unsafe { arr(pk) }, m, unsafe { arr(sig) }).unwrap() { 0 } else { 1 }
}

const APPLE: VkQuantumProvider = VkQuantumProvider {
    kem_public,
    kem_encapsulate: kem_enc,
    kem_decapsulate: kem_dec,
    dsa_public,
    dsa_sign,
    dsa_verify,
};

fn s(b: &[u8]) -> VkSlice {
    VkSlice { ptr: b.as_ptr(), len: b.len() }
}
fn take(b: VkBuf) -> Vec<u8> {
    let v = unsafe { slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    unsafe { vk_free(b) };
    v
}
fn empty() -> VkBuf {
    VkBuf { ptr: ptr::null_mut(), len: 0 }
}

// One test, because the provider is shared by the whole program.
#[test]
fn bridge_and_phone_checks() {
    // Smaller than the 512 KB that iOS gives a background thread.
    std::thread::Builder::new().stack_size(128 * 1024).spawn(everything).unwrap().join().unwrap();
}

fn everything() {
    unsafe {
        vk_set_quantum_provider(&APPLE);
        let pw = b"velvet orbit cactus ninety lamp";
        let (mut secret, mut public) = (empty(), empty());
        assert_eq!(vk_make_key(s(b"Nightjar"), s(pw), 0, 16, &mut secret, &mut public), 0);
        let (secret, public) = (take(secret), take(public));
        let nothing = || VkOpened { data: empty(), signer: -9, signed_at: 0, for_others: true };
        let (mut msg, mut got) = (empty(), nothing());
        let to = [s(&public)];
        assert_eq!(vk_encrypt(s(b"hi"), to.as_ptr(), 1, s(&secret), s(pw), true, true, &mut msg), 0);
        let msg = take(msg);
        assert_eq!(vk_decrypt(s(&msg), s(&secret), s(pw), to.as_ptr(), 1, &mut got), 0);
        assert!(got.signer == 0 && got.signed_at > 1_700_000_000 && !got.for_others);
        assert_eq!(take(got.data), b"hi");
        assert_eq!(vk_identify(s(&msg)), 3);
        for (i, c) in CALLS.iter().enumerate() {
            assert!(c.load(SeqCst) > 0, "call {i} never reached the provider");
        }

        // Failures leave the outputs alone.
        let (mut out, mut got) = (empty(), nothing());
        assert_eq!(vk_decrypt(s(&msg), s(&secret), s(b"no"), ptr::null(), 0, &mut got), 2);
        assert!(got.data.ptr.is_null() && got.signer == -9);
        assert_eq!(vk_make_key(s(&[0xff]), s(pw), 0, 16, &mut out, &mut empty()), 1);
        assert_eq!(vk_make_key(s(b"x"), s(pw), 7, 16, &mut out, &mut empty()), 5);

        let mut sig = empty();
        assert_eq!(vk_sign(s(b"doc"), s(&secret), s(pw), &mut sig), 0);
        let sig = take(sig);
        assert_eq!(vk_verify(s(b"doc"), s(&sig), to.as_ptr(), 1, &mut got), 0);
        assert_eq!(got.signer, 0);
        assert!(take(got.data).is_empty());
        let mut got = nothing();
        assert_eq!(vk_verify(s(b"doc"), s(&sig), ptr::null(), 0, &mut got), 0);
        assert_eq!(got.signer, VK_UNKNOWN_SIGNER);

        let (mut letter, mut got) = (empty(), nothing());
        assert_eq!(vk_sign_text(s("Hé\nyou".as_bytes()), s(&secret), s(pw), &mut letter), 0);
        let letter = take(letter);
        assert_eq!(vk_identify(s(&letter)), 4);
        assert_eq!(vk_open_signed(s(&letter), to.as_ptr(), 1, &mut got), 0);
        assert_eq!((take(got.data).as_slice(), got.signer), ("Hé\nyou".as_bytes(), 0));
        assert_eq!(vk_sign_text(s(&[0xff]), s(&secret), s(pw), &mut empty()), 1);
        assert_eq!(vk_identify(s(b"hello")), 0);

        let mut info = std::mem::MaybeUninit::uninit();
        assert_eq!(vk_inspect(s(&public), info.as_mut_ptr()), 0);
        let info = info.assume_init();
        assert!(info.quantum_encryption && info.quantum_signing);
        assert_eq!(take(info.name), b"Nightjar");
        assert_eq!(take(info.fingerprint).len(), 64);

        for provider in [&APPLE as *const _, ptr::null()] {
            for i in 0..vk_selftest_count() {
                let mut note = empty();
                let ok = vk_selftest_run(i, provider, &mut note);
                let (title, note) = (take(vk_selftest_title(i)), take(note));
                let line = format!("{}: {}", String::from_utf8_lossy(&title), String::from_utf8_lossy(&note));
                println!("{} {line}", if ok { "pass" } else { "FAIL" });
                assert!(ok, "{line}");
            }
        }
    }
}
