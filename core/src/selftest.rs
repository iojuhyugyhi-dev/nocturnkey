//! Checks that run on the phone itself, against Apple's quantum code.
//!
//! "Apple" is whatever provider the app passes in. "Built-in" is the Rust code
//! that came with the engine. The two were written by different people, so
//! agreement between them is strong evidence that both follow the standard.

use std::{sync::Arc, time::Instant};

use pgp::crypto::quantum_hook::{self, BuiltIn, QuantumProvider};
use rand::Rng;

use crate::{
    engine::{self, Encrypt, Error, Kind, NewKey, Signed},
    ffi::{External, VkQuantumProvider},
};

type Outcome = Result<String, String>;

pub struct Check {
    pub title: &'static str,
    run: fn(&dyn QuantumProvider) -> Outcome,
}

pub const CHECKS: &[Check] = &[
    Check { title: "Standard's sample keys", run: sample_keys },
    Check { title: "Standard's sample messages", run: sample_messages },
    Check { title: "Same keys as a second program", run: same_public_keys },
    Check { title: "Locks open across both programs", run: cross_locks },
    Check { title: "Signatures agree across both", run: cross_signatures },
    Check { title: "Damaged locks fail the same way", run: damaged_locks },
    Check { title: "Make a key, lock, open, check", run: round_trip },
    Check { title: "Wrong password and wrong key", run: clear_failures },
    Check { title: "Altered messages stay shut", run: altered },
    Check { title: "No silent fallback", run: no_fallback },
    Check { title: "Signed text and files", run: signed },
    Check { title: "Classic key with GnuPG", run: gnupg },
    Check { title: "Password lock speed", run: password_speed },
    Check { title: "20 MB file", run: big_file },
];

pub fn run(index: usize, provider: Option<VkQuantumProvider>) -> Outcome {
    let check = CHECKS.get(index).ok_or("No such check")?;
    match provider {
        Some(p) => {
            quantum_hook::set_provider(Some(Arc::new(External(p))));
            (check.run)(&External(p))
        }
        None => {
            quantum_hook::set_provider(None);
            (check.run)(&BuiltIn)
        }
    }
}

const PW: &[u8] = b"velvet orbit cactus ninety lamp";
const TEXT: &[u8] = b"The records are ready. Same place as last time.";

struct Sample {
    name: &'static str,
    secret: &'static [u8],
    public: &'static [u8],
    messages: &'static [&'static [u8]],
}

const SAMPLES: &[Sample] = &[
    Sample {
        name: "quantum-resistant",
        secret: include_bytes!("../vectors/v6-mldsa-65-sample-sk.asc"),
        public: include_bytes!("../vectors/v6-mldsa-65-sample-pk.asc"),
        messages: &[include_bytes!("../vectors/v6-mldsa-65-sample-message.asc")],
    },
    Sample {
        name: "version 6",
        secret: include_bytes!("../vectors/v6-eddsa-sample-sk.asc"),
        public: include_bytes!("../vectors/v6-eddsa-sample-pk.asc"),
        messages: &[include_bytes!("../vectors/v6-eddsa-sample-message.asc")],
    },
    Sample {
        name: "version 4",
        secret: include_bytes!("../vectors/v4-eddsa-sample-sk.asc"),
        public: include_bytes!("../vectors/v4-eddsa-sample-pk.asc"),
        messages: &[
            include_bytes!("../vectors/v4-eddsa-sample-message-v1.asc"),
            include_bytes!("../vectors/v4-eddsa-sample-message-v2.asc"),
        ],
    },
];
const SAMPLE_SIGNATURE: &[u8] = include_bytes!("../vectors/v6-mldsa-65-sample-signature.asc");

fn ensure(ok: bool, message: impl Into<String>) -> Result<(), String> {
    if ok { Ok(()) } else { Err(message.into()) }
}

fn say<T>(result: engine::Result<T>, doing: &str) -> Result<T, String> {
    result.map_err(|e| format!("{doing}: {e:?}"))
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rng().fill_bytes(&mut out);
    out
}

fn new_key(kind: Kind) -> Result<NewKey, String> {
    say(engine::make_key("Nightjar", PW, kind, engine::DEFAULT_ARGON_EXP), "Making a key")
}

fn lock(data: &[u8], key: &NewKey, armor: bool) -> Result<Vec<u8>, String> {
    let how = Encrypt {
        recipients: &[&key.public],
        signer: Some((&key.secret, PW)),
        hide_recipients: true,
        armor,
    };
    say(engine::encrypt(data, &how, engine::now()), "Locking")
}

fn sample_keys(_: &dyn QuantumProvider) -> Outcome {
    for s in SAMPLES {
        // Loading the private key works out the public half again from its seed.
        let derived = say(engine::public_part(s.secret), s.name)?;
        let a = say(engine::inspect(&derived, engine::now()), s.name)?;
        let b = say(engine::inspect(s.public, engine::now()), s.name)?;
        ensure(a == b && a.quantum_encryption, format!("{} key doesn't match", s.name))?;
        say(engine::check_password(s.secret, b""), s.name)?;
    }
    Ok(format!("{} keys loaded and checked", SAMPLES.len()))
}

fn sample_messages(_: &dyn QuantumProvider) -> Outcome {
    let mut count = 0;
    for s in SAMPLES {
        for m in s.messages {
            let opened = say(engine::decrypt(m, s.secret, b"", &[s.public]), s.name)?;
            ensure(&opened.data[..] == b"Testing\n", format!("{}: wrong text", s.name))?;
            ensure(opened.signed == Signed::By(0), format!("{}: signature", s.name))?;
            count += 1;
        }
    }
    let known = SAMPLES[0].public;
    let signed = say(
        engine::verify_detached(b"Testing\n", SAMPLE_SIGNATURE, &[known]),
        "Separate signature",
    )?;
    ensure(signed.signed == Signed::By(0), "Separate signature didn't verify")?;
    Ok(format!("{count} messages and 1 signature"))
}

const ROUNDS: usize = 50;
const FAILED: &str = "Apple's code returned an error";

fn same_public_keys(apple: &dyn QuantumProvider) -> Outcome {
    for _ in 0..ROUNDS {
        let (kem, dsa) = (random::<64>(), random::<32>());
        ensure(
            apple.kem_public(&kem).ok_or(FAILED)? == BuiltIn.kem_public(&kem).ok_or(FAILED)?,
            "Encryption keys differ",
        )?;
        ensure(
            apple.dsa_public(&dsa).ok_or(FAILED)? == BuiltIn.dsa_public(&dsa).ok_or(FAILED)?,
            "Signing keys differ",
        )?;
    }
    Ok(format!("{} random keys match", ROUNDS * 2))
}

fn cross_locks(apple: &dyn QuantumProvider) -> Outcome {
    let both: [&dyn QuantumProvider; 2] = [apple, &BuiltIn];
    for _ in 0..ROUNDS {
        let seed = random::<64>();
        let public = BuiltIn.kem_public(&seed).ok_or(FAILED)?;
        for locker in both {
            let (ct, secret) = locker.kem_encapsulate(&public).ok_or(FAILED)?;
            for opener in both {
                let got = opener.kem_decapsulate(&seed, &ct).ok_or(FAILED)?;
                ensure(got == secret, "A lock didn't open")?;
            }
        }
    }
    Ok(format!("{} locks, every direction", ROUNDS * 2))
}

fn cross_signatures(apple: &dyn QuantumProvider) -> Outcome {
    let both: [&dyn QuantumProvider; 2] = [apple, &BuiltIn];
    for _ in 0..ROUNDS {
        let (seed, message) = (random::<32>(), random::<64>());
        let public = BuiltIn.dsa_public(&seed).ok_or(FAILED)?;
        for signer in both {
            let sig = signer.dsa_sign(&seed, &message).ok_or(FAILED)?;
            let mut bad = sig.clone();
            bad[(message[0] as usize) * 12] ^= 1;
            for checker in both {
                ensure(
                    checker.dsa_verify(&public, &message, &sig) == Some(true),
                    "A good signature was refused",
                )?;
                ensure(
                    checker.dsa_verify(&public, &message, &bad) == Some(false),
                    "A bad signature was accepted",
                )?;
                ensure(
                    checker.dsa_verify(&public, &message[1..], &sig) == Some(false),
                    "A signature fit the wrong message",
                )?;
            }
        }
    }
    Ok(format!("{} good and {} bad", ROUNDS * 2, ROUNDS * 4))
}

fn damaged_locks(apple: &dyn QuantumProvider) -> Outcome {
    // The standard says a damaged lock must give a fixed but useless answer.
    for i in 0..ROUNDS {
        let seed = random::<64>();
        let public = BuiltIn.kem_public(&seed).ok_or(FAILED)?;
        let (mut ct, secret) = apple.kem_encapsulate(&public).ok_or(FAILED)?;
        ct[(i * 21) % 1088] ^= 1 << (i % 8);
        let a = apple.kem_decapsulate(&seed, &ct).ok_or(FAILED)?;
        let b = BuiltIn.kem_decapsulate(&seed, &ct).ok_or(FAILED)?;
        ensure(a == b, "The two programs disagree")?;
        ensure(a != secret, "A damaged lock still opened")?;
    }
    Ok(format!("{ROUNDS} damaged locks"))
}

fn round_trip(_: &dyn QuantumProvider) -> Outcome {
    let started = Instant::now();
    let key = new_key(Kind::Quantum)?;
    let made = started.elapsed().as_millis();
    let info = say(engine::inspect(&key.public, engine::now()), "Reading the key")?;
    ensure(info.quantum_resistant(), "The key isn't quantum-resistant")?;
    let started = Instant::now();
    let message = lock(TEXT, &key, true)?;
    let locked = started.elapsed().as_millis();
    let started = Instant::now();
    let opened = say(engine::decrypt(&message, &key.secret, PW, &[&key.public]), "Opening")?;
    let open = started.elapsed().as_millis();
    ensure(&opened.data[..] == TEXT && opened.signed == Signed::By(0), "Wrong content")?;
    Ok(format!("Key {made} ms, lock {locked} ms, open {open} ms"))
}

fn clear_failures(_: &dyn QuantumProvider) -> Outcome {
    let (mine, other) = (new_key(Kind::Quantum)?, new_key(Kind::Quantum)?);
    let message = lock(TEXT, &mine, false)?;
    let wrong = engine::decrypt(&message, &mine.secret, b"wrong", &[]).err();
    ensure(wrong == Some(Error::WrongPassword), format!("Wrong password gave {wrong:?}"))?;
    let wrong = engine::decrypt(&message, &other.secret, PW, &[]).err();
    ensure(wrong == Some(Error::NotForYou), format!("Wrong key gave {wrong:?}"))?;
    Ok("Each one gets its own message".into())
}

fn altered(_: &dyn QuantumProvider) -> Outcome {
    let key = new_key(Kind::Quantum)?;
    let message = lock(TEXT, &key, false)?;
    let tries = 24;
    let mut harmless = 0;
    for i in 0..tries {
        let mut bad = message.clone();
        let at = i * (message.len() - 1) / (tries - 1);
        bad[at] ^= 0x20;
        if let Ok(o) = engine::decrypt(&bad, &key.secret, PW, &[&key.public]) {
            ensure(
                &o.data[..] == TEXT && o.signed == Signed::By(0),
                format!("Changed content was shown (byte {at})"),
            )?;
            harmless += 1;
        }
    }
    Ok(match harmless {
        0 => format!("{tries} changes, all refused"),
        n => format!("{tries} changes, {n} had no effect on the content"),
    })
}

/// Always fails, to prove that the engine doesn't quietly use other code.
struct Broken;
impl QuantumProvider for Broken {
    fn kem_public(&self, _: &[u8; 64]) -> Option<Box<[u8; 1184]>> {
        None
    }
    fn kem_encapsulate(
        &self,
        _: &[u8; 1184],
    ) -> Option<(Box<[u8; 1088]>, zeroize::Zeroizing<[u8; 32]>)> {
        None
    }
    fn kem_decapsulate(&self, _: &[u8; 64], _: &[u8; 1088]) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        None
    }
    fn dsa_public(&self, _: &[u8; 32]) -> Option<Box<[u8; 1952]>> {
        None
    }
    fn dsa_sign(&self, _: &[u8; 32], _: &[u8]) -> Option<Box<[u8; 3309]>> {
        None
    }
    fn dsa_verify(&self, _: &[u8; 1952], _: &[u8], _: &[u8; 3309]) -> Option<bool> {
        None
    }
}

fn no_fallback(_: &dyn QuantumProvider) -> Outcome {
    let key = new_key(Kind::Quantum)?;
    let message = lock(TEXT, &key, false)?;
    quantum_hook::set_provider(Some(Arc::new(Broken)));
    ensure(new_key(Kind::Quantum).is_err(), "Made a key without Apple's code")?;
    ensure(lock(TEXT, &key, false).is_err(), "Locked without Apple's code")?;
    ensure(
        engine::decrypt(&message, &key.secret, PW, &[&key.public]).is_err(),
        "Opened without Apple's code",
    )?;
    Ok("Stops when Apple's code is missing".into())
}

fn signed(_: &dyn QuantumProvider) -> Outcome {
    let (me, other) = (new_key(Kind::Quantum)?, new_key(Kind::Classic)?);
    let text = "The records are ready.\n- Same place as last time.";
    for key in [&me, &other] {
        let known: &[&[u8]] = &[&me.public, &other.public];
        let who = Signed::By(if std::ptr::eq(key, &me) { 0 } else { 1 });
        let letter = say(engine::sign_text(text, &key.secret, PW), "Signing text")?;
        let read = say(engine::open_signed(&letter, known), "Checking text")?;
        ensure(&read.data[..] == text.as_bytes() && read.signed == who, "Text: wrong result")?;
        let at = letter.windows(7).position(|w| w == b"records").ok_or("Text is missing")?;
        let mut bad = letter.clone();
        bad[at] = b'R';
        let answer = engine::open_signed(&bad, known).err();
        ensure(answer == Some(Error::Altered), "Changed text was accepted")?;
        let spaces = say(engine::sign_text("At nine. ", &key.secret, PW), "Signing text")?;
        let read = say(engine::open_signed(&spaces, known), "Checking a space at the end")?;
        ensure(&read.data[..] == b"At nine." && read.signed == who, "Space: wrong result")?;
        let file = say(engine::sign_detached(TEXT, &key.secret, PW), "Signing a file")?;
        let read = say(engine::verify_detached(TEXT, &file, known), "Checking a file")?;
        ensure(read.signed == who && read.signed_at > 0, "File: wrong result")?;
        let answer = engine::verify_detached(b"other", &file, known).err();
        ensure(answer == Some(Error::Altered), "The wrong file was accepted")?;
    }
    Ok("Good ones pass, changed ones don't".into())
}

fn gnupg(_: &dyn QuantumProvider) -> Outcome {
    let me: &[u8] = include_bytes!("../vectors/gnupg-me-sk.pgp");
    let friend: &[u8] = include_bytes!("../vectors/gnupg-friend-pk.pgp");
    let message: &[u8] = include_bytes!("../vectors/gnupg-message.pgp");
    let opened = say(engine::decrypt(message, me, b"correct horse battery", &[friend]), "Opening")?;
    ensure(&opened.data[..] == b"Reply from GnuPG\n", "Wrong text")?;
    ensure(opened.signed == Signed::By(0), "Signature didn't verify")?;
    let key = new_key(Kind::Classic)?;
    let info = say(engine::inspect(&key.public, engine::now()), "Reading the key")?;
    ensure(!info.quantum_resistant(), "A classic key got the quantum label")?;
    Ok("Opened a real GnuPG message".into())
}

fn password_speed(_: &dyn QuantumProvider) -> Outcome {
    let mut notes = Vec::new();
    for (exp, megabytes) in [(16u8, 64), (17, 128), (18, 256)] {
        let key = say(engine::make_key("t", PW, Kind::Quantum, exp), "Making a key")?;
        let started = Instant::now();
        say(engine::check_password(&key.secret, PW), "Opening the key")?;
        notes.push(format!("{megabytes} MB: {} ms", started.elapsed().as_millis()));
    }
    Ok(notes.join(", "))
}

fn big_file(_: &dyn QuantumProvider) -> Outcome {
    let key = new_key(Kind::Quantum)?;
    let data: Vec<u8> = (0..20 * 1024 * 1024u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
    let started = Instant::now();
    let message = lock(&data, &key, false)?;
    let locked = started.elapsed().as_millis();
    let started = Instant::now();
    let opened = say(engine::decrypt(&message, &key.secret, PW, &[&key.public]), "Opening")?;
    let open = started.elapsed().as_millis();
    ensure(opened.data[..] == data[..], "The file came back different")?;
    Ok(format!("Lock {locked} ms, open {open} ms"))
}
