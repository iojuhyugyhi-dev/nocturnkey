use std::{fs, process::Command};

use vantakey_core::{engine::*, passwords, what};

const PW: &[u8] = b"velvet orbit cactus ninety lamp";
const TEXT: &[u8] = b"The records are ready.\nSame place as last time.\r\n\xc3\xa9 \x00 end";

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("tests/fixtures/{name}")).unwrap()
}
fn key(kind: Kind) -> NewKey {
    make_key("Nightjar", PW, kind, DEFAULT_ARGON_EXP).unwrap()
}
fn lock(data: &[u8], to: &[&[u8]], from: Option<&NewKey>, hide: bool, armor: bool) -> Vec<u8> {
    let how = Encrypt {
        recipients: to,
        signer: from.map(|k| (&k.secret[..], PW)),
        hide_recipients: hide,
        armor,
    };
    encrypt(data, &how, now()).unwrap()
}
fn try_lock(to: &[u8], at: u32) -> Result<Vec<u8>> {
    encrypt(b"x", &Encrypt { recipients: &[to], signer: None, hide_recipients: false, armor: false }, at)
}

#[test]
fn round_trips_for_every_key_and_option() {
    for kind in [Kind::Quantum, Kind::Classic] {
        let me = key(kind);
        for hide in [false, true] {
            for armor in [false, true] {
                let m = lock(TEXT, &[&me.public], Some(&me), hide, armor);
                let o = decrypt(&m, &me.secret, PW, &[&me.public]).unwrap();
                assert_eq!(&o.data[..], TEXT);
                assert_eq!(o.signed, Signed::By(0));
                assert_eq!(armor, m.starts_with(b"-----BEGIN PGP MESSAGE-----"));
            }
        }
        let m = lock(b"", &[&me.public], None, true, false);
        let o = decrypt(&m, &me.secret, PW, &[]).unwrap();
        assert!(o.data.is_empty());
        assert_eq!(o.signed, Signed::No);
    }
}

#[test]
fn hidden_recipient_leaves_no_trace_of_the_key() {
    for kind in [Kind::Quantum, Kind::Classic] {
        let me = key(kind);
        let info = inspect(&me.public, now()).unwrap();
        let print: Vec<u8> =
            (0..info.fingerprint.len() / 2).map(|i| u8::from_str_radix(&info.fingerprint[2 * i..2 * i + 2], 16).unwrap()).collect();
        let hidden = lock(TEXT, &[&me.public], Some(&me), true, false);
        assert!(!hidden.windows(8).any(|w| print.windows(8).any(|p| p == w)));
    }
}

#[test]
fn key_facts_match_the_label() {
    let q = inspect(&key(Kind::Quantum).public, now()).unwrap();
    assert!(q.quantum_resistant() && q.can_encrypt && !q.expired && !q.revoked);
    assert_eq!((q.name.as_str(), q.version, q.fingerprint.len()), ("Nightjar", 6, 64));
    let c = inspect(&key(Kind::Classic).public, now()).unwrap();
    assert!(!c.quantum_resistant() && !c.quantum_encryption && c.can_encrypt);
    assert_eq!((c.version, c.fingerprint.len()), (4, 40));
}

#[test]
fn each_failure_has_its_own_reason() {
    let (me, other) = (key(Kind::Quantum), key(Kind::Quantum));
    let m = lock(TEXT, &[&me.public], None, false, false);
    assert_eq!(decrypt(&m, &me.secret, b"wrong", &[]).unwrap_err(), Error::WrongPassword);
    assert_eq!(decrypt(&m, &other.secret, PW, &[]).unwrap_err(), Error::NotForYou);
    let h = lock(TEXT, &[&me.public], None, true, false);
    assert_eq!(decrypt(&h, &other.secret, PW, &[]).unwrap_err(), Error::NotForYou);
    assert_eq!(decrypt(b"hello there", &me.secret, PW, &[]).unwrap_err(), Error::Malformed);
    assert_eq!(decrypt(b"", &me.secret, PW, &[]).unwrap_err(), Error::Malformed);
    assert_eq!(decrypt(&fixture("signedonly.gpg"), &me.secret, PW, &[]).unwrap_err(), Error::NotEncrypted);
    assert_eq!(make_key("x", b"", Kind::Quantum, 16).unwrap_err(), Error::Unsupported);
    assert_eq!(make_key("x", b"password123", Kind::Quantum, 16).unwrap_err(), Error::WeakPassword);
    assert_eq!(make_key("x", PW, Kind::Quantum, 25).unwrap_err(), Error::Unsupported);
}

#[test]
fn altered_messages_never_show_changed_content() {
    for (kind, step) in [(Kind::Quantum, 23), (Kind::Classic, 1)] {
        let me = key(kind);
        // Unlocking stretches the password each time, so use an unlocked copy's worth of tries.
        let m = lock(TEXT, &[&me.public], Some(&me), false, false);
        let mut opened = 0;
        for at in (0..m.len()).step_by(step) {
            let mut bad = m.clone();
            bad[at] ^= 0x10;
            if let Ok(o) = decrypt(&bad, &me.secret, PW, &[&me.public]) {
                assert_eq!(&o.data[..], TEXT, "byte {at}");
                assert_eq!(o.signed, Signed::By(0), "byte {at}");
                opened += 1;
            }
        }
        assert!(opened <= 2, "{opened} harmless changes");
        for cut in [1, 20, 200, m.len() / 2] {
            assert!(decrypt(&m[..m.len() - cut], &me.secret, PW, &[&me.public]).is_err());
        }
        let mut longer = m.clone();
        longer.extend_from_slice(b"extra");
        if let Ok(o) = decrypt(&longer, &me.secret, PW, &[&me.public]) {
            assert_eq!(&o.data[..], TEXT);
        }
    }
}

#[test]
fn unknown_signer_is_reported_but_not_trusted() {
    let (me, stranger) = (key(Kind::Quantum), key(Kind::Quantum));
    let m = lock(TEXT, &[&me.public], Some(&stranger), false, false);
    assert_eq!(decrypt(&m, &me.secret, PW, &[&me.public]).unwrap().signed, Signed::ByUnknown);
    assert_eq!(
        decrypt(&m, &me.secret, PW, &[&me.public, &stranger.public]).unwrap().signed,
        Signed::By(1)
    );
}

#[test]
fn mixed_recipients_can_all_open_it() {
    let (q, c) = (key(Kind::Quantum), key(Kind::Classic));
    let m = lock(TEXT, &[&q.public, &c.public], Some(&q), true, false);
    for k in [&q, &c] {
        let o = decrypt(&m, &k.secret, PW, &[&q.public]).unwrap();
        assert_eq!((&o.data[..], o.signed), (TEXT, Signed::By(0)));
    }
}

#[test]
fn separate_signatures() {
    for kind in [Kind::Quantum, Kind::Classic] {
        let me = key(kind);
        let sig = sign_detached(TEXT, &me.secret, PW).unwrap();
        assert_eq!(verify_detached(TEXT, &sig, &[&me.public]).unwrap().signed, Signed::By(0));
        assert_eq!(verify_detached(b"other", &sig, &[&me.public]).unwrap_err(), Error::Altered);
        assert_eq!(verify_detached(TEXT, &sig, &[&key(kind).public]).unwrap().signed, Signed::ByUnknown);
        assert_eq!(verify_detached(TEXT, b"junk", &[&me.public]).unwrap_err(), Error::Malformed);
    }
    let good = fixture("good.pub");
    assert_eq!(
        verify_detached(&fixture("plain.txt"), &fixture("plain.txt.sig"), &[&good]).unwrap().signed,
        Signed::By(0)
    );
}

#[test]
fn unusable_keys_are_refused() {
    assert_eq!(try_lock(&fixture("expired.pub"), now()).unwrap_err(), Error::KeyExpired);
    assert_eq!(try_lock(&fixture("revoked.pub"), now()).unwrap_err(), Error::KeyRevoked);
    assert_eq!(try_lock(&fixture("signonly.pub"), now()).unwrap_err(), Error::CannotEncryptTo);
    let sub = fixture("subkey_expires.pub");
    let made = inspect(&sub, now()).unwrap().created;
    assert!(try_lock(&sub, made + 60).is_ok());
    assert_eq!(try_lock(&sub, made + 3 * 86400).unwrap_err(), Error::KeyExpired);
    assert!(inspect(&fixture("revoked.pub"), now()).unwrap().revoked);
    assert!(inspect(&fixture("expired.pub"), now()).unwrap().expired);
    assert!(try_lock(&fixture("rsa.pub"), now()).is_ok());
}

#[test]
fn a_key_file_cannot_demand_all_the_memory() {
    let me = key(Kind::Quantum);
    let mut bytes = me.secret.to_vec();
    let spots: Vec<usize> = (18..bytes.len() - 2)
        .filter(|&i| bytes[i..i + 3] == [3, 4, 16] && bytes[i - 17] == 4)
        .collect();
    assert_eq!(spots.len(), 2, "one for each part of the key");
    for s in spots {
        bytes[s + 2] = 21;
    }
    assert_eq!(check_password(&bytes, PW).unwrap_err(), Error::Unsupported);
}

#[test]
fn damaged_files_never_crash() {
    let me = key(Kind::Quantum);
    let good = fixture("good.pub");
    for (n, source) in [&me.public[..], &good, &fixture("rsa.pub"), &fixture("signedonly.gpg")].into_iter().enumerate() {
        for i in 0..400usize {
            let mut b = source.to_vec();
            let at = (i * 7919 + n) % b.len();
            b[at] = b[at].wrapping_add((i % 255 + 1) as u8);
            if i % 3 == 0 {
                b.truncate(at);
            }
            let _ = inspect(&b, now());
            let _ = verify_detached(b"x", &b, &[&good]);
            let _ = try_lock(&b, now());
        }
    }
}

#[test]
fn standard_sample_data() {
    let v = |n: &str| fs::read(format!("vectors/{n}.asc")).unwrap();
    for (key, messages) in [
        ("v6-eddsa", vec!["message"]),
        ("v4-eddsa", vec!["message-v1", "message-v2"]),
        ("v6-mldsa-65", vec!["message"]),
    ] {
        let (sk, pk) = (v(&format!("{key}-sample-sk")), v(&format!("{key}-sample-pk")));
        assert!(inspect(&pk, now()).unwrap().quantum_encryption);
        for m in messages {
            let o = decrypt(&v(&format!("{key}-sample-{m}")), &sk, b"", &[&pk]).unwrap();
            assert_eq!((&o.data[..], o.signed), (&b"Testing\n"[..], Signed::By(0)), "{key} {m}");
        }
    }
    let pk = v("v6-mldsa-65-sample-pk");
    assert_eq!(
        verify_detached(b"Testing\n", &v("v6-mldsa-65-sample-signature"), &[&pk]).unwrap().signed,
        Signed::By(0)
    );
}

/// Talks to a real GnuPG when one is installed.
#[test]
fn works_with_gnupg() {
    if Command::new("gpg").arg("--version").output().is_err() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("vk-gpg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let gpg = |args: &[&str]| {
        let out = Command::new("gpg")
            .env("GNUPGHOME", &dir)
            .args(["--batch", "--yes", "--trust-model", "always", "--pinentry-mode", "loopback", "--passphrase", "pw"])
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap();
        (out.status.success(), out.stdout, String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let me = key(Kind::Classic);
    // Our private key, moved to GnuPG with the older lock, opens a message there.
    fs::write(dir.join("moved"), export_secret(&me.secret, PW, true).unwrap()).unwrap();
    fs::write(dir.join("note"), lock(TEXT, &[&me.public], None, false, true)).unwrap();
    let pw = std::str::from_utf8(PW).unwrap();
    let moved = gpg(&["--passphrase", pw, "--import", "moved"]);
    assert!(moved.0, "{}", moved.2);
    assert_eq!(gpg(&["--passphrase", pw, "--decrypt", "note"]).1, TEXT);
    fs::write(dir.join("me.pub"), &me.public).unwrap();
    fs::write(dir.join("text"), TEXT).unwrap();
    for (name, file) in [("Good Person", "good"), ("RSA Person", "rsa")] {
        let (public, secret) = (fixture(&format!("{file}.pub")), fixture(&format!("{file}.sec")));
        fs::write(dir.join("them.sec"), &secret).unwrap();
        assert!(gpg(&["--import", "me.pub", "them.sec"]).0);
        // They write to us.
        let sent = gpg(&["-u", name, "-r", "Nightjar", "--sign", "--encrypt", "-o", "in", "text"]);
        assert!(sent.0, "{}", sent.2);
        let o = decrypt(&fs::read(dir.join("in")).unwrap(), &me.secret, PW, &[&me.public, &public]).unwrap();
        assert_eq!((&o.data[..], o.signed), (TEXT, Signed::By(1)));
        // We write to them, with our name on the outside and without it.
        for hide in [false, true] {
            fs::write(dir.join("out"), lock(TEXT, &[&public], Some(&me), hide, true)).unwrap();
            let read = gpg(&["--decrypt", "out"]);
            assert_eq!(read.1, TEXT, "{}", read.2);
            assert!(read.2.contains("Good signature from \"Nightjar\""), "{}", read.2);
        }
    }
    // GnuPG understands our retirement notice.
    fs::write(dir.join("notice"), retire(&me.secret, PW, true).unwrap()).unwrap();
    assert!(gpg(&["--import", "notice"]).0);
    let listed = String::from_utf8(gpg(&["--list-keys", "--with-colons", "Nightjar"]).1).unwrap();
    assert!(listed.lines().any(|l| l.starts_with("pub:r:")), "{listed}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn other_peoples_signatures_on_a_key_do_no_harm() {
    // vouched.pub is good.pub with RSA Person's signature on the name.
    let vouched = fixture("vouched.pub");
    assert!(vouched.len() > fixture("good.pub").len() + 100);
    let i = inspect(&vouched, now()).unwrap();
    assert!(i.can_encrypt && !i.expired && !i.revoked);
    assert_eq!(i.name, "Good Person");
}

#[test]
fn a_stranger_cannot_spoil_or_extend_a_key() {
    // Glue the tail of one person's key onto another's: the borrowed encryption
    // subkey must not be used, and the good key must keep working.
    let (sign_only, good) = (fixture("signonly.pub"), fixture("good.pub"));
    let tail = |k: &[u8]| {
        // The subkey packet starts with the new-format or old-format tag for "public subkey".
        let at = (60..k.len()).find(|&i| k[i] == 0xb8 && k[i + 2] == 4).unwrap();
        k[at..].to_vec()
    };
    let glued = [&sign_only[..], &tail(&good)].concat();
    assert_eq!(try_lock(&glued, now()).unwrap_err(), Error::CannotEncryptTo);
    let glued = [&good[..], &tail(&fixture("subkey_expires.pub"))].concat();
    let i = inspect(&glued, now()).unwrap();
    assert!(i.can_encrypt);
    let secret = fixture("good.sec");
    let how = Encrypt { recipients: &[&glued], signer: None, hide_recipients: false, armor: false };
    let m = encrypt(b"x", &how, now()).unwrap();
    assert_eq!(&decrypt(&m, &secret, b"pw", &[]).unwrap().data[..], b"x");
}

#[test]
fn passwords_are_rated_sensibly() {
    use passwords::*;
    for weak in ["", "password", "Nocturnkey2026!", "Nightjar2026!", "qwertyuiop123", "correct horse", "abandon-abandon-abandon-abandon-abandon-abandon"] {
        assert!(!strong_enough(weak.as_bytes(), "Nightjar"), "{weak}: {}", rate(weak.as_bytes(), "Nightjar"));
    }
    let mut seen = std::collections::HashSet::new();
    for _ in 0..300 {
        let w = random_words(6);
        assert_eq!(w.split('-').count(), 6);
        let r = rate(w.as_bytes(), "Nightjar");
        assert!(r > 16.0 && r <= 19.9, "{} {r}", *w);
        assert!(seen.insert(w.to_string()));
    }
    assert!(strong_enough(b"kX9#vQ2!mZ7&pL", ""));
    // A very long one must not take forever.
    let long = "ab1!".repeat(5000);
    let started = std::time::Instant::now();
    rate(long.as_bytes(), "");
    assert!(started.elapsed().as_secs() < 3);
}

#[test]
fn changing_the_password() {
    let new = b"copper-signal-harbor-walnut-meadow-paper";
    for kind in [Kind::Quantum, Kind::Classic] {
        let me = key(kind);
        let changed = relock(&me.secret, PW, new, 16).unwrap();
        assert_eq!(check_password(&changed, PW).unwrap_err(), Error::WrongPassword);
        check_password(&changed, new).unwrap();
        assert_eq!(public_part(&changed).unwrap(), me.public);
        let m = lock(TEXT, &[&me.public], None, true, false);
        assert_eq!(&decrypt(&m, &changed, new, &[]).unwrap().data[..], TEXT);
        assert_eq!(relock(&me.secret, b"no", new, 16).unwrap_err(), Error::WrongPassword);
        assert_eq!(relock(&me.secret, PW, b"nightjar1", 16).unwrap_err(), Error::WeakPassword);
        assert_eq!(relock(&me.secret, PW, b"", 16).unwrap_err(), Error::WeakPassword);
    }
    // A key made by GnuPG, with its old kind of lock, gets the strong one.
    let theirs = relock(&fixture("good.sec"), b"pw", new, 16).unwrap();
    check_password(&theirs, new).unwrap();
    assert!(theirs.windows(3).any(|w| w == [3, 4, 16]));
}

#[test]
fn retiring_a_key() {
    for kind in [Kind::Quantum, Kind::Classic] {
        for planned in [true, false] {
            let me = key(kind);
            let notice = retire(&me.secret, PW, planned).unwrap();
            let i = inspect(&notice, now()).unwrap();
            assert!(i.revoked && !i.can_encrypt);
            assert_eq!(i.fingerprint, inspect(&me.public, now()).unwrap().fingerprint);
            assert_eq!(try_lock(&notice, now()).unwrap_err(), Error::KeyRevoked);
            assert_eq!(retire(&me.secret, b"no", planned).unwrap_err(), Error::WrongPassword);
        }
    }
}

#[test]
fn private_key_files() {
    let me = key(Kind::Quantum);
    let text = export_secret(&me.secret, PW, false).unwrap();
    assert!(text.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----"));
    check_password(&text, PW).unwrap();
    assert!(holds_secret(&text) && holds_secret(&me.secret) && !holds_secret(&me.public));
    assert_eq!(export_secret(&me.secret, PW, true).unwrap_err(), Error::Unsupported);
    assert_eq!(export_secret(&me.secret, b"no", false).unwrap_err(), Error::WrongPassword);
}

#[test]
fn safety_words_belong_to_one_key() {
    let (a, b) = (key(Kind::Quantum), key(Kind::Quantum));
    let words = safety_words(&a.public).unwrap();
    assert_eq!(words.split(' ').count(), 12);
    assert_ne!(words, safety_words(&b.public).unwrap());
    // Retiring a key, or getting it as text, doesn't change them.
    assert_eq!(words, safety_words(&retire(&a.secret, PW, true).unwrap()).unwrap());
    assert_eq!(words, safety_words(&armor_public(&a.public).unwrap()).unwrap());
    // A fixed example, so the words can never change by accident.
    let sample = fs::read("vectors/v6-mldsa-65-sample-pk.asc").unwrap();
    let fixed = safety_words(&sample).unwrap();
    println!("{fixed}");
    assert_eq!(fixed, fs::read_to_string("vectors/v6-mldsa-65-sample-words.txt").unwrap().trim());
}

#[test]
fn contacts_keep_only_the_owners_part() {
    let clean = contact_key(&fixture("vouched.pub")).unwrap();
    assert!(clean.len() < fixture("vouched.pub").len() - 100);
    assert_eq!(clean, contact_key(&clean).unwrap());
    assert_eq!(contact_key(&fixture("good.sec")).unwrap_err(), Error::Malformed);
    assert_eq!(contact_key(b"hello").unwrap_err(), Error::Malformed);
}

#[test]
fn a_retired_key_stays_retired() {
    for kind in [Kind::Quantum, Kind::Classic] {
        let me = key(kind);
        let notice = retire(&me.secret, PW, true).unwrap();
        for (old, new) in [(&me.public, &notice), (&notice, &me.public), (&notice, &notice)] {
            let merged = merge_keys(old, new).unwrap();
            assert!(inspect(&merged, now()).unwrap().revoked);
        }
        assert_eq!(merge_keys(&me.public, &me.public).unwrap(), me.public);
        assert_eq!(merge_keys(&me.public, &key(kind).public).unwrap_err(), Error::DifferentKey);
    }
}

#[test]
fn text_can_be_signed_and_read_by_anyone() {
    let texts = [
        "",
        "One line",
        "- starts with a dash\n-----BEGIN PGP SIGNATURE-----\nFrom here\n\n  indented\n",
        "Umlaut \u{e4}, emoji \u{1f511}\n\n\nend",
    ];
    for kind in [Kind::Quantum, Kind::Classic] {
        let (me, other) = (key(kind), key(kind));
        for text in texts {
            let signed = sign_text(text, &me.secret, PW).unwrap();
            assert_eq!(what::identify(&signed), what::What::Open);
            // People copy more than the message itself.
            let around = [b"Hi, see below.\r\n\r\n", &signed[..], b"\n--\nSent from my phone"].concat();
            for m in [&signed, &around] {
                let o = open_signed(m, &[&other.public, &me.public]).unwrap();
                assert_eq!(std::str::from_utf8(&o.data).unwrap(), text);
                assert_eq!(o.signed, Signed::By(1));
                assert!(o.signed_at.abs_diff(now()) < 60 && !o.for_others);
            }
            assert_eq!(open_signed(&signed, &[&other.public]).unwrap().signed, Signed::ByUnknown);
        }
        let signed = String::from_utf8(sign_text("Pay 100 to Mara", &me.secret, PW).unwrap()).unwrap();
        let changed = signed.replace("100", "900");
        assert_eq!(open_signed(changed.as_bytes(), &[&me.public]).unwrap_err(), Error::Altered);
        // Text put in front of the signed part must never look signed.
        let sneaky = signed.replace("Pay 100", "Really\nPay 100");
        assert_eq!(open_signed(sneaky.as_bytes(), &[&me.public]).unwrap_err(), Error::Altered);
        assert_eq!(open_signed(&signed.as_bytes()[..signed.len() / 2], &[]).unwrap_err(), Error::Malformed);
    }
}

/// The standard leaves spaces and tabs at the end of a line out of the
/// signature. rPGP 0.23 leaves them out when it checks, but not when it signs.
#[test]
fn spaces_at_the_end_of_a_line_dont_break_a_signature() {
    let me = key(Kind::Classic);
    for (typed, read) in [
        ("At the north door at nine. ", "At the north door at nine."),
        ("tab\t\nspaces   \n\n   \nend\t ", "tab\nspaces\n\n\nend"),
        ("from Windows \r\nnext\r\n", "from Windows\nnext\n"),
        ("old Mac \rnext", "old Mac\nnext"),
        (" ", ""),
        ("- dash \n-----BEGIN PGP SIGNATURE----- \n", "- dash\n-----BEGIN PGP SIGNATURE-----\n"),
    ] {
        let signed = sign_text(typed, &me.secret, PW).unwrap();
        let o = open_signed(&signed, &[&me.public]).unwrap_or_else(|e| panic!("{typed:?}: {e:?}"));
        assert_eq!((std::str::from_utf8(&o.data).unwrap(), o.signed), (read, Signed::By(0)));
    }
}

#[test]
fn a_message_passed_on_is_noticed() {
    for kind in [Kind::Quantum, Kind::Classic] {
        let (mara, me, dex) = (key(kind), key(Kind::Quantum), key(Kind::Classic));
        let all: &[&[u8]] = &[&mara.public, &me.public, &dex.public];
        // Mara writes to me and Dex. Both can see that it was meant for them.
        let m = lock(TEXT, &[&me.public, &dex.public], Some(&mara), false, false);
        for k in [&me, &dex] {
            let o = decrypt(&m, &k.secret, PW, all).unwrap();
            assert_eq!((o.signed, o.for_others), (Signed::By(0), false));
        }
        // Mara's signature says it's for me. If Dex had it, it would show.
        let m = lock(TEXT, &[&me.public], Some(&mara), true, false);
        assert!(!decrypt(&m, &me.secret, PW, all).unwrap().for_others);
        // With hidden recipients, nobody learns who else got it.
        let m = lock(TEXT, &[&me.public, &dex.public], Some(&mara), true, false);
        let o = decrypt(&m, &me.secret, PW, all).unwrap();
        assert_eq!((o.signed, o.for_others), (Signed::By(0), false));
    }
}

#[test]
fn every_kind_of_input_is_recognized() {
    use what::{What, identify};
    for kind in [Kind::Quantum, Kind::Classic] {
        let me = key(kind);
        for armor in [false, true] {
            assert_eq!(identify(&lock(TEXT, &[&me.public], Some(&me), true, armor)), What::Locked);
        }
        assert_eq!(identify(&me.public), What::PublicKey);
        assert_eq!(identify(&armor_public(&me.public).unwrap()), What::PublicKey);
        assert_eq!(identify(&me.secret), What::PrivateKey);
        assert_eq!(identify(&export_secret(&me.secret, PW, false).unwrap()), What::PrivateKey);
        assert_eq!(identify(&sign_detached(TEXT, &me.secret, PW).unwrap()), What::Signature);
    }
    assert_eq!(identify(&fixture("good.pub")), What::PublicKey);
    assert_eq!(identify(&fixture("good.sec")), What::PrivateKey);
    assert_eq!(identify(&fixture("plain.txt.sig")), What::Signature);
    assert_eq!(identify(&fixture("signedonly.gpg")), What::Open);
    let photo = [&b"\xff\xd8\xff\xe0\x00\x10JFIF"[..], &[7; 3000]].concat();
    let drawing = [&b"\x89PNG\r\n\x1a\n"[..], &[0; 3000]].concat();
    for junk in [&b""[..], b"hello", b"%PDF-1.7", b"PK\x03\x04", &photo, &drawing, b"-----BEGIN PGP MESSAGE-----"] {
        assert_eq!(identify(junk), What::Unknown);
    }
    // Text around a key does no harm.
    let me = key(Kind::Quantum);
    let mail = [b"Here is my key:\n", &armor_public(&me.public).unwrap()[..], b"\nSee you!"].concat();
    assert_eq!(contact_key(&mail).unwrap(), me.public);
}

#[test]
fn signed_text_works_with_gnupg() {
    if Command::new("gpg").arg("--version").output().is_err() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("vantakey-text-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let gpg = |args: &[&str]| {
        let out = Command::new("gpg").arg("--homedir").arg(&dir).args(["--batch", "--yes"]).args(args).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let me = key(Kind::Classic);
    fs::write(at("pub"), &me.public).unwrap();
    assert!(gpg(&["--import", &at("pub")]).0);
    fs::write(at("t.asc"), sign_text("- Hello \nthere \u{e9}\t\n", &me.secret, PW).unwrap()).unwrap();
    let (ok, log) = gpg(&["--verify", &at("t.asc")]);
    assert!(ok && log.contains("Good signature"), "{log}");

    let friend = gpg(&["--passphrase", "", "--quick-gen-key", "friend", "ed25519", "sign", "never"]);
    assert!(friend.0, "{}", friend.1);
    assert!(gpg(&["--output", &at("friend"), "--export", "friend"]).0);
    fs::write(at("t.txt"), "- From GnuPG\n\nbye").unwrap();
    for (how, name) in [("--clear-sign", "c"), ("--sign", "s")] {
        assert!(gpg(&["-u", "friend", "--output", &at(name), how, &at("t.txt")]).0);
        let o = open_signed(&fs::read(at(name)).unwrap(), &[&fs::read(at("friend")).unwrap()]).unwrap();
        assert_eq!(o.signed, Signed::By(0), "{how}");
        assert!(o.data.starts_with(b"- From GnuPG\n\nbye"));
    }

    // Mara signs a private message to Dex. Dex takes the lock off and hands on
    // the rest, which still carries her signature.
    let (mara, dex) = (key(Kind::Classic), key(Kind::Classic));
    fs::write(at("dex"), export_secret(&dex.secret, PW, true).unwrap()).unwrap();
    fs::write(at("pw"), PW).unwrap();
    let secret = ["--pinentry-mode", "loopback", "--passphrase-file"];
    let import = gpg(&[secret[0], secret[1], secret[2], &at("pw"), "--import", &at("dex")]);
    assert!(import.0, "{}", import.1);
    fs::write(at("m"), lock(TEXT, &[&dex.public], Some(&mara), false, false)).unwrap();
    let taken = gpg(&[
        secret[0], secret[1], secret[2], &at("pw"), "--output", &at("n"), "--unwrap", "--decrypt", &at("m"),
    ]);
    assert!(taken.0, "{}", taken.1);
    let o = open_signed(&fs::read(at("n")).unwrap(), &[&mara.public]).unwrap();
    assert_eq!((&o.data[..], o.signed, o.for_others), (TEXT, Signed::By(0), true));
    let _ = Command::new("gpgconf").arg("--homedir").arg(&dir).args(["--kill", "all"]).output();
    let _ = fs::remove_dir_all(&dir);
}

/// Run with: cargo test --release --test engine -- --ignored largest --nocapture
#[test]
#[ignore]
fn largest_file() {
    let me = key(Kind::Quantum);
    let mut data = vec![0u8; 100 * 1024 * 1024];
    let mut x = 1u64;
    for b in &mut data {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (x >> 56) as u8;
    }
    let peak = || {
        let s = fs::read_to_string("/proc/self/status").unwrap();
        s.lines().find(|l| l.starts_with("VmHWM")).unwrap().to_owned()
    };
    println!("before {}", peak());
    let t = std::time::Instant::now();
    let m = lock(&data, &[&me.public], Some(&me), true, false);
    println!("locked in {:?}, {}", t.elapsed(), peak());
    let t = std::time::Instant::now();
    let o = decrypt(&m, &me.secret, PW, &[&me.public]).unwrap();
    println!("opened in {:?}, {}", t.elapsed(), peak());
    assert!(o.data[..] == data[..] && o.signed == Signed::By(0));
}

/// Any file can come in through the share menu. A photo that is taken for a
/// signed message would be reported as altered, which is a false alarm.
#[test]
fn ordinary_files_are_not_mistaken_for_messages() {
    use what::{What, identify};
    // A small generator, so that a failure can be repeated.
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut noise = move |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 32) as u8
            })
            .collect()
    };
    let starts: [&[u8]; 14] = [
        b"\xff\xd8\xff\xe0\x00\x10JFIF",             // JPEG
        b"\xff\xd8\xff\xe1\x2f\xfeExif\0\0MM\0*",    // JPEG from a camera
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR",             // PNG
        b"\0\0\0\x24ftypheic",                       // HEIC
        b"\xff\xfb\x90\x64",                         // MP3
        b"\xff\xf1\x50\x80",                         // AAC
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",         // old Word and Excel
        b"\xfd7zXZ\0",                               // xz
        b"\xca\xfe\xba\xbe",                         // programs
        b"\xcf\xfa\xed\xfe",
        b"\xff\xfeH\0e\0",                           // text in UTF-16
        b"\xfe\xff\0H\0e",
        b"\xef\xbb\xbf",                             // a mark that some text starts with
        b"\x1f\x8b\x08",                             // gzip
    ];
    for start in starts {
        for size in [0, 10, 300, 5_000, 40_000] {
            for _ in 0..40 {
                let file = [start, &noise(size)].concat();
                assert_eq!(identify(&file), What::Unknown, "{start:02x?} with {size} more bytes");
            }
        }
    }
    // Text in other languages starts with bytes that look like packets.
    for text in [
        "\u{bf}Qu\u{e9} hora es? Nos vemos ma\u{f1}ana.", "\u{a1}Hola!", "\u{e9}t\u{e9} \u{e0} la plage", "\u{fc}ber alles reden",
        "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}", "\u{10d}esk\u{fd} text", "\u{4f60}\u{597d}", "\u{2019}twas", "\u{abcd}x", "\u{532}\u{561}\u{580}\u{587}",
        "\u{a3}20 for the tickets", "\u{ab}Bonjour\u{bb}",
    ] {
        for times in [1, 30, 3000] {
            assert_eq!(identify(text.repeat(times).as_bytes()), What::Unknown, "{text}");
        }
    }
    // Anything else that starts like a packet, only by chance.
    let mut mistakes = 0;
    for first in 0x80..=0xff_u8 {
        for size in [20, 900, 20_000] {
            for _ in 0..40 {
                let file = [&[first][..], &noise(size)].concat();
                mistakes += usize::from(identify(&file) != What::Unknown);
            }
        }
    }
    println!("{mistakes} of {} random files were mistaken for PGP", 128 * 120);
    assert!(mistakes < 20, "{mistakes}");
}
