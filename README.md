# Nocturnkey

OpenPGP encryption for iPhone, with quantum-resistant keys by default. Free on the
[App Store](https://apps.apple.com/us/app/nocturnkey-openpgp-encryption/id6851491048).

This is the source of version 1.0 (8). The app was called Vantakey until December 24,
2026. The project folders, the engine's name and the bundle identifier still use the
old name.

**This software has not been independently audited. Do not rely on it if your safety depends on it.**

Most of this code was written with the help of AI (Claude). It has automated tests, but
no independent expert has reviewed it. If you find a problem, please see [SECURITY.md](SECURITY.md).

## How it fits together

| Part | What it does |
|---|---|
| `app/` | The iPhone app, in Swift. iOS 26 or later. |
| `app/Vantakey/Core/Engine.swift` | The only Swift file that calls the engine. |
| `app/Vantakey/Core/AppleQuantum.swift` | Gives the engine Apple's ML-KEM-768 and ML-DSA-65. |
| `app/Vantakey/Vault/` | Where keys are kept: the Secure Enclave lock, files, and iCloud Keychain. |
| `app/Vantakey/Vault/FaceUnlock.swift` | Keeps a password behind Face ID or Touch ID, for people who switch that on. |
| `app/Vantakey/Vault/Eraser.swift` | Erases everything, starting with the lock. |
| `app/Vantakey/AppModel.swift` | What the app holds in memory, and when it wipes it. |
| `app/Vantakey/PrivacyInfo.xcprivacy` | Apple's privacy manifest: no tracking, nothing collected. |
| `app/Vantakey/AutoLock.swift` | Notices touches and typing, so the app can lock when nobody is there. |
| `app/Vantakey/ContactBook.swift` | Other people's keys: adding, updating and checking them. |
| `app/Vantakey/Messages.swift` | Locking, opening, signing and checking, and who a signature is from. |
| `app/Vantakey/Core/PhotoCleaner.swift` | Makes a copy of a photo with nothing in it but the picture. |
| `app/Vantakey/Screens/ScanView.swift` | The camera, for scanning a moving code. |
| `core/` | The engine, in Rust: making keys, locking, opening, signing, checking. |
| `core/src/certs.rs` | Decides which public keys may be used. |
| `core/src/what.rs` | Tells a key, a message, a signature and any other file apart, and cuts a PGP block out of the text around it. |
| `core/src/moving.rs` | The moving code: a key as an endless series of QR codes. |
| `core/src/passwords.rs` | Random words, and rating passwords with zxcvbn. |
| `core/src/ffi.rs` | The C interface between the two. |
| `vendor/pgp/` | rPGP 0.23.0, with the changes in `vendor/pgp-vantakey.patch`. |

There is no networking code and no cryptography of our own.

## What was changed in rPGP

The patch sends six operations to a provider that the app supplies: making the
public half of a key, locking and opening with ML-KEM-768, and making the
public half, signing and checking with ML-DSA-65. If the provider fails, the
operation fails. It never falls back to other code without saying so. The
patch also wipes the ML-DSA-65 seed from memory when a key is dropped.

One bug is worked around in `core/src/engine.rs`: rPGP 0.23 signs spaces at the end
of a line in signed text, but leaves them out when it checks, as the standard says.
The engine takes them out before signing.

rPGP also skips packets that it doesn't know, as the standard says. That makes it find
"messages" inside photos and other files. `core/src/what.rs` checks the outline of a
file first: every packet has to follow on the one before it, start the way its kind
should, and end where the file ends.

## Rules the engine follows

- An altered message gives an error and no content.
- If a message names a known signer and the signature is wrong, it counts as altered.
- Expired and revoked keys are refused. So are RSA keys under about 2048 bits, DSA and ElGamal.
- Signatures that strangers attach to a public key are ignored.
- A key file can't ask for more than 512 MB of memory to check its password.
- Signatures made with SHA-1 or older don't count.
- A signature inside a locked message names who the message is for (the intended
  recipient, RFC 9580 section 5.2.3.36). If someone passes it on, the app says that
  it was written for somebody else. The names are left out when there are several
  recipients and they are hidden, so that they don't learn about each other.
- Only the signed part of a signed text is ever shown, never the text around it.
- Messages are held in memory. The app takes files up to 100 MB, and the engine up to 256 MB.

## How keys are kept

- Every private key is locked with the user's password through Argon2id (64 MB, 3 passes) and AES-256.
- Keys marked "This iPhone only" get a second lock. The file is sealed with
  AES-256-GCM to an ML-KEM-768 key that lives in the Secure Enclave. It is left
  out of phone backups and can't be read while the iPhone is locked.
- Keys marked "Back up to iCloud" go to iCloud Keychain, still locked with the password.
- The password is held in memory only while the app is unlocked. It is wiped after
  1 minute without a touch (or 5, if the user picks that), 20 seconds after leaving
  the app, and at once when the iPhone locks. Screens where people have a reason not
  to touch the phone, like showing a code or comparing words, wait 5 minutes.
- Face ID is off unless the user switches it on. The password is then also kept in
  the keychain, in an item that only opens for the faces or fingers that were set up
  at that moment, on this iPhone, while it has a passcode. Adding a face makes iOS
  throw the item away. The password still has to be typed once a week.
- Passwords that would take fewer than about 10^14 guesses are refused.

## Erasing everything

Holding the button for 3 seconds is enough. It works while the app is locked, and
it doesn't ask for a password. In this order:

1. The Secure Enclave key is deleted. From then on the files on this iPhone can't be
   opened by anyone, even if the rest is interrupted.
2. Passwords kept for Face ID, settings, key files and contact files are deleted.
3. Keys in iCloud Keychain are deleted. iCloud and the user's other devices follow
   when they are online. The app can't see when that happens, and says so.

Each part is tried even when another one fails, and the app says what is left.

## Other people's keys

- A contact is stored on this iPhone only, sealed to the Secure Enclave like a private key.
- Only what the key's owner signed is kept. Anything that others attached is dropped.
- A key counts as checked only after scanning it from the owner's phone in person,
  or after comparing its 12 words (or its fingerprint) with the owner.
- The 12 words are the first 132 bits of the SHA-256 of `Nocturnkey safety words 1`,
  the key's version byte, and the body of its main public key packet. Each 11 bits
  pick one word from the BIP 39 list. A sample is in `core/vectors/`.
- A different key for a name that is already there is never swapped in. It gets a
  warning and becomes a separate, unchecked contact.
- Once a retirement notice has been seen, an older copy of the key can't undo it.

## Files and photos

- Filenames are never sent along. When a file is opened, the app goes by its first bytes to give it an ending.
- Photos are decoded, turned upright and saved again in sRGB, so location, time,
  camera, captions, edits and color profiles stay behind. Videos, PDFs, Office
  files and other formats can't be cleaned, and the app says so before it locks them.
- Nothing that was opened is saved unless the user saves it. Pictures are only shown after a tap.
- Other apps can hand over any file through the share menu. Picking Nocturnkey there
  opens the app itself. There is no share extension, so no key is ever loaded in one
  and nothing is stored in a shared place.

## The moving code

A quantum-resistant public key is about 13.6 KB, so it is sent as many QR codes.
RaptorQ (RFC 6330) makes as many different ones as needed, and any 29 or so are
enough, in any order. Each code is base 45 text (RFC 9285) in alphanumeric mode.
Inside: `VK`, format 1, contents 1, the length in 3 bytes, the first 8 bytes of the
key's SHA-256, then a RaptorQ packet. The normal code is a version 15 QR code with
480 bytes in each. The easier one is version 10 with 240.

## Known limits

- Text typed into iOS password boxes can't be wiped from memory with certainty.
  The same goes for messages while they are written or read.
- The length of a locked message gives away about how long the text is.
- A photo can still be matched to a camera by the pattern of its noise, and a
  picture of a printed page can show the printer's tracking dots.
- A signature's time comes from the signer's own clock.
- In the simulator, the second lock uses an ordinary key, because there is no Secure Enclave.
- The `rsa` library underneath can leak timing information when it opens messages
  with an RSA private key. Nocturnkey never makes RSA keys.
- Changing certain padding bits in a classic message has no effect on it. The
  message still opens, with its content unchanged.

## Build and test

You need a Mac with Xcode 26 or later, Python 3, and [Rust](https://rustup.rs).

```sh
sh build-core.sh                         # builds the engine for the app, takes a few minutes
cd core && cargo test --release          # the engine's tests. They use GnuPG too, if it is installed
```

Then open `app/Vantakey.xcodeproj`, pick an iPhone simulator, and press Run. The first
command has to run before that, because the compiled engine isn't in this repository.
To run it on a real iPhone, set your own team and bundle identifier in Xcode.

In the app, Safety > Check this iPhone runs 21 checks on the device itself.

To see exactly what was changed in rPGP, compare `vendor/pgp` with
[version 0.23.0 on crates.io](https://crates.io/crates/pgp/0.23.0), or read the patch.

The private keys in `core/vectors` and `core/tests/fixtures` are throwaway keys for the tests.

## License

Copyright (C) 2026 Joshua Cook.

Nocturnkey is free software under the [GNU General Public License, version 3](LICENSE).
You can use, study, share and change it. If you share a changed version, you have to
share its source under the same license. It comes with no warranty.

Parts made by other people keep their own licenses, listed in [THIRD-PARTY.md](THIRD-PARTY.md).
The license covers the code. It doesn't give you the right to use the Nocturnkey name
or icon for your own app.
