//! Making and rating passwords.

use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

/// The BIP 39 English list: 2,048 short words, easy to spell and to tell apart.
const WORDS: &str = include_str!("words.txt");

/// Passwords rated under this are refused. The number is a power of ten: how
/// many guesses a careful attacker would need. With the Argon2id settings used
/// for keys, even a million graphics cards would manage about a billion a second.
pub const WEAKEST_ALLOWED: f64 = 14.0;

pub fn list() -> Vec<&'static str> {
    WORDS.lines().collect()
}

/// `count` words picked evenly at random, joined with dashes. 11 bits each.
pub fn random_words(count: usize) -> Zeroizing<String> {
    let words = list();
    debug_assert_eq!(words.len(), 2048);
    let mut rng = rand::rng();
    let mut out = Zeroizing::new(String::with_capacity(count * 9));
    for i in 0..count {
        // 2,048 divides evenly into the range, so no word is more likely.
        let mut raw = [0u8; 2];
        rng.fill_bytes(&mut raw);
        let pick = u16::from_le_bytes(raw) as usize % 2048;
        raw.zeroize();
        if i > 0 {
            out.push('-');
        }
        out.push_str(words[pick]);
    }
    out
}

/// How many guesses it would take, as a power of ten. `about` holds things an
/// attacker would try first, like the name on the key.
pub fn rate(password: &[u8], about: &str) -> f64 {
    let Ok(text) = std::str::from_utf8(password) else {
        return 0.0;
    };
    if text.is_empty() {
        return 0.0;
    }
    let mut hints: Vec<&str> = about.split_whitespace().collect();
    hints.extend([about, "nocturnkey", "openpgp", "pgp"]);
    let by_pattern = zxcvbn::zxcvbn(text, &hints).guesses_log10();
    // The rater only knows the most common words. For our own word style, don't
    // give more credit than the words really hold.
    let parts: Vec<&str> = text.split(['-', ' ']).collect();
    let words = list();
    if parts.len() > 1 && parts.iter().all(|p| words.contains(p)) {
        let unique = parts.iter().collect::<std::collections::HashSet<_>>().len();
        return by_pattern.min(unique as f64 * 2048f64.log10());
    }
    by_pattern
}

pub fn strong_enough(password: &[u8], about: &str) -> bool {
    rate(password, about) >= WEAKEST_ALLOWED
}
