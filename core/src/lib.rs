//! Vantakey's encryption engine.
//!
//! `engine` is the part that does the work, `certs` decides which keys may be
//! used, `ffi` is the C interface that Swift calls, and `selftest` holds the
//! checks that the app runs on the phone.

pub mod certs;
pub mod engine;
pub mod ffi;
pub mod moving;
pub mod passwords;
pub mod selftest;
pub mod what;
