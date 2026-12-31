//! Vantakey addition: lets the host app supply ML-KEM-768 and ML-DSA-65.
//!
//! With no provider installed, the RustCrypto code that rPGP ships with is used.
//! With a provider installed, every private-key operation, encapsulation and
//! signature check for these two algorithms goes to it. A provider that fails
//! makes the operation fail. There is no silent fallback to the built-in code.

use std::sync::{Arc, RwLock};

use ml_dsa::MlDsa65;
use ml_kem::{
    EncapsulationKey, FromSeed, KeyExport, MlKem768,
    kem::{Decapsulate, Encapsulate},
};
use signature::{Keypair, Signer as _, Verifier as _};
use zeroize::Zeroizing;

use crate::errors::{Result, bail, format_err};

pub const KEM_SEED: usize = 64;
pub const KEM_PUBLIC: usize = 1184;
pub const KEM_CIPHERTEXT: usize = 1088;
pub const DSA_SEED: usize = 32;
pub const DSA_PUBLIC: usize = 1952;
pub const DSA_SIGNATURE: usize = 3309;

/// `None` or `false` means the provider could not do the operation.
pub trait QuantumProvider: Send + Sync {
    fn kem_public(&self, seed: &[u8; KEM_SEED]) -> Option<Box<[u8; KEM_PUBLIC]>>;
    #[allow(clippy::type_complexity)]
    fn kem_encapsulate(
        &self,
        public: &[u8; KEM_PUBLIC],
    ) -> Option<(Box<[u8; KEM_CIPHERTEXT]>, Zeroizing<[u8; 32]>)>;
    fn kem_decapsulate(
        &self,
        seed: &[u8; KEM_SEED],
        ciphertext: &[u8; KEM_CIPHERTEXT],
    ) -> Option<Zeroizing<[u8; 32]>>;
    fn dsa_public(&self, seed: &[u8; DSA_SEED]) -> Option<Box<[u8; DSA_PUBLIC]>>;
    fn dsa_sign(&self, seed: &[u8; DSA_SEED], message: &[u8]) -> Option<Box<[u8; DSA_SIGNATURE]>>;
    /// `Some(false)` is a bad signature. `None` is a provider failure.
    fn dsa_verify(
        &self,
        public: &[u8; DSA_PUBLIC],
        message: &[u8],
        signature: &[u8; DSA_SIGNATURE],
    ) -> Option<bool>;
}

/// The RustCrypto implementations that upstream rPGP uses.
#[derive(Debug, Default, Clone, Copy)]
pub struct BuiltIn;

impl QuantumProvider for BuiltIn {
    fn kem_public(&self, seed: &[u8; KEM_SEED]) -> Option<Box<[u8; KEM_PUBLIC]>> {
        let (_, public) = MlKem768::from_seed(&ml_kem::Seed::from(*seed));
        Some(Box::new(public.to_bytes().into()))
    }

    fn kem_encapsulate(
        &self,
        public: &[u8; KEM_PUBLIC],
    ) -> Option<(Box<[u8; KEM_CIPHERTEXT]>, Zeroizing<[u8; 32]>)> {
        let key = EncapsulationKey::<MlKem768>::new(&(*public).into()).ok()?;
        let (ciphertext, shared) = key.encapsulate_with_rng(&mut rand::rng());
        Some((Box::new(ciphertext.into()), Zeroizing::new(shared.into())))
    }

    fn kem_decapsulate(
        &self,
        seed: &[u8; KEM_SEED],
        ciphertext: &[u8; KEM_CIPHERTEXT],
    ) -> Option<Zeroizing<[u8; 32]>> {
        let (secret, _) = MlKem768::from_seed(&ml_kem::Seed::from(*seed));
        Some(Zeroizing::new(secret.decapsulate(ciphertext.into()).into()))
    }

    fn dsa_public(&self, seed: &[u8; DSA_SEED]) -> Option<Box<[u8; DSA_PUBLIC]>> {
        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*seed).into());
        Some(Box::new(key.verifying_key().encode().into()))
    }

    fn dsa_sign(&self, seed: &[u8; DSA_SEED], message: &[u8]) -> Option<Box<[u8; DSA_SIGNATURE]>> {
        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*seed).into());
        Some(Box::new(key.sign(message).encode().into()))
    }

    fn dsa_verify(
        &self,
        public: &[u8; DSA_PUBLIC],
        message: &[u8],
        signature: &[u8; DSA_SIGNATURE],
    ) -> Option<bool> {
        let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&(*public).into());
        let Ok(signature) = (&signature[..]).try_into() else {
            return Some(false);
        };
        Some(key.verify(message, &signature).is_ok())
    }
}

static PROVIDER: RwLock<Option<Arc<dyn QuantumProvider>>> = RwLock::new(None);

/// Install a provider, or pass `None` to go back to the built-in code.
pub fn set_provider(provider: Option<Arc<dyn QuantumProvider>>) {
    *PROVIDER.write().unwrap_or_else(|e| e.into_inner()) = provider;
}

fn current() -> Arc<dyn QuantumProvider> {
    PROVIDER
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| Arc::new(BuiltIn))
}

const FAILED: &str = "quantum provider failed";

pub(crate) fn kem_public(seed: &[u8; KEM_SEED]) -> Result<Box<EncapsulationKey<MlKem768>>> {
    let bytes = current().kem_public(seed).ok_or_else(|| format_err!("{FAILED}"))?;
    let key = EncapsulationKey::new(&(*bytes).into()).map_err(|_| format_err!("{FAILED}"))?;
    Ok(Box::new(key))
}

pub(crate) fn kem_encapsulate(
    public: &EncapsulationKey<MlKem768>,
) -> Result<(Box<[u8; KEM_CIPHERTEXT]>, Zeroizing<[u8; 32]>)> {
    let bytes: [u8; KEM_PUBLIC] = public.to_bytes().into();
    current().kem_encapsulate(&bytes).ok_or_else(|| format_err!("{FAILED}"))
}

pub(crate) fn kem_decapsulate(
    seed: &[u8; KEM_SEED],
    ciphertext: &[u8; KEM_CIPHERTEXT],
) -> Result<Zeroizing<[u8; 32]>> {
    current().kem_decapsulate(seed, ciphertext).ok_or_else(|| format_err!("{FAILED}"))
}

pub(crate) fn dsa_public(seed: &[u8; DSA_SEED]) -> Result<Box<ml_dsa::VerifyingKey<MlDsa65>>> {
    let bytes = current().dsa_public(seed).ok_or_else(|| format_err!("{FAILED}"))?;
    Ok(Box::new(ml_dsa::VerifyingKey::decode(&(*bytes).into())))
}

pub(crate) fn dsa_sign(seed: &[u8; DSA_SEED], message: &[u8]) -> Result<Box<[u8; DSA_SIGNATURE]>> {
    current().dsa_sign(seed, message).ok_or_else(|| format_err!("{FAILED}"))
}

pub(crate) fn dsa_verify(
    public: &ml_dsa::VerifyingKey<MlDsa65>,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let bytes: [u8; DSA_PUBLIC] = public.encode().into();
    let Ok(signature) = <&[u8; DSA_SIGNATURE]>::try_from(signature) else {
        bail!("invalid signature length");
    };
    match current().dsa_verify(&bytes, message, signature) {
        Some(true) => Ok(()),
        Some(false) => bail!("invalid ML-DSA-65 signature"),
        None => bail!("{}", FAILED),
    }
}
