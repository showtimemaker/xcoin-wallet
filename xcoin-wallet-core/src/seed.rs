use std::fmt;

use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;
use crate::ffi;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Seed {
    bytes: Vec<u8>,
}

impl Seed {
    pub fn generate() -> Self {
        let mut bytes = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Seed { bytes }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if !(32..=64).contains(&bytes.len()) {
            return Err(CoreError::InvalidSeed(
                "seed must contain 32 to 64 bytes".to_string(),
            ));
        }
        Ok(Seed {
            bytes: bytes.to_vec(),
        })
    }

    pub fn from_hex(hex: &str) -> Result<Self, CoreError> {
        let hex = hex.trim();
        if hex.len() < 64 || hex.len() > 128 || !hex.len().is_multiple_of(2) {
            return Err(CoreError::InvalidSeed(
                "seed hex must contain 32 to 64 bytes".to_string(),
            ));
        }
        let bytes = Zeroizing::new(hex::decode(hex).map_err(|_| {
            CoreError::InvalidSeed("seed hex contains invalid hexadecimal".to_string())
        })?);
        Self::from_bytes(&bytes)
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(crate) fn ffi_seed(&self) -> Result<ffi::Seed, CoreError> {
        Ok(ffi::Seed::from_bytes(&self.bytes)?)
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seed")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}
