use std::fmt;
use std::str::FromStr;

use num_bigint::BigUint;
use num_traits::Num;

use crate::error::CoreError;

#[derive(Clone, PartialEq, Eq)]
pub struct AccountIndex {
    value: BigUint,
}

impl AccountIndex {
    pub fn new(value: u128) -> Result<Self, CoreError> {
        Self::from_biguint(BigUint::from(value))
    }

    pub fn from_u256_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != 32 {
            return Err(CoreError::InvalidAccountIndex(
                "u256 byte input must contain exactly 32 bytes".to_string(),
            ));
        }
        let mut little_endian = bytes.to_vec();
        little_endian.reverse();
        Self::from_biguint(BigUint::from_bytes_be(&little_endian))
    }

    pub fn parse(text: &str) -> Result<Self, CoreError> {
        let text = text.trim().replace('_', "");
        if text.is_empty() {
            return Err(CoreError::InvalidAccountIndex(
                "account index is empty".to_string(),
            ));
        }
        let value = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            BigUint::from_str_radix(hex, 16).map_err(|_| {
                CoreError::InvalidAccountIndex("invalid hexadecimal account index".to_string())
            })?
        } else {
            BigUint::from_str(&text).map_err(|_| {
                CoreError::InvalidAccountIndex("invalid decimal account index".to_string())
            })?
        };
        Self::from_biguint(value)
    }

    fn from_biguint(value: BigUint) -> Result<Self, CoreError> {
        let max = (BigUint::from(1u8) << 2048) - BigUint::from(1u8);
        if value > max {
            return Err(CoreError::InvalidAccountIndex(
                "account index exceeds 2^256 - 1".to_string(),
            ));
        }
        Ok(AccountIndex { value })
    }

    pub fn value(&self) -> &BigUint {
        &self.value
    }

    pub fn encode_for_derivation(&self) -> Vec<u8> {
        if self.value < BigUint::from(1u32) << 32 {
            let mut out = vec![0u8; 4];
            let bytes = self.value.to_bytes_le();
            out[..bytes.len()].copy_from_slice(&bytes);
            out
        } else {
            let mut out = vec![0u8; 256];
            let bytes = self.value.to_bytes_le();
            out[..bytes.len()].copy_from_slice(&bytes);
            out
        }
    }

    pub fn as_decimal(&self) -> String {
        self.value.to_str_radix(10)
    }

    pub fn as_hex(&self) -> String {
        format!("0x{}", self.value.to_str_radix(16))
    }
}

impl From<u32> for AccountIndex {
    fn from(value: u32) -> Self {
        AccountIndex {
            value: BigUint::from(value),
        }
    }
}

impl FromStr for AccountIndex {
    type Err = CoreError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl fmt::Display for AccountIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value.to_str_radix(10))
    }
}

impl fmt::Debug for AccountIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountIndex({:#x})", self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_encoding_preserves_short_and_extended_ranges() {
        assert_eq!(
            AccountIndex::new(0).unwrap().encode_for_derivation(),
            vec![0, 0, 0, 0]
        );
        assert_eq!(
            AccountIndex::new(101).unwrap().encode_for_derivation(),
            vec![101, 0, 0, 0]
        );
        let extended = AccountIndex::parse("0x1").unwrap();
        assert_eq!(extended.encode_for_derivation().len(), 4);
        let big = AccountIndex::parse("0x100000000").unwrap();
        let encoded = big.encode_for_derivation();
        assert_eq!(encoded.len(), 256);
        assert_eq!(&encoded[..5], &[0, 0, 0, 0, 1]);
    }

    #[test]
    fn index_rejects_above_2048_bit_limit() {
        let too_big = format!("0x1{}", "00".repeat(256));
        assert!(AccountIndex::parse(&too_big).is_err());
    }
}
