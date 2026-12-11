use crate::error::CoreError;
use crate::seed::Seed;
use crate::{account::AccountIndex, ffi};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    TestnetA,
}

impl Network {
    pub fn hrp(self) -> ffi::Hrp {
        match self {
            Network::Mainnet => ffi::Hrp::Mainnet,
            Network::TestnetA => ffi::Hrp::TestnetA,
        }
    }

    pub fn human_readable_part(self) -> &'static str {
        match self {
            Network::Mainnet => "xpa",
            Network::TestnetA => "txa",
        }
    }
}

#[derive(Clone, Debug)]
pub struct DerivedAddress {
    pub two_leaf_address: String,
    pub two_leaf_program: [u8; 32],
    pub two_leaf_script_pubkey: Vec<u8>,
    pub carried_address: String,
    pub carried_program: [u8; 32],
    pub carried_script_pubkey: Vec<u8>,
    pub identity: String,
    pub ml_dsa_public_key: Vec<u8>,
    pub public_key_hash: [u8; 32],
}

pub fn derive_address(
    seed: &Seed,
    index: &AccountIndex,
    network: Network,
) -> Result<DerivedAddress, CoreError> {
    let ffi_seed = seed.ffi_seed()?;
    let encoded_index = index.encode_for_derivation();
    let keys = ffi::derive_keys_from_index_bytes(&ffi_seed, &encoded_index)?;
    let addresses = keys.addresses(network.hrp())?;

    Ok(DerivedAddress {
        two_leaf_address: addresses.two_leaf_address,
        two_leaf_program: addresses.two_leaf_program,
        two_leaf_script_pubkey: addresses.two_leaf_script_pubkey,
        carried_address: addresses.carried_address,
        carried_program: addresses.carried_program,
        carried_script_pubkey: addresses.carried_script_pubkey,
        identity: addresses.identity,
        ml_dsa_public_key: keys.mldsa_public_key().as_bytes().to_vec(),
        public_key_hash: *keys.pq_hash(),
    })
}

pub fn decode_bech32m_address(
    address: &str,
    allowed_hrps: (&str, &str),
) -> Result<(String, u8, Vec<u8>), CoreError> {
    let address = address.trim();
    let lower = address.to_lowercase();
    if address != lower && address != address.to_uppercase() {
        return Err(CoreError::InvalidAddress(
            "mixed-case Bech32 addresses are invalid".to_string(),
        ));
    }
    let mut parts = lower.rsplitn(2, '1');
    let data = parts.next().unwrap_or_default();
    let hrp = parts.next().unwrap_or_default();
    if hrp != allowed_hrps.0 && hrp != allowed_hrps.1 {
        return Err(CoreError::InvalidAddress(format!(
            "address HRP must be {} or {}",
            allowed_hrps.0, allowed_hrps.1
        )));
    }
    if data.len() < 7 {
        return Err(CoreError::InvalidAddress(
            "address is too short".to_string(),
        ));
    }
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut values = Vec::with_capacity(data.len());
    for byte in data.bytes() {
        let value = CHARSET
            .iter()
            .position(|&candidate| candidate == byte)
            .ok_or_else(|| CoreError::InvalidAddress("invalid Bech32 character".to_string()))?;
        values.push(value as u8);
    }
    if polymod(&[hrp_expand(hrp), values.clone()].concat()) != 0x2bc830a3 {
        return Err(CoreError::InvalidAddress(
            "invalid Bech32m checksum".to_string(),
        ));
    }
    let witness_version = values[0];
    let program = convert_bits(&values[1..values.len() - 6], 5, 8, false)
        .ok_or_else(|| CoreError::InvalidAddress("invalid address data".to_string()))?;
    Ok((hrp.to_string(), witness_version, program))
}

pub fn address_to_script_pubkey(address: &str, network: Network) -> Result<Vec<u8>, CoreError> {
    let (hrp, witness_version, program) =
        decode_bech32m_address(address, (network.human_readable_part(), "txa"))?;
    if hrp != network.human_readable_part() {
        return Err(CoreError::InvalidAddress(format!(
            "address is not on {}",
            network.human_readable_part()
        )));
    }
    if witness_version != 3 || program.len() != 32 {
        return Err(CoreError::InvalidAddress(
            "destination is not a witness-v3 address".to_string(),
        ));
    }
    let mut script = Vec::with_capacity(34);
    script.push(0x53);
    script.push(0x20);
    script.extend_from_slice(&program);
    Ok(script)
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut result = Vec::with_capacity(hrp.len() * 2 + 1);
    for byte in hrp.bytes() {
        result.push(byte >> 5);
    }
    result.push(0);
    for byte in hrp.bytes() {
        result.push(byte & 31);
    }
    result
}

fn polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut checksum = 1u32;
    for &value in values {
        let top = checksum >> 25;
        checksum = ((checksum & 0x1ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATOR.iter().enumerate() {
            if ((top >> bit) & 1) != 0 {
                checksum ^= *generator;
            }
        }
    }
    checksum
}

fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Option<Vec<u8>> {
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    let mut output = Vec::new();
    let max_value = (1u32 << to_bits) - 1;
    for &value in data {
        if value >> from_bits != 0 {
            return None;
        }
        accumulator = (accumulator << from_bits) | u32::from(value);
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            output.push(((accumulator >> bits) & max_value) as u8);
        }
    }
    if pad {
        if bits != 0 {
            output.push(((accumulator << (to_bits - bits)) & max_value) as u8);
        }
    } else if bits >= from_bits || ((accumulator << (to_bits - bits)) & max_value) != 0 {
        return None;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ab_seed_address_vectors_match_cpp() {
        let seed = crate::Seed::from_bytes(&[0xab; 32]).unwrap();
        let index0 = AccountIndex::new(0).unwrap();
        let index101 = AccountIndex::new(101).unwrap();

        let address0 = derive_address(&seed, &index0, Network::Mainnet).unwrap();
        assert_eq!(
            address0.two_leaf_address,
            "xpa1rtunzsrk42eld6whlleze353uq8g9eg4st88zl9n3p86ks7geq54sykmt2m"
        );
        assert_eq!(
            address0.carried_address,
            "xpa1rd4h98usyqp6ezdpm5dnxn3ku3xe9asmagmhvwwp8faauhlquvmqqdzf205"
        );
        assert_eq!(
            address0.identity,
            "xid1ln4z86w2dk5p2j5t026e6en3l9zf94v5cuagam4nhv5lq0s7gztszr7sfj"
        );
        assert_eq!(
            hex::encode(address0.two_leaf_program),
            "5f26280ed5567edd3afffe4598d23c01d05ca2b059ce2f967109f5687919052b"
        );

        let address101 = derive_address(&seed, &index101, Network::Mainnet).unwrap();
        assert_eq!(
            address101.two_leaf_address,
            "xpa1rc7y8qn4325gp2leq9kr8ywq749fk0kppa0dyyzddxs44ldfhzh9qkndd5r"
        );
        assert_eq!(
            address101.carried_address,
            "xpa1rvmwnky8e5nc7zpdndydws88npq400j4a9cxe7nyh35fw9nekpk8snyc8zr"
        );
    }
}
