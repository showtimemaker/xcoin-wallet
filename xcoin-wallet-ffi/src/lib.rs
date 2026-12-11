use std::fmt;

use zeroize::Zeroizing;

pub const ML_DSA_PUBLIC_KEY_BYTES: usize = 1952;
pub const ML_DSA_SECRET_KEY_BYTES: usize = 4032;
pub const ML_DSA_SIGNATURE_BYTES: usize = 3309;
pub const SLH_DSA_PUBLIC_KEY_BYTES: usize = 32;
pub const SLH_DSA_SECRET_KEY_BYTES: usize = 64;
pub const SLH_DSA_SEED_BYTES: usize = 48;

const PQ_MASTER_DOMAIN: &[u8] = b"NEX-PQ-MASTER";
const PQ_CHILD_DOMAIN: &[u8] = b"NEX-PQ-CHILD";
const SLH_SEED_DOMAIN: &[u8] = b"xcoin/hd/slh-dsa-sha2-128s/seed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hrp {
    Mainnet,
    TestnetA,
}

impl Hrp {
    pub fn as_str(self) -> &'static str {
        match self {
            Hrp::Mainnet => "xpa",
            Hrp::TestnetA => "txa",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfiError {
    InvalidSeedLength,
    InvalidAccountIndex,
    InvalidPublicKeyLength,
    InvalidSecretKeyLength,
    InvalidSignatureLength,
    InvalidMessage,
    NativeKeygenFailed(i32),
    NativeSigningFailed(i32),
    NativeVerificationFailed,
    UnsupportedHrp,
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FfiError::InvalidSeedLength => write!(f, "seed must contain 32 to 64 bytes"),
            FfiError::InvalidAccountIndex => {
                write!(f, "account index must use the 4-byte or 256-byte encoding")
            }
            FfiError::InvalidPublicKeyLength => {
                write!(f, "invalid ML-DSA public key length")
            }
            FfiError::InvalidSecretKeyLength => {
                write!(f, "invalid ML-DSA secret key length")
            }
            FfiError::InvalidSignatureLength => {
                write!(f, "invalid ML-DSA signature length")
            }
            FfiError::InvalidMessage => write!(f, "invalid message"),
            FfiError::NativeKeygenFailed(code) => {
                write!(f, "native key generation failed with code {code}")
            }
            FfiError::NativeSigningFailed(code) => {
                write!(f, "native signing failed with code {code}")
            }
            FfiError::NativeVerificationFailed => write!(f, "native verification failed"),
            FfiError::UnsupportedHrp => write!(f, "unsupported human-readable part"),
        }
    }
}

impl std::error::Error for FfiError {}

#[repr(C)]
struct Shake256IncCtx {
    ctx: [u64; 26],
}

unsafe extern "C" {
    fn shake256_inc_init(state: *mut Shake256IncCtx);
    fn shake256_inc_absorb(state: *mut Shake256IncCtx, input: *const u8, inlen: usize);
    fn shake256_inc_finalize(state: *mut Shake256IncCtx);
    fn shake256_inc_squeeze(output: *mut u8, outlen: usize, state: *mut Shake256IncCtx);
    fn shake256_inc_ctx_release(state: *mut Shake256IncCtx);

    #[link_name = "sha256"]
    fn pqclean_sha256(output: *mut u8, input: *const u8, inlen: usize);

    fn PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair_from_seed(
        public_key: *mut u8,
        secret_key: *mut u8,
        seed: *const u8,
    ) -> i32;
    fn PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(
        signature: *mut u8,
        signature_len: *mut usize,
        message: *const u8,
        message_len: usize,
        secret_key: *const u8,
    ) -> i32;
    fn PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(
        signature: *const u8,
        signature_len: usize,
        message: *const u8,
        message_len: usize,
        public_key: *const u8,
    ) -> i32;
    fn PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_seed_keypair(
        public_key: *mut u8,
        secret_key: *mut u8,
        seed: *const u8,
    ) -> i32;
}

pub struct Seed {
    bytes: Zeroizing<Vec<u8>>,
}

impl Seed {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FfiError> {
        if !(32..=64).contains(&bytes.len()) {
            return Err(FfiError::InvalidSeedLength);
        }
        Ok(Seed {
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone)]
pub struct MldsaPublicKey {
    bytes: [u8; ML_DSA_PUBLIC_KEY_BYTES],
}

impl MldsaPublicKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn verify(&self, message: &[u8], signature: &MldsaSignature) -> Result<(), FfiError> {
        verify_mldsa_signature(&self.bytes, message, signature.as_bytes())
    }
}

pub struct MldsaSecretKey {
    bytes: Zeroizing<Vec<u8>>,
}

impl MldsaSecretKey {
    fn from_bytes(bytes: Vec<u8>) -> Result<Self, FfiError> {
        if bytes.len() != ML_DSA_SECRET_KEY_BYTES {
            return Err(FfiError::InvalidSecretKeyLength);
        }
        Ok(MldsaSecretKey {
            bytes: Zeroizing::new(bytes),
        })
    }
}

pub struct MldsaKeyPair {
    pub public_key: MldsaPublicKey,
    secret_key: MldsaSecretKey,
}

impl MldsaKeyPair {
    pub fn public_key(&self) -> &MldsaPublicKey {
        &self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> Result<MldsaSignature, FfiError> {
        if message.is_empty() {
            return Err(FfiError::InvalidMessage);
        }

        let mut signature = vec![0u8; ML_DSA_SIGNATURE_BYTES];
        let mut signature_len = 0usize;
        let ret = unsafe {
            PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(
                signature.as_mut_ptr(),
                &mut signature_len,
                message.as_ptr(),
                message.len(),
                self.secret_key.bytes.as_ptr(),
            )
        };
        if ret != 0 || signature_len != ML_DSA_SIGNATURE_BYTES {
            return Err(FfiError::NativeSigningFailed(ret));
        }
        Ok(MldsaSignature { bytes: signature })
    }

    pub fn sign_challenge(&self, message: &[u8]) -> Result<MldsaSignature, FfiError> {
        if message.len() < 65 {
            return Err(FfiError::InvalidMessage);
        }
        self.sign(message)
    }
}

pub struct MldsaSignature {
    bytes: Vec<u8>,
}

impl MldsaSignature {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct DerivedKeys {
    mldsa_public_key: MldsaPublicKey,
    pq_hash: [u8; 32],
    slh_public_key: [u8; SLH_DSA_PUBLIC_KEY_BYTES],
}

impl DerivedKeys {
    pub fn mldsa_public_key(&self) -> &MldsaPublicKey {
        &self.mldsa_public_key
    }

    pub fn pq_hash(&self) -> &[u8; 32] {
        &self.pq_hash
    }

    pub fn slh_public_key(&self) -> &[u8; SLH_DSA_PUBLIC_KEY_BYTES] {
        &self.slh_public_key
    }

    pub fn addresses(&self, hrp: Hrp) -> Result<XcoinAddresses, FfiError> {
        build_addresses(hrp, &self.pq_hash, &self.slh_public_key)
    }
}

pub struct XcoinAddresses {
    pub two_leaf_address: String,
    pub two_leaf_program: [u8; 32],
    pub two_leaf_script_pubkey: Vec<u8>,
    pub carried_address: String,
    pub carried_program: [u8; 32],
    pub carried_script_pubkey: Vec<u8>,
    pub identity: String,
    pub leaf_pq: [u8; 32],
    pub leaf_slh: [u8; 32],
    pub no_key_hash: [u8; 32],
    pub control_pq1: Vec<u8>,
    pub control_pq2: Vec<u8>,
}

fn sha256(input: &[u8]) -> [u8; 32] {
    let mut output = [0u8; 32];
    unsafe {
        pqclean_sha256(output.as_mut_ptr(), input.as_ptr(), input.len());
    }
    output
}

fn shake256_domain(key: &[u8], domain: &[u8], out: &mut [u8]) {
    unsafe {
        let mut ctx = Shake256IncCtx { ctx: [0; 26] };
        shake256_inc_init(&mut ctx);
        shake256_inc_absorb(&mut ctx, key.as_ptr(), key.len());
        shake256_inc_absorb(&mut ctx, domain.as_ptr(), domain.len());
        shake256_inc_finalize(&mut ctx);
        shake256_inc_squeeze(out.as_mut_ptr(), out.len(), &mut ctx);
        shake256_inc_ctx_release(&mut ctx);
    }
}

fn derive_child_seed(seed: &Seed, index_bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut master = Zeroizing::new([0u8; 32]);
    shake256_domain(seed.as_slice(), PQ_MASTER_DOMAIN, &mut master[..]);

    let mut child = Zeroizing::new([0u8; 32]);
    unsafe {
        let mut ctx = Shake256IncCtx { ctx: [0; 26] };
        shake256_inc_init(&mut ctx);
        shake256_inc_absorb(&mut ctx, master.as_ptr(), master.len());
        shake256_inc_absorb(&mut ctx, index_bytes.as_ptr(), index_bytes.len());
        shake256_inc_absorb(&mut ctx, PQ_CHILD_DOMAIN.as_ptr(), PQ_CHILD_DOMAIN.len());
        shake256_inc_finalize(&mut ctx);
        shake256_inc_squeeze(child.as_mut_ptr(), child.len(), &mut ctx);
        shake256_inc_ctx_release(&mut ctx);
    }
    child
}

fn derive_slh_seed(child: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut slh_seed = Zeroizing::new(vec![0u8; SLH_DSA_SEED_BYTES]);
    shake256_domain(child, SLH_SEED_DOMAIN, &mut slh_seed);
    slh_seed
}

fn derive_key_material(
    seed: &Seed,
    index_bytes: &[u8],
) -> Result<(MldsaKeyPair, [u8; 32], [u8; SLH_DSA_PUBLIC_KEY_BYTES]), FfiError> {
    if index_bytes.len() != 4 && index_bytes.len() != 256 {
        return Err(FfiError::InvalidAccountIndex);
    }
    let child = derive_child_seed(seed, index_bytes);

    let mut public_bytes = [0u8; ML_DSA_PUBLIC_KEY_BYTES];
    let mut secret_bytes = vec![0u8; ML_DSA_SECRET_KEY_BYTES];
    let ret = unsafe {
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair_from_seed(
            public_bytes.as_mut_ptr(),
            secret_bytes.as_mut_ptr(),
            child.as_ptr(),
        )
    };
    if ret != 0 {
        return Err(FfiError::NativeKeygenFailed(ret));
    }

    let mut slh_public = [0u8; SLH_DSA_PUBLIC_KEY_BYTES];
    let mut slh_secret = Zeroizing::new(vec![0u8; SLH_DSA_SECRET_KEY_BYTES]);
    let slh_seed = derive_slh_seed(&child[..]);
    let slh_ret = unsafe {
        PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_seed_keypair(
            slh_public.as_mut_ptr(),
            slh_secret.as_mut_ptr(),
            slh_seed.as_ptr(),
        )
    };
    if slh_ret != 0 {
        return Err(FfiError::NativeKeygenFailed(slh_ret));
    }

    let pq_hash = sha256(&public_bytes);
    let secret_key = MldsaSecretKey::from_bytes(secret_bytes)?;
    let keypair = MldsaKeyPair {
        public_key: MldsaPublicKey {
            bytes: public_bytes,
        },
        secret_key,
    };
    Ok((keypair, pq_hash, slh_public))
}

pub fn derive_keypair(seed: &Seed, index: u32) -> Result<MldsaKeyPair, FfiError> {
    Ok(derive_key_material(seed, &index.to_le_bytes())?.0)
}

pub fn derive_keys(seed: &Seed, index: u32) -> Result<DerivedKeys, FfiError> {
    let (keypair, pq_hash, slh_public_key) = derive_key_material(seed, &index.to_le_bytes())?;
    Ok(DerivedKeys {
        mldsa_public_key: keypair.public_key,
        pq_hash,
        slh_public_key,
    })
}

pub fn derive_keypair_from_index_bytes(
    seed: &Seed,
    index_bytes: &[u8],
) -> Result<MldsaKeyPair, FfiError> {
    Ok(derive_key_material(seed, index_bytes)?.0)
}

pub fn derive_keys_from_index_bytes(
    seed: &Seed,
    index_bytes: &[u8],
) -> Result<DerivedKeys, FfiError> {
    let (keypair, pq_hash, slh_public_key) = derive_key_material(seed, index_bytes)?;
    Ok(DerivedKeys {
        mldsa_public_key: keypair.public_key,
        pq_hash,
        slh_public_key,
    })
}

pub fn derive_slh_seed_from_index_bytes(
    seed: &Seed,
    index_bytes: &[u8],
) -> Result<Zeroizing<[u8; SLH_DSA_SEED_BYTES]>, FfiError> {
    if index_bytes.len() != 4 && index_bytes.len() != 256 {
        return Err(FfiError::InvalidAccountIndex);
    }
    let child = derive_child_seed(seed, index_bytes);
    let seed = derive_slh_seed(&child[..]);
    let mut fixed = [0u8; SLH_DSA_SEED_BYTES];
    fixed.copy_from_slice(seed.as_slice());
    Ok(Zeroizing::new(fixed))
}

pub fn verify_mldsa_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), FfiError> {
    if public_key.len() != ML_DSA_PUBLIC_KEY_BYTES {
        return Err(FfiError::InvalidPublicKeyLength);
    }
    if signature.len() != ML_DSA_SIGNATURE_BYTES {
        return Err(FfiError::InvalidSignatureLength);
    }
    let ret = unsafe {
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(
            signature.as_ptr(),
            signature.len(),
            message.as_ptr(),
            message.len(),
            public_key.as_ptr(),
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(FfiError::NativeVerificationFailed)
    }
}

fn tagged_hash(tag: &[u8], message: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut preimage = Vec::with_capacity(64 + message.len());
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(message);
    sha256(&preimage)
}

fn put_compact(output: &mut Vec<u8>, length: usize) {
    if length < 0xfd {
        output.push(length as u8);
    } else if length <= 0xffff {
        output.push(0xfd);
        output.extend_from_slice(&(length as u16).to_le_bytes());
    } else if length <= u32::MAX as usize {
        output.push(0xfe);
        output.extend_from_slice(&(length as u32).to_le_bytes());
    } else {
        output.push(0xff);
        output.extend_from_slice(&(length as u64).to_le_bytes());
    }
}

fn v3_leaf_hash(version: u8, script: &[u8]) -> [u8; 32] {
    let mut message = Vec::with_capacity(33 + script.len());
    message.push(version);
    put_compact(&mut message, script.len());
    message.extend_from_slice(script);
    tagged_hash(b"XCoinLeaf", &message)
}

fn branch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut message = Vec::with_capacity(64);
    if a < b {
        message.extend_from_slice(a);
        message.extend_from_slice(b);
    } else {
        message.extend_from_slice(b);
        message.extend_from_slice(a);
    }
    tagged_hash(b"XCoinBranch", &message)
}

fn key32_checksig_script(key: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(34);
    script.push(0x20);
    script.extend_from_slice(key);
    script.push(0xac);
    script
}

fn xcoin_v3_nokey() -> [u8; 32] {
    sha256(b"xcoin/v3/nokey")
}

fn build_addresses(
    hrp: Hrp,
    pq_hash: &[u8; 32],
    slh_public_key: &[u8; 32],
) -> Result<XcoinAddresses, FfiError> {
    let leaf_pq_script = key32_checksig_script(pq_hash);
    let leaf_slh_script = key32_checksig_script(slh_public_key);
    let leaf_pq = v3_leaf_hash(0xc0, &leaf_pq_script);
    let leaf_slh = v3_leaf_hash(0xc2, &leaf_slh_script);
    let root2 = branch_hash(&leaf_pq, &leaf_slh);
    let root1 = leaf_pq;

    let two_leaf_address = bech32m_address(hrp, 3, &root2);
    let carried_address = bech32m_address(hrp, 3, &root1);
    let identity = bech32m_identity(pq_hash);
    let two_leaf_script_pubkey = witness_v3_script(&root2);
    let carried_script_pubkey = witness_v3_script(&root1);
    let no_key_hash = xcoin_v3_nokey();
    let mut control_pq1 = Vec::with_capacity(33);
    control_pq1.push(0xc0);
    control_pq1.extend_from_slice(&no_key_hash);
    let mut control_pq2 = Vec::with_capacity(65);
    control_pq2.push(0xc0);
    control_pq2.extend_from_slice(&no_key_hash);
    control_pq2.extend_from_slice(&leaf_slh);

    Ok(XcoinAddresses {
        two_leaf_address,
        two_leaf_program: root2,
        two_leaf_script_pubkey,
        carried_address,
        carried_program: root1,
        carried_script_pubkey,
        identity,
        leaf_pq,
        leaf_slh,
        no_key_hash,
        control_pq1,
        control_pq2,
    })
}

fn witness_v3_script(program: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(34);
    script.push(0x53);
    script.push(0x20);
    script.extend_from_slice(program);
    script
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut result = Vec::with_capacity(hrp.len() * 2 + 1);
    for ch in hrp.bytes() {
        result.push(ch >> 5);
    }
    result.push(0);
    for ch in hrp.bytes() {
        result.push(ch & 31);
    }
    result
}

fn polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1u32;
    for &value in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATOR.iter().enumerate() {
            if ((top >> bit) & 1) != 0 {
                chk ^= *generator;
            }
        }
    }
    chk
}

fn convertbits8_to5(data: &[u8]) -> Vec<u8> {
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    let mut output = Vec::new();
    for &value in data {
        accumulator = (accumulator << 8) | u32::from(value);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(((accumulator >> bits) & 31) as u8);
        }
    }
    if bits != 0 {
        output.push(((accumulator << (5 - bits)) & 31) as u8);
    }
    output
}

fn bech32m_encode(hrp: &str, data: &[u8]) -> String {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    let mut checksum_input = hrp_expand(hrp);
    checksum_input.extend_from_slice(data);
    checksum_input.extend_from_slice(&[0u8; 6]);
    let mod_value = polymod(&checksum_input) ^ 0x2bc830a3;

    let mut encoded = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    encoded.push_str(hrp);
    encoded.push('1');
    for &value in data {
        encoded.push(CHARSET[value as usize] as char);
    }
    for i in 0..6 {
        let index = (mod_value >> (5 * (5 - i))) & 31;
        encoded.push(CHARSET[index as usize] as char);
    }
    encoded
}

fn bech32m_address(hrp: Hrp, witness_version: u8, program: &[u8; 32]) -> String {
    let hrp = hrp.as_str();
    let mut data = Vec::with_capacity(53);
    data.push(witness_version);
    data.extend_from_slice(&convertbits8_to5(program));
    bech32m_encode(hrp, &data)
}

fn bech32m_identity(program_hash: &[u8; 32]) -> String {
    let data = convertbits8_to5(program_hash);
    bech32m_encode("xid", &data)
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

pub fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut output = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        output.push((hi << 4) | lo);
    }
    Some(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ab_seed() -> Seed {
        Seed::from_bytes(&[0xab; 32]).unwrap()
    }

    #[test]
    fn reject_invalid_seed_lengths() {
        assert!(matches!(
            Seed::from_bytes(&[0u8; 31]),
            Err(FfiError::InvalidSeedLength)
        ));
        assert!(matches!(
            Seed::from_bytes(&[0u8; 65]),
            Err(FfiError::InvalidSeedLength)
        ));
    }

    #[test]
    fn v3_golden_hash_vectors_match_cpp() {
        assert_eq!(
            to_hex(&xcoin_v3_nokey()),
            "54b62806c9e55d19448216fc3426a3a04466fbc59c18238795cbbc9003330a65"
        );

        let mut pq_script = vec![0x20];
        pq_script.extend(1u8..=32);
        pq_script.push(0xac);
        assert_eq!(
            to_hex(&v3_leaf_hash(0xc0, &pq_script)),
            "50371c2936f8bfda05c69228affb83119c687ad8a477b1a18bd01c0a468902d6"
        );
        assert_eq!(
            to_hex(&v3_leaf_hash(0xc0, &[])),
            "e3bb8e8060cd8ae48c5e91228aa5c257cd5bb80ae1cf853f4dec66a042b1c2f9"
        );
        assert_eq!(
            to_hex(&v3_leaf_hash(0xc2, &[0x51])),
            "cb25e1b1ec8b174d327f1e6466c018383dd0e23860f6805cab1738dd65922adf"
        );

        let leaf1 = v3_leaf_hash(0xc0, &pq_script);
        let leaf2 = v3_leaf_hash(0xc0, &[]);
        assert_eq!(
            to_hex(&branch_hash(&leaf1, &leaf2)),
            "2339dd5ab68ae3ec676b327297e620ce7f2f7e7eb594be396a12ce600df76845"
        );
        assert_eq!(
            to_hex(&branch_hash(&leaf2, &leaf1)),
            "2339dd5ab68ae3ec676b327297e620ce7f2f7e7eb594be396a12ce600df76845"
        );

        let leaf3 = v3_leaf_hash(0xc2, &[0x51]);
        let branch12 = branch_hash(&leaf1, &leaf2);
        assert_eq!(
            to_hex(&branch_hash(&branch12, &leaf3)),
            "44546098ecf80a10fbf7441c650152021a8f099a8eb816d80a04e0f01df60687"
        );
        assert_eq!(
            to_hex(&tagged_hash(b"XCoinSighash/v3", &[0u8; 32])),
            "ca2115605609aa667201bcb32f4fb217d4a673fa026e8ba76adbf01dc4ed37cd"
        );
    }

    #[test]
    fn ab_seed_addresses_match_cpp_vectors() {
        let seed = ab_seed();

        let index0 = derive_keys(&seed, 0).unwrap();
        assert_eq!(
            to_hex(index0.pq_hash()),
            "fcea23e9ca6da8154a8b7ab59d6671f94492d594c73a8eeeb3bb29f03e1e4097"
        );
        assert_eq!(index0.mldsa_public_key().as_bytes().len(), 1952);
        let addresses0 = index0.addresses(Hrp::Mainnet).unwrap();
        assert_eq!(
            addresses0.two_leaf_address,
            "xpa1rtunzsrk42eld6whlleze353uq8g9eg4st88zl9n3p86ks7geq54sykmt2m"
        );
        assert_eq!(
            addresses0.carried_address,
            "xpa1rd4h98usyqp6ezdpm5dnxn3ku3xe9asmagmhvwwp8faauhlquvmqqdzf205"
        );
        assert_eq!(
            addresses0.identity,
            "xid1ln4z86w2dk5p2j5t026e6en3l9zf94v5cuagam4nhv5lq0s7gztszr7sfj"
        );
        assert_eq!(
            to_hex(&addresses0.two_leaf_program),
            "5f26280ed5567edd3afffe4598d23c01d05ca2b059ce2f967109f5687919052b"
        );
        assert_eq!(
            to_hex(&addresses0.carried_program),
            "6d6e53f204007591343ba36669c6dc89b25ec37d46eec738274f7bcbfc1c66c0"
        );
        assert_eq!(addresses0.control_pq1.len(), 33);
        assert_eq!(addresses0.control_pq1[0], 0xc0);
        assert_eq!(addresses0.control_pq2.len(), 65);
        assert_eq!(addresses0.control_pq2[0], 0xc0);

        let index101 = derive_keys(&seed, 101).unwrap();
        assert_eq!(
            to_hex(index101.pq_hash()),
            "764ddd97d2f0768fd68ea989494d8797a446f3b13f2d54d4389e872caa3e3c5c"
        );
        let addresses101 = index101.addresses(Hrp::Mainnet).unwrap();
        assert_eq!(
            addresses101.two_leaf_address,
            "xpa1rc7y8qn4325gp2leq9kr8ywq749fk0kppa0dyyzddxs44ldfhzh9qkndd5r"
        );
        assert_eq!(
            addresses101.carried_address,
            "xpa1rvmwnky8e5nc7zpdndydws88npq400j4a9cxe7nyh35fw9nekpk8snyc8zr"
        );
        assert_eq!(
            addresses101.identity,
            "xid1wexam97j7pmgl45w4xy5jnv8j7jydua38uk4f4pcn6rje23783wq5u0gjr"
        );
    }

    #[test]
    fn ml_dsa_sign_and_verify_round_trip() {
        let seed = ab_seed();
        let keypair = derive_keypair(&seed, 0).unwrap();
        let public_hex = to_hex(keypair.public_key.as_bytes());
        assert_eq!(
            &public_hex[..64],
            "c5f31cbefcb10a30e86e9b8569cd207f4c4676ccbea459b5842b818a48daa0b7"
        );
        let message = vec![0x41u8; 65];
        let signature = keypair.sign_challenge(&message).unwrap();

        assert_eq!(signature.as_bytes().len(), ML_DSA_SIGNATURE_BYTES);
        keypair.public_key.verify(&message, &signature).unwrap();
        assert!(
            keypair
                .public_key
                .verify(&[0x42u8; 65], &signature)
                .is_err()
        );
    }

    #[test]
    fn sign_challenge_rejects_short_messages() {
        let seed = ab_seed();
        let keypair = derive_keypair(&seed, 0).unwrap();
        assert!(matches!(
            keypair.sign_challenge(&[0u8; 64]),
            Err(FfiError::InvalidMessage)
        ));
    }

    #[test]
    fn testnet_address_uses_txa_hrp() {
        let seed = ab_seed();
        let keys = derive_keys(&seed, 0).unwrap();
        let addresses = keys.addresses(Hrp::TestnetA).unwrap();
        assert!(addresses.two_leaf_address.starts_with("txa1r"));
        assert!(addresses.carried_address.starts_with("txa1r"));
    }

    #[test]
    fn verify_rejects_wrong_formats() {
        let public_key = vec![0u8; ML_DSA_PUBLIC_KEY_BYTES];
        assert_eq!(
            verify_mldsa_signature(
                &public_key[..ML_DSA_PUBLIC_KEY_BYTES - 1],
                b"message",
                &vec![0u8; ML_DSA_SIGNATURE_BYTES],
            ),
            Err(FfiError::InvalidPublicKeyLength)
        );
        assert_eq!(
            verify_mldsa_signature(
                &public_key,
                b"message",
                &vec![0u8; ML_DSA_SIGNATURE_BYTES - 1],
            ),
            Err(FfiError::InvalidSignatureLength)
        );
    }
}
