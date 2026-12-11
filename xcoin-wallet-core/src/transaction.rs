use sha2::{Digest, Sha256};

use crate::account::AccountIndex;
use crate::address::Network;
use crate::error::CoreError;
use crate::ffi;
use crate::seed::Seed;

pub const PQ_SIGNATURE_SIZE: usize = 3309;
pub const PQ_PUBLIC_KEY_SIZE: usize = 1952;
pub const WITNESS_V3_TWO_LEAF: usize =
    1 + 3 + PQ_PUBLIC_KEY_SIZE + 3 + PQ_SIGNATURE_SIZE + 1 + 34 + 1 + 65;
pub const WITNESS_V3_CARRIED: usize =
    1 + 3 + PQ_PUBLIC_KEY_SIZE + 3 + PQ_SIGNATURE_SIZE + 1 + 34 + 1 + 33;
pub const WITNESS_PER_INPUT: usize = WITNESS_V3_TWO_LEAF;
pub const INPUT_BASE_SIZE: usize = 36 + 1 + 4;
pub const OUTPUT_SIZE: usize = 8 + 1 + 34;
pub const MAX_STANDARD_TX_WEIGHT: usize = 400_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxInput {
    pub txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub locktime: u32,
}

#[derive(Clone, Debug)]
pub struct PrevOut {
    pub txid: String,
    pub vout: u32,
    pub script_pubkey: Vec<u8>,
    pub amount: u64,
    pub key_index: AccountIndex,
}

pub fn put_u32_le(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

pub fn put_u64_le(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

pub fn put_compact_size(output: &mut Vec<u8>, value: usize) {
    if value < 0xfd {
        output.push(value as u8);
    } else if value <= u16::MAX as usize {
        output.push(0xfd);
        output.extend_from_slice(&(value as u16).to_le_bytes());
    } else if value <= u32::MAX as usize {
        output.push(0xfe);
        output.extend_from_slice(&(value as u32).to_le_bytes());
    } else {
        output.push(0xff);
        output.extend_from_slice(&(value as u64).to_le_bytes());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReaderCursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ReaderCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        ReaderCursor { data, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    fn read_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        if self.remaining() < length {
            return None;
        }
        let start = self.offset;
        self.offset += length;
        Some(&self.data[start..self.offset])
    }

    fn read_u32(&mut self) -> Option<u32> {
        let bytes = self.read_bytes(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let bytes = self.read_bytes(8)?;
        Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_compact_size(&mut self) -> Option<usize> {
        let first = *self.read_bytes(1)?.first()?;
        if first < 0xfd {
            return Some(first as usize);
        }
        match first {
            0xfd => {
                let bytes = self.read_bytes(2)?;
                Some(u16::from_le_bytes([bytes[0], bytes[1]]) as usize)
            }
            0xfe => Some(self.read_u32()? as usize),
            0xff => {
                let bytes = self.read_bytes(8)?;
                Some(u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]) as usize)
            }
            _ => None,
        }
    }

    fn position(&self) -> usize {
        self.offset
    }
}

pub fn build_unsigned_transaction(
    inputs: &[(&str, u32)],
    outputs: &[(Vec<u8>, u64)],
    locktime: u32,
) -> Result<Vec<u8>, CoreError> {
    let mut raw = Vec::new();
    put_u32_le(&mut raw, 2);
    put_compact_size(&mut raw, inputs.len());
    for (txid, vout) in inputs {
        let txid_bytes = hex::decode(txid).map_err(|_| {
            CoreError::Transaction("transaction input txid is not hexadecimal".to_string())
        })?;
        if txid_bytes.len() != 32 {
            return Err(CoreError::Transaction(
                "transaction input txid must contain 32 bytes".to_string(),
            ));
        }
        for byte in txid_bytes.iter().rev() {
            raw.push(*byte);
        }
        put_u32_le(&mut raw, *vout);
        raw.push(0);
        put_u32_le(&mut raw, 0xffff_fffd);
    }
    put_compact_size(&mut raw, outputs.len());
    for (script_pubkey, value) in outputs {
        put_u64_le(&mut raw, *value);
        put_compact_size(&mut raw, script_pubkey.len());
        raw.extend_from_slice(script_pubkey);
    }
    put_u32_le(&mut raw, locktime);
    Ok(raw)
}

pub fn parse_transaction(raw: &[u8]) -> Result<Transaction, CoreError> {
    let mut reader = ReaderCursor::new(raw);
    let version = reader
        .read_u32()
        .ok_or_else(|| CoreError::Transaction("transaction is truncated at version".to_string()))?;
    let mut input_count = reader.read_compact_size().ok_or_else(|| {
        CoreError::Transaction("transaction is truncated at input count".to_string())
    })?;
    let segwit_marker = input_count == 0;
    if segwit_marker {
        let flag = reader.read_bytes(1).ok_or_else(|| {
            CoreError::Transaction("transaction is truncated at witness flag".to_string())
        })?;
        if flag != [1] {
            return Err(CoreError::Transaction(
                "unsupported SegWit witness flag".to_string(),
            ));
        }
        input_count = reader.read_compact_size().ok_or_else(|| {
            CoreError::Transaction("transaction is truncated at witness input count".to_string())
        })?;
    }

    let mut inputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let txid = reader.read_bytes(32).ok_or_else(|| {
            CoreError::Transaction("transaction input txid is truncated".to_string())
        })?;
        let mut txid_array = [0u8; 32];
        txid_array.copy_from_slice(txid);
        let vout = reader.read_u32().ok_or_else(|| {
            CoreError::Transaction("transaction input vout is truncated".to_string())
        })?;
        let script_length = reader.read_compact_size().ok_or_else(|| {
            CoreError::Transaction("transaction scriptSig length is truncated".to_string())
        })?;
        let script_sig = reader.read_bytes(script_length).ok_or_else(|| {
            CoreError::Transaction("transaction scriptSig is truncated".to_string())
        })?;
        let sequence = reader.read_u32().ok_or_else(|| {
            CoreError::Transaction("transaction sequence is truncated".to_string())
        })?;
        inputs.push(TxInput {
            txid: txid_array,
            vout,
            script_sig: script_sig.to_vec(),
            sequence,
        });
    }

    let output_count = reader.read_compact_size().ok_or_else(|| {
        CoreError::Transaction("transaction is truncated at output count".to_string())
    })?;
    let mut outputs = Vec::with_capacity(output_count);
    for _ in 0..output_count {
        let value = reader.read_u64().ok_or_else(|| {
            CoreError::Transaction("transaction output value is truncated".to_string())
        })?;
        let script_length = reader.read_compact_size().ok_or_else(|| {
            CoreError::Transaction("transaction output script length is truncated".to_string())
        })?;
        let script_pubkey = reader.read_bytes(script_length).ok_or_else(|| {
            CoreError::Transaction("transaction output script is truncated".to_string())
        })?;
        outputs.push(TxOutput {
            value,
            script_pubkey: script_pubkey.to_vec(),
        });
    }

    if segwit_marker {
        for _ in 0..input_count {
            let item_count = reader.read_compact_size().ok_or_else(|| {
                CoreError::Transaction("transaction witness item count is truncated".to_string())
            })?;
            for _ in 0..item_count {
                let item_length = reader.read_compact_size().ok_or_else(|| {
                    CoreError::Transaction(
                        "transaction witness item length is truncated".to_string(),
                    )
                })?;
                reader.read_bytes(item_length).ok_or_else(|| {
                    CoreError::Transaction("transaction witness item is truncated".to_string())
                })?;
            }
        }
    }

    let locktime = reader
        .read_u32()
        .ok_or_else(|| CoreError::Transaction("transaction locktime is truncated".to_string()))?;
    if reader.position() != raw.len() {
        return Err(CoreError::Transaction(
            "transaction contains trailing bytes".to_string(),
        ));
    }
    Ok(Transaction {
        version,
        inputs,
        outputs,
        locktime,
    })
}

fn sha256(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

fn double_sha256(input: &[u8]) -> [u8; 32] {
    sha256(&sha256(input))
}

fn tagged_hash(tag: &[u8], message: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut preimage = Vec::with_capacity(64 + message.len());
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(message);
    sha256(&preimage)
}

fn v3_leaf_hash(script: &[u8]) -> [u8; 32] {
    let mut message = Vec::with_capacity(33 + script.len());
    message.push(0xc0);
    put_compact_size(&mut message, script.len());
    message.extend_from_slice(script);
    tagged_hash(b"XCoinLeaf", &message)
}

fn no_key_hash() -> [u8; 32] {
    sha256(b"xcoin/v3/nokey")
}

#[derive(Clone, Debug)]
struct V3Precomputed {
    prevouts: [u8; 32],
    amounts: [u8; 32],
    scripts: [u8; 32],
    sequences: [u8; 32],
    outputs: [u8; 32],
}

fn precompute_v3(
    transaction: &Transaction,
    spent_outputs: &[PrevOut],
) -> Result<V3Precomputed, CoreError> {
    if spent_outputs.len() != transaction.inputs.len() {
        return Err(CoreError::Transaction(
            "spent output count does not match transaction input count".to_string(),
        ));
    }
    let mut prevouts = Vec::with_capacity(transaction.inputs.len() * 36);
    for input in &transaction.inputs {
        prevouts.extend_from_slice(&input.txid);
        put_u32_le(&mut prevouts, input.vout);
    }

    let mut amounts = Vec::with_capacity(transaction.inputs.len() * 8);
    let mut scripts = Vec::new();
    let mut sequences = Vec::with_capacity(transaction.inputs.len() * 4);
    for prevout in spent_outputs {
        put_u64_le(&mut amounts, prevout.amount);
        put_compact_size(&mut scripts, prevout.script_pubkey.len());
        scripts.extend_from_slice(&prevout.script_pubkey);
    }
    for input in &transaction.inputs {
        put_u32_le(&mut sequences, input.sequence);
    }
    let mut outputs = Vec::new();
    for output in &transaction.outputs {
        put_u64_le(&mut outputs, output.value);
        put_compact_size(&mut outputs, output.script_pubkey.len());
        outputs.extend_from_slice(&output.script_pubkey);
    }
    Ok(V3Precomputed {
        prevouts: sha256(&prevouts),
        amounts: sha256(&amounts),
        scripts: sha256(&scripts),
        sequences: sha256(&sequences),
        outputs: sha256(&outputs),
    })
}

pub fn v3_sighash(
    transaction: &Transaction,
    input_index: usize,
    spent_outputs: &[PrevOut],
    leaf_hash: &[u8; 32],
) -> Result<[u8; 32], CoreError> {
    if input_index >= transaction.inputs.len() {
        return Err(CoreError::Transaction(
            "sighash input index is out of range".to_string(),
        ));
    }
    let hashes = precompute_v3(transaction, spent_outputs)?;
    let mut message = Vec::with_capacity(256);
    message.push(0);
    message.push(0);
    put_u32_le(&mut message, transaction.version);
    put_u32_le(&mut message, transaction.locktime);
    message.extend_from_slice(&hashes.prevouts);
    message.extend_from_slice(&hashes.amounts);
    message.extend_from_slice(&hashes.scripts);
    message.extend_from_slice(&hashes.sequences);
    message.extend_from_slice(&hashes.outputs);
    message.push(0x02);
    put_u32_le(&mut message, input_index as u32);
    message.extend_from_slice(leaf_hash);
    message.push(0x02);
    put_u32_le(&mut message, 0xffff_ffff);
    let step1 = tagged_hash(b"TapSighash", &message);
    Ok(tagged_hash(b"XCoinSighash/v3", &step1))
}

pub fn estimate_transaction_size(input_count: usize, output_count: usize) -> (usize, usize) {
    let varint = |value: usize| if value < 0xfd { 1 } else { 3 };
    let base = 4
        + varint(input_count)
        + INPUT_BASE_SIZE * input_count
        + varint(output_count)
        + OUTPUT_SIZE * output_count
        + 4;
    let witness = 2 + WITNESS_PER_INPUT * input_count;
    let total = base + witness;
    let vsize = (base * 4 + witness).div_ceil(4);
    (total, vsize)
}

pub fn signed_transaction_metadata(raw: &[u8]) -> Result<([u8; 32], usize, usize), CoreError> {
    let transaction = parse_transaction(raw)?;
    let double = double_sha256(raw);
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&double);
    txid.reverse();

    let base_size = raw.len();
    let mut _witness_size = 0usize;
    let _ = _witness_size;
    let (total, vsize) = estimate_signed_transaction_size(raw, &transaction);
    let _ = base_size;
    Ok((txid, total, vsize))
}

fn estimate_signed_transaction_size(raw: &[u8], transaction: &Transaction) -> (usize, usize) {
    let mut witness_size = 0usize;
    let mut cursor = raw.len();
    let _ = (&mut cursor, &mut witness_size);
    let base_no_witness = 4
        + compact_size_len(transaction.inputs.len())
        + (36 + 1 + 4 + 4) * transaction.inputs.len()
        + compact_size_len(transaction.outputs.len())
        + transaction.outputs.iter().fold(0usize, |sum, output| {
            sum + 8 + compact_size_len(output.script_pubkey.len()) + output.script_pubkey.len()
        })
        + 4;
    let total = raw.len();
    let witness = total.saturating_sub(base_no_witness);
    let vsize = (base_no_witness * 3 + witness).div_ceil(4);
    (total, vsize)
}

fn compact_size_len(value: usize) -> usize {
    if value < 0xfd {
        1
    } else if value <= u16::MAX as usize {
        3
    } else if value <= u32::MAX as usize {
        5
    } else {
        9
    }
}

fn prevout_hash(txid_hex: &str) -> Result<[u8; 32], CoreError> {
    let bytes = hex::decode(txid_hex).map_err(|_| {
        CoreError::Transaction("previous output txid is not hexadecimal".to_string())
    })?;
    if bytes.len() != 32 {
        return Err(CoreError::Transaction(
            "previous output txid must contain 32 bytes".to_string(),
        ));
    }
    let mut internal = [0u8; 32];
    internal.copy_from_slice(&bytes);
    internal.reverse();
    Ok(internal)
}

pub fn sign_v3_transaction(
    seed: &Seed,
    network: Network,
    raw_unsigned: &[u8],
    prevouts: &[PrevOut],
) -> Result<Vec<u8>, CoreError> {
    let transaction = parse_transaction(raw_unsigned)?;
    if prevouts.len() != transaction.inputs.len() {
        return Err(CoreError::Transaction(format!(
            "got {} prevouts for {} transaction inputs",
            prevouts.len(),
            transaction.inputs.len()
        )));
    }

    let mut aligned: Vec<PrevOut> = Vec::with_capacity(transaction.inputs.len());
    for (input_index, input) in transaction.inputs.iter().enumerate() {
        let mut found = None;
        for prevout in prevouts {
            let prev_txid = prevout_hash(&prevout.txid)?;
            if prev_txid == input.txid && prevout.vout == input.vout {
                found = Some(prevout.clone());
                break;
            }
        }
        let prevout = found.ok_or_else(|| {
            CoreError::Transaction(format!("no prevout for transaction input {}", input_index))
        })?;
        aligned.push(prevout);
    }

    let mut witness_stacks = Vec::with_capacity(transaction.inputs.len());
    let ffi_seed = seed.ffi_seed()?;
    for (input_index, prevout) in aligned.iter().enumerate() {
        let index_bytes = prevout.key_index.encode_for_derivation();
        let keypair = ffi::derive_keypair_from_index_bytes(&ffi_seed, &index_bytes)?;
        let derived = ffi::derive_keys_from_index_bytes(&ffi_seed, &index_bytes)?;
        let public_key_hash = sha256(keypair.public_key().as_bytes());
        let leaf_script = {
            let mut script = Vec::with_capacity(34);
            script.push(0x20);
            script.extend_from_slice(&public_key_hash);
            script.push(0xac);
            script
        };
        let leaf_hash = v3_leaf_hash(&leaf_script);
        let addresses = derived.addresses(network.hrp())?;
        let two_leaf =
            prevout.script_pubkey.as_slice() == addresses.two_leaf_script_pubkey.as_slice();
        let carried =
            prevout.script_pubkey.as_slice() == addresses.carried_script_pubkey.as_slice();
        if !two_leaf && !carried {
            return Err(CoreError::Transaction(format!(
                "key at index {} does not control input {}",
                prevout.key_index.as_decimal(),
                input_index
            )));
        }
        let sighash = v3_sighash(&transaction, input_index, &aligned, &leaf_hash)?;
        let signature = keypair.sign(&sighash)?;
        let mut control = Vec::with_capacity(if two_leaf { 65 } else { 33 });
        control.push(0xc0);
        control.extend_from_slice(&no_key_hash());
        if two_leaf {
            control.extend_from_slice(&addresses.leaf_slh);
        }
        witness_stacks.push(vec![
            keypair.public_key().as_bytes().to_vec(),
            signature.as_bytes().to_vec(),
            leaf_script,
            control,
        ]);
    }

    let mut signed = Vec::new();
    put_u32_le(&mut signed, transaction.version);
    signed.push(0);
    signed.push(1);
    put_compact_size(&mut signed, transaction.inputs.len());
    for input in &transaction.inputs {
        signed.extend_from_slice(&input.txid);
        put_u32_le(&mut signed, input.vout);
        put_compact_size(&mut signed, input.script_sig.len());
        signed.extend_from_slice(&input.script_sig);
        put_u32_le(&mut signed, input.sequence);
    }
    put_compact_size(&mut signed, transaction.outputs.len());
    for output in &transaction.outputs {
        put_u64_le(&mut signed, output.value);
        put_compact_size(&mut signed, output.script_pubkey.len());
        signed.extend_from_slice(&output.script_pubkey);
    }
    for witness in witness_stacks {
        put_compact_size(&mut signed, witness.len());
        for item in witness {
            put_compact_size(&mut signed, item.len());
            signed.extend_from_slice(&item);
        }
    }
    put_u32_le(&mut signed, transaction.locktime);
    Ok(signed)
}

pub fn transaction_txid(raw_signed: &[u8]) -> Result<[u8; 32], CoreError> {
    let transaction = parse_transaction(raw_signed)?;
    let mut unsigned = Vec::new();
    put_u32_le(&mut unsigned, transaction.version);
    put_compact_size(&mut unsigned, transaction.inputs.len());
    for input in &transaction.inputs {
        unsigned.extend_from_slice(&input.txid);
        put_u32_le(&mut unsigned, input.vout);
        put_compact_size(&mut unsigned, input.script_sig.len());
        unsigned.extend_from_slice(&input.script_sig);
        put_u32_le(&mut unsigned, input.sequence);
    }
    put_compact_size(&mut unsigned, transaction.outputs.len());
    for output in &transaction.outputs {
        put_u64_le(&mut unsigned, output.value);
        put_compact_size(&mut unsigned, output.script_pubkey.len());
        unsigned.extend_from_slice(&output.script_pubkey);
    }
    put_u32_le(&mut unsigned, transaction.locktime);
    let mut txid = double_sha256(&unsigned);
    txid.reverse();
    Ok(txid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_sighash_vectors_match() {
        let mut transaction = Transaction {
            version: 2,
            inputs: Vec::new(),
            outputs: Vec::new(),
            locktime: 700,
        };
        transaction.inputs.push(TxInput {
            txid: [0x11; 32],
            vout: 0,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
        });
        transaction.inputs.push(TxInput {
            txid: [0x22; 32],
            vout: 1,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
        });
        transaction.outputs.push(TxOutput {
            value: 100_000,
            script_pubkey: {
                let mut script = vec![0x53, 0x20];
                script.extend([0xaa; 32]);
                script
            },
        });
        transaction.outputs.push(TxOutput {
            value: 250_000,
            script_pubkey: {
                let mut script = vec![0x53, 0x20];
                script.extend([0xbb; 32]);
                script
            },
        });
        let spent = vec![
            PrevOut {
                txid: "11".repeat(32),
                vout: 0,
                script_pubkey: {
                    let mut script = vec![0x53, 0x20];
                    script.extend([0xcc; 32]);
                    script
                },
                amount: 300_000,
                key_index: AccountIndex::new(0).unwrap(),
            },
            PrevOut {
                txid: "22".repeat(32),
                vout: 1,
                script_pubkey: {
                    let mut script = vec![0x53, 0x20];
                    script.extend([0xdd; 32]);
                    script
                },
                amount: 60_000,
                key_index: AccountIndex::new(0).unwrap(),
            },
        ];
        let leaf0 = [0xee; 32];
        let leaf1 = [0xff; 32];
        assert_eq!(
            hex::encode(v3_sighash(&transaction, 0, &spent, &leaf0).unwrap()),
            "c12202292bdb20c61dc34f13381c1d589854ab0436ac34fb69ea1162d30fa187"
        );
        assert_eq!(
            hex::encode(v3_sighash(&transaction, 1, &spent, &leaf1).unwrap()),
            "966b91132bec61fe663d0636ce13b4cc56742c34e9c18e7ebfe0df5e034622dd"
        );
    }

    #[test]
    fn estimate_size_matches_witness_vectors() {
        let (total, vsize) = estimate_transaction_size(1, 1);
        assert_eq!(total, 5465);
        assert_eq!(vsize, 1437);
    }

    #[test]
    fn rust_signs_two_leaf_and_carried_inputs() {
        let seed = crate::Seed::from_bytes(&[0xab; 32]).unwrap();
        let address0 = crate::derive_address(
            &seed,
            &AccountIndex::new(0).unwrap(),
            crate::Network::Mainnet,
        )
        .unwrap();
        let address1 = crate::derive_address(
            &seed,
            &AccountIndex::new(1).unwrap(),
            crate::Network::Mainnet,
        )
        .unwrap();
        let destination = address1.two_leaf_script_pubkey.clone();
        let txid0 = "a1".repeat(32);
        let txid1 = "b2".repeat(32);
        let inputs = vec![(txid0.as_str(), 0u32), (txid1.as_str(), 7u32)];
        let raw = build_unsigned_transaction(&inputs, &[(destination, 699_990_000)], 0).unwrap();
        let prevouts = vec![
            PrevOut {
                txid: "a1".repeat(32),
                vout: 0,
                script_pubkey: address0.two_leaf_script_pubkey.clone(),
                amount: 500_000_000,
                key_index: AccountIndex::new(0).unwrap(),
            },
            PrevOut {
                txid: "b2".repeat(32),
                vout: 7,
                script_pubkey: address0.carried_script_pubkey.clone(),
                amount: 200_000_000,
                key_index: AccountIndex::new(0).unwrap(),
            },
        ];
        let signed = sign_v3_transaction(&seed, crate::Network::Mainnet, &raw, &prevouts).unwrap();
        let transaction = parse_transaction(&signed).unwrap();
        assert_eq!(transaction.inputs.len(), 2);

        let mut cursor = ReaderCursor::new(&signed);
        cursor.read_u32();
        cursor.read_compact_size();
        cursor.read_bytes(1);
        let input_count = cursor.read_compact_size().unwrap();
        for _ in 0..input_count {
            cursor.read_bytes(32);
            cursor.read_u32();
            let script_len = cursor.read_compact_size().unwrap();
            cursor.read_bytes(script_len);
            cursor.read_u32();
        }
        let output_count = cursor.read_compact_size().unwrap();
        for _ in 0..output_count {
            cursor.read_u64();
            let script_len = cursor.read_compact_size().unwrap();
            cursor.read_bytes(script_len);
        }
        let mut witnesses = Vec::new();
        for _ in 0..input_count {
            let item_count = cursor.read_compact_size().unwrap();
            let mut items = Vec::new();
            for _ in 0..item_count {
                let item_len = cursor.read_compact_size().unwrap();
                items.push(cursor.read_bytes(item_len).unwrap().to_vec());
            }
            witnesses.push(items);
        }
        assert_eq!(witnesses[0].len(), 4);
        assert_eq!(witnesses[0][0].len(), PQ_PUBLIC_KEY_SIZE);
        assert_eq!(witnesses[0][1].len(), PQ_SIGNATURE_SIZE);
        assert_eq!(witnesses[0][3].len(), 65);
        assert_eq!(witnesses[1][3].len(), 33);

        for (index, witness) in witnesses.iter().enumerate() {
            let public_key = &witness[0];
            let signature = &witness[1];
            let leaf_script = &witness[2];
            let leaf = v3_leaf_hash(leaf_script);
            let sighash = v3_sighash(&transaction, index, &prevouts, &leaf).unwrap();
            crate::ffi::verify_mldsa_signature(public_key, &sighash, signature).unwrap();
        }
    }
}
