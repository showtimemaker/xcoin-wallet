pub mod account;
pub mod address;
pub mod card;
pub mod coin;
pub mod error;
pub mod rpc;
pub mod seed;
pub mod storage;
pub mod transaction;
pub mod wallet;

pub use xcoin_wallet_ffi as ffi;

pub use account::AccountIndex;
pub use address::{DerivedAddress, Network, derive_address};
pub use card::{
    AuthFileStore, CardAuthRecord, CardFactor, CardKeyStore, CardTransport, Ntag424, PcscTransport,
    make_card_permanent, provision_card, read_card_factor,
};
pub use coin::{FeeRate, Satoshis, Utxo};
pub use error::CoreError;
pub use rpc::{ExplorerRpc, NodeRpc, RpcBackend};
pub use seed::Seed;
pub use storage::{
    MMM1_MAGIC, MMM2_MAGIC, MMM3_MAGIC, MMM4_MAGIC, MMM5_MAGIC, WalletFormat, decode_mmm1,
    decode_mmm2, decode_mmm4, decode_mmm5_cards, decode_mmm5_seed, detect_wallet_format,
    encode_mmm1, encode_mmm2, encode_mmm4, encode_mmm5, read_seed, write_wallet_atomic,
};
pub use wallet::Wallet;

#[cfg(test)]
mod tests {
    #[test]
    fn ffi_is_available_to_core() {
        let seed = super::ffi::Seed::from_bytes(&[0xab; 32]).unwrap();
        let keys = super::ffi::derive_keys(&seed, 0).unwrap();
        let addresses = keys.addresses(super::ffi::Hrp::Mainnet).unwrap();
        assert_eq!(
            addresses.two_leaf_address,
            "xpa1rtunzsrk42eld6whlleze353uq8g9eg4st88zl9n3p86ks7geq54sykmt2m"
        );
    }
}
