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
pub use address::{
    DerivedAddress, Network, address_to_script_pubkey, decode_bech32m_address, derive_address,
};
pub use card::{
    AuthFileStore, CardAuthRecord, CardFactor, CardKeyStore, CardTransport, Ntag424, PcscTransport,
    factory_reset_card, family_of, make_card_permanent, provision_card, random_card_factor,
    read_card_factor,
};
pub use coin::{
    FeeRate, Satoshis, Utxo, classify_maturity, fee_for, plan_payment, plan_payment_fixed,
    xid_to_satoshis,
};
pub use error::CoreError;
pub use rpc::{ExplorerRpc, NodeRpc, RpcBackend};
pub use seed::Seed;
pub use storage::{
    MMM1_MAGIC, MMM2_MAGIC, MMM3_MAGIC, MMM4_MAGIC, MMM5_MAGIC, Mmm5Parts, WalletFormat,
    decode_mmm1, decode_mmm2, decode_mmm4, decode_mmm5_cards, decode_mmm5_seed,
    detect_wallet_format, encode_mmm1, encode_mmm2, encode_mmm4, encode_mmm5, mmm2_family,
    mmm5_parts, read_seed, write_wallet_atomic,
};
pub use transaction::{
    PrevOut, build_unsigned_transaction, signed_transaction_metadata, transaction_txid,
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
