pub use xcoin_wallet_ffi as ffi;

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
