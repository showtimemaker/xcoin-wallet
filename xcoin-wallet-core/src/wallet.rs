use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::account::AccountIndex;
use crate::address::{DerivedAddress, Network, derive_address};
use crate::error::CoreError;
use crate::seed::Seed;
use crate::storage::{
    WalletFormat, decode_mmm1, decode_mmm2, decode_mmm4, decode_mmm5_seed, detect_wallet_format,
    encode_mmm1, read_seed, write_wallet_atomic,
};
use crate::transaction::{PrevOut, sign_v3_transaction};

pub struct Wallet {
    path: PathBuf,
    seed: Zeroizing<Seed>,
    network: Network,
}

impl Wallet {
    pub fn create(
        path: impl AsRef<Path>,
        passphrase: &str,
        network: Network,
    ) -> Result<Self, CoreError> {
        let path = path.as_ref();
        if path.exists() {
            return Err(CoreError::Wallet(format!(
                "refusing to overwrite existing wallet {}",
                path.display()
            )));
        }
        let seed = Zeroizing::new(Seed::generate());
        let blob = encode_mmm1(&seed, passphrase)?;
        write_wallet_atomic(path, &blob)?;
        Ok(Wallet {
            path: path.to_path_buf(),
            seed,
            network,
        })
    }

    pub fn restore(
        path: impl AsRef<Path>,
        seed: Seed,
        passphrase: &str,
        network: Network,
    ) -> Result<Self, CoreError> {
        let path = path.as_ref();
        if path.exists() {
            return Err(CoreError::Wallet(format!(
                "refusing to overwrite existing wallet {}",
                path.display()
            )));
        }
        let seed = Zeroizing::new(seed);
        let blob = encode_mmm1(&seed, passphrase)?;
        write_wallet_atomic(path, &blob)?;
        Ok(Wallet {
            path: path.to_path_buf(),
            seed,
            network,
        })
    }

    pub fn open(
        path: impl AsRef<Path>,
        passphrase: &str,
        network: Network,
    ) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let format = detect_wallet_format(path)?;
        let seed = match format {
            WalletFormat::Mmm1 => {
                let blob = std::fs::read(path)?;
                let bytes = decode_mmm1(&blob, passphrase)?;
                let hex = hex::encode(bytes.as_slice());
                let seed = Seed::from_hex(&hex)?;
                Zeroizing::new(seed)
            }
            WalletFormat::PlainSeed => read_seed(path)?,
            WalletFormat::Mmm2
            | WalletFormat::Mmm3
            | WalletFormat::Mmm4
            | WalletFormat::Mmm5Card => {
                return Err(CoreError::Wallet(format!(
                    "wallet format {format:?} requires card or version-specific unlock"
                )));
            }
            WalletFormat::Unknown => {
                return Err(CoreError::Wallet(format!(
                    "unsupported wallet file {}",
                    path.display()
                )));
            }
        };
        Ok(Wallet {
            path: path.to_path_buf(),
            seed,
            network,
        })
    }

    pub fn open_mmm4(
        path: impl AsRef<Path>,
        passphrase: &str,
        network: Network,
    ) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let blob = std::fs::read(path)?;
        let seed = decode_mmm4(&blob, passphrase.as_bytes())?;
        Ok(Wallet {
            path: path.to_path_buf(),
            seed,
            network,
        })
    }

    pub fn open_mmm2(
        path: impl AsRef<Path>,
        factor: &[u8],
        passphrase: &str,
        network: Network,
    ) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let blob = std::fs::read(path)?;
        let bytes = decode_mmm2(&blob, factor, passphrase)?;
        let seed = Seed::from_bytes(bytes.as_slice())?;
        Ok(Wallet {
            path: path.to_path_buf(),
            seed: Zeroizing::new(seed),
            network,
        })
    }

    pub fn open_mmm5(
        path: impl AsRef<Path>,
        factor: &[u8],
        passphrase: &str,
        network: Network,
    ) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let blob = std::fs::read(path)?;
        let seed = decode_mmm5_seed(&blob, factor, passphrase)?;
        Ok(Wallet {
            path: path.to_path_buf(),
            seed,
            network,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn derive_address(&self, index: &AccountIndex) -> Result<DerivedAddress, CoreError> {
        derive_address(&self.seed, index, self.network)
    }

    pub fn sign_transaction(
        &self,
        raw_unsigned: &[u8],
        prevouts: &[PrevOut],
    ) -> Result<Vec<u8>, CoreError> {
        sign_v3_transaction(&self.seed, self.network, raw_unsigned, prevouts)
    }

    pub fn seed_hex(&self) -> Zeroizing<String> {
        self.seed.to_hex()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_open_plain_wallet() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallet.mmm");
        let wallet = Wallet::create(&path, "password", Network::Mainnet).unwrap();
        assert_eq!(detect_wallet_format(&path).unwrap(), WalletFormat::Mmm1);
        assert!(
            wallet
                .derive_address(&AccountIndex::new(0).unwrap())
                .unwrap()
                .two_leaf_address
                .starts_with("xpa1r")
        );
        let restored = Wallet::open(&path, "password", Network::Mainnet).unwrap();
        assert_eq!(restored.seed_hex().as_str(), wallet.seed_hex().as_str());
        assert!(Wallet::open(&path, "wrong", Network::Mainnet).is_err());
    }

    #[test]
    fn restore_with_fixed_seed_matches_cpp_address() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("restored.mmm");
        let seed = Seed::from_bytes(&[0xab; 32]).unwrap();
        let wallet = Wallet::restore(&path, seed, "", Network::Mainnet).unwrap();
        let address = wallet
            .derive_address(&AccountIndex::new(0).unwrap())
            .unwrap();
        assert_eq!(
            address.two_leaf_address,
            "xpa1rtunzsrk42eld6whlleze353uq8g9eg4st88zl9n3p86ks7geq54sykmt2m"
        );
    }

    #[test]
    fn write_wallet_atomic_replaces_existing_file() {
        // Regression: `encrypt` re-writes an existing wallet file in place;
        // the old hard_link/create_new dance failed with EEXIST.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rekey.mmm");
        let seed = Seed::from_bytes(&[0xcd; 32]).unwrap();
        Wallet::restore(
            &path,
            Seed::from_bytes(&[0xcd; 32]).unwrap(),
            "first",
            Network::Mainnet,
        )
        .unwrap();

        let blob = encode_mmm1(&seed, "second").unwrap();
        write_wallet_atomic(&path, &blob).unwrap();

        assert!(Wallet::open(&path, "first", Network::Mainnet).is_err());
        let reopened = Wallet::open(&path, "second", Network::Mainnet).unwrap();
        assert_eq!(reopened.seed_hex().as_str(), seed.to_hex().as_str());
    }

    #[test]
    fn write_wallet_atomic_accepts_relative_path_without_directory() {
        // Regression: `Path::new("x.mmm").parent()` is Some(""), and
        // create_dir_all("") failed with ENOENT for bare relative paths.
        let directory = tempfile::tempdir().unwrap();
        let original = std::env::current_dir().unwrap();
        std::env::set_current_dir(directory.path()).unwrap();

        let result = (|| -> Result<(), CoreError> {
            let path = Path::new("relative-wallet.mmm");
            let seed = Seed::from_bytes(&[0xef; 32]).unwrap();
            let wallet = Wallet::restore(
                path,
                Seed::from_bytes(&[0xef; 32]).unwrap(),
                "",
                Network::Mainnet,
            )?;
            assert!(
                wallet
                    .derive_address(&AccountIndex::new(0).unwrap())
                    .unwrap()
                    .two_leaf_address
                    .starts_with("xpa1r")
            );
            // And a second write to the same relative path (in-place re-key).
            let blob = encode_mmm1(&seed, "p").unwrap();
            write_wallet_atomic(path, &blob)?;
            Wallet::open(path, "p", Network::Mainnet)?;
            Ok(())
        })();

        std::env::set_current_dir(original).unwrap();
        result.unwrap();
    }
}
