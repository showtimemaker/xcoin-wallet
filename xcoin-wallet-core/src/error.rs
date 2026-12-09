use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{0}")]
    Ffi(#[from] xcoin_wallet_ffi::FfiError),
    #[error("invalid seed: {0}")]
    InvalidSeed(String),
    #[error("invalid account index: {0}")]
    InvalidAccountIndex(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("wallet file error: {0}")]
    Wallet(String),
    #[error("transaction error: {0}")]
    Transaction(String),
    #[error("RPC error: {0}")]
    Rpc(String),
    #[error("card error: {0}")]
    Card(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
