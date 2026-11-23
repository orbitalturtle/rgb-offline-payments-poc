use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid profile: {0}")]
    InvalidProfile(String),

    #[error("invalid package: {0}")]
    InvalidPackage(String),

    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),

    #[error("decryption failed")]
    Decryption,

    #[error("silent payments: {0}")]
    SilentPayments(String),

    #[error("unsupported input: {0}")]
    UnsupportedInput(String),

    #[error("payment construction: {0}")]
    Construction(String),

    #[error("proxy {url}: {details}")]
    Proxy { url: String, details: String },

    #[error("proxy conflict at {url}: {details}")]
    ProxyConflict { url: String, details: String },

    #[error("proof pending: {0}")]
    ProofPending(String),

    #[error("validation failed: {0}")]
    Validation(String),

    #[error("bitcoind: {0}")]
    Bitcoind(String),

    #[error("rgb-lib: {0}")]
    RgbLib(#[from] rgb_lib::Error),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}
