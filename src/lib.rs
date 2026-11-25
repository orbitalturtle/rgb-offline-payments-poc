//! PoC of "Offline RGB Payments with Silent Payments and RGB Proxy Storage"
//! (gist borismaxi/fc6938c813ebafd80aa21bf972fdccaf), adapted to rgb-lib `next`
//! (RGB 0.11.2-rc.2) and the RGB proxy protocol v1.0.
//!
//! Section numbers in comments (§N) refer to the original spec. Every place where this
//! implementation departs from it is listed in `DIVERGENCES.md`.

pub mod app;
pub mod bitcoind;
pub mod encoding;
pub mod envelope;
pub mod error;
pub mod hrn;
pub mod package;
pub mod payer;
pub mod profile;
pub mod proxy;
pub mod recipient;
pub mod signatures;

pub use error::Error;

/// Application protocol identifier. The spec's `rgb-offline-proxy/0` is bumped because the proxy
/// exchange, key schedule and RGB format all changed (see DIVERGENCES.md, D1).
pub const PROTOCOL: &str = "rgb-offline-proxy/1";

/// RGB format identifier: the rgb-ops version rgb-lib `next` serializes transfers with.
pub const RGB_FORMAT: &str = "rgb-0.11.2-rc.2";

/// Proxy protocol version required on every advertised endpoint.
pub const PROXY_PROTOCOL_VERSION: &str = "1.0";

/// Minimum `recipient_sats` (§4.2).
pub const MIN_RECIPIENT_SATS: u64 = 10_000;

/// Maximum plaintext package size (§7).
pub const MAX_PACKAGE_SIZE: usize = 2_097_152;
