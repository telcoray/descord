//! Metadata hardening configuration: Tor routing, timing jitter, cover traffic,
//! and strict opt-in toggles for presence/typing/read-receipt leaks.

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};

/// Privacy-first networking & metadata settings.
/// All metadata-leaking features default to `false`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivacyTransportConfig {
    /// Route outbound peer connections through a Tor SOCKS5 proxy (Arti or system Tor).
    pub tor_enabled: bool,
    /// Local Tor/Arti SOCKS5 proxy address (e.g. `"127.0.0.1:9050"` or `"127.0.0.1:9150"`).
    pub tor_socks5_addr: String,
    /// Fixed block size in bytes for padded wire frames / cover chaff.
    pub packet_pad_bytes: usize,
    /// Random delay range `(min_ms, max_ms)` applied before sending to resist timing correlation.
    pub jitter_min_ms: u64,
    pub jitter_max_ms: u64,
    /// Optional interval (in seconds) to emit dummy cover-traffic chaff packets.
    pub cover_traffic_interval_secs: Option<u64>,
    /// Strictly opt-in: disabled by default to prevent temporal metadata leakage.
    pub send_typing_indicators: bool,
    /// Strictly opt-in: disabled by default.
    pub send_read_receipts: bool,
    /// Strictly opt-in: disabled by default.
    pub broadcast_online_presence: bool,
}

impl Default for PrivacyTransportConfig {
    fn default() -> Self {
        Self {
            tor_enabled: true,
            tor_socks5_addr: "127.0.0.1:9050".into(),
            packet_pad_bytes: 512,
            jitter_min_ms: 50,
            jitter_max_ms: 350,
            cover_traffic_interval_secs: Some(30),
            send_typing_indicators: false,
            send_read_receipts: false,
            broadcast_online_presence: false,
        }
    }
}

impl PrivacyTransportConfig {
    /// Local development / testing profile (direct localhost, zero artificial jitter).
    pub fn local_direct() -> Self {
        Self {
            tor_enabled: false,
            jitter_min_ms: 0,
            jitter_max_ms: 0,
            cover_traffic_interval_secs: None,
            ..Self::default()
        }
    }
}

/// Sleep for a cryptographically random duration within `[min_ms, max_ms]` to obscure send timing.
pub async fn apply_timing_jitter(min_ms: u64, max_ms: u64) {
    if max_ms == 0 || max_ms < min_ms {
        return;
    }
    let delay = if min_ms == max_ms {
        min_ms
    } else {
        OsRng.gen_range(min_ms..=max_ms)
    };
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
}

/// Generate a random fixed-size cover-traffic payload indistinguishable in size from real traffic.
pub fn generate_cover_chaff(pad_bytes: usize) -> String {
    let len = pad_bytes.max(64);
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}
