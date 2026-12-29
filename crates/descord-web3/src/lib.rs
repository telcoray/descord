//! Private Web3 & DeFi module for Descord (Phases 3–4).
//!
//! Provides:
//! - **ERC-5564 / ERC-6538 Stealth Addresses** (Scheme ID 1: secp256k1 + view tags)
//! - **Private JSON-RPC over Tor SOCKS5** (zero IP/DNS leakage to RPC providers)
//! - **ERC-4337 Paymaster / Relayer** request structures for gas-private stealth sweeps
//! - **Phase 4: Shielded Pool Notes & Private DeFi Swaps** (ZK commitment/nullifier ledger)
//! - **Phase 4: Private Mempool Submission** (Flashbots Protect / MEV Blocker over Tor)

pub mod helios;
pub mod mempool;
pub mod paymaster;
pub mod rpc;
pub mod shielded;
pub mod stealth;
pub mod tx;
pub mod zk_pool;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Web3Error {
    #[error("invalid cryptographic key or point: {0}")]
    InvalidKey(String),
    #[error("invalid stealth meta-address: {0}")]
    InvalidMetaAddress(String),
    #[error("shielded pool error: {0}")]
    ShieldedError(String),
    #[error("network/RPC error: {0}")]
    RpcError(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Web3Error>;

/// Privacy-first Web3 configuration (all network calls default to Tor + private mempool).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Web3PrivacyConfig {
    pub rpc_over_tor: bool,
    pub tor_socks5_addr: String,
    pub rpc_endpoint: String,
    pub private_mempool_endpoint: String,
    pub use_helios_light_client: bool,
    pub private_mempool_only: bool,
    pub chain_id: u64,
}

impl Default for Web3PrivacyConfig {
    fn default() -> Self {
        Self {
            rpc_over_tor: true,
            tor_socks5_addr: "127.0.0.1:9050".into(),
            rpc_endpoint: "http://127.0.0.1:8545".into(),
            private_mempool_endpoint: "https://rpc.flashbots.net".into(),
            use_helios_light_client: true,
            private_mempool_only: true,
            chain_id: 1,
        }
    }
}
