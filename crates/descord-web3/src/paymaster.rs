//! ERC-4337 Paymaster / Gas Relayer request structures.
//!
//! Spending funds received at an ERC-5564 stealth address requires gas. Funding
//! that stealth address from a user's public wallet would immediately de-anonymize
//! the recipient. This module defines the sponsorship payload for gas-private sweeps
//! via an ERC-4337 Paymaster or relayer over Tor.

use serde::{Deserialize, Serialize};

/// Gas sponsorship request to sweep a stealth address without funding it from a public wallet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StealthSweepRequest {
    pub chain_id: u64,
    /// One-time stealth address holding the received funds.
    pub stealth_address: String,
    /// Destination address (e.g. shielded pool deposit or another fresh stealth address).
    pub destination: String,
    /// Optional ERC-20 token contract (`None` for native ETH).
    pub token_address: Option<String>,
    /// Amount in base units (wei) as decimal string.
    pub amount_wei: String,
    /// Maximum relayer fee the user authorizes from the swept amount.
    pub max_relayer_fee_wei: String,
    /// Private mempool / bundler endpoint to submit the UserOperation.
    pub bundler_endpoint: String,
}
