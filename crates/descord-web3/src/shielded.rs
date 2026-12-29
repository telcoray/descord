//! Shielded Pool UTXO notes and Private DeFi Swap intents (Phase 4).
//!
//! Implements a ZK-ready commitment/nullifier note ledger (aligned with Railgun /
//! Privacy Pools / Aztec) so users can hold shielded balances and execute DEX swaps
//! via adapt/relayer contracts without exposing their address on-chain.

use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{stealth::keccak256, Result, Web3Error};

/// A private UTXO note representing a shielded balance inside a ZK pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedNote {
    pub chain_id: u64,
    /// ERC-20 contract address (`"0x0000000000000000000000000000000000000000"` for native ETH).
    pub token_address: String,
    /// Amount in wei / base units.
    pub amount_wei: u128,
    /// 32-byte random blinding factor (hex) hiding the note amount & owner.
    pub blinding_hex: String,
    /// `keccak256("descord-note-v1" || chain_id || token || amount || owner_hash || blinding)`.
    pub commitment: String,
    /// `keccak256("descord-nullifier-v1" || nullifier_secret || commitment)`.
    pub nullifier: String,
    pub spent: bool,
}

/// Private DeFi swap intent executed through a shielded adapt/relayer contract.
/// Swapped output tokens land directly in a new shielded note (`output_commitment`),
/// never touching a public EOA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedDefiSwapIntent {
    pub chain_id: u64,
    pub input_commitment: String,
    pub input_nullifier: String,
    pub token_in: String,
    pub token_out: String,
    pub amount_in_wei: u128,
    pub min_amount_out_wei: u128,
    pub relayer_fee_wei: u128,
    /// Target DEX router / aggregator (e.g. Uniswap v3 / 1inch / CoW).
    pub dex_router: String,
    /// Fresh commitment where the swapped tokens are shielded on-chain.
    pub output_commitment: String,
}

/// Local encrypted ledger of shielded notes (stored inside `descord-storage` vault).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShieldedPoolLedger {
    notes: Vec<ShieldedNote>,
}

fn compute_commitment(
    chain_id: u64,
    token_address: &str,
    amount_wei: u128,
    owner_hash: &[u8; 32],
    blinding: &[u8; 32],
) -> String {
    let mut data = Vec::with_capacity(128);
    data.extend_from_slice(b"descord-note-v1");
    data.extend_from_slice(&chain_id.to_be_bytes());
    data.extend_from_slice(token_address.to_lowercase().as_bytes());
    data.extend_from_slice(&amount_wei.to_be_bytes());
    data.extend_from_slice(owner_hash);
    data.extend_from_slice(blinding);
    format!("0x{}", hex::encode(keccak256(&data)))
}

fn compute_nullifier(nullifier_secret: &[u8; 32], commitment: &str) -> String {
    let mut data = Vec::with_capacity(128);
    data.extend_from_slice(b"descord-nullifier-v1");
    data.extend_from_slice(nullifier_secret);
    data.extend_from_slice(commitment.as_bytes());
    format!("0x{}", hex::encode(keccak256(&data)))
}

impl ShieldedPoolLedger {
    /// Mint/record a new unspent shielded note in the local ledger.
    pub fn record_deposit(
        &mut self,
        chain_id: u64,
        token_address: &str,
        amount_wei: u128,
        owner_secret: &[u8; 32],
    ) -> Result<ShieldedNote> {
        if amount_wei == 0 {
            return Err(Web3Error::ShieldedError("deposit amount must be > 0".into()));
        }

        let owner_hash = keccak256(owner_secret);
        let mut blinding = [0u8; 32];
        OsRng.fill_bytes(&mut blinding);

        let token_norm = token_address.to_lowercase();
        let commitment =
            compute_commitment(chain_id, &token_norm, amount_wei, &owner_hash, &blinding);
        let nullifier = compute_nullifier(owner_secret, &commitment);

        let note = ShieldedNote {
            chain_id,
            token_address: token_norm,
            amount_wei,
            blinding_hex: hex::encode(blinding),
            commitment,
            nullifier,
            spent: false,
        };
        self.notes.push(note.clone());
        Ok(note)
    }

    /// Total unspent shielded balance for `(chain_id, token_address)`.
    pub fn shielded_balance(&self, chain_id: u64, token_address: &str) -> u128 {
        let token_norm = token_address.to_lowercase();
        self.notes
            .iter()
            .filter(|n| !n.spent && n.chain_id == chain_id && n.token_address == token_norm)
            .map(|n| n.amount_wei)
            .sum()
    }

    pub fn list_notes(&self) -> &[ShieldedNote] {
        &self.notes
    }

    /// Prepare a private DeFi swap intent from an unspent shielded note, marking
    /// the input note spent and pre-computing the shielded output commitment.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_shielded_swap(
        &mut self,
        chain_id: u64,
        token_in: &str,
        token_out: &str,
        amount_in_wei: u128,
        min_amount_out_wei: u128,
        relayer_fee_wei: u128,
        dex_router: &str,
        owner_secret: &[u8; 32],
    ) -> Result<ShieldedDefiSwapIntent> {
        if amount_in_wei == 0 || min_amount_out_wei == 0 {
            return Err(Web3Error::ShieldedError(
                "swap input and min_amount_out must be > 0".into(),
            ));
        }
        if relayer_fee_wei >= amount_in_wei {
            return Err(Web3Error::ShieldedError(
                "relayer fee must be less than swap input amount".into(),
            ));
        }

        let token_in_norm = token_in.to_lowercase();
        let token_out_norm = token_out.to_lowercase();

        let note_idx = self
            .notes
            .iter()
            .position(|n| {
                !n.spent
                    && n.chain_id == chain_id
                    && n.token_address == token_in_norm
                    && n.amount_wei >= amount_in_wei
            })
            .ok_or_else(|| {
                Web3Error::ShieldedError("insufficient unspent shielded note balance".into())
            })?;

        self.notes[note_idx].spent = true;
        let input_commitment = self.notes[note_idx].commitment.clone();
        let input_nullifier = self.notes[note_idx].nullifier.clone();
        let change = self.notes[note_idx].amount_wei - amount_in_wei;

        // If the input note was larger than amount_in_wei, mint a fresh shielded change note
        if change > 0 {
            let _ = self.record_deposit(chain_id, &token_in_norm, change, owner_secret)?;
        }

        let owner_hash = keccak256(owner_secret);
        let mut out_blinding = [0u8; 32];
        OsRng.fill_bytes(&mut out_blinding);
        let output_commitment = compute_commitment(
            chain_id,
            &token_out_norm,
            min_amount_out_wei,
            &owner_hash,
            &out_blinding,
        );

        Ok(ShieldedDefiSwapIntent {
            chain_id,
            input_commitment,
            input_nullifier,
            token_in: token_in_norm,
            token_out: token_out_norm,
            amount_in_wei,
            min_amount_out_wei,
            relayer_fee_wei,
            dex_router: dex_router.to_string(),
            output_commitment,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shielded_deposit_and_private_defi_swap_with_change() {
        let mut ledger = ShieldedPoolLedger::default();
        let owner_secret = [42u8; 32];
        let usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
        let weth = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";

        let note = ledger.record_deposit(1, usdc, 1_000_000, &owner_secret).unwrap();
        assert!(note.commitment.starts_with("0x"));
        assert!(note.nullifier.starts_with("0x"));
        assert_eq!(ledger.shielded_balance(1, usdc), 1_000_000);

        let intent = ledger
            .prepare_shielded_swap(
                1,
                usdc,
                weth,
                600_000,
                250_000_000_000_000,
                5_000,
                "uniswap-v3-adapt",
                &owner_secret,
            )
            .unwrap();

        assert_eq!(intent.input_nullifier, note.nullifier);
        assert!(intent.output_commitment.starts_with("0x"));
        // 400_000 USDC remains as a fresh unspent shielded change note
        assert_eq!(ledger.shielded_balance(1, usdc), 400_000);

        // Attempting to spend more than remaining balance fails
        assert!(ledger
            .prepare_shielded_swap(1, usdc, weth, 500_000, 100, 10, "uniswap-v3-adapt", &owner_secret)
            .is_err());
    }
}
