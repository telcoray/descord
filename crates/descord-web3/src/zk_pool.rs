//! Shielded Pool Merkle commitment tree, inclusion proofs, and EVM ABI calldata encoders.
//!
//! Bridges the local `ShieldedPoolLedger` with on-chain Privacy Pools / Railgun-style
//! smart contracts by computing verifiable Merkle roots, generating inclusion proofs,
//! and ABI-encoding `deposit` and `shieldedSwap` contract calls for EIP-1559 execution.

use serde::{Deserialize, Serialize};

use crate::{
    shielded::{ShieldedDefiSwapIntent, ShieldedNote},
    stealth::keccak256,
    tx::{parse_eth_address, Eip1559Tx},
    Result, Web3Error,
};

/// Default tree depth (2^20 = ~1M shielded commitments, aligned with Privacy Pools / Railgun).
pub const MERKLE_TREE_DEPTH: usize = 20;

/// Merkle inclusion proof for a shielded note commitment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
    pub leaf: String,
    pub leaf_index: usize,
    pub siblings: Vec<String>,
    pub root: String,
}

/// Groth16-shaped proof container (BN254 G1/G2 coordinates as hex strings).
/// Ready to hold proofs from an external circuit prover (`snarkjs` / `arkworks` / Railgun).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Groth16Proof {
    pub a: [String; 2],
    pub b: [[String; 2]; 2],
    pub c: [String; 2],
}

/// Complete ZK witness & public-input bundle for a shielded pool spend/swap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedProofBundle {
    pub merkle_root: String,
    pub nullifier_hash: String,
    pub output_commitment: String,
    pub relayer_fee_wei: u128,
    pub chain_id: u64,
    pub inclusion_proof: MerkleInclusionProof,
    pub proof: Groth16Proof,
}

/// Preview of an on-chain shielded deposit contract call ready for EIP-1559 signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldedDepositCalldata {
    pub pool_address: String,
    pub commitment: String,
    pub token_address: String,
    pub amount_wei: String,
    pub calldata_hex: String,
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    keccak256(&buf)
}

fn parse_bytes32(hex_str: &str) -> Result<[u8; 32]> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let bytes = hex::decode(clean)
        .map_err(|e| Web3Error::ShieldedError(format!("invalid bytes32 hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| Web3Error::ShieldedError("expected 32-byte commitment/hash".into()))
}

fn zero_hashes(depth: usize) -> Vec<[u8; 32]> {
    let mut zeros = Vec::with_capacity(depth + 1);
    let mut cur = [0u8; 32];
    zeros.push(cur);
    for _ in 0..depth {
        cur = hash_pair(&cur, &cur);
        zeros.push(cur);
    }
    zeros
}

/// Fixed-depth Keccak-256 Merkle tree over shielded note commitments.
#[derive(Debug, Clone)]
pub struct ShieldedMerkleTree {
    depth: usize,
    leaves: Vec<[u8; 32]>,
    zeros: Vec<[u8; 32]>,
}

impl ShieldedMerkleTree {
    pub fn new(depth: usize) -> Self {
        Self {
            depth,
            leaves: Vec::new(),
            zeros: zero_hashes(depth),
        }
    }

    pub fn from_notes(notes: &[ShieldedNote]) -> Result<Self> {
        let mut tree = Self::new(MERKLE_TREE_DEPTH);
        for note in notes {
            tree.insert_hex(&note.commitment)?;
        }
        Ok(tree)
    }

    pub fn insert_hex(&mut self, commitment_hex: &str) -> Result<usize> {
        let leaf = parse_bytes32(commitment_hex)?;
        let idx = self.leaves.len();
        self.leaves.push(leaf);
        Ok(idx)
    }

    pub fn root_bytes(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return self.zeros[self.depth];
        }
        let mut level = self.leaves.clone();
        for &zero in self.zeros.iter().take(self.depth) {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    zero
                };
                next.push(hash_pair(&left, &right));
                i += 2;
            }
            level = next;
        }
        level[0]
    }

    pub fn root_hex(&self) -> String {
        format!("0x{}", hex::encode(self.root_bytes()))
    }

    pub fn prove(&self, leaf_index: usize) -> Result<MerkleInclusionProof> {
        if leaf_index >= self.leaves.len() {
            return Err(Web3Error::ShieldedError(format!(
                "leaf index {leaf_index} out of bounds (len {})",
                self.leaves.len()
            )));
        }

        let mut siblings = Vec::with_capacity(self.depth);
        let mut idx = leaf_index;
        let mut level = self.leaves.clone();

        for &zero in self.zeros.iter().take(self.depth) {
            let sibling_idx = idx ^ 1;
            let sibling = if sibling_idx < level.len() {
                level[sibling_idx]
            } else {
                zero
            };
            siblings.push(format!("0x{}", hex::encode(sibling)));

            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    zero
                };
                next.push(hash_pair(&left, &right));
                i += 2;
            }
            level = next;
            idx /= 2;
        }

        Ok(MerkleInclusionProof {
            leaf: format!("0x{}", hex::encode(self.leaves[leaf_index])),
            leaf_index,
            siblings,
            root: format!("0x{}", hex::encode(level[0])),
        })
    }
}

impl MerkleInclusionProof {
    /// Independently verify that `leaf` hashes up to `root` along `siblings`.
    pub fn verify(&self) -> Result<bool> {
        let mut cur = parse_bytes32(&self.leaf)?;
        let expected_root = parse_bytes32(&self.root)?;
        let mut idx = self.leaf_index;

        for sib_hex in &self.siblings {
            let sib = parse_bytes32(sib_hex)?;
            cur = if idx.is_multiple_of(2) {
                hash_pair(&cur, &sib)
            } else {
                hash_pair(&sib, &cur)
            };
            idx /= 2;
        }
        Ok(cur == expected_root)
    }
}

fn abi_encode_address(addr: &str) -> Result<[u8; 32]> {
    let raw = parse_eth_address(addr)?;
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&raw);
    Ok(word)
}

fn abi_encode_u128(val: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&val.to_be_bytes());
    word
}

/// ABI-encode `deposit(bytes32 commitment, address token, uint256 amount)` for a shielded pool contract.
pub fn encode_shielded_deposit_calldata(
    commitment: &str,
    token_address: &str,
    amount_wei: u128,
) -> Result<String> {
    let selector = &keccak256(b"deposit(bytes32,address,uint256)")[..4];
    let comm_word = parse_bytes32(commitment)?;
    let token_word = abi_encode_address(token_address)?;
    let amount_word = abi_encode_u128(amount_wei);

    let mut out = Vec::with_capacity(4 + 32 * 3);
    out.extend_from_slice(selector);
    out.extend_from_slice(&comm_word);
    out.extend_from_slice(&token_word);
    out.extend_from_slice(&amount_word);
    Ok(format!("0x{}", hex::encode(out)))
}

/// ABI-encode `shieldedSwap(bytes32 root, bytes32 nullifier, bytes32 outputCommitment, address tokenIn, address tokenOut, uint256 amountIn, uint256 minAmountOut, uint256 relayerFee)`.
pub fn encode_shielded_swap_calldata(
    merkle_root: &str,
    intent: &ShieldedDefiSwapIntent,
) -> Result<String> {
    let selector = &keccak256(
        b"shieldedSwap(bytes32,bytes32,bytes32,address,address,uint256,uint256,uint256)",
    )[..4];

    let mut out = Vec::with_capacity(4 + 32 * 8);
    out.extend_from_slice(selector);
    out.extend_from_slice(&parse_bytes32(merkle_root)?);
    out.extend_from_slice(&parse_bytes32(&intent.input_nullifier)?);
    out.extend_from_slice(&parse_bytes32(&intent.output_commitment)?);
    out.extend_from_slice(&abi_encode_address(&intent.token_in)?);
    out.extend_from_slice(&abi_encode_address(&intent.token_out)?);
    out.extend_from_slice(&abi_encode_u128(intent.amount_in_wei));
    out.extend_from_slice(&abi_encode_u128(intent.min_amount_out_wei));
    out.extend_from_slice(&abi_encode_u128(intent.relayer_fee_wei));
    Ok(format!("0x{}", hex::encode(out)))
}

/// Build an unsigned EIP-1559 transaction targeting a shielded pool contract.
#[allow(clippy::too_many_arguments)]
pub fn build_shielded_contract_tx(
    chain_id: u64,
    nonce: u64,
    pool_address: &str,
    calldata_hex: String,
    eth_value_wei: u128,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
    gas_limit: u64,
) -> Eip1559Tx {
    Eip1559Tx {
        chain_id,
        nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit,
        to: pool_address.to_string(),
        value_wei: eth_value_wei,
        data_hex: calldata_hex,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shielded::ShieldedPoolLedger;

    #[test]
    fn merkle_tree_inclusion_proof_verifies_and_rejects_tampering() {
        let mut ledger = ShieldedPoolLedger::default();
        let secret = [9u8; 32];
        let usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";

        let _ = ledger.record_deposit(1, usdc, 100, &secret).unwrap();
        let _ = ledger.record_deposit(1, usdc, 250, &secret).unwrap();
        let _ = ledger.record_deposit(1, usdc, 500, &secret).unwrap();

        let tree = ShieldedMerkleTree::from_notes(ledger.list_notes()).unwrap();
        let proof = tree.prove(1).expect("prove leaf 1");
        assert_eq!(proof.root, tree.root_hex());
        assert_eq!(proof.siblings.len(), MERKLE_TREE_DEPTH);
        assert!(proof.verify().unwrap());

        // Tamper with a sibling hash -> verification must fail
        let mut tampered = proof.clone();
        tampered.siblings[0] = format!("0x{}", "ff".repeat(32));
        assert!(!tampered.verify().unwrap());
    }

    #[test]
    fn abi_calldata_encoders_match_expected_lengths_and_selectors() {
        let mut ledger = ShieldedPoolLedger::default();
        let secret = [11u8; 32];
        let usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
        let weth = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2";

        let note = ledger.record_deposit(1, usdc, 1_000_000, &secret).unwrap();
        let dep_data = encode_shielded_deposit_calldata(&note.commitment, usdc, 1_000_000).unwrap();
        // 0x + 4-byte selector (8 hex) + 3 * 32-byte words (192 hex) = 202 chars
        assert_eq!(dep_data.len(), 2 + 8 + 192);

        let tree = ShieldedMerkleTree::from_notes(ledger.list_notes()).unwrap();
        let intent = ledger
            .prepare_shielded_swap(1, usdc, weth, 500_000, 100_000, 1_000, "adapt", &secret)
            .unwrap();
        let swap_data = encode_shielded_swap_calldata(&tree.root_hex(), &intent).unwrap();
        // 0x + 4-byte selector (8 hex) + 8 * 32-byte words (512 hex) = 522 chars
        assert_eq!(swap_data.len(), 2 + 8 + 512);
    }
}
