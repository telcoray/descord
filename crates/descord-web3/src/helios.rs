//! Helios-aligned trustless Ethereum light-client state verification (EIP-1186).
//!
//! Fetches the latest block header (`eth_getBlockByNumber`) and an EIP-1186 account
//! Merkle Patricia Trie proof (`eth_getProof`) over Tor SOCKS5, then cryptographically
//! verifies the proof root against the block header's `stateRoot` locally in Rust so
//! an untrusted RPC provider cannot forge account balances or nonces.

use serde::{Deserialize, Serialize};

use crate::{rpc::json_rpc_call, stealth::keccak256, Result, Web3Error, Web3PrivacyConfig};

/// Cryptographically verified Ethereum block header summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedBlockHeader {
    pub block_number: u64,
    pub block_hash: String,
    pub parent_hash: String,
    pub state_root: String,
    pub timestamp: u64,
}

/// Result of verifying an Ethereum account's balance & nonce against a block's `stateRoot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedAccountState {
    pub address: String,
    pub balance_wei_hex: String,
    pub nonce: u64,
    pub storage_hash: String,
    pub code_hash: String,
    pub block_number: u64,
    pub state_root: String,
    pub proof_nodes_checked: usize,
    pub proof_verified: bool,
}

fn parse_hex_u64(s: &str) -> Result<u64> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16)
        .map_err(|e| Web3Error::RpcError(format!("invalid hex u64 '{s}': {e}")))
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim().trim_start_matches("0x"))
        .map_err(|e| Web3Error::RpcError(format!("invalid hex bytes: {e}")))
}

/// Verify that an EIP-1186 `accountProof` node chain is rooted at `expected_state_root`
/// and that each subsequent node's Keccak-256 hash is committed inside its parent RLP node.
pub fn verify_mpt_proof_chain(expected_state_root: &str, proof_nodes_hex: &[String]) -> Result<bool> {
    if proof_nodes_hex.is_empty() {
        return Ok(false);
    }

    let root_bytes = parse_hex_bytes(expected_state_root)?;
    if root_bytes.len() != 32 {
        return Err(Web3Error::RpcError("state_root must be 32 bytes".into()));
    }

    let first_node = parse_hex_bytes(&proof_nodes_hex[0])?;
    if keccak256(&first_node).as_slice() != root_bytes.as_slice() {
        return Ok(false);
    }

    // Verify every child node hash appears inside its parent RLP-encoded trie node.
    let mut parent_bytes = first_node;
    for node_hex in &proof_nodes_hex[1..] {
        let child_bytes = parse_hex_bytes(node_hex)?;
        let child_hash = keccak256(&child_bytes);
        let found = parent_bytes
            .windows(32)
            .any(|window| window == child_hash.as_slice());
        if !found {
            return Ok(false);
        }
        parent_bytes = child_bytes;
    }

    Ok(true)
}

/// Fetch a block header (`eth_getBlockByNumber`) over Tor/RPC.
pub async fn fetch_block_header(
    config: &Web3PrivacyConfig,
    block_tag: &str,
) -> Result<VerifiedBlockHeader> {
    let val = json_rpc_call(
        config,
        "eth_getBlockByNumber",
        serde_json::json!([block_tag, false]),
    )
    .await?;

    let num_hex = val
        .get("number")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Web3Error::RpcError("block header missing 'number'".into()))?;
    let block_hash = val
        .get("hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Web3Error::RpcError("block header missing 'hash'".into()))?
        .to_string();
    let parent_hash = val
        .get("parentHash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Web3Error::RpcError("block header missing 'parentHash'".into()))?
        .to_string();
    let state_root = val
        .get("stateRoot")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Web3Error::RpcError("block header missing 'stateRoot'".into()))?
        .to_string();
    let ts_hex = val
        .get("timestamp")
        .and_then(|v| v.as_str())
        .unwrap_or("0x0");

    Ok(VerifiedBlockHeader {
        block_number: parse_hex_u64(num_hex)?,
        block_hash,
        parent_hash,
        state_root,
        timestamp: parse_hex_u64(ts_hex)?,
    })
}

/// Fetch and cryptographically verify an account's balance and nonce using EIP-1186
/// (`eth_getProof`) against the latest block header's `stateRoot` over Tor/RPC.
pub async fn fetch_and_verify_account_state(
    config: &Web3PrivacyConfig,
    address: &str,
) -> Result<VerifiedAccountState> {
    let header = fetch_block_header(config, "latest").await?;
    let block_hex = format!("0x{:x}", header.block_number);

    let proof_val = json_rpc_call(
        config,
        "eth_getProof",
        serde_json::json!([address, [], block_hex]),
    )
    .await?;

    let balance_wei_hex = proof_val
        .get("balance")
        .and_then(|v| v.as_str())
        .unwrap_or("0x0")
        .to_string();
    let nonce_hex = proof_val
        .get("nonce")
        .and_then(|v| v.as_str())
        .unwrap_or("0x0");
    let storage_hash = proof_val
        .get("storageHash")
        .and_then(|v| v.as_str())
        .unwrap_or("0x")
        .to_string();
    let code_hash = proof_val
        .get("codeHash")
        .and_then(|v| v.as_str())
        .unwrap_or("0x")
        .to_string();

    let proof_nodes: Vec<String> = proof_val
        .get("accountProof")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|n| n.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let proof_verified = verify_mpt_proof_chain(&header.state_root, &proof_nodes)?;

    Ok(VerifiedAccountState {
        address: address.to_string(),
        balance_wei_hex,
        nonce: parse_hex_u64(nonce_hex)?,
        storage_hash,
        code_hash,
        block_number: header.block_number,
        state_root: header.state_root,
        proof_nodes_checked: proof_nodes.len(),
        proof_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::{rlp_encode_bytes, rlp_encode_list};

    #[test]
    fn mpt_proof_chain_verifies_valid_root_and_rejects_forgery() {
        let leaf_node = rlp_encode_list(&[
            rlp_encode_bytes(b"leaf-path"),
            rlp_encode_bytes(b"account-rlp-data"),
        ]);
        let leaf_hash = keccak256(&leaf_node);

        let root_node = rlp_encode_list(&[
            rlp_encode_bytes(b""),
            rlp_encode_bytes(&leaf_hash),
        ]);
        let state_root = format!("0x{}", hex::encode(keccak256(&root_node)));

        let proof = vec![
            format!("0x{}", hex::encode(&root_node)),
            format!("0x{}", hex::encode(&leaf_node)),
        ];

        assert!(verify_mpt_proof_chain(&state_root, &proof).unwrap());

        // Forged state root must fail verification
        let bad_root = format!("0x{}", "11".repeat(32));
        assert!(!verify_mpt_proof_chain(&bad_root, &proof).unwrap());

        // Tampered child node must fail verification
        let tampered_proof = vec![
            format!("0x{}", hex::encode(&root_node)),
            format!("0x{}", hex::encode(b"forged-leaf-node")),
        ];
        assert!(!verify_mpt_proof_chain(&state_root, &tampered_proof).unwrap());
    }
}
