//! Pure-Rust EIP-1559 (Type 2) transaction RLP encoding and secp256k1 ECDSA signing.
//!
//! Private keys stay strictly inside the local Rust vault and are zeroized on drop;
//! signed raw transactions (`0x02...`) can be broadcast directly via `mempool::send_private_raw_transaction`.

use k256::{
    ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey},
    PublicKey,
};
use serde::{Deserialize, Serialize};

use crate::{
    stealth::{keccak256, public_key_to_eth_address},
    Result, Web3Error,
};

/// Unsigned Ethereum EIP-1559 (Type 2) transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    /// 20-byte recipient address (`0x...`).
    pub to: String,
    pub value_wei: u128,
    /// Optional hex-encoded calldata (`0x...` or empty).
    #[serde(default)]
    pub data_hex: String,
}

/// Signed EIP-1559 transaction ready for `eth_sendRawTransaction` / private mempool submission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEip1559Tx {
    pub from_address: String,
    pub tx_hash: String,
    pub raw_tx_hex: String,
    pub chain_id: u64,
    pub nonce: u64,
}

/// Parse a `0x`-prefixed (or bare) 20-byte Ethereum address.
pub fn parse_eth_address(addr: &str) -> Result<[u8; 20]> {
    let clean = addr.trim().strip_prefix("0x").unwrap_or(addr.trim());
    let bytes = hex::decode(clean)
        .map_err(|e| Web3Error::InvalidKey(format!("invalid hex address: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| Web3Error::InvalidKey("Ethereum address must be 20 bytes".into()))
}

fn parse_hex_data(data_hex: &str) -> Result<Vec<u8>> {
    let trimmed = data_hex.trim();
    if trimmed.is_empty() || trimmed == "0x" {
        return Ok(Vec::new());
    }
    let clean = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    hex::decode(clean).map_err(|e| Web3Error::InvalidKey(format!("invalid calldata hex: {e}")))
}

/// Minimal RLP encoding for byte slices.
pub fn rlp_encode_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return vec![bytes[0]];
    }
    if bytes.len() <= 55 {
        let mut out = Vec::with_capacity(1 + bytes.len());
        out.push(0x80 + bytes.len() as u8);
        out.extend_from_slice(bytes);
        out
    } else {
        let len_bytes = u64_to_be_trimmed(bytes.len() as u64);
        let mut out = Vec::with_capacity(1 + len_bytes.len() + bytes.len());
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(bytes);
        out
    }
}

/// Minimal RLP encoding for an already-encoded list of items.
pub fn rlp_encode_list(encoded_items: &[Vec<u8>]) -> Vec<u8> {
    let total_len: usize = encoded_items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total_len + 9);
    if total_len <= 55 {
        out.push(0xc0 + total_len as u8);
    } else {
        let len_bytes = u64_to_be_trimmed(total_len as u64);
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    for item in encoded_items {
        out.extend_from_slice(item);
    }
    out
}

fn u64_to_be_trimmed(v: u64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    be[first..].to_vec()
}

fn u128_to_be_trimmed(v: u128) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let be = v.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    be[first..].to_vec()
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first..]
}

impl Eip1559Tx {
    /// Compute the unsigned EIP-1559 payload (`0x02 || rlp([...])`) and its Keccak-256 sighash.
    pub fn unsigned_payload(&self) -> Result<(Vec<u8>, [u8; 32])> {
        let to_bytes = parse_eth_address(&self.to)?;
        let data = parse_hex_data(&self.data_hex)?;

        let items = vec![
            rlp_encode_bytes(&u64_to_be_trimmed(self.chain_id)),
            rlp_encode_bytes(&u64_to_be_trimmed(self.nonce)),
            rlp_encode_bytes(&u128_to_be_trimmed(self.max_priority_fee_per_gas)),
            rlp_encode_bytes(&u128_to_be_trimmed(self.max_fee_per_gas)),
            rlp_encode_bytes(&u64_to_be_trimmed(self.gas_limit)),
            rlp_encode_bytes(&to_bytes),
            rlp_encode_bytes(&u128_to_be_trimmed(self.value_wei)),
            rlp_encode_bytes(&data),
            rlp_encode_list(&[]), // empty accessList
        ];

        let mut payload = vec![0x02u8];
        payload.extend_from_slice(&rlp_encode_list(&items));
        let sighash = keccak256(&payload);
        Ok((payload, sighash))
    }

    /// Sign this EIP-1559 transaction with a 32-byte secp256k1 private key.
    pub fn sign(&self, secret_key_bytes: &[u8; 32]) -> Result<SignedEip1559Tx> {
        let signing_key = SigningKey::from_bytes(secret_key_bytes.into())
            .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
        let verifying_key = VerifyingKey::from(&signing_key);
        let pubkey = PublicKey::from(verifying_key);
        let from_address = public_key_to_eth_address(&pubkey);

        let to_bytes = parse_eth_address(&self.to)?;
        let data = parse_hex_data(&self.data_hex)?;
        let (_, sighash) = self.unsigned_payload()?;

        let (sig, rec_id): (Signature, RecoveryId) = signing_key
            .sign_prehash_recoverable(&sighash)
            .map_err(|e| Web3Error::InvalidKey(format!("ECDSA sign failed: {e}")))?;

        let sig_bytes = sig.to_bytes();
        let r = trim_leading_zeros(&sig_bytes[..32]);
        let s = trim_leading_zeros(&sig_bytes[32..]);
        let y_parity: u64 = if rec_id.is_y_odd() { 1 } else { 0 };

        let signed_items = vec![
            rlp_encode_bytes(&u64_to_be_trimmed(self.chain_id)),
            rlp_encode_bytes(&u64_to_be_trimmed(self.nonce)),
            rlp_encode_bytes(&u128_to_be_trimmed(self.max_priority_fee_per_gas)),
            rlp_encode_bytes(&u128_to_be_trimmed(self.max_fee_per_gas)),
            rlp_encode_bytes(&u64_to_be_trimmed(self.gas_limit)),
            rlp_encode_bytes(&to_bytes),
            rlp_encode_bytes(&u128_to_be_trimmed(self.value_wei)),
            rlp_encode_bytes(&data),
            rlp_encode_list(&[]),
            rlp_encode_bytes(&u64_to_be_trimmed(y_parity)),
            rlp_encode_bytes(r),
            rlp_encode_bytes(s),
        ];

        let mut raw_tx = vec![0x02u8];
        raw_tx.extend_from_slice(&rlp_encode_list(&signed_items));
        let tx_hash = format!("0x{}", hex::encode(keccak256(&raw_tx)));
        let raw_tx_hex = format!("0x{}", hex::encode(&raw_tx));

        Ok(SignedEip1559Tx {
            from_address,
            tx_hash,
            raw_tx_hex,
            chain_id: self.chain_id,
            nonce: self.nonce,
        })
    }
}

/// Derive the EIP-55 checksummed EVM address for a 32-byte secp256k1 secret key.
pub fn secret_key_to_eth_address(secret_key_bytes: &[u8; 32]) -> Result<String> {
    let signing_key = SigningKey::from_bytes(secret_key_bytes.into())
        .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
    let pubkey = PublicKey::from(VerifyingKey::from(&signing_key));
    Ok(public_key_to_eth_address(&pubkey))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stealth::StealthKeyBundle;

    #[test]
    fn rlp_encoding_vectors() {
        assert_eq!(rlp_encode_bytes(b""), vec![0x80]);
        assert_eq!(rlp_encode_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_encode_bytes(&[0x0f]), vec![0x0f]);
        assert_eq!(
            rlp_encode_list(&[rlp_encode_bytes(b"cat"), rlp_encode_bytes(b"dog")]),
            vec![0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']
        );
    }

    #[test]
    fn eip1559_sign_produces_valid_type2_envelope_and_address() {
        let keys = StealthKeyBundle::generate();
        let expected_from = secret_key_to_eth_address(&keys.spending_secret).unwrap();

        let tx = Eip1559Tx {
            chain_id: 11155111, // Sepolia
            nonce: 0,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 20_000_000_000,
            gas_limit: 21_000,
            to: "0x000000000000000000000000000000000000dEaD".into(),
            value_wei: 1_000_000_000_000_000,
            data_hex: String::new(),
        };

        let signed = tx.sign(&keys.spending_secret).expect("sign eip-1559");
        assert_eq!(signed.from_address, expected_from);
        assert!(signed.raw_tx_hex.starts_with("0x02"));
        assert_eq!(signed.tx_hash.len(), 66); // 0x + 64 hex chars
    }
}
