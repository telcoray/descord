//! ERC-5564 Stealth Addresses (Scheme ID 1: secp256k1 with 1-byte view tags).
//!
//! Allows Descord users to share a single `StealthMetaAddress` inside an E2EE chat
//! while every incoming payment lands on a fresh, cryptographically unlinkable
//! one-time Ethereum address.

use k256::{
    elliptic_curve::{
        ops::Reduce,
        sec1::{FromEncodedPoint, ToEncodedPoint},
    },
    EncodedPoint, ProjectivePoint, PublicKey, Scalar, SecretKey, U256,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Result, Web3Error};

pub const ERC5564_SCHEME_SECP256K1: u64 = 1;

/// Compute Keccak-256 hash (Ethereum standard).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut keccak = Keccak::v256();
    let mut out = [0u8; 32];
    keccak.update(data);
    keccak.finalize(&mut out);
    out
}

/// Derive an EIP-55 checksummed Ethereum address (`0x...`) from a secp256k1 `PublicKey`.
pub fn public_key_to_eth_address(pubkey: &PublicKey) -> String {
    let uncompressed = pubkey.to_encoded_point(false);
    // Skip leading 0x04 uncompressed prefix byte -> hash 64-byte (X || Y)
    let hash = keccak256(&uncompressed.as_bytes()[1..]);
    let raw_hex = hex::encode(&hash[12..]);
    eip55_checksum(&raw_hex)
}

/// Apply EIP-55 mixed-case checksum encoding to a 40-char lowercase hex address.
pub fn eip55_checksum(lower_hex: &str) -> String {
    let clean = lower_hex.trim_start_matches("0x").to_lowercase();
    let hash = hex::encode(keccak256(clean.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (ch, hch) in clean.chars().zip(hash.chars()) {
        if ch.is_ascii_alphabetic() && hch >= '8' {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// ERC-5564 Stealth Meta-Address (`st:eth:0x<spending_pub_33B><viewing_pub_33B>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthMetaAddress {
    pub scheme_id: u64,
    /// Compressed 33-byte secp256k1 spending public key (hex).
    pub spending_pub_key: String,
    /// Compressed 33-byte secp256k1 viewing public key (hex).
    pub viewing_pub_key: String,
}

impl StealthMetaAddress {
    /// Format as standard ERC-5564 URI (`st:eth:0x...`).
    pub fn to_uri(&self) -> String {
        format!("st:eth:0x{}{}", self.spending_pub_key, self.viewing_pub_key)
    }

    /// Parse from standard ERC-5564 URI (`st:eth:0x<66 hex><66 hex>`).
    pub fn from_uri(uri: &str) -> Result<Self> {
        let hex_part = uri
            .strip_prefix("st:eth:0x")
            .ok_or_else(|| Web3Error::InvalidMetaAddress("must start with st:eth:0x".into()))?;
        if hex_part.len() != 132 {
            return Err(Web3Error::InvalidMetaAddress(
                "expected 66 bytes (132 hex chars) of compressed spending+viewing pubkeys".into(),
            ));
        }
        let spending_pub_key = hex_part[..66].to_lowercase();
        let viewing_pub_key = hex_part[66..].to_lowercase();
        // Validate both points
        let _ = decode_compressed_pubkey(&spending_pub_key)?;
        let _ = decode_compressed_pubkey(&viewing_pub_key)?;
        Ok(Self {
            scheme_id: ERC5564_SCHEME_SECP256K1,
            spending_pub_key,
            viewing_pub_key,
        })
    }
}

/// Private stealth keys stored ONLY inside the encrypted local vault.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StealthKeyBundle {
    pub spending_secret: [u8; 32],
    pub viewing_secret: [u8; 32],
    /// Dedicated primary EOA secret key, strictly decoupled from `spending_secret`
    /// so sharing the ERC-5564 meta-address never reveals the user's primary wallet address.
    #[serde(default)]
    pub eoa_secret: Option<[u8; 32]>,
}

impl StealthKeyBundle {
    /// Generate a fresh random ERC-5564 spending + viewing keypair and an independent EOA key.
    pub fn generate() -> Self {
        let spend = SecretKey::random(&mut OsRng);
        let view = SecretKey::random(&mut OsRng);
        let eoa = SecretKey::random(&mut OsRng);
        Self {
            spending_secret: spend.to_bytes().into(),
            viewing_secret: view.to_bytes().into(),
            eoa_secret: Some(eoa.to_bytes().into()),
        }
    }

    /// Return the primary EOA private key, strictly decoupled from `spending_secret`.
    /// For legacy vaults created before `eoa_secret` existed, derives a domain-separated key
    /// using both `viewing_secret` and `spending_secret` so it cannot be linked to `spending_pub_key`.
    pub fn primary_eoa_secret(&self) -> [u8; 32] {
        if let Some(secret) = self.eoa_secret {
            return secret;
        }
        let mut buf = Vec::with_capacity(80);
        buf.extend_from_slice(b"descord-primary-eoa-v1");
        buf.extend_from_slice(&self.viewing_secret);
        buf.extend_from_slice(&self.spending_secret);
        keccak256(&buf)
    }

    pub fn meta_address(&self) -> Result<StealthMetaAddress> {
        let spend = SecretKey::from_slice(&self.spending_secret)
            .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
        let view = SecretKey::from_slice(&self.viewing_secret)
            .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;

        Ok(StealthMetaAddress {
            scheme_id: ERC5564_SCHEME_SECP256K1,
            spending_pub_key: hex::encode(spend.public_key().to_encoded_point(true).as_bytes()),
            viewing_pub_key: hex::encode(view.public_key().to_encoded_point(true).as_bytes()),
        })
    }

    /// Scan an ERC-5564 announcement. Uses the 1-byte `view_tag` fast-path to skip
    /// ~99.6% of non-matching announcements without performing point addition.
    ///
    /// Returns the recovered one-time spending private key (32 bytes, hex) if owned by us.
    pub fn scan_and_derive_key(&self, announcement: &StealthAnnouncement) -> Result<Option<String>> {
        if announcement.scheme_id != ERC5564_SCHEME_SECP256K1 {
            return Ok(None);
        }

        let view_sk = SecretKey::from_slice(&self.viewing_secret)
            .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
        let spend_sk = SecretKey::from_slice(&self.spending_secret)
            .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
        let eph_pk = decode_compressed_pubkey(&announcement.ephemeral_pub_key)?;

        // S = p_view * R
        let shared_point = ProjectivePoint::from(eph_pk) * (*view_sk.to_nonzero_scalar());
        let shared_compressed = shared_point.to_affine().to_encoded_point(true);
        let s_hash = keccak256(shared_compressed.as_bytes());

        // Fast-path view tag check
        if s_hash[0] != announcement.view_tag {
            return Ok(None);
        }

        // p_stealth = (p_spend + s_h) mod n
        let s_scalar = <Scalar as Reduce<U256>>::reduce_bytes((&s_hash).into());
        let p_spend_scalar: Scalar = *spend_sk.to_nonzero_scalar();
        let p_stealth_scalar = p_spend_scalar + s_scalar;
        if bool::from(p_stealth_scalar.is_zero()) {
            return Ok(None);
        }

        let stealth_sk = SecretKey::from_slice(&p_stealth_scalar.to_bytes())
            .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
        let derived_addr = public_key_to_eth_address(&stealth_sk.public_key());

        if derived_addr.eq_ignore_ascii_case(&announcement.stealth_address) {
            Ok(Some(hex::encode(stealth_sk.to_bytes())))
        } else {
            Ok(None)
        }
    }
}

/// Announcement emitted on-chain (ERC-5564) or sent privately inside an E2EE chat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StealthAnnouncement {
    pub scheme_id: u64,
    /// Fresh one-time EIP-55 Ethereum address receiving the funds.
    pub stealth_address: String,
    /// Sender's ephemeral compressed secp256k1 public key (hex, 33 bytes).
    pub ephemeral_pub_key: String,
    /// First byte of `keccak256(shared_secret)` for fast recipient scanning.
    pub view_tag: u8,
    /// Optional metadata (e.g. token symbol / amount hint).
    pub metadata: Option<String>,
}

/// Private payment notice exchanged inside an E2EE Sealed Sender chat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivatePaymentNotice {
    pub chain_id: u64,
    pub token_symbol: String,
    pub token_address: Option<String>,
    pub amount_wei: String,
    pub announcement: StealthAnnouncement,
    pub tx_hash: Option<String>,
}

/// Generate a fresh, unlinkable one-time stealth address for `recipient_meta`.
pub fn generate_stealth_address(
    recipient_meta: &StealthMetaAddress,
    metadata: Option<String>,
) -> Result<StealthAnnouncement> {
    if recipient_meta.scheme_id != ERC5564_SCHEME_SECP256K1 {
        return Err(Web3Error::InvalidMetaAddress(
            "unsupported ERC-5564 scheme_id".into(),
        ));
    }

    let spend_pk = decode_compressed_pubkey(&recipient_meta.spending_pub_key)?;
    let view_pk = decode_compressed_pubkey(&recipient_meta.viewing_pub_key)?;

    // Random ephemeral keypair (r, R = r * G)
    let eph_sk = SecretKey::random(&mut OsRng);
    let eph_pk = eph_sk.public_key();

    // S = r * P_view
    let shared_point = ProjectivePoint::from(view_pk) * (*eph_sk.to_nonzero_scalar());
    let shared_compressed = shared_point.to_affine().to_encoded_point(true);
    let s_hash = keccak256(shared_compressed.as_bytes());
    let view_tag = s_hash[0];

    // P_stealth = P_spend + s_h * G
    let s_scalar = <Scalar as Reduce<U256>>::reduce_bytes((&s_hash).into());
    let stealth_point = ProjectivePoint::from(spend_pk) + (ProjectivePoint::GENERATOR * s_scalar);
    let stealth_pk = PublicKey::from_affine(stealth_point.to_affine())
        .map_err(|e| Web3Error::InvalidKey(e.to_string()))?;

    let stealth_address = public_key_to_eth_address(&stealth_pk);

    Ok(StealthAnnouncement {
        scheme_id: ERC5564_SCHEME_SECP256K1,
        stealth_address,
        ephemeral_pub_key: hex::encode(eph_pk.to_encoded_point(true).as_bytes()),
        view_tag,
        metadata,
    })
}

fn decode_compressed_pubkey(hex_str: &str) -> Result<PublicKey> {
    let bytes = hex::decode(hex_str).map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
    let ep = EncodedPoint::from_bytes(&bytes).map_err(|e| Web3Error::InvalidKey(e.to_string()))?;
    let opt: Option<PublicKey> = PublicKey::from_encoded_point(&ep).into();
    opt.ok_or_else(|| Web3Error::InvalidKey("invalid secp256k1 point".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erc5564_stealth_address_roundtrip_and_unlinkability() {
        let bob_keys = StealthKeyBundle::generate();
        let carol_keys = StealthKeyBundle::generate();

        let bob_meta = bob_keys.meta_address().expect("meta");
        let uri = bob_meta.to_uri();
        assert!(uri.starts_with("st:eth:0x"));
        assert_eq!(StealthMetaAddress::from_uri(&uri).unwrap(), bob_meta);

        // Alice sends two payments to Bob -> both addresses must be completely distinct
        let ann1 = generate_stealth_address(&bob_meta, Some("100 USDC".into())).unwrap();
        let ann2 = generate_stealth_address(&bob_meta, Some("50 USDC".into())).unwrap();
        assert_ne!(ann1.stealth_address, ann2.stealth_address);
        assert_ne!(ann1.ephemeral_pub_key, ann2.ephemeral_pub_key);

        // Bob scans and recovers the exact spending private key for ann1
        let recovered_hex = bob_keys
            .scan_and_derive_key(&ann1)
            .unwrap()
            .expect("bob must own ann1");
        let sk_bytes = hex::decode(recovered_hex).unwrap();
        let sk = SecretKey::from_slice(&sk_bytes).unwrap();
        assert_eq!(
            public_key_to_eth_address(&sk.public_key()),
            ann1.stealth_address
        );

        // Carol cannot claim Bob's announcement
        assert!(carol_keys.scan_and_derive_key(&ann1).unwrap().is_none());
    }

    #[test]
    fn eip55_checksum_matches_standard_vector() {
        assert_eq!(
            eip55_checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
    }
}
