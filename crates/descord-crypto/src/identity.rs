use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{ratchet::PrekeyBundle, CryptoError, Result};

/// Public representation of a Descord peer identity.
/// Completely decoupled from any on-chain wallet address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerIdentity {
    /// BLAKE3 fingerprint of (signing_key || dh_key), hex-encoded (32 chars).
    pub peer_id: String,
    /// Ed25519 verifying key (base64).
    pub signing_public_key: String,
    /// X25519 public key for key agreement (base64).
    pub dh_public_key: String,
    /// Optional local/self-chosen display handle.
    pub display_name: Option<String>,
}

impl PeerIdentity {
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        let bytes = B64
            .decode(&self.signing_public_key)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("ed25519 pubkey must be 32 bytes".into()))?;
        VerifyingKey::from_bytes(&arr).map_err(|e| CryptoError::InvalidKey(e.to_string()))
    }

    pub fn dh_public_key_bytes(&self) -> Result<X25519PublicKey> {
        let bytes = B64
            .decode(&self.dh_public_key)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("x25519 pubkey must be 32 bytes".into()))?;
        Ok(X25519PublicKey::from(arr))
    }

    pub fn verify_signature(&self, message: &[u8], signature_b64: &str) -> Result<()> {
        let vk = self.verifying_key()?;
        let sig_bytes = B64
            .decode(signature_b64)
            .map_err(|_| CryptoError::InvalidSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Recompute the expected `peer_id` from `(signing_public_key || dh_public_key)`.
    pub fn expected_peer_id(&self) -> Result<String> {
        let vk = self.verifying_key()?;
        let dh = self.dh_public_key_bytes()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"descord-peer-id-v1");
        hasher.update(vk.as_bytes());
        hasher.update(dh.as_bytes());
        Ok(hex::encode(&hasher.finalize().as_bytes()[..16]))
    }

    /// Cryptographically verify that `self.peer_id` matches the BLAKE3 fingerprint of
    /// `signing_public_key` and `dh_public_key`. Prevents peer_id spoofing/impersonation.
    pub fn validate_peer_id(&self) -> Result<()> {
        if self.peer_id != self.expected_peer_id()? {
            return Err(CryptoError::InvalidSignature);
        }
        Ok(())
    }
}

/// Out-of-band signed contact invite ticket (shareable via QR or secure channel).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactTicket {
    pub identity: PeerIdentity,
    /// Optional P2P endpoint address (e.g. Iroh NodeAddr JSON/ticket).
    pub endpoint: Option<String>,
    /// Optional signed X3DH prekey bundle enabling immediate Double Ratchet sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prekey_bundle: Option<PrekeyBundle>,
    /// Ed25519 signature over canonical identity + endpoint + prekey bytes.
    pub signature: String,
}

impl ContactTicket {
    pub fn verify(&self) -> Result<()> {
        self.identity.validate_peer_id()?;
        if let Some(bundle) = &self.prekey_bundle {
            if bundle.identity != self.identity {
                return Err(CryptoError::InvalidSignature);
            }
            let _ = bundle.verify()?;
        }
        let payload = Self::canonical_payload(
            &self.identity,
            self.endpoint.as_deref(),
            self.prekey_bundle.as_ref(),
        )?;
        self.identity.verify_signature(&payload, &self.signature)
    }

    fn canonical_payload(
        identity: &PeerIdentity,
        endpoint: Option<&str>,
        prekey_bundle: Option<&PrekeyBundle>,
    ) -> Result<Vec<u8>> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"descord-contact-ticket-v1");
        hasher.update(identity.peer_id.as_bytes());
        hasher.update(identity.signing_public_key.as_bytes());
        hasher.update(identity.dh_public_key.as_bytes());
        if let Some(name) = &identity.display_name {
            hasher.update(name.as_bytes());
        }
        if let Some(ep) = endpoint {
            hasher.update(ep.as_bytes());
        }
        if let Some(bundle) = prekey_bundle {
            hasher.update(bundle.signed_prekey_pub.as_bytes());
            hasher.update(bundle.signed_prekey_sig.as_bytes());
        }
        Ok(hasher.finalize().as_bytes().to_vec())
    }
}

/// Private identity key material. Zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LocalIdentity {
    signing_secret: [u8; 32],
    dh_secret: [u8; 32],
    #[zeroize(skip)]
    display_name: Option<String>,
}

/// Serializable representation intended ONLY for encrypted vault storage.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IdentitySecretBundle {
    pub signing_secret: [u8; 32],
    pub dh_secret: [u8; 32],
    #[zeroize(skip)]
    pub display_name: Option<String>,
}

impl LocalIdentity {
    /// Generate a brand-new random identity using OS cryptographic randomness.
    pub fn generate(display_name: Option<String>) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let dh_secret = StaticSecret::random_from_rng(OsRng);
        Self {
            signing_secret: signing_key.to_bytes(),
            dh_secret: dh_secret.to_bytes(),
            display_name,
        }
    }

    pub fn from_bundle(bundle: IdentitySecretBundle) -> Self {
        Self {
            signing_secret: bundle.signing_secret,
            dh_secret: bundle.dh_secret,
            display_name: bundle.display_name.clone(),
        }
    }

    pub fn to_bundle(&self) -> IdentitySecretBundle {
        IdentitySecretBundle {
            signing_secret: self.signing_secret,
            dh_secret: self.dh_secret,
            display_name: self.display_name.clone(),
        }
    }

    pub fn set_display_name(&mut self, name: Option<String>) {
        self.display_name = name;
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.signing_secret)
    }

    pub fn dh_secret(&self) -> StaticSecret {
        StaticSecret::from(self.dh_secret)
    }

    pub fn public_identity(&self) -> PeerIdentity {
        let vk = self.signing_key().verifying_key();
        let dh_pub = X25519PublicKey::from(&self.dh_secret());

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"descord-peer-id-v1");
        hasher.update(vk.as_bytes());
        hasher.update(dh_pub.as_bytes());
        let peer_id = hex::encode(&hasher.finalize().as_bytes()[..16]);

        PeerIdentity {
            peer_id,
            signing_public_key: B64.encode(vk.as_bytes()),
            dh_public_key: B64.encode(dh_pub.as_bytes()),
            display_name: self.display_name.clone(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> String {
        let sig = self.signing_key().sign(message);
        B64.encode(sig.to_bytes())
    }

    /// Derive a domain-separated 32-byte secret key for the P2P transport layer (e.g. Iroh).
    pub fn derive_transport_key(&self) -> [u8; 32] {
        blake3::derive_key("descord-iroh-transport-key-v1", &self.signing_secret)
    }

    pub fn create_contact_ticket(&self, endpoint: Option<String>) -> Result<ContactTicket> {
        self.create_contact_ticket_with_prekey(endpoint, None)
    }

    pub fn create_contact_ticket_with_prekey(
        &self,
        endpoint: Option<String>,
        prekey_bundle: Option<PrekeyBundle>,
    ) -> Result<ContactTicket> {
        let identity = self.public_identity();
        let payload = ContactTicket::canonical_payload(
            &identity,
            endpoint.as_deref(),
            prekey_bundle.as_ref(),
        )?;
        let signature = self.sign(&payload);
        Ok(ContactTicket {
            identity,
            endpoint,
            prekey_bundle,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_generation_and_ticket_verification() {
        let alice = LocalIdentity::generate(Some("alice".into()));
        let ticket = alice
            .create_contact_ticket(Some("iroh://example-node".into()))
            .expect("ticket creation");
        assert!(ticket.verify().is_ok());

        let mut tampered = ticket.clone();
        tampered.endpoint = Some("iroh://attacker".into());
        assert!(tampered.verify().is_err());

        // Regression test: spoofing another peer's peer_id with attacker's own keys must fail.
        let bob = LocalIdentity::generate(Some("bob".into()));
        let mut spoofed = alice
            .create_contact_ticket(Some("iroh://attacker".into()))
            .unwrap();
        spoofed.identity.peer_id = bob.public_identity().peer_id;
        let payload = ContactTicket::canonical_payload(
            &spoofed.identity,
            spoofed.endpoint.as_deref(),
            None,
        )
        .unwrap();
        spoofed.signature = alice.sign(&payload);
        assert!(spoofed.verify().is_err());
    }
}
