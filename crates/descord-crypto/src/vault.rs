use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// Encrypted blob stored on disk. Key is derived via Argon2id from user passphrase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultBlob {
    pub version: u8,
    /// Random 16-byte Argon2id salt (base64).
    pub salt: String,
    /// Random 12-byte ChaCha20-Poly1305 nonce (base64).
    pub nonce: String,
    /// Authenticated ciphertext (base64).
    pub ciphertext: String,
}

fn derive_vault_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    // Argon2id with 64 MiB memory, 3 iterations, 1 lane (OWASP recommended baseline)
    let params = Params::new(65536, 3, 1, Some(32))
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
    Ok(key)
}

/// Cached symmetric vault key derived once via Argon2id on vault create/unlock.
/// Automatically zeroized on drop so repeated `flush()` calls use fast ChaCha20-Poly1305
/// without re-running Argon2id on every message.
pub struct VaultKey {
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

impl VaultKey {
    pub fn derive_new(passphrase: &str) -> Result<Self> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let key = derive_vault_key(passphrase, &salt)?;
        Ok(Self { salt, key })
    }

    pub fn derive_from_blob(passphrase: &str, blob: &EncryptedVaultBlob) -> Result<Self> {
        let salt_vec = B64
            .decode(&blob.salt)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let salt: [u8; 16] = salt_vec
            .try_into()
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let key = derive_vault_key(passphrase, &salt)?;
        Ok(Self { salt, key })
    }
}

/// Encrypt a serializable payload using an already-derived `VaultKey` (fresh random nonce).
pub fn seal_vault_with_key<T: Serialize>(
    vault_key: &VaultKey,
    data: &T,
) -> Result<EncryptedVaultBlob> {
    let plaintext = Zeroizing::new(serde_json::to_vec(data)?);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new(vault_key.key.as_ref().into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedVaultBlob {
        version: 1,
        salt: B64.encode(vault_key.salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(ciphertext),
    })
}

/// Decrypt an encrypted vault blob using an already-derived `VaultKey`.
pub fn open_vault_with_key<T: DeserializeOwned>(
    vault_key: &VaultKey,
    blob: &EncryptedVaultBlob,
) -> Result<T> {
    let nonce_vec = B64
        .decode(&blob.nonce)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let ciphertext = B64
        .decode(&blob.ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let cipher = ChaCha20Poly1305::new(vault_key.key.as_ref().into());
    let nonce = Nonce::from_slice(&nonce_arr);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    Ok(serde_json::from_slice(&plaintext)?)
}

/// Encrypt any serializable secret payload with a user passphrase.
pub fn seal_vault<T: Serialize>(passphrase: &str, data: &T) -> Result<EncryptedVaultBlob> {
    let vk = VaultKey::derive_new(passphrase)?;
    seal_vault_with_key(&vk, data)
}

/// Decrypt an encrypted vault blob using the user's passphrase.
pub fn open_vault<T: DeserializeOwned>(passphrase: &str, blob: &EncryptedVaultBlob) -> Result<T> {
    let vk = VaultKey::derive_from_blob(passphrase, blob)?;
    open_vault_with_key(&vk, blob)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{IdentitySecretBundle, LocalIdentity};

    #[test]
    fn vault_seal_and_open_roundtrip() {
        let id = LocalIdentity::generate(Some("satoshi".into()));
        let bundle = id.to_bundle();

        let blob = seal_vault("correct horse battery staple", &bundle).expect("seal");
        let opened: IdentitySecretBundle =
            open_vault("correct horse battery staple", &blob).expect("open");
        assert_eq!(opened.display_name.as_deref(), Some("satoshi"));

        let wrong: Result<IdentitySecretBundle> = open_vault("wrong-passphrase", &blob);
        assert!(wrong.is_err());
    }
}
