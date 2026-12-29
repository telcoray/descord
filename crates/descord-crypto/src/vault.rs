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

/// Encrypt any serializable secret payload with a user passphrase.
pub fn seal_vault<T: Serialize>(passphrase: &str, data: &T) -> Result<EncryptedVaultBlob> {
    let plaintext = Zeroizing::new(serde_json::to_vec(data)?);

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedVaultBlob {
        version: 1,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(ciphertext),
    })
}

/// Decrypt an encrypted vault blob using the user's passphrase.
pub fn open_vault<T: DeserializeOwned>(passphrase: &str, blob: &EncryptedVaultBlob) -> Result<T> {
    let salt_vec = B64
        .decode(&blob.salt)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let nonce_vec = B64
        .decode(&blob.nonce)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let ciphertext = B64
        .decode(&blob.ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let nonce = Nonce::from_slice(&nonce_arr);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let decoded = serde_json::from_slice(&plaintext)?;
    Ok(decoded)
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
