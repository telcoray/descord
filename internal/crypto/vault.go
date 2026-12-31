package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// EncryptedVaultBlob is the on-disk encrypted vault format (Argon2id + ChaCha20-Poly1305).
type EncryptedVaultBlob struct {
	Version    uint8  `json:"version"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// VaultKey caches the Argon2id-derived symmetric key in memory so repeated flushes
// only run fast ChaCha20-Poly1305 (<1 ms) instead of re-running Argon2id per message.
type VaultKey struct {
	salt [16]byte
	key  [32]byte
}

func deriveVaultKey(passphrase string, salt []byte) [32]byte {
	// OWASP baseline: Argon2id, 64 MiB memory, 3 iterations, 1 lane, 32-byte output.
	raw := argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 1, 32)
	var out [32]byte
	copy(out[:], raw)
	return out
}

func DeriveNewVaultKey(passphrase string) (*VaultKey, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	return &VaultKey{
		salt: salt,
		key:  deriveVaultKey(passphrase, salt[:]),
	}, nil
}

func DeriveVaultKeyFromBlob(passphrase string, blob *EncryptedVaultBlob) (*VaultKey, error) {
	saltRaw, err := base64.StdEncoding.DecodeString(blob.Salt)
	if err != nil || len(saltRaw) != 16 {
		return nil, ErrDecryptionFailed
	}
	var salt [16]byte
	copy(salt[:], saltRaw)
	return &VaultKey{
		salt: salt,
		key:  deriveVaultKey(passphrase, salt[:]),
	}, nil
}

// Zeroize wipes the cached symmetric key material from memory.
func (vk *VaultKey) Zeroize() {
	for i := range vk.key {
		vk.key[i] = 0
	}
}

func SealVaultWithKey(vk *VaultKey, data any) (*EncryptedVaultBlob, error) {
	plaintext, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range plaintext {
			plaintext[i] = 0
		}
	}()

	aead, err := chacha20poly1305.New(vk.key[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncryptionFailed, err)
	}
	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce[:], plaintext, nil)

	return &EncryptedVaultBlob{
		Version:    1,
		Salt:       base64.StdEncoding.EncodeToString(vk.salt[:]),
		Nonce:      base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func OpenVaultWithKey(vk *VaultKey, blob *EncryptedVaultBlob, out any) error {
	nonce, err := base64.StdEncoding.DecodeString(blob.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSize {
		return ErrDecryptionFailed
	}
	ct, err := base64.StdEncoding.DecodeString(blob.Ciphertext)
	if err != nil {
		return ErrDecryptionFailed
	}
	aead, err := chacha20poly1305.New(vk.key[:])
	if err != nil {
		return ErrDecryptionFailed
	}
	pt, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return ErrDecryptionFailed
	}
	defer func() {
		for i := range pt {
			pt[i] = 0
		}
	}()
	return json.Unmarshal(pt, out)
}

func SealVault(passphrase string, data any) (*EncryptedVaultBlob, error) {
	vk, err := DeriveNewVaultKey(passphrase)
	if err != nil {
		return nil, err
	}
	defer vk.Zeroize()
	return SealVaultWithKey(vk, data)
}

func OpenVault(passphrase string, blob *EncryptedVaultBlob, out any) error {
	vk, err := DeriveVaultKeyFromBlob(passphrase, blob)
	if err != nil {
		return err
	}
	defer vk.Zeroize()
	return OpenVaultWithKey(vk, blob, out)
}
