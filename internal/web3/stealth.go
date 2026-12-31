package web3

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

const ERC5564SchemeSecp256k1 uint64 = 1

type Web3PrivacyConfig struct {
	RPCOverTor             bool   `json:"rpc_over_tor"`
	TorSOCKS5Addr          string `json:"tor_socks5_addr"`
	RPCEndpoint            string `json:"rpc_endpoint"`
	PrivateMempoolEndpoint string `json:"private_mempool_endpoint"`
	UseHeliosLightClient   bool   `json:"use_helios_light_client"`
	PrivateMempoolOnly     bool   `json:"private_mempool_only"`
	ChainID                uint64 `json:"chain_id"`
}

func DefaultWeb3PrivacyConfig() Web3PrivacyConfig {
	return Web3PrivacyConfig{
		RPCOverTor:             true,
		TorSOCKS5Addr:          "127.0.0.1:9050",
		RPCEndpoint:            "http://127.0.0.1:8545",
		PrivateMempoolEndpoint: "https://rpc.flashbots.net",
		UseHeliosLightClient:   true,
		PrivateMempoolOnly:     true,
		ChainID:                1,
	}
}

type StealthMetaAddress struct {
	SchemeID       uint64 `json:"scheme_id"`
	SpendingPubKey string `json:"spending_pub_key"`
	ViewingPubKey  string `json:"viewing_pub_key"`
}

func (m *StealthMetaAddress) ToURI() string {
	return fmt.Sprintf("st:eth:0x%s%s", m.SpendingPubKey, m.ViewingPubKey)
}

func ParseStealthMetaURI(uri string) (*StealthMetaAddress, error) {
	if !strings.HasPrefix(uri, "st:eth:0x") {
		return nil, errors.New("meta-address must start with st:eth:0x")
	}
	hexPart := strings.TrimPrefix(uri, "st:eth:0x")
	if len(hexPart) != 132 {
		return nil, errors.New("expected 66 bytes (132 hex chars) of compressed spending+viewing pubkeys")
	}
	spendHex := strings.ToLower(hexPart[:66])
	viewHex := strings.ToLower(hexPart[66:])
	if _, err := decompressPubkey(spendHex); err != nil {
		return nil, err
	}
	if _, err := decompressPubkey(viewHex); err != nil {
		return nil, err
	}
	return &StealthMetaAddress{
		SchemeID:       ERC5564SchemeSecp256k1,
		SpendingPubKey: spendHex,
		ViewingPubKey:  viewHex,
	}, nil
}

type StealthAnnouncement struct {
	SchemeID        uint64  `json:"scheme_id"`
	StealthAddress  string  `json:"stealth_address"`
	EphemeralPubKey string  `json:"ephemeral_pub_key"`
	ViewTag         uint8   `json:"view_tag"`
	Metadata        *string `json:"metadata"`
}

// StealthKeyBundle holds ERC-5564 spending/viewing keys plus a strictly decoupled primary EOA key.
type StealthKeyBundle struct {
	SpendingSecret []byte `json:"spending_secret"`
	ViewingSecret  []byte `json:"viewing_secret"`
	EOASecret      []byte `json:"eoa_secret,omitempty"`
}

func GenerateStealthKeyBundle() (*StealthKeyBundle, error) {
	spend, err := gethcrypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	view, err := gethcrypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	eoa, err := gethcrypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &StealthKeyBundle{
		SpendingSecret: gethcrypto.FromECDSA(spend),
		ViewingSecret:  gethcrypto.FromECDSA(view),
		EOASecret:      gethcrypto.FromECDSA(eoa),
	}, nil
}

// PrimaryEOASecret returns the primary wallet key, strictly decoupled from SpendingSecret.
func (b *StealthKeyBundle) PrimaryEOASecret() []byte {
	if len(b.EOASecret) == 32 {
		return b.EOASecret
	}
	buf := append([]byte("descord-primary-eoa-v1"), b.ViewingSecret...)
	buf = append(buf, b.SpendingSecret...)
	return gethcrypto.Keccak256(buf)
}

func (b *StealthKeyBundle) MetaAddress() (*StealthMetaAddress, error) {
	spend, err := gethcrypto.ToECDSA(b.SpendingSecret)
	if err != nil {
		return nil, err
	}
	view, err := gethcrypto.ToECDSA(b.ViewingSecret)
	if err != nil {
		return nil, err
	}
	return &StealthMetaAddress{
		SchemeID:       ERC5564SchemeSecp256k1,
		SpendingPubKey: hex.EncodeToString(gethcrypto.CompressPubkey(&spend.PublicKey)),
		ViewingPubKey:  hex.EncodeToString(gethcrypto.CompressPubkey(&view.PublicKey)),
	}, nil
}

func decompressPubkey(hexStr string) (*ecdsa.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(hexStr, "0x"))
	if err != nil {
		return nil, err
	}
	return gethcrypto.DecompressPubkey(raw)
}

func ecdhSharedPointHash(priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey) []byte {
	sx, sy := gethcrypto.S256().ScalarMult(pub.X, pub.Y, priv.D.Bytes())
	sharedPub := &ecdsa.PublicKey{Curve: gethcrypto.S256(), X: sx, Y: sy}
	return gethcrypto.Keccak256(gethcrypto.CompressPubkey(sharedPub))
}

func GenerateStealthAddress(meta *StealthMetaAddress, metadata *string) (*StealthAnnouncement, error) {
	spendPub, err := decompressPubkey(meta.SpendingPubKey)
	if err != nil {
		return nil, err
	}
	viewPub, err := decompressPubkey(meta.ViewingPubKey)
	if err != nil {
		return nil, err
	}
	ephPriv, err := ecdsa.GenerateKey(gethcrypto.S256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	sharedHash := ecdhSharedPointHash(ephPriv, viewPub)
	viewTag := sharedHash[0]

	curve := gethcrypto.S256()
	sScalar := new(big.Int).SetBytes(sharedHash)
	sScalar.Mod(sScalar, curve.Params().N)
	hx, hy := curve.ScalarBaseMult(sScalar.Bytes())
	stealthX, stealthY := curve.Add(spendPub.X, spendPub.Y, hx, hy)
	stealthPub := ecdsa.PublicKey{Curve: curve, X: stealthX, Y: stealthY}
	addr := gethcrypto.PubkeyToAddress(stealthPub).Hex()

	return &StealthAnnouncement{
		SchemeID:        ERC5564SchemeSecp256k1,
		StealthAddress:  addr,
		EphemeralPubKey: hex.EncodeToString(gethcrypto.CompressPubkey(&ephPriv.PublicKey)),
		ViewTag:         viewTag,
		Metadata:        metadata,
	}, nil
}

// ScanAndDeriveKey checks the 1-byte view tag fast-path and recovers the one-time
// secp256k1 private key (32 bytes hex) if the announcement belongs to this vault.
func (b *StealthKeyBundle) ScanAndDeriveKey(ann *StealthAnnouncement) (string, bool, error) {
	if ann.SchemeID != ERC5564SchemeSecp256k1 {
		return "", false, nil
	}
	viewPriv, err := gethcrypto.ToECDSA(b.ViewingSecret)
	if err != nil {
		return "", false, err
	}
	spendPriv, err := gethcrypto.ToECDSA(b.SpendingSecret)
	if err != nil {
		return "", false, err
	}
	ephPub, err := decompressPubkey(ann.EphemeralPubKey)
	if err != nil {
		return "", false, err
	}

	sharedHash := ecdhSharedPointHash(viewPriv, ephPub)
	if sharedHash[0] != ann.ViewTag {
		return "", false, nil
	}

	curve := gethcrypto.S256()
	n := curve.Params().N
	sScalar := new(big.Int).SetBytes(sharedHash)
	sScalar.Mod(sScalar, n)

	stealthD := new(big.Int).Add(spendPriv.D, sScalar)
	stealthD.Mod(stealthD, n)
	if stealthD.Sign() == 0 {
		return "", false, nil
	}

	var keyBytes [32]byte
	stealthD.FillBytes(keyBytes[:])
	derivedPriv, err := gethcrypto.ToECDSA(keyBytes[:])
	if err != nil {
		return "", false, err
	}
	derivedAddr := gethcrypto.PubkeyToAddress(derivedPriv.PublicKey)
	if !strings.EqualFold(derivedAddr.Hex(), common.HexToAddress(ann.StealthAddress).Hex()) {
		return "", false, nil
	}
	return hex.EncodeToString(keyBytes[:]), true, nil
}

func SecretKeyToEthAddress(secret []byte) (string, error) {
	priv, err := gethcrypto.ToECDSA(secret)
	if err != nil {
		return "", err
	}
	return gethcrypto.PubkeyToAddress(priv.PublicKey).Hex(), nil
}
