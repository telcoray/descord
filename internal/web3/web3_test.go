package web3

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

func TestERC5564StealthAndDecoupledPrimaryEOA(t *testing.T) {
	keys, err := GenerateStealthKeyBundle()
	if err != nil {
		t.Fatal(err)
	}
	eoaAddr, err := SecretKeyToEthAddress(keys.PrimaryEOASecret())
	if err != nil {
		t.Fatal(err)
	}
	spendAddr, err := SecretKeyToEthAddress(keys.SpendingSecret)
	if err != nil {
		t.Fatal(err)
	}
	if eoaAddr == spendAddr {
		t.Fatal("primary EOA address must be strictly decoupled from stealth spending key")
	}

	meta, err := keys.MetaAddress()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseStealthMetaURI(meta.ToURI())
	if err != nil {
		t.Fatal(err)
	}
	hint := "25 USDC"
	ann, err := GenerateStealthAddress(parsed, &hint)
	if err != nil {
		t.Fatal(err)
	}
	privHex, owned, err := keys.ScanAndDeriveKey(ann)
	if err != nil || !owned || len(privHex) != 64 {
		t.Fatalf("expected vault to own stealth address: owned=%v err=%v", owned, err)
	}
}

func TestEIP1559SignAndShieldedMerklePool(t *testing.T) {
	keys, _ := GenerateStealthKeyBundle()
	tx := EIP1559Tx{
		ChainID:              11155111,
		Nonce:                0,
		MaxPriorityFeePerGas: big.NewInt(1_500_000_000),
		MaxFeePerGas:         big.NewInt(20_000_000_000),
		GasLimit:             21000,
		To:                   "0x000000000000000000000000000000000000dEaD",
		ValueWei:             big.NewInt(1_000_000_000_000_000),
	}
	signed, err := tx.Sign(keys.PrimaryEOASecret())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(signed.RawTxHex, "0x02") || len(signed.TxHash) != 66 {
		t.Fatalf("invalid signed EIP-1559 tx: %+v", signed)
	}

	var ledger ShieldedPoolLedger
	usdc := "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
	weth := "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
	note, err := ledger.RecordDeposit(1, usdc, 1_000_000, keys.SpendingSecret)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ShieldedMerkleRoot(ledger.Notes)
	if err != nil || len(root) != 66 {
		t.Fatalf("unexpected merkle root: %s %v", root, err)
	}
	cd, err := EncodeShieldedDepositCalldata(note.Commitment, usdc, big.NewInt(1_000_000))
	if err != nil || len(cd) != 2+8+192 {
		t.Fatalf("unexpected deposit calldata len: %d %v", len(cd), err)
	}
	intent, err := ledger.PrepareShieldedSwap(1, usdc, weth, 600_000, 100_000, 5_000, "adapt", keys.SpendingSecret)
	if err != nil || intent.InputNullifier != note.Nullifier {
		t.Fatalf("swap intent failed: %v", err)
	}
	if ledger.ShieldedBalance(1, usdc) != 400_000 {
		t.Fatalf("expected 400_000 change balance, got %d", ledger.ShieldedBalance(1, usdc))
	}
}

func TestMPTProofChainVerifier(t *testing.T) {
	leaf := []byte("mock-rlp-leaf")
	leafHash := gethcrypto.Keccak256(leaf)
	rootNode := append([]byte("mock-parent-"), leafHash...)
	stateRoot := "0x" + hex.EncodeToString(gethcrypto.Keccak256(rootNode))

	ok, err := VerifyMPTProofChain(stateRoot, []string{
		"0x" + hex.EncodeToString(rootNode),
		"0x" + hex.EncodeToString(leaf),
	})
	if err != nil || !ok {
		t.Fatalf("expected valid MPT chain: ok=%v err=%v", ok, err)
	}
	bad, _ := VerifyMPTProofChain("0x"+strings.Repeat("11", 32), []string{
		"0x" + hex.EncodeToString(rootNode),
	})
	if bad {
		t.Fatal("forged root must be rejected")
	}
}
