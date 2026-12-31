package web3

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

type VerifiedAccountState struct {
	Address           string `json:"address"`
	BalanceWeiHex     string `json:"balance_wei_hex"`
	Nonce             uint64 `json:"nonce"`
	StorageHash       string `json:"storage_hash"`
	CodeHash          string `json:"code_hash"`
	BlockNumber       uint64 `json:"block_number"`
	StateRoot         string `json:"state_root"`
	ProofNodesChecked int    `json:"proof_nodes_checked"`
	ProofVerified     bool   `json:"proof_verified"`
}

func VerifyMPTProofChain(expectedStateRoot string, proofNodesHex []string) (bool, error) {
	if len(proofNodesHex) == 0 {
		return false, nil
	}
	rootBytes, err := hex.DecodeString(strings.TrimPrefix(expectedStateRoot, "0x"))
	if err != nil || len(rootBytes) != 32 {
		return false, errors.New("state_root must be 32 bytes")
	}
	firstNode, err := hex.DecodeString(strings.TrimPrefix(proofNodesHex[0], "0x"))
	if err != nil {
		return false, err
	}
	if !bytes.Equal(gethcrypto.Keccak256(firstNode), rootBytes) {
		return false, nil
	}
	parent := firstNode
	for _, nodeHex := range proofNodesHex[1:] {
		child, err := hex.DecodeString(strings.TrimPrefix(nodeHex, "0x"))
		if err != nil {
			return false, err
		}
		childHash := gethcrypto.Keccak256(child)
		if !bytes.Contains(parent, childHash) {
			return false, nil
		}
		parent = child
	}
	return true, nil
}

func FetchAndVerifyAccountState(ctx context.Context, cfg Web3PrivacyConfig, address string) (*VerifiedAccountState, error) {
	hdrRaw, err := JSONRPCCall(ctx, cfg, "eth_getBlockByNumber", []any{"latest", false})
	if err != nil {
		return nil, err
	}
	var hdr struct {
		Number    string `json:"number"`
		StateRoot string `json:"stateRoot"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil, err
	}
	blockNum, err := strconv.ParseUint(strings.TrimPrefix(hdr.Number, "0x"), 16, 64)
	if err != nil {
		return nil, err
	}

	proofRaw, err := JSONRPCCall(ctx, cfg, "eth_getProof", []any{address, []string{}, fmt.Sprintf("0x%x", blockNum)})
	if err != nil {
		return nil, err
	}
	var pr struct {
		Balance      string   `json:"balance"`
		Nonce        string   `json:"nonce"`
		StorageHash  string   `json:"storageHash"`
		CodeHash     string   `json:"codeHash"`
		AccountProof []string `json:"accountProof"`
	}
	if err := json.Unmarshal(proofRaw, &pr); err != nil {
		return nil, err
	}
	nonce, _ := strconv.ParseUint(strings.TrimPrefix(pr.Nonce, "0x"), 16, 64)
	verified, err := VerifyMPTProofChain(hdr.StateRoot, pr.AccountProof)
	if err != nil {
		return nil, err
	}

	return &VerifiedAccountState{
		Address:           address,
		BalanceWeiHex:     pr.Balance,
		Nonce:             nonce,
		StorageHash:       pr.StorageHash,
		CodeHash:          pr.CodeHash,
		BlockNumber:       blockNum,
		StateRoot:         hdr.StateRoot,
		ProofNodesChecked: len(pr.AccountProof),
		ProofVerified:     verified,
	}, nil
}
