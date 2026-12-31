package web3

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

type EIP1559Tx struct {
	ChainID              uint64
	Nonce                uint64
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	GasLimit             uint64
	To                   string
	ValueWei             *big.Int
	DataHex              string
}

type SignedEIP1559Tx struct {
	FromAddress string `json:"from_address"`
	TxHash      string `json:"tx_hash"`
	RawTxHex    string `json:"raw_tx_hex"`
	ChainID     uint64 `json:"chain_id"`
	Nonce       uint64 `json:"nonce"`
}

func (tx *EIP1559Tx) Sign(secretKeyBytes []byte) (*SignedEIP1559Tx, error) {
	priv, err := gethcrypto.ToECDSA(secretKeyBytes)
	if err != nil {
		return nil, err
	}
	if !common.IsHexAddress(tx.To) {
		return nil, errors.New("invalid recipient Ethereum address")
	}
	toAddr := common.HexToAddress(tx.To)

	var data []byte
	cleanData := strings.TrimPrefix(strings.TrimSpace(tx.DataHex), "0x")
	if cleanData != "" {
		data, err = hex.DecodeString(cleanData)
		if err != nil {
			return nil, fmt.Errorf("invalid calldata hex: %w", err)
		}
	}

	chainID := new(big.Int).SetUint64(tx.ChainID)
	ethTx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     tx.Nonce,
		GasTipCap: tx.MaxPriorityFeePerGas,
		GasFeeCap: tx.MaxFeePerGas,
		Gas:       tx.GasLimit,
		To:        &toAddr,
		Value:     tx.ValueWei,
		Data:      data,
	})

	signer := types.LatestSignerForChainID(chainID)
	signed, err := types.SignTx(ethTx, signer, priv)
	if err != nil {
		return nil, err
	}

	rawBytes, err := signed.MarshalBinary()
	if err != nil {
		return nil, err
	}

	return &SignedEIP1559Tx{
		FromAddress: gethcrypto.PubkeyToAddress(priv.PublicKey).Hex(),
		TxHash:      signed.Hash().Hex(),
		RawTxHex:    "0x" + hex.EncodeToString(rawBytes),
		ChainID:     tx.ChainID,
		Nonce:       tx.Nonce,
	}, nil
}
