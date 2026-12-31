package web3

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

const MerkleTreeDepth = 20

type ShieldedNote struct {
	ChainID      uint64 `json:"chain_id"`
	TokenAddress string `json:"token_address"`
	AmountWei    uint64 `json:"amount_wei"`
	BlindingHex  string `json:"blinding_hex"`
	Commitment   string `json:"commitment"`
	Nullifier    string `json:"nullifier"`
	Spent        bool   `json:"spent"`
}

type ShieldedDefiSwapIntent struct {
	ChainID          uint64 `json:"chain_id"`
	InputCommitment  string `json:"input_commitment"`
	InputNullifier   string `json:"input_nullifier"`
	TokenIn          string `json:"token_in"`
	TokenOut         string `json:"token_out"`
	AmountInWei      uint64 `json:"amount_in_wei"`
	MinAmountOutWei  uint64 `json:"min_amount_out_wei"`
	RelayerFeeWei    uint64 `json:"relayer_fee_wei"`
	DexRouter        string `json:"dex_router"`
	OutputCommitment string `json:"output_commitment"`
}

type MerkleInclusionProof struct {
	Leaf      string   `json:"leaf"`
	LeafIndex int      `json:"leaf_index"`
	Siblings  []string `json:"siblings"`
	Root      string   `json:"root"`
}

type ShieldedDepositCalldata struct {
	PoolAddress  string `json:"pool_address"`
	Commitment   string `json:"commitment"`
	TokenAddress string `json:"token_address"`
	AmountWei    string `json:"amount_wei"`
	CalldataHex  string `json:"calldata_hex"`
}

type ShieldedPoolLedger struct {
	Notes []ShieldedNote `json:"notes"`
}

func computeNoteCommitment(chainID uint64, token string, amount uint64, ownerHash, blinding []byte) string {
	var buf []byte
	buf = append(buf, []byte("descord-note-v1")...)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], chainID)
	buf = append(buf, u[:]...)
	buf = append(buf, []byte(strings.ToLower(token))...)
	binary.BigEndian.PutUint64(u[:], amount)
	buf = append(buf, u[:]...)
	buf = append(buf, ownerHash...)
	buf = append(buf, blinding...)
	return "0x" + hex.EncodeToString(gethcrypto.Keccak256(buf))
}

func computeNullifier(secret []byte, commitment string) string {
	var buf []byte
	buf = append(buf, []byte("descord-nullifier-v1")...)
	buf = append(buf, secret...)
	buf = append(buf, []byte(commitment)...)
	return "0x" + hex.EncodeToString(gethcrypto.Keccak256(buf))
}

func (l *ShieldedPoolLedger) RecordDeposit(chainID uint64, token string, amount uint64, ownerSecret []byte) (*ShieldedNote, error) {
	if amount == 0 {
		return nil, errors.New("deposit amount must be > 0")
	}
	ownerHash := gethcrypto.Keccak256(ownerSecret)
	var blinding [32]byte
	if _, err := rand.Read(blinding[:]); err != nil {
		return nil, err
	}
	tok := strings.ToLower(token)
	comm := computeNoteCommitment(chainID, tok, amount, ownerHash, blinding[:])
	null := computeNullifier(ownerSecret, comm)
	note := ShieldedNote{
		ChainID:      chainID,
		TokenAddress: tok,
		AmountWei:    amount,
		BlindingHex:  hex.EncodeToString(blinding[:]),
		Commitment:   comm,
		Nullifier:    null,
		Spent:        false,
	}
	l.Notes = append(l.Notes, note)
	return &note, nil
}

func (l *ShieldedPoolLedger) ShieldedBalance(chainID uint64, token string) uint64 {
	tok := strings.ToLower(token)
	var total uint64
	for _, n := range l.Notes {
		if !n.Spent && n.ChainID == chainID && n.TokenAddress == tok {
			total += n.AmountWei
		}
	}
	return total
}

func (l *ShieldedPoolLedger) PrepareShieldedSwap(
	chainID uint64,
	tokenIn, tokenOut string,
	amountIn, minOut, relayerFee uint64,
	dexRouter string,
	ownerSecret []byte,
) (*ShieldedDefiSwapIntent, error) {
	if amountIn == 0 || minOut == 0 {
		return nil, errors.New("swap input and min_amount_out must be > 0")
	}
	if relayerFee >= amountIn {
		return nil, errors.New("relayer fee must be less than swap input amount")
	}
	inNorm := strings.ToLower(tokenIn)
	outNorm := strings.ToLower(tokenOut)

	idx := -1
	for i, n := range l.Notes {
		if !n.Spent && n.ChainID == chainID && n.TokenAddress == inNorm && n.AmountWei >= amountIn {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, errors.New("insufficient unspent shielded note balance")
	}

	l.Notes[idx].Spent = true
	inComm := l.Notes[idx].Commitment
	inNull := l.Notes[idx].Nullifier
	change := l.Notes[idx].AmountWei - amountIn
	if change > 0 {
		if _, err := l.RecordDeposit(chainID, inNorm, change, ownerSecret); err != nil {
			return nil, err
		}
	}

	ownerHash := gethcrypto.Keccak256(ownerSecret)
	var outBlind [32]byte
	if _, err := rand.Read(outBlind[:]); err != nil {
		return nil, err
	}
	outComm := computeNoteCommitment(chainID, outNorm, minOut, ownerHash, outBlind[:])

	return &ShieldedDefiSwapIntent{
		ChainID:          chainID,
		InputCommitment:  inComm,
		InputNullifier:   inNull,
		TokenIn:          inNorm,
		TokenOut:         outNorm,
		AmountInWei:      amountIn,
		MinAmountOutWei:  minOut,
		RelayerFeeWei:    relayerFee,
		DexRouter:        dexRouter,
		OutputCommitment: outComm,
	}, nil
}

func hashPair(left, right [32]byte) [32]byte {
	var buf [64]byte
	copy(buf[:32], left[:])
	copy(buf[32:], right[:])
	var out [32]byte
	copy(out[:], gethcrypto.Keccak256(buf[:]))
	return out
}

func zeroHashes(depth int) [][32]byte {
	zeros := make([][32]byte, depth+1)
	var cur [32]byte
	zeros[0] = cur
	for i := 1; i <= depth; i++ {
		cur = hashPair(cur, cur)
		zeros[i] = cur
	}
	return zeros
}

func ShieldedMerkleRoot(notes []ShieldedNote) (string, error) {
	zeros := zeroHashes(MerkleTreeDepth)
	if len(notes) == 0 {
		return "0x" + hex.EncodeToString(zeros[MerkleTreeDepth][:]), nil
	}
	level := make([][32]byte, len(notes))
	for i, n := range notes {
		raw, err := hex.DecodeString(strings.TrimPrefix(n.Commitment, "0x"))
		if err != nil || len(raw) != 32 {
			return "", errors.New("invalid 32-byte commitment")
		}
		copy(level[i][:], raw)
	}
	for d := 0; d < MerkleTreeDepth; d++ {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := zeros[d]
			if i+1 < len(level) {
				right = level[i+1]
			}
			next = append(next, hashPair(left, right))
		}
		level = next
	}
	return "0x" + hex.EncodeToString(level[0][:]), nil
}

func EncodeShieldedDepositCalldata(commitment, tokenAddr string, amount *big.Int) (string, error) {
	sel := gethcrypto.Keccak256([]byte("deposit(bytes32,address,uint256)"))[:4]
	comm, err := hex.DecodeString(strings.TrimPrefix(commitment, "0x"))
	if err != nil || len(comm) != 32 {
		return "", errors.New("invalid 32-byte commitment")
	}
	if !common.IsHexAddress(tokenAddr) {
		return "", errors.New("invalid token address")
	}
	addrWord := common.LeftPadBytes(common.HexToAddress(tokenAddr).Bytes(), 32)
	amtWord := common.LeftPadBytes(amount.Bytes(), 32)

	out := make([]byte, 0, 4+96)
	out = append(out, sel...)
	out = append(out, comm...)
	out = append(out, addrWord...)
	out = append(out, amtWord...)
	return "0x" + hex.EncodeToString(out), nil
}
