package web3

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	p2pnet "github.com/telcoray/descord/internal/net"
)

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type jsonRPCResponse struct {
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// JSONRPCCall executes a JSON-RPC 2.0 request over HTTP or HTTPS, routing through
// Tor SOCKS5 (with remote DNS resolution) when cfg.RPCOverTor is enabled.
func JSONRPCCall(ctx context.Context, cfg Web3PrivacyConfig, method string, params any) (json.RawMessage, error) {
	transport := &http.Transport{
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if cfg.RPCOverTor {
		proxyAddr := cfg.TorSOCKS5Addr
		transport.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			portNum, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				return nil, err
			}
			return p2pnet.DialSOCKS5(proxyAddr, host, uint16(portNum))
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   20 * time.Second,
	}

	bodyBytes, err := json.Marshal(jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.RPCEndpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("JSON-RPC request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	var parsed jsonRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC response: %w", err)
	}
	if len(parsed.Error) > 0 && string(parsed.Error) != "null" {
		return nil, fmt.Errorf("RPC error: %s", string(parsed.Error))
	}
	if len(parsed.Result) == 0 {
		return nil, errors.New("empty JSON-RPC result")
	}
	return parsed.Result, nil
}

func SendPrivateRawTransaction(ctx context.Context, cfg Web3PrivacyConfig, signedTxHex string) (string, error) {
	if !strings.HasPrefix(signedTxHex, "0x") {
		return "", errors.New("signed transaction must be 0x-prefixed hex")
	}
	mempoolCfg := cfg
	mempoolCfg.RPCEndpoint = cfg.PrivateMempoolEndpoint
	res, err := JSONRPCCall(ctx, mempoolCfg, "eth_sendRawTransaction", []any{signedTxHex})
	if err != nil {
		return "", err
	}
	var hash string
	if err := json.Unmarshal(res, &hash); err != nil {
		return "", err
	}
	return hash, nil
}

func GetEthBalance(ctx context.Context, cfg Web3PrivacyConfig, address string) (string, error) {
	res, err := JSONRPCCall(ctx, cfg, "eth_getBalance", []any{address, "latest"})
	if err != nil {
		return "", err
	}
	var bal string
	if err := json.Unmarshal(res, &bal); err != nil {
		return "", err
	}
	return bal, nil
}

func FetchERC5564Announcements(
	ctx context.Context,
	cfg Web3PrivacyConfig,
	announcerAddress, fromBlock, toBlock string,
) ([]StealthAnnouncement, error) {
	topic0 := "0x" + hex.EncodeToString(gethcrypto.Keccak256([]byte("Announcement(uint256,address,address,bytes,bytes)")))
	filter := map[string]any{
		"address":   announcerAddress,
		"fromBlock": fromBlock,
		"toBlock":   toBlock,
		"topics":    []string{topic0},
	}
	res, err := JSONRPCCall(ctx, cfg, "eth_getLogs", []any{filter})
	if err != nil {
		return nil, err
	}

	var logs []struct {
		Topics []string `json:"topics"`
		Data   string   `json:"data"`
	}
	if err := json.Unmarshal(res, &logs); err != nil {
		return nil, err
	}

	out := make([]StealthAnnouncement, 0, len(logs))
	for _, lg := range logs {
		if len(lg.Topics) < 3 {
			continue
		}
		schemeID, err := strconv.ParseUint(strings.TrimPrefix(lg.Topics[1], "0x"), 16, 64)
		if err != nil {
			continue
		}
		stealthTopic := strings.TrimPrefix(lg.Topics[2], "0x")
		if len(stealthTopic) < 40 {
			continue
		}
		stealthAddr := common.HexToAddress("0x" + stealthTopic[len(stealthTopic)-40:]).Hex()
		data, err := hex.DecodeString(strings.TrimPrefix(lg.Data, "0x"))
		if err != nil || len(data) < 128 {
			continue
		}
		ephOff := int(common.BytesToHash(data[0:32]).Big().Int64())
		metaOff := int(common.BytesToHash(data[32:64]).Big().Int64())
		if ephOff+32 > len(data) || metaOff+32 > len(data) {
			continue
		}
		ephLen := int(common.BytesToHash(data[ephOff : ephOff+32]).Big().Int64())
		metaLen := int(common.BytesToHash(data[metaOff : metaOff+32]).Big().Int64())
		if ephOff+32+ephLen > len(data) || metaOff+32+metaLen > len(data) {
			continue
		}
		ephBytes := data[ephOff+32 : ephOff+32+ephLen]
		metaBytes := data[metaOff+32 : metaOff+32+metaLen]
		var viewTag uint8
		var metaPtr *string
		if len(metaBytes) > 0 {
			viewTag = metaBytes[0]
			if len(metaBytes) > 1 {
				s := string(metaBytes[1:])
				metaPtr = &s
			}
		}
		out = append(out, StealthAnnouncement{
			SchemeID:        schemeID,
			StealthAddress:  stealthAddr,
			EphemeralPubKey: hex.EncodeToString(ephBytes),
			ViewTag:         viewTag,
			Metadata:        metaPtr,
		})
	}
	return out, nil
}
