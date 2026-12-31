# Descord (Go + Wails v2 + go-libp2p)

An extreme-privacy, peer-to-peer encrypted communication and private Web3 desktop application built with **Go**, **Wails v2**, **go-libp2p (QUIC)**, and **React**.

- **Zero Central Trust** — No central server ever sees plaintext messages, contact lists, or private keys.
- **Local Encrypted Vault** — Identities (`Ed25519`/`X25519`), contacts (with public-key pinning), multi-session Double Ratchet state, groups, and Web3 keys live exclusively on-device, encrypted with `Argon2id` (cached key in RAM) + `ChaCha20-Poly1305`.
- **Internet P2P (`go-libp2p`)** — QUIC + TCP transport with deterministic BLAKE3-derived port, Kademlia DHT discovery, `NATPortMap`, hole-punching, circuit-relay-v2 (`WithAllowLimitedConn`), explicit application-level delivery ACKs (`AckOK` / `AckRetry` / `AckReject`), offline retry queue, and RFC 1928 `Tor SOCKS5` fallback.
- **Encrypted Group Channels** — Epoch-based group encryption with member-only epoch rotation and revoked-member isolation.
- **Private Web3 & DeFi** — Decoupled primary EOA vs **ERC-5564** stealth keys, `go-ethereum` **EIP-1559** signing, HTTPS/Tor Private Mempool broadcast, stealth sweep signing, local UTXO shielded simulator, and EIP-1186 MPT verification.

---

## Project Layout (`go` branch)

```text
├── main.go                     # Wails v2 desktop entrypoint (embeds client/dist)
├── app.go                      # Bound Wails RPC methods, ACK handler & background retry/chaff worker
├── cmd/descord-relay/          # Standalone blind circuit-relay-v2 server for NAT traversal
├── internal/
│   ├── crypto/                 # Ed25519/X25519 identity, Argon2id vault, X3DH + Double Ratchet, Sealed Sender, Groups
│   ├── net/                    # go-libp2p QUIC/DHT/AutoRelay, delivery ACKs, Tor SOCKS5
│   ├── storage/                # Encrypted local-first vault, key-pinning, offline queue & envelope dedup
│   └── web3/                   # ERC-5564 stealth, EIP-1559 signing, HTTPS/Tor JSON-RPC, shielded UTXO & EIP-1186 MPT
└── client/                     # React 19 + Vite + Tailwind CSS v4 frontend
```

---

## Running & Building Locally

### 1. Build the frontend (embedded into the Go binary)

```bash
cd client
npm ci
npm run build
cd ..
```

### 2. Build & run the desktop app

```bash
go build -trimpath -buildvcs=false -tags production -ldflags "-s -w -H windowsgui" -o descord.exe .
./descord.exe
```

*(For live frontend HMR during development, install Wails CLI `go install github.com/wailsapp/wails/v2/cmd/wails@latest` and run `wails dev`.)*

### 3. Self-hosted Circuit-Relay-v2 (for home NATs)

Public IPFS bootstrap nodes reject circuit-relay reservations. To reliably connect peers across different home networks, run the included blind relay on any small VPS with a public IP:

```bash
go run ./cmd/descord-relay -port 4001
```

It prints its multiaddr (e.g. `/ip4/<PUBLIC_IP>/udp/4001/quic-v1/p2p/<RELAY_ID>`). Start Descord with:

```powershell
$env:DESCORD_RELAY_ADDRS = "/ip4/<PUBLIC_IP>/udp/4001/quic-v1/p2p/<RELAY_ID>"
.\descord.exe
```

---

## Testing

```bash
go test -race ./...
go vet ./...
cd client && npm run build
```

---

## Current Capabilities vs. Known Limitations

| Area | Implemented Today | Known Limitations / Planned |
| --- | --- | --- |
| **1:1 & Group E2EE** | Argon2id cached vault, multi-session X3DH + Double Ratchet (`MaxSkip=1000`), Sealed Sender with strict `peer_id` & key-pinning checks, explicit `AckOK`/`AckRetry`/`AckReject`, lost-ACK dedup, offline retry queue, periodic cover chaff | No multi-device sync yet; offline retry requires sender app to be open |
| **P2P Transport** | `go-libp2p` QUIC/TCP, BLAKE3 deterministic port, Kademlia DHT discovery, `WithAllowLimitedConn` circuit-relay-v2 + included `cmd/descord-relay`, Tor SOCKS5 for `.onion`/TCP | **Public DHT IP visibility:** anyone who knows your libp2p PeerID can query the public DHT to look up advertised IPs; `libp2p://` QUIC does not route over Tor SOCKS5 yet; cross-NAT reliability requires a configured `DESCORD_RELAY_ADDRS` relay |
| **Web3 & Stealth** | Decoupled primary EOA vs ERC-5564 stealth keys, EIP-1559 signing, HTTPS/Tor Private Mempool broadcast, stealth sweep signing, off-chain in-chat stealth notices | No background on-chain stealth scanner daemon yet |
| **Shielded Pool & Light Client** | Local UTXO commitment/nullifier simulator, depth-20 Merkle root, ABI calldata encoders, EIP-1186 MPT proof-chain check | Shielded swaps are local simulation only (no live ZK prover/contracts yet); EIP-1186 checks against RPC-supplied `stateRoot` |

---

## Security Notice

Descord is under active development. Do **not** use mainnet funds until an external threat-model review and cryptographic audit have been completed. Official release binaries should always be built on clean CI runners (see `.github/workflows/ci.yml`).
