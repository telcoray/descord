# Descord

An extreme-privacy, peer-to-peer encrypted communication and private Web3 desktop application built with **Go**, **Wails v2**, **go-libp2p (QUIC)**, and **React**.

- **Zero Central Trust** — No central server ever sees plaintext messages, contact lists, or private keys.
- **Local Encrypted Vault** — Identities (`Ed25519`/`X25519`), contacts (with public-key pinning), multi-session Double Ratchet state, groups, and Web3 keys live exclusively on-device, encrypted with `Argon2id` (cached key in RAM) + `ChaCha20-Poly1305`.
- **Internet P2P (`go-libp2p`)** — QUIC + TCP transport with deterministic BLAKE3-derived port, Kademlia DHT discovery, `NATPortMap`, hole-punching, circuit-relay-v2 (`WithAllowLimitedConn`), explicit application-level delivery ACKs (`AckOK` / `AckRetry` / `AckReject`), offline retry queue, and RFC 1928 `Tor SOCKS5` fallback.
- **Encrypted Group Channels** — Epoch-based group encryption with member-only epoch rotation and revoked-member isolation.
- **Private Web3 & DeFi** — Decoupled primary EOA vs **ERC-5564** stealth keys, `go-ethereum` **EIP-1559** signing, HTTPS/Tor Private Mempool broadcast, stealth sweep signing, local UTXO shielded simulator, and EIP-1186 MPT verification.

> **Status:** under active development, with no external security audit. Starting with v0.1.2, [releases](https://github.com/telcoray/descord/releases) are built from this Go version. v0.1.0 and v0.1.1 are the earlier Rust version, kept on the [`archive/rust`](https://github.com/telcoray/descord/tree/archive/rust) branch. They cannot chat with this version, and their vaults cannot be opened by it. Direct connections between two home networks have been tested successfully; connections through a relay have been tested only on one computer.

---

## Project Layout

```text
├── main.go                     # Wails v2 desktop entrypoint (embeds client/dist)
├── app.go                      # Bound Wails RPC methods, ACK handler & background workers
├── delivery.go                 # Background delivery of queued messages and group packets
├── build/                      # App icon
├── cmd/descord-relay/          # Standalone blind circuit-relay-v2 server for NAT traversal
├── internal/
│   ├── crypto/                 # Ed25519/X25519 identity, Argon2id vault, X3DH + Double Ratchet, Sealed Sender, Groups
│   ├── net/                    # go-libp2p QUIC/DHT/AutoRelay, delivery ACKs, Tor SOCKS5
│   ├── storage/                # Encrypted local-first vault, key-pinning, offline queue & envelope dedup
│   └── web3/                   # ERC-5564 stealth, EIP-1559 signing, HTTPS/Tor JSON-RPC, shielded UTXO & EIP-1186 MPT
├── scripts/build-release.ps1   # Windows release build without personal paths
└── client/                     # React 19 + Vite + Tailwind CSS v4 frontend
```

---

## Prerequisites

- **Go** 1.26 or newer
- **Node.js** 22 and `npm`
- Windows: WebView2 (included in Windows 11). Linux: the GTK 3 and WebKitGTK development packages

---

## Running & Building Locally

### 1. Build the frontend (embedded into the Go binary)

```bash
cd client
npm ci
npm run build
cd ..
```

### 2. Build & run the desktop app (Windows)

```powershell
go build -tags production -ldflags "-H windowsgui" -o descord.exe .
.\descord.exe
```

Use this build only on your own computer: it contains local paths, including your Windows user name. To share an executable, use the release script below.

*(For live frontend reload during development, install the Wails CLI with `go install github.com/wailsapp/wails/v2/cmd/wails@latest` and run `wails dev`.)*

### 3. Build an executable to share

```powershell
.\scripts\build-release.ps1
```

`-trimpath` alone is not enough: some dependencies still leave paths such as `C:\Users\<name>\go\...` in the file. The script builds with its own caches in `C:\ProgramData` (`descord-gomod` and `descord-gocache`), scans the result, fails if it finds personal paths, and prints the SHA-256. The file is written to `dist\descord-windows-x64.exe`.

To check an existing file: `.\scripts\build-release.ps1 -Check path\to\file.exe`

---

## Connecting Across Home Networks (Relay)

**You may not need a relay.** It is enough that one of the two computers can be reached from the internet, which is often the case when the router has a public IP and supports UPnP. Try without a relay first. The person behind the closed router should write first, or wait about a minute after both have added each other.

If neither computer can be reached, a relay with a public IP helps them connect, and forwards messages when no direct path exists. It cannot read them, but it sees the IP addresses of the peers and when they communicate. No relay is configured by default.

**1. Start the relay** on a server with a public IP, with port 4001 open for both TCP and UDP:

```bash
go run ./cmd/descord-relay -port 4001
```

It prints its addresses. If they show a private IP, replace it with the public one. On a home network this works only if the router has a public IP and forwards port 4001 (TCP and UDP) to the computer that runs the relay.

The relay identity is stored in `relay.key`, in the folder it is started from. Keep this file private, and keep it across restarts: a new key changes the relay address.

**2. Start Descord on both computers** from a PowerShell window where the address is set:

```powershell
$env:DESCORD_RELAY_ADDRS = "/ip4/<PUBLIC_IP>/udp/4001/quic-v1/p2p/<RELAY_ID>"
.\descord.exe
```

Separate several relays with commas. Check the address carefully: an invalid one is ignored without a warning.

**3. Exchange new invites.** Descord connects to the relay while unlocking the vault, and includes it in your invite. If the relay does not answer within 5 seconds, Descord starts anyway and keeps trying: once the relay is back, press Refresh before copying your invite. Invites created without the relay do not contain it.

---

## Testing

```bash
go test -race ./...
go vet ./...
cd client && npm run build
```

`client/dist` must exist before running the Go commands, because it is embedded in the app. On Windows, `-race` needs a C compiler; without one, use `go test ./...`.

---

## Current Capabilities vs. Known Limitations

| Area | Implemented Today | Known Limitations / Planned |
| --- | --- | --- |
| **1:1 & Group E2EE** | Argon2id cached vault, multi-session X3DH + Double Ratchet (`MaxSkip=1000`), Sealed Sender with strict `peer_id` & key-pinning checks, explicit `AckOK`/`AckRetry`/`AckReject`, lost-ACK dedup, offline retry queue, periodic cover chaff | No multi-device sync yet; messages to offline contacts are delivered only while both apps are open; offline group members miss messages and key changes |
| **P2P Transport** | `go-libp2p` QUIC/TCP, BLAKE3 deterministic port, Kademlia DHT discovery, `WithAllowLimitedConn` circuit-relay-v2 + included `cmd/descord-relay`, Tor SOCKS5 for `.onion`/TCP | **Public DHT IP visibility:** anyone who knows your libp2p PeerID can query the public DHT to look up advertised IPs; `libp2p://` QUIC does not route over Tor SOCKS5 yet; when neither computer can be reached from the internet, a relay is required, and this has not been tested on real networks yet; each relayed connection is limited to 128 KB or 2 minutes, then reopened |
| **Web3 & Stealth** | Decoupled primary EOA vs ERC-5564 stealth keys, EIP-1559 signing, HTTPS/Tor Private Mempool broadcast, stealth sweep signing, off-chain in-chat stealth notices | No background on-chain stealth scanner daemon yet |
| **Shielded Pool & Light Client** | Local UTXO commitment/nullifier simulator, depth-20 Merkle root, ABI calldata encoders, EIP-1186 MPT proof-chain check | Shielded swaps are local simulation only (no live ZK prover/contracts yet); EIP-1186 checks against RPC-supplied `stateRoot` |

---

## Security Notice

Descord is under active development. Do **not** use mainnet funds until an external threat-model review and cryptographic audit have been completed. Do not use it for sensitive conversations either.
