# Descord

An extreme-privacy, peer-to-peer, Web3-native communication and private finance desktop application built with **Rust**, **Tauri v2**, **Iroh QUIC**, and **React**.

- **Zero Central Trust** — No central server ever sees plaintext messages, contact lists, or keys.
- **Local Encrypted Vault** — Identities (`Ed25519`/`X25519`), contacts, ratchet sessions, groups, and stealth/shielded keys live exclusively on-device, encrypted with `Argon2id` + `ChaCha20-Poly1305`.
- **Internet P2P + Anonymity** — Direct QUIC P2P over **Iroh 1.x** (NAT hole-punching + relays + DNS/Pkarr discovery) with `Tor SOCKS5` fallback, **Sealed Sender**, **X3DH + Double Ratchet**, timing jitter, and cover-traffic chaff.
- **Encrypted Group Channels** — Epoch-based group encryption with automatic key rotation on membership changes and revoked-member isolation.
- **Private Web3 & DeFi** — **ERC-5564** stealth addresses, pure-Rust **EIP-1559** transaction signing, **Private Mempool** / Tor JSON-RPC broadcasting, and a local shielded UTXO note ledger.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/ROADMAP.md](docs/ROADMAP.md) for architecture details and project status.

---

## Workspace Structure

```text
├── crates/
│   ├── descord-crypto/   # Ed25519/X25519 identity, Argon2id vault, Double Ratchet, Sealed Sender, Groups
│   ├── descord-storage/  # Encrypted local-first vault persistence
│   ├── descord-net/      # Iroh 1.x QUIC Internet P2P, Tor SOCKS5, timing jitter & cover chaff
│   └── descord-web3/     # ERC-5564 stealth addresses, EIP-1559 RLP signer, Tor JSON-RPC, private mempool, shielded ledger
├── src-tauri/            # Tauri v2 desktop host & IPC commands
├── client/               # React 19 + Vite + Tailwind CSS v4 frontend
└── docs/                 # Architecture & Roadmap
```

---

## Prerequisites

- **Rust** (stable toolchain with `cargo` and `clippy`)
- **Node.js** 20+ and `npm`
- Platform Tauri v2 dependencies (on Windows: Microsoft C++ Build Tools + WebView2)

---

## Running Locally (Development)

### 1. Install frontend dependencies & start Vite dev server

```bash
cd client
npm install
npm run dev
```

Vite serves the UI at `http://localhost:5173`.

### 2. Launch the Tauri v2 desktop app

In a second terminal from the repository root:

```bash
cargo run --manifest-path src-tauri/Cargo.toml
```

*(Alternatively, if you have `tauri-cli` installed: `cargo tauri dev` from `src-tauri/`.)*

---

## Building Desktop Installers

Desktop bundling is enabled in `src-tauri/tauri.conf.json`. To build production installers (`.msi`/`.exe` on Windows, `.dmg` on macOS, `.AppImage`/`.deb` on Linux):

```bash
# Install Tauri CLI once if needed
cargo install tauri-cli --version "^2"

# Build frontend + desktop installers
cd src-tauri
cargo tauri build
```

### Windows release executable

Use this script for anything you publish. A plain build embeds local paths, including your Windows user name; the script removes them, checks the result and prints its SHA-256.

```powershell
.\scripts\build-release.ps1
```

To check an existing file: `.\scripts\build-release.ps1 -Check path\to\file.exe`

---

## Testing & Quality Checks

```bash
# Rust workspace unit & integration tests
cargo test --workspace

# Rust Clippy (zero warnings)
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings

# React TypeScript check & production build
cd client && npm run build
```

---

## Current Capabilities vs. Known Limitations

| Area | Implemented Today | Known Limitations / Planned |
| --- | --- | --- |
| **1:1 & Group E2EE** | Local Argon2id vault (cached key), X3DH + Double Ratchet, Sealed Sender with strict `peer_id` verification, epoch-based group encryption with member-only rotation, offline outbound retry queue, periodic cover chaff | No multi-device sync yet; offline retry requires sender app to be open |
| **P2P Transport** | Iroh 1.x QUIC (`iroh://`) with NAT traversal + relays, plus Tor SOCKS5 for `.onion` / TCP endpoints | `iroh://` QUIC does not route over Tor SOCKS5 yet (relays/peers can see IP unless using `.onion` endpoints) |
| **Web3 & Stealth** | Decoupled primary EOA vs ERC-5564 stealth keys, pure-Rust EIP-1559 signing, HTTPS/Tor Private Mempool broadcast, stealth sweep signing (`sign_stealth_sweep_tx`), in-chat off-chain payment notices | No automatic background on-chain stealth scanner daemon yet |
| **Shielded Pool & Light Client** | Local UTXO commitment/nullifier simulator, depth-20 Merkle proofs, ABI calldata encoders, EIP-1186 MPT proof-chain check | Shielded swaps are local simulation only (no live ZK prover/contracts yet); EIP-1186 currently checks against RPC-supplied `stateRoot` (full Helios Beacon sync committee planned) |

---

## Security Notice

Descord is under active development. Do **not** use mainnet funds until an external threat-model review and cryptographic audit have been completed.
