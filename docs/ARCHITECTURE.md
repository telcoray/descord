# Descord Architecture

![Descord Architecture and Stack](./assets/architecture.png)

## Overview

**Descord** is a local-first, privacy-first communication and private Web3 desktop application. Rather than relying on a centralized backend database that stores plaintext messages and social graphs, Descord moves **all identity, cryptography, storage, networking, and Web3 signing** into a memory-safe **Rust** core packaged with **Tauri v2**, while reusing the Discord-inspired **React + Tailwind CSS v4** frontend as a thin presentation layer.

---

## System Layers

### 1. Presentation Layer (`client/` + `src-tauri/`)
- **Stack:** React 19, TypeScript, Vite 7, Tailwind CSS v4, Tauri v2.
- **Role:** Pure UI rendering. Holds **no** private keys, **no** long-lived secrets, and **no** `localStorage` auth tokens.
- **IPC Bridge:** Communicates strictly with the local Rust backend via typed Tauri `invoke` commands and event streams.

### 2. Rust Core Workspace (`crates/`)

| Crate | Responsibility | Key Libraries / Standards |
| :--- | :--- | :--- |
| **`descord-crypto`** | Identity keys (`Ed25519` / `X25519`), encrypted local vault, E2EE session & message encryption, group key agreement | `ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `argon2`, `openmls` (Phase 2) |
| **`descord-storage`** | Local encrypted persistence for contacts, chat rooms, sessions, and messages (zero server-side history) | Encrypted local store / SQLite |
| **`descord-net`** | Peer-to-peer QUIC networking, NAT traversal, blind relays, Tor transport, and packet padding | `iroh`, `arti-client` (Phase 2) |
| **`descord-web3`** | Local EVM wallet, ERC-5564 stealth addresses, trustless light-client verification, shielded DeFi & relayers | `alloy`, `helios`, ERC-5564, ZK relayers (Phases 3–4) |

### 3. Decentralized Infrastructure (Zero Central Server)
- **P2P & Blind Relays:** Peers connect directly over encrypted QUIC streams via **Iroh**. When NAT traversal requires a relay, payloads are already end-to-end encrypted; in Phase 2, connections route through **Tor (`arti`)** to conceal IP addresses.
- **Local Encrypted Vault:** All private keys, contact lists (social graph), and message history reside solely on the user's device, encrypted at rest using a key derived via `Argon2id`.
- **Private Blockchain Access:** On-chain queries run over Tor and are verified locally using the **Helios** light client. Token transfers use **ERC-5564 Stealth Addresses** (negotiated inside E2EE chats) and **ZK Shielded Pools + Relayers** so gas payments and DEX swaps never link back to a public identity.

---

## Threat Model & Privacy Guarantees

| Threat Vector | Legacy Prototype (Node/Postgres) | Target Architecture (Rust/Tauri) |
| :--- | :--- | :--- |
| **Server Compromise / Subpoena** | Full plaintext history & social graph exposed | No central server storing messages or contacts |
| **On-Chain Identity Linkability** | Public Ethereum address is the user ID | Separate ephemeral/local chat keys; stealth & shielded addresses for funds |
| **Browser XSS Key Theft** | JWT stored in `localStorage` | Native Tauri app; keys isolated in Rust vault |
| **Network / IP Surveillance** | Direct IP logged by server & RPC providers | Tor (`arti`) routing for both P2P chat and EVM RPC |
| **Gas / Mempool Correlation** | Direct wallet txs in public mempool | Paymasters / ZK relayers + private mempool submission |

---

## Repository Layout (Target)

```text
descord/
├── Cargo.toml                  # Rust workspace root
├── docs/
│   ├── ARCHITECTURE.md         # This document
│   ├── ROADMAP.md              # Phased implementation roadmap
│   └── assets/
│       └── architecture.png    # Architecture & stack diagram
├── crates/
│   ├── descord-crypto/         # Identities, vault, E2EE encryption
│   ├── descord-storage/        # Encrypted local persistence
│   ├── descord-net/            # P2P networking (Iroh / Tor)
│   └── descord-web3/           # Private EVM wallet, stealth & DeFi
├── src-tauri/                  # Tauri v2 desktop host & IPC commands
├── client/                     # React + Vite + Tailwind v4 UI
└── server/                     # Legacy Node/Express prototype (to be retired)
```
