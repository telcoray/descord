# Descord Roadmap

This document outlines the phased development plan to evolve **Descord** from a centralized Web3 chat prototype into an **extreme-privacy, peer-to-peer, Web3-native communication and private finance desktop application** built with **Rust** and **Tauri v2**.

---

## Guiding Principles

1. **Zero Central Trust** — No central server ever sees plaintext messages, social graphs, or user identities.
2. **Decoupled Identity** — Chat identities (`Ed25519`/`X25519`) are strictly separated from on-chain EVM addresses.
3. **Metadata Minimization** — No permanent server-side history, optional/disabled presence & typing leaks, fixed-size packet padding, and Tor routing.
4. **Memory-Safe Core** — All cryptographic primitives, key storage, networking, and transaction signing live in Rust—never in browser `localStorage`.
5. **Private-by-Default Web3** — Token transfers and DeFi interactions preserve sender, receiver, amount, and network-level (RPC/IP) privacy.

---

## Phase 1 — Rust Core, Local Vault & E2EE P2P Chat (Completed)

**Goal:** Replace the centralized Node.js/PostgreSQL trust model with a local-first Rust workspace and Tauri v2 desktop app reusing the existing React UI.

- [x] Create architecture specification ([ARCHITECTURE.md](./ARCHITECTURE.md)) and visual diagram.
- [x] Initialize Cargo workspace (`crates/descord-crypto`, `crates/descord-storage`, `crates/descord-net`, `crates/descord-web3`).
- [x] **`descord-crypto`**:
  - Local identity generation (`Ed25519` signing + `X25519` key agreement).
  - Password-protected local keystore (`Argon2id` + `ChaCha20-Poly1305`).
  - Authenticated E2EE message envelope (ephemeral-static X25519 + ChaCha20-Poly1305 + Ed25519 + 256-byte block padding).
- [x] **`descord-storage`**:
  - Encrypted local persistence for contacts and message history (zero server-side history, atomic vault writes).
- [x] **`descord-net`**:
  - Zero-central-server framed P2P transport (`PeerNode`) carrying E2EE envelopes (ready to swap in Iroh QUIC + Arti Tor in Phase 2).
  - Out-of-band contact exchange via signed `ContactTicket`.
- [x] **Desktop App (Tauri v2 + React IPC)**:
  - Scaffolded `src-tauri/` host and typed React IPC bridge (`client/src/lib/tauri.ts`) with least-privilege capabilities.
  - Wired `AuthContext`, `SocketContext`, `api.ts`, `LoginPage` (vault create/unlock), and `FriendsPage` (signed out-of-band Contact Tickets) to the Rust core with zero `localStorage` secrets.

---

## Phase 2 — Network Anonymity & Metadata Hardening (Completed)

**Goal:** Hide user IP addresses, resist traffic analysis, and upgrade E2EE to full Double Ratchet + MLS-aligned encrypted groups.

- [x] Pure-Rust async **Tor SOCKS5** client (`descord-net::socks5`, RFC 1928 with `.onion` domain routing & zero local DNS leaks, compatible with Arti & Tor daemon).
- [x] Full **X3DH + Double Ratchet** (`descord-crypto::ratchet`) with Forward Secrecy, Post-Compromise Security, and out-of-order skipped message keys.
- [x] Epoch-based **Encrypted Group Channels** (`descord-crypto::group`) with membership-triggered epoch rotation and revoked-member isolation.
- [x] Fixed-size 512-byte outer packet padding, random **timing jitter**, and **cover-traffic chaff** (`WirePacket::CoverChaff`, silently dropped by peers).
- [x] Typing indicators, read receipts, and online presence disabled by default (`StoredPrivacySettings`).
- [x] **Sealed Sender** envelopes (`descord-crypto::sealed`) hiding sender identity from relays and wire observers.

---

## Phase 3 — Private In-Chat Token Transfers (Web3 Core — Completed)

**Goal:** Enable private peer-to-peer EVM token transfers directly inside E2EE chats without leaking on-chain identity or IP addresses.

- [x] **`descord-web3`**:
  - Local secp256k1 stealth key management (`k256` + `tiny-keccak`), stored exclusively inside the Argon2id + ChaCha20-Poly1305 encrypted vault (`zeroize` on drop).
  - Full **ERC-5564 Stealth Addresses (Scheme ID 1)** with 1-byte view-tag fast scanning, EIP-55 checksum derivation, and `st:eth:0x...` meta-address URI encoding.
  - `PrivatePaymentNotice` payload ready for in-chat Sealed Sender exchange.
- [x] **Private RPC & Network Isolation**:
  - Pure-Rust JSON-RPC 2.0 client routed over **Tor SOCKS5** (`descord-web3::rpc`), preventing IP/DNS leakage to RPC providers.
  - `Web3PrivacyConfig` defaulting to Tor RPC, Helios light-client verification, and private mempool submission.
- [x] **Gas Privacy**:
  - ERC-4337 Paymaster / relayer `StealthSweepRequest` abstraction (`descord-web3::paymaster`) so spending stealth funds never links back to a public wallet.
- [x] **Tauri v2 & React IPC**:
  - Exposed `get_stealth_meta_address`, `prepare_stealth_payment`, `scan_stealth_announcements`, and `get/update_web3_privacy_config`.

---

## Phase 4 — Private DeFi & Shielded Execution (Completed)

**Goal:** Allow users to swap tokens and interact with DeFi protocols privately from within Descord.

- [x] **Shielded Pool UTXO Ledger (`descord-web3::shielded`)**: commitment/nullifier note model (Railgun / Privacy Pools aligned) persisted inside the encrypted local vault with automatic shielded change notes.
- [x] **Private DeFi Swap Intents**: `prepare_shielded_swap` validates slippage (`min_amount_out_wei`), relayer fees, and unspent balances while routing output tokens directly into a fresh shielded `output_commitment`.
- [x] **Private Mempool Submission (`descord-web3::mempool`)**: routes `eth_sendRawTransaction` exclusively to private mempool relays (Flashbots Protect / MEV Blocker) over Tor SOCKS5.
- [x] **Tauri v2 & React IPC**: exposed `get_shielded_balance`, `record_shielded_deposit`, `prepare_shielded_swap`, and `list_shielded_notes`.

---

## Phase 5 — Production Readiness: Internet P2P, Group Networking, Live Web3 & Packaging (In Progress)

**Goal:** Bridge the gap from local prototype to an end-to-end usable desktop application over the open internet and live testnets/mainnet.

- [x] **Real Internet P2P Transport (`descord-net`)**:
  - Replaced local `127.0.0.1` TCP binding with **Iroh 1.x QUIC** (`descord-net::iroh_transport::IrohNode` / `IrohSender`, `presets::N0` with NAT hole-punching, relays, and DNS/Pkarr discovery) using persistent `iroh://...` endpoints derived deterministically from the vault identity, while preserving fallback to TCP and Tor SOCKS5 (`.onion:port`).
- [x] **Networked Encrypted Group Messaging**:
  - Wired `WirePacket::GroupEpochShare` and `WirePacket::GroupMessage`, encrypted vault `StoredGroupMessage` persistence, Tauri commands (`add_group_member`, `remove_group_member`, `get_group_messages`, `send_group_message`), real-time events (`descord://group-updated`, `descord://incoming-group-message`), and interactive `GroupPage` chat + member epoch management UI.
- [x] **Live On-Chain Web3 & Shielded Execution**:
  - [x] EIP-1559 transaction RLP encoding & local secp256k1 ECDSA signing (`descord-web3::tx`) + end-to-end broadcast through `descord-web3::mempool` / Tor JSON-RPC from Tauri commands and `WalletDeFiPage`.
  - [x] In-chat `PrivatePaymentNotice` delivery over Sealed Sender (`send_stealth_payment_notice`) and on-chain `eth_getLogs` ERC-5564 announcement scanning (`scan_onchain_stealth_logs`).
  - [x] Shielded pool depth-20 Keccak Merkle tree, inclusion proofs, ABI calldata encoders (`descord-web3::zk_pool`), and Helios-aligned EIP-1186 Merkle Patricia Trie state verification (`descord-web3::helios`).
- [x] **Cleanup & Desktop Packaging**:
  - Updated `README.md` for the Rust/Tauri v2/Iroh architecture and removed the legacy `server/` Node.js prototype.
  - Enabled Tauri v2 bundling (`bundle.active: true`, `targets: "all"`) in `src-tauri/tauri.conf.json` for Windows, macOS, and Linux installers.

---

## Phase 6 — Usability, Accessibility & Human-Friendly Privacy UX (Completed)

**Goal:** Make Descord intuitive and approachable for everyday users without sacrificing cryptographic rigor or power-user controls.

- [x] **Progressive Disclosure (Simple View + Technical Details)**:
  - Raw cryptographic payloads (`JSON` tickets, `nullifier`, `commitment`, `raw RLP`, `Merkle root`, `nonce`, `gas limit`) are now tucked inside expandable technical drawers by default.
- [x] **Compact Invite Codes & Guided Onboarding**:
  - Replaced raw multi-line JSON ticket sharing with single-line `descord1:...` invite codes (`client/src/lib/format.ts`, backwards-compatible with raw JSON) plus a 3-step first-run onboarding guide in `FriendsPage`.
- [x] **3-Tab Wallet & Human-Readable Units**:
  - Split `WalletDeFiPage` into **Send & Receive**, **Private Swap**, and **Advanced & Verification** tabs with exact `BigInt` `ETH`/`USDC` decimal formatting and 1-click fee presets (*Slow / Standard / Fast*).
- [x] **1-Click Privacy & Tor Presets + Status Indicators**:
  - Added 3 ready-made privacy profiles (*Fast P2P*, *Balanced Privacy*, *Maximum Privacy / Tor*) in `PrivacySettingsPage` with collapsible advanced controls.
- [x] **Contextual In-Chat Payments & Readable System Cards**:
  - Added a **Pay Privately** drawer inside `ChatPage` (`send_stealth_payment_notice`) and automatic rich payment cards for incoming/outgoing ERC-5564 notices with one-click address copy, vault ownership verification, and collapsible technical details.

---

## Ongoing — Security & Quality

- [x] Unit & integration tests across all Rust crates (`descord-crypto`, `descord-net`, `descord-storage`, `descord-web3`).
- [x] GitHub Actions CI ([.github/workflows/ci.yml](../.github/workflows/ci.yml)) running `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and React `tsc -b && vite build`.
- [ ] External threat-model review and cryptographic audit prior to mainnet financial usage.
