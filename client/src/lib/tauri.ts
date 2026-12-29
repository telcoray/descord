/**
 * Typed IPC bridge to the local Rust core when running inside the Tauri v2 desktop app.
 * No keys or secrets ever touch browser storage.
 */

export interface PeerIdentity {
  peer_id: string;
  signing_public_key: string;
  dh_public_key: string;
  display_name: string | null;
}

export interface ContactTicket {
  identity: PeerIdentity;
  endpoint: string | null;
  signature: string;
}

export interface StoredContact {
  identity: PeerIdentity;
  endpoint: string | null;
  added_at: string;
}

export type MessageDeliveryStatus = "queued" | "sent" | "failed";

export interface StoredMessage {
  id: string;
  peer_id: string;
  sender_peer_id: string;
  content: string;
  timestamp: string;
  outgoing: boolean;
  delivery_status?: MessageDeliveryStatus;
}

export interface StoredGroupMessage {
  id: string;
  group_id: string;
  epoch: number;
  sender_peer_id: string;
  content: string;
  timestamp: string;
  outgoing: boolean;
}

export interface PrivacySettings {
  tor_enabled: boolean;
  tor_socks5_addr: string;
  jitter_min_ms: number;
  jitter_max_ms: number;
  cover_traffic_interval_secs: number | null;
  send_typing_indicators: boolean;
  send_read_receipts: boolean;
  broadcast_online_presence: boolean;
}

export interface GroupInfo {
  group_id: string;
  name: string;
  epoch: number;
  members: Record<string, PeerIdentity>;
}

export interface StealthAnnouncement {
  scheme_id: number;
  stealth_address: string;
  ephemeral_pub_key: string;
  view_tag: number;
  metadata: string | null;
}

export interface Web3PrivacyConfig {
  rpc_over_tor: boolean;
  tor_socks5_addr: string;
  rpc_endpoint: string;
  private_mempool_endpoint: string;
  use_helios_light_client: boolean;
  private_mempool_only: boolean;
  chain_id: number;
}

export interface ShieldedNote {
  chain_id: number;
  token_address: string;
  amount_wei: number;
  blinding_hex: string;
  commitment: string;
  nullifier: string;
  spent: boolean;
}

export interface ShieldedDefiSwapIntent {
  chain_id: number;
  input_commitment: string;
  input_nullifier: string;
  token_in: string;
  token_out: string;
  amount_in_wei: number;
  min_amount_out_wei: number;
  relayer_fee_wei: number;
  dex_router: string;
  output_commitment: string;
}

export interface SignedEip1559Tx {
  from_address: string;
  tx_hash: string;
  raw_tx_hex: string;
  chain_id: number;
  nonce: number;
}

export interface BroadcastTxResult {
  signed: SignedEip1559Tx;
  broadcast_tx_hash: string | null;
  via_private_mempool: boolean;
}

export interface MerkleInclusionProof {
  leaf: string;
  leaf_index: number;
  siblings: string[];
  root: string;
}

export interface ShieldedDepositCalldata {
  pool_address: string;
  commitment: string;
  token_address: string;
  amount_wei: string;
  calldata_hex: string;
}

export interface VerifiedAccountState {
  address: string;
  balance_wei_hex: string;
  nonce: number;
  storage_hash: string;
  code_hash: string;
  block_number: number;
  state_root: string;
  proof_nodes_checked: number;
  proof_verified: boolean;
}

interface TauriEvent<T> {
  event: string;
  id: number;
  payload: T;
}

interface TauriInternals {
  invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  transformCallback: <T>(callback: (response: T) => void, once?: boolean) => number;
  unregisterCallback?: (id: number) => void;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: TauriInternals;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && !!window.__TAURI_INTERNALS__;
}

function invokeRust<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!window.__TAURI_INTERNALS__) {
    return Promise.reject(
      new Error("Tauri runtime not detected. Launch Descord via the desktop app.")
    );
  }
  return window.__TAURI_INTERNALS__.invoke<T>(cmd, args);
}

/**
 * Subscribe to a Tauri v2 backend event without requiring extra JS packages.
 */
export function listenTauriEvent<T>(
  eventName: string,
  handler: (payload: T) => void
): () => void {
  const internals = window.__TAURI_INTERNALS__;
  if (!internals) return () => {};

  const callbackId = internals.transformCallback<TauriEvent<T>>((evt) => {
    handler(evt.payload);
  });

  let eventId: number | null = null;
  let cancelled = false;

  internals
    .invoke<number>("plugin:event|listen", {
      event: eventName,
      target: { kind: "Any" },
      handler: callbackId,
    })
    .then((id) => {
      if (cancelled) {
        internals
          .invoke("plugin:event|unlisten", { event: eventName, eventId: id })
          .catch(() => {});
      } else {
        eventId = id;
      }
    })
    .catch((err) => console.error(`Failed to listen to ${eventName}:`, err));

  return () => {
    cancelled = true;
    if (eventId !== null) {
      internals
        .invoke("plugin:event|unlisten", { event: eventName, eventId })
        .catch(() => {});
    }
    internals.unregisterCallback?.(callbackId);
  };
}

export const rustCore = {
  vaultExists: () => invokeRust<boolean>("vault_exists"),
  createVault: (passphrase: string, displayName?: string) =>
    invokeRust<PeerIdentity>("create_vault", {
      passphrase,
      displayName: displayName ?? null,
    }),
  unlockVault: (passphrase: string) =>
    invokeRust<PeerIdentity>("unlock_vault", { passphrase }),
  getIdentity: () => invokeRust<PeerIdentity>("get_identity"),
  exportContactTicket: () => invokeRust<ContactTicket>("export_contact_ticket"),
  importContactTicket: (ticket: ContactTicket) =>
    invokeRust<StoredContact>("import_contact_ticket", { ticket }),
  listContacts: () => invokeRust<StoredContact[]>("list_contacts"),
  getMessages: (peerId: string) =>
    invokeRust<StoredMessage[]>("get_messages", { peerId }),
  sendP2pMessage: (peerId: string, content: string) =>
    invokeRust<StoredMessage>("send_p2p_message", { peerId, content }),
  retryQueuedMessages: (peerId?: string) =>
    invokeRust<number>("retry_queued_messages", { peerId: peerId ?? null }),
  getPrivacySettings: () => invokeRust<PrivacySettings>("get_privacy_settings"),
  updatePrivacySettings: (settings: PrivacySettings) =>
    invokeRust<PrivacySettings>("update_privacy_settings", { settings }),
  createGroup: (groupId: string, name: string) =>
    invokeRust<GroupInfo>("create_group", { groupId, name }),
  listGroups: () => invokeRust<GroupInfo[]>("list_groups"),
  addGroupMember: (groupId: string, peerId: string) =>
    invokeRust<GroupInfo>("add_group_member", { groupId, peerId }),
  removeGroupMember: (groupId: string, peerId: string) =>
    invokeRust<GroupInfo>("remove_group_member", { groupId, peerId }),
  getGroupMessages: (groupId: string) =>
    invokeRust<StoredGroupMessage[]>("get_group_messages", { groupId }),
  sendGroupMessage: (groupId: string, content: string) =>
    invokeRust<StoredGroupMessage>("send_group_message", { groupId, content }),
  getWalletAddress: () => invokeRust<string>("get_wallet_address"),
  getOnchainBalance: () => invokeRust<string>("get_onchain_balance"),
  signAndBroadcastEip1559Tx: (params: {
    to: string;
    valueWei: string;
    nonce: number;
    maxPriorityFeeGwei: string;
    maxFeeGwei: string;
    gasLimit: number;
    dataHex?: string;
    broadcast: boolean;
  }) =>
    invokeRust<BroadcastTxResult>("sign_and_broadcast_eip1559_tx", {
      to: params.to,
      valueWei: params.valueWei,
      nonce: params.nonce,
      maxPriorityFeeGwei: params.maxPriorityFeeGwei,
      maxFeeGwei: params.maxFeeGwei,
      gasLimit: params.gasLimit,
      dataHex: params.dataHex ?? null,
      broadcast: params.broadcast,
    }),
  signStealthSweepTx: (params: {
    announcement: StealthAnnouncement;
    to: string;
    valueWei: string;
    nonce: number;
    maxPriorityFeeGwei: string;
    maxFeeGwei: string;
    gasLimit: number;
    broadcast: boolean;
  }) =>
    invokeRust<BroadcastTxResult>("sign_stealth_sweep_tx", {
      announcement: params.announcement,
      to: params.to,
      valueWei: params.valueWei,
      nonce: params.nonce,
      maxPriorityFeeGwei: params.maxPriorityFeeGwei,
      maxFeeGwei: params.maxFeeGwei,
      gasLimit: params.gasLimit,
      broadcast: params.broadcast,
    }),
  sendStealthPaymentNotice: (
    peerId: string,
    recipientMetaUri: string,
    metadata?: string
  ) =>
    invokeRust<StealthAnnouncement>("send_stealth_payment_notice", {
      peerId,
      recipientMetaUri,
      metadata: metadata ?? null,
    }),
  scanOnchainStealthLogs: (
    announcerAddress: string,
    fromBlock: string,
    toBlock: string
  ) =>
    invokeRust<StealthAnnouncement[]>("scan_onchain_stealth_logs", {
      announcerAddress,
      fromBlock,
      toBlock,
    }),
  getStealthMetaAddress: () => invokeRust<string>("get_stealth_meta_address"),
  prepareStealthPayment: (recipientMetaUri: string, metadata?: string) =>
    invokeRust<StealthAnnouncement>("prepare_stealth_payment", {
      recipientMetaUri,
      metadata: metadata ?? null,
    }),
  scanStealthAnnouncements: (announcements: StealthAnnouncement[]) =>
    invokeRust<StealthAnnouncement[]>("scan_stealth_announcements", {
      announcements,
    }),
  getWeb3PrivacyConfig: () =>
    invokeRust<Web3PrivacyConfig>("get_web3_privacy_config"),
  updateWeb3PrivacyConfig: (config: Web3PrivacyConfig) =>
    invokeRust<Web3PrivacyConfig>("update_web3_privacy_config", { config }),
  getShieldedBalance: (chainId: number, tokenAddress: string) =>
    invokeRust<string>("get_shielded_balance", { chainId, tokenAddress }),
  recordShieldedDeposit: (
    chainId: number,
    tokenAddress: string,
    amountWei: string
  ) =>
    invokeRust<ShieldedNote>("record_shielded_deposit", {
      chainId,
      tokenAddress,
      amountWei,
    }),
  prepareShieldedSwap: (params: {
    chainId: number;
    tokenIn: string;
    tokenOut: string;
    amountInWei: string;
    minAmountOutWei: string;
    relayerFeeWei: string;
    dexRouter: string;
  }) => invokeRust<ShieldedDefiSwapIntent>("prepare_shielded_swap", params),
  listShieldedNotes: () => invokeRust<ShieldedNote[]>("list_shielded_notes"),
  getShieldedMerkleRoot: () => invokeRust<string>("get_shielded_merkle_root"),
  proveShieldedNoteInclusion: (leafIndex: number) =>
    invokeRust<MerkleInclusionProof>("prove_shielded_note_inclusion", {
      leafIndex,
    }),
  encodeShieldedDeposit: (params: {
    poolAddress: string;
    commitment: string;
    tokenAddress: string;
    amountWei: string;
  }) => invokeRust<ShieldedDepositCalldata>("encode_shielded_deposit", params),
  verifyAccountStateHelios: (address?: string) =>
    invokeRust<VerifiedAccountState>("verify_account_state_helios", {
      address: address ?? null,
    }),
  onIncomingMessage: (handler: (msg: StoredMessage) => void) =>
    listenTauriEvent<StoredMessage>("descord://incoming-message", handler),
  onMessageStatusUpdated: (handler: (msg: StoredMessage) => void) =>
    listenTauriEvent<StoredMessage>("descord://message-status-updated", handler),
  onIncomingGroupMessage: (handler: (msg: StoredGroupMessage) => void) =>
    listenTauriEvent<StoredGroupMessage>("descord://incoming-group-message", handler),
  onGroupUpdated: (handler: (group: GroupInfo) => void) =>
    listenTauriEvent<GroupInfo>("descord://group-updated", handler),
};
