/**
 * Typed IPC bridge to the local Go (Wails v2) desktop backend.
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

export type MessageDeliveryStatus = "sending" | "queued" | "sent" | "failed";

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

type WailsAppBindings = Record<string, (...args: unknown[]) => Promise<unknown>>;

interface WailsRuntime {
  EventsOn: (eventName: string, callback: (...data: unknown[]) => void) => () => void;
  WindowSetTitle?: (title: string) => void;
}

declare global {
  interface Window {
    go?: { main?: { App?: WailsAppBindings } };
    runtime?: WailsRuntime;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && !!window.go?.main?.App;
}

function callGo<T>(method: string, ...args: unknown[]): Promise<T> {
  const app = window.go?.main?.App;
  if (!app || typeof app[method] !== "function") {
    return Promise.reject(
      new Error(`Desktop runtime not detected (${method}). Launch Descord via the Go + Wails desktop app.`)
    );
  }
  return app[method](...args) as Promise<T>;
}

function listenDesktopEvent<T>(
  eventName: string,
  handler: (payload: T) => void
): () => void {
  const rt = window.runtime;
  if (!rt || typeof rt.EventsOn !== "function") return () => {};
  return rt.EventsOn(eventName, (payload: unknown) => {
    handler(payload as T);
  });
}

export function setWindowTitle(title: string) {
  window.runtime?.WindowSetTitle?.(title);
}

export const rustCore = {
  vaultExists: () => callGo<boolean>("VaultExists"),
  createVault: (passphrase: string, displayName?: string) =>
    callGo<PeerIdentity>("CreateVault", passphrase, displayName ?? null),
  unlockVault: (passphrase: string) =>
    callGo<PeerIdentity>("UnlockVault", passphrase),
  getIdentity: () => callGo<PeerIdentity>("GetIdentity"),
  exportContactTicket: () => callGo<ContactTicket>("ExportContactTicket"),
  exportInviteCode: () => callGo<string>("ExportInviteCode"),
  importInviteCode: (code: string) =>
    callGo<StoredContact>("ImportInviteCode", code),
  listMessageRequests: () => callGo<StoredContact[]>("ListMessageRequests"),
  acceptMessageRequest: (peerId: string) =>
    callGo<StoredContact>("AcceptMessageRequest", peerId),
  deleteMessageRequest: (peerId: string) =>
    callGo<void>("DeleteMessageRequest", peerId),
  listContacts: () => callGo<StoredContact[]>("ListContacts"),
  getMessages: (peerId: string) => callGo<StoredMessage[]>("GetMessages", peerId),
  sendP2pMessage: (peerId: string, content: string) =>
    callGo<StoredMessage>("SendP2pMessage", peerId, content),
  retryQueuedMessages: (peerId?: string) =>
    callGo<number>("RetryQueuedMessages", peerId ?? null),
  getPrivacySettings: () => callGo<PrivacySettings>("GetPrivacySettings"),
  updatePrivacySettings: (settings: PrivacySettings) =>
    callGo<PrivacySettings>("UpdatePrivacySettings", settings),
  createGroup: (groupId: string, name: string) =>
    callGo<GroupInfo>("CreateGroup", groupId, name),
  listGroups: () => callGo<GroupInfo[]>("ListGroups"),
  addGroupMember: (groupId: string, peerId: string) =>
    callGo<GroupInfo>("AddGroupMember", groupId, peerId),
  removeGroupMember: (groupId: string, peerId: string) =>
    callGo<GroupInfo>("RemoveGroupMember", groupId, peerId),
  getGroupMessages: (groupId: string) =>
    callGo<StoredGroupMessage[]>("GetGroupMessages", groupId),
  sendGroupMessage: (groupId: string, content: string) =>
    callGo<StoredGroupMessage>("SendGroupMessage", groupId, content),
  getWalletAddress: () => callGo<string>("GetWalletAddress"),
  getOnchainBalance: () => callGo<string>("GetOnchainBalance"),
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
    callGo<BroadcastTxResult>(
      "SignAndBroadcastEip1559Tx",
      params.to,
      params.valueWei,
      params.nonce,
      params.maxPriorityFeeGwei,
      params.maxFeeGwei,
      params.gasLimit,
      params.dataHex ?? null,
      params.broadcast
    ),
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
    callGo<BroadcastTxResult>(
      "SignStealthSweepTx",
      params.announcement,
      params.to,
      params.valueWei,
      params.nonce,
      params.maxPriorityFeeGwei,
      params.maxFeeGwei,
      params.gasLimit,
      params.broadcast
    ),
  sendStealthPaymentNotice: (
    peerId: string,
    recipientMetaUri: string,
    metadata?: string
  ) =>
    callGo<StealthAnnouncement>(
      "SendStealthPaymentNotice",
      peerId,
      recipientMetaUri,
      metadata ?? null
    ),
  scanOnchainStealthLogs: (
    announcerAddress: string,
    fromBlock: string,
    toBlock: string
  ) =>
    callGo<StealthAnnouncement[]>(
      "ScanOnchainStealthLogs",
      announcerAddress,
      fromBlock,
      toBlock
    ),
  getStealthMetaAddress: () => callGo<string>("GetStealthMetaAddress"),
  prepareStealthPayment: (recipientMetaUri: string, metadata?: string) =>
    callGo<StealthAnnouncement>(
      "PrepareStealthPayment",
      recipientMetaUri,
      metadata ?? null
    ),
  scanStealthAnnouncements: (announcements: StealthAnnouncement[]) =>
    callGo<StealthAnnouncement[]>("ScanStealthAnnouncements", announcements),
  getWeb3PrivacyConfig: () => callGo<Web3PrivacyConfig>("GetWeb3PrivacyConfig"),
  updateWeb3PrivacyConfig: (config: Web3PrivacyConfig) =>
    callGo<Web3PrivacyConfig>("UpdateWeb3PrivacyConfig", config),
  getShieldedBalance: (chainId: number, tokenAddress: string) =>
    callGo<string>("GetShieldedBalance", chainId, tokenAddress),
  recordShieldedDeposit: (
    chainId: number,
    tokenAddress: string,
    amountWei: string
  ) =>
    callGo<ShieldedNote>(
      "RecordShieldedDeposit",
      chainId,
      tokenAddress,
      amountWei
    ),
  prepareShieldedSwap: (params: {
    chainId: number;
    tokenIn: string;
    tokenOut: string;
    amountInWei: string;
    minAmountOutWei: string;
    relayerFeeWei: string;
    dexRouter: string;
  }) =>
    callGo<ShieldedDefiSwapIntent>(
      "PrepareShieldedSwap",
      params.chainId,
      params.tokenIn,
      params.tokenOut,
      params.amountInWei,
      params.minAmountOutWei,
      params.relayerFeeWei,
      params.dexRouter
    ),
  listShieldedNotes: () => callGo<ShieldedNote[]>("ListShieldedNotes"),
  getShieldedMerkleRoot: () => callGo<string>("GetShieldedMerkleRoot"),
  encodeShieldedDeposit: (params: {
    poolAddress: string;
    commitment: string;
    tokenAddress: string;
    amountWei: string;
  }) =>
    callGo<ShieldedDepositCalldata>(
      "EncodeShieldedDeposit",
      params.poolAddress,
      params.commitment,
      params.tokenAddress,
      params.amountWei
    ),
  verifyAccountStateHelios: (address?: string) =>
    callGo<VerifiedAccountState>("VerifyAccountStateHelios", address ?? null),
  onIncomingMessage: (handler: (msg: StoredMessage) => void) =>
    listenDesktopEvent<StoredMessage>("descord://incoming-message", handler),
  onMessageStatusUpdated: (handler: (msg: StoredMessage) => void) =>
    listenDesktopEvent<StoredMessage>("descord://message-status-updated", handler),
  onIncomingGroupMessage: (handler: (msg: StoredGroupMessage) => void) =>
    listenDesktopEvent<StoredGroupMessage>("descord://incoming-group-message", handler),
  onGroupUpdated: (handler: (group: GroupInfo) => void) =>
    listenDesktopEvent<GroupInfo>("descord://group-updated", handler),
};
