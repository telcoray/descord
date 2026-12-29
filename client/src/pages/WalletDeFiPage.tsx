import { useEffect, useState } from "react";
import {
  isTauriRuntime,
  rustCore,
  type BroadcastTxResult,
  type ShieldedDefiSwapIntent,
  type ShieldedNote,
  type StealthAnnouncement,
  type VerifiedAccountState,
} from "../lib/tauri";

const DEFAULT_USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const DEFAULT_WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";

export function WalletDeFiPage() {
  const isTauri = isTauriRuntime();
  const [metaUri, setMetaUri] = useState("");
  const [copied, setCopied] = useState(false);

  // Stealth payment generator & scanner
  const [recipientMeta, setRecipientMeta] = useState("");
  const [stealthHint, setStealthHint] = useState("100 USDC");
  const [announcement, setAnnouncement] = useState<StealthAnnouncement | null>(null);
  const [scanResult, setScanResult] = useState<string | null>(null);

  // Shielded Pool & DeFi Swap
  const [usdcBalance, setUsdcBalance] = useState("0");
  const [notes, setNotes] = useState<ShieldedNote[]>([]);
  const [depositAmount, setDepositAmount] = useState("1000000");
  const [swapAmount, setSwapAmount] = useState("400000");
  const [minOut, setMinOut] = useState("150000000000000");
  const [relayerFee, setRelayerFee] = useState("5000");
  const [dexRouter, setDexRouter] = useState("uniswap-v3-adapt");
  const [swapIntent, setSwapIntent] = useState<ShieldedDefiSwapIntent | null>(null);
  // Live EIP-1559 Signer & Private Mempool Broadcaster
  const [walletAddress, setWalletAddress] = useState("");
  const [txTo, setTxTo] = useState("0x000000000000000000000000000000000000dEaD");
  const [txValueWei, setTxValueWei] = useState("1000000000000000");
  const [txNonce, setTxNonce] = useState("0");
  const [txPriorityGwei, setTxPriorityGwei] = useState("2");
  const [txMaxFeeGwei, setTxMaxFeeGwei] = useState("25");
  const [txGasLimit, setTxGasLimit] = useState("21000");
  const [txResult, setTxResult] = useState<BroadcastTxResult | null>(null);
  const [txBusy, setTxBusy] = useState(false);
  const [merkleRoot, setMerkleRoot] = useState("");
  const [heliosState, setHeliosState] = useState<VerifiedAccountState | null>(null);
  const [heliosBusy, setHeliosBusy] = useState(false);

  const [error, setError] = useState<string | null>(null);

  const refreshShielded = async () => {
    if (!isTauri) return;
    try {
      const [bal, allNotes, root] = await Promise.all([
        rustCore.getShieldedBalance(1, DEFAULT_USDC),
        rustCore.listShieldedNotes(),
        rustCore.getShieldedMerkleRoot(),
      ]);
      setUsdcBalance(bal);
      setNotes(allNotes);
      setMerkleRoot(root);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleVerifyHelios = async () => {
    setError(null);
    setHeliosBusy(true);
    try {
      const verified = await rustCore.verifyAccountStateHelios();
      setHeliosState(verified);
    } catch (err) {
      setError(String(err));
    } finally {
      setHeliosBusy(false);
    }
  };

  useEffect(() => {
    if (!isTauri) return;
    rustCore
      .getStealthMetaAddress()
      .then((uri) => {
        setMetaUri(uri);
        setRecipientMeta(uri);
      })
      .catch((err) => setError(String(err)));
    rustCore
      .getWalletAddress()
      .then(setWalletAddress)
      .catch((err) => setError(String(err)));
    refreshShielded();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isTauri]);

  const handleSignTx = async (broadcast: boolean) => {
    setError(null);
    setTxBusy(true);
    try {
      const res = await rustCore.signAndBroadcastEip1559Tx({
        to: txTo.trim(),
        valueWei: txValueWei.trim(),
        nonce: Number(txNonce) || 0,
        maxPriorityFeeGwei: txPriorityGwei.trim(),
        maxFeeGwei: txMaxFeeGwei.trim(),
        gasLimit: Number(txGasLimit) || 21000,
        broadcast,
      });
      setTxResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setTxBusy(false);
    }
  };

  const handleCopyMeta = async () => {
    if (!metaUri) return;
    await navigator.clipboard.writeText(metaUri);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleGenerateStealth = async () => {
    setError(null);
    setScanResult(null);
    try {
      const ann = await rustCore.prepareStealthPayment(
        recipientMeta.trim(),
        stealthHint.trim() || undefined
      );
      setAnnouncement(ann);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleScanAnnouncement = async () => {
    if (!announcement) return;
    setError(null);
    try {
      const owned = await rustCore.scanStealthAnnouncements([announcement]);
      setScanResult(
        owned.length > 0
          ? `Owned by your vault! Derived key matches ${owned[0].stealth_address}`
          : "Not owned by this vault (view tag / key mismatch)."
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDeposit = async () => {
    setError(null);
    try {
      await rustCore.recordShieldedDeposit(1, DEFAULT_USDC, depositAmount.trim());
      await refreshShielded();
    } catch (err) {
      setError(String(err));
    }
  };

  const handleSwap = async () => {
    setError(null);
    try {
      const intent = await rustCore.prepareShieldedSwap({
        chainId: 1,
        tokenIn: DEFAULT_USDC,
        tokenOut: DEFAULT_WETH,
        amountInWei: swapAmount.trim(),
        minAmountOutWei: minOut.trim(),
        relayerFeeWei: relayerFee.trim(),
        dexRouter: dexRouter.trim(),
      });
      setSwapIntent(intent);
      await refreshShielded();
    } catch (err) {
      setError(String(err));
    }
  };

  if (!isTauri) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-dc-text-muted">
        Launch Descord as the Tauri desktop app to access local Rust Stealth & Shielded DeFi tools.
      </div>
    );
  }

  return (
    <div className="flex h-full flex-col">
      {/* Header */}
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5 shadow-[0_1px_0_rgba(0,0,0,0.16)]">
        <div className="flex items-center gap-2.5 text-dc-text-white">
          <span className="inline-flex h-6 w-6 items-center justify-center rounded bg-dc-green/20 text-xs font-bold text-dc-green">
            ZK
          </span>
          <span className="text-base font-semibold">Private Wallet & Shielded DeFi</span>
        </div>
        <span className="rounded bg-dc-bg-darkest px-2.5 py-1 text-[11px] font-medium text-dc-text-muted">
          ERC-5564 + Shielded Pool · Local Rust Vault
        </span>
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto px-8 py-7">
        <div className="mx-auto max-w-4xl space-y-6">
        {error && (
          <div className="rounded-md border border-dc-red/40 bg-dc-red/10 px-4 py-3 text-sm text-dc-red">
            {error}
          </div>
        )}

        {/* Section 1: ERC-5564 Stealth Meta-Address */}
        <section className="rounded-lg border border-dc-border-subtle bg-dc-bg-sidebar p-5">
          <div className="flex items-center justify-between mb-2">
            <div>
              <h2 className="text-sm font-bold uppercase tracking-wide text-dc-text-white">
                ERC-5564 Stealth Meta-Address
              </h2>
              <p className="text-xs text-dc-text-muted mt-0.5">
                Share this inside E2EE chats. Every payment lands on a fresh, unlinkable one-time address.
              </p>
            </div>
            <button
              onClick={handleCopyMeta}
              className="rounded bg-dc-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-dc-brand-hover transition-colors cursor-pointer"
            >
              {copied ? "Copied!" : "Copy Meta-Address"}
            </button>
          </div>
          <div className="rounded bg-dc-bg-darkest p-3 font-mono text-xs text-dc-green break-all">
            {metaUri || "Loading..."}
          </div>

          {/* Generate & Scan Stealth Payment */}
          <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="text"
              value={recipientMeta}
              onChange={(e) => setRecipientMeta(e.target.value)}
              placeholder="Recipient st:eth:0x..."
              className="md:col-span-2 rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-dc-text-normal outline-none focus:ring-1 focus:ring-dc-brand"
            />
            <div className="flex gap-2">
              <input
                type="text"
                value={stealthHint}
                onChange={(e) => setStealthHint(e.target.value)}
                placeholder="Hint (e.g. 100 USDC)"
                className="flex-1 rounded bg-dc-bg-darkest px-3 py-2 text-xs text-dc-text-normal outline-none focus:ring-1 focus:ring-dc-brand"
              />
              <button
                onClick={handleGenerateStealth}
                className="rounded bg-dc-green px-3 py-2 text-xs font-semibold text-white hover:bg-dc-green-hover transition-colors cursor-pointer whitespace-nowrap"
              >
                Derive Address
              </button>
            </div>
          </div>

          {announcement && (
            <div className="mt-4 rounded border border-dc-border-strong bg-dc-bg-darkest p-3.5 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-dc-text-white">
                  Fresh One-Time Stealth Address
                </span>
                <button
                  onClick={handleScanAnnouncement}
                  className="rounded bg-dc-bg-active px-2.5 py-1 text-[11px] font-medium text-dc-text-white hover:bg-dc-brand transition-colors cursor-pointer"
                >
                  Scan with My Vault
                </button>
              </div>
              <div className="font-mono text-dc-green break-all">
                {announcement.stealth_address}
              </div>
              <div className="text-dc-text-faint font-mono break-all">
                View Tag: 0x{announcement.view_tag.toString(16).padStart(2, "0")} · Ephemeral: {announcement.ephemeral_pub_key.slice(0, 24)}...
              </div>
              {scanResult && (
                <div className="rounded bg-dc-green/10 px-2.5 py-1.5 text-dc-green font-medium">
                  {scanResult}
                </div>
              )}
            </div>
          )}
        </section>

        {/* Section 2: Shielded Pool & Private DeFi Swap */}
        <section className="rounded-lg border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold uppercase tracking-wide text-dc-text-white">
                Shielded Pool & Private DeFi Swap
              </h2>
              <p className="text-xs text-dc-text-muted mt-0.5">
                UTXO commitment/nullifier ledger stored locally. Swaps route via adapt/relayer contracts to a fresh shielded commitment.
              </p>
            </div>
            <div className="text-right">
              <div className="text-[11px] uppercase text-dc-text-faint font-bold">
                Shielded USDC Balance
              </div>
              <div className="text-lg font-bold text-dc-green font-mono">
                {usdcBalance} <span className="text-xs text-dc-text-muted">base units</span>
              </div>
            </div>
          </div>

          {/* Deposit test note */}
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={depositAmount}
              onChange={(e) => setDepositAmount(e.target.value)}
              placeholder="Amount in base units"
              className="w-56 rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-dc-text-normal outline-none focus:ring-1 focus:ring-dc-brand"
            />
            <button
              onClick={handleDeposit}
              className="rounded bg-dc-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-dc-brand-hover transition-colors cursor-pointer"
            >
              + Record Shielded Deposit (USDC)
            </button>
          </div>

          {/* Swap form */}
          <div className="rounded border border-dc-border-subtle bg-dc-bg-darkest/60 p-4 space-y-3">
            <div className="text-xs font-semibold text-dc-text-white">
              Prepare Private DeFi Swap (USDC → WETH)
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5">
              <div>
                <label className="block text-[10px] uppercase text-dc-text-faint mb-1">
                  Amount In (USDC)
                </label>
                <input
                  type="text"
                  value={swapAmount}
                  onChange={(e) => setSwapAmount(e.target.value)}
                  className="w-full rounded bg-dc-bg-darkest px-2.5 py-1.5 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-dc-text-faint mb-1">
                  Min Out (WETH wei)
                </label>
                <input
                  type="text"
                  value={minOut}
                  onChange={(e) => setMinOut(e.target.value)}
                  className="w-full rounded bg-dc-bg-darkest px-2.5 py-1.5 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-dc-text-faint mb-1">
                  Relayer Fee
                </label>
                <input
                  type="text"
                  value={relayerFee}
                  onChange={(e) => setRelayerFee(e.target.value)}
                  className="w-full rounded bg-dc-bg-darkest px-2.5 py-1.5 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
              <div>
                <label className="block text-[10px] uppercase text-dc-text-faint mb-1">
                  DEX Adapt Router
                </label>
                <input
                  type="text"
                  value={dexRouter}
                  onChange={(e) => setDexRouter(e.target.value)}
                  className="w-full rounded bg-dc-bg-darkest px-2.5 py-1.5 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
            </div>
            <button
              onClick={handleSwap}
              className="rounded bg-dc-green px-4 py-2 text-xs font-semibold text-white hover:bg-dc-green-hover transition-colors cursor-pointer"
            >
              Generate Shielded Swap Intent
            </button>

            {swapIntent && (
              <div className="mt-2 rounded bg-dc-bg-darkest p-3 font-mono text-[11px] text-dc-text-muted space-y-1 break-all">
                <div className="text-dc-green font-semibold">Swap Intent Ready (Private Mempool)</div>
                <div>Nullifier: {swapIntent.input_nullifier}</div>
                <div>Output Commitment: {swapIntent.output_commitment}</div>
                <div>Router: {swapIntent.dex_router} · Fee: {swapIntent.relayer_fee_wei}</div>
              </div>
            )}
          </div>

          {/* Notes list */}
          <div>
            <div className="text-[11px] font-bold uppercase text-dc-text-faint mb-2">
              Local Encrypted Shielded Notes ({notes.length})
            </div>
            {notes.length === 0 ? (
              <p className="text-xs text-dc-text-faint">
                No shielded notes yet. Record a test deposit above to try a private swap.
              </p>
            ) : (
              <div className="space-y-1.5 max-h-44 overflow-y-auto">
                {notes.map((n) => (
                  <div
                    key={n.commitment}
                    className="flex items-center justify-between rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono"
                  >
                    <span className="truncate text-dc-text-normal max-w-[55%]">
                      {n.commitment.slice(0, 22)}...
                    </span>
                    <span className="text-dc-text-muted">{n.amount_wei}</span>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-sans font-bold uppercase ${
                        n.spent
                          ? "bg-dc-red/15 text-dc-red"
                          : "bg-dc-green/15 text-dc-green"
                      }`}
                    >
                      {n.spent ? "Spent" : "Unspent"}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        {/* Section 3: Live EIP-1559 Signer & Private Mempool Broadcaster */}
        <section className="rounded-lg border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-4">
          <div>
            <h2 className="text-sm font-bold uppercase tracking-wide text-white">
              Live EIP-1559 Signer & Private Mempool
            </h2>
            <p className="text-xs text-[#C5D0DC] mt-0.5">
              Sign Type-2 Ethereum transactions locally inside the Rust vault and broadcast over Tor SOCKS5 to Flashbots / Private Mempool.
            </p>
          </div>

          <div className="rounded bg-dc-bg-darkest px-3.5 py-2.5 text-xs space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <span className="text-[#C5D0DC] mr-2">Vault EVM Address:</span>
                <span className="font-mono text-[#DCE4EC] break-all">
                  {walletAddress || "Loading..."}
                </span>
              </div>
              <button
                type="button"
                disabled={heliosBusy}
                onClick={handleVerifyHelios}
                className="rounded bg-dc-bg-active px-2.5 py-1 text-xs font-semibold text-white hover:bg-dc-brand disabled:opacity-40 cursor-pointer"
              >
                {heliosBusy ? "Verifying..." : "Verify via Helios EIP-1186"}
              </button>
            </div>
            {merkleRoot && (
              <div className="font-mono text-[11px] text-[#C5D0DC] break-all">
                Shielded Tree Root (depth 20): {merkleRoot}
              </div>
            )}
            {heliosState && (
              <div className="pt-1 font-mono text-[11px] text-[#DCE4EC] break-all">
                Helios Proof ({heliosState.proof_verified ? "VERIFIED" : "MISMATCH"} ·{" "}
                {heliosState.proof_nodes_checked} MPT nodes · block #{heliosState.block_number}):
                balance={heliosState.balance_wei_hex}, nonce={heliosState.nonce}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-[#C5D0DC] mb-1">
                Recipient (0x...)
              </label>
              <input
                type="text"
                value={txTo}
                onChange={(e) => setTxTo(e.target.value)}
                className="w-full rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-white outline-none focus:ring-1 focus:ring-dc-brand"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#C5D0DC] mb-1">
                Value (wei)
              </label>
              <input
                type="text"
                value={txValueWei}
                onChange={(e) => setTxValueWei(e.target.value)}
                className="w-full rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-white outline-none focus:ring-1 focus:ring-dc-brand"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div>
              <label className="block text-xs font-medium text-[#C5D0DC] mb-1">Nonce</label>
              <input
                type="text"
                value={txNonce}
                onChange={(e) => setTxNonce(e.target.value)}
                className="w-full rounded bg-dc-bg-darkest px-3 py-1.5 text-xs font-mono text-white outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#C5D0DC] mb-1">Priority (gwei)</label>
              <input
                type="text"
                value={txPriorityGwei}
                onChange={(e) => setTxPriorityGwei(e.target.value)}
                className="w-full rounded bg-dc-bg-darkest px-3 py-1.5 text-xs font-mono text-white outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#C5D0DC] mb-1">Max Fee (gwei)</label>
              <input
                type="text"
                value={txMaxFeeGwei}
                onChange={(e) => setTxMaxFeeGwei(e.target.value)}
                className="w-full rounded bg-dc-bg-darkest px-3 py-1.5 text-xs font-mono text-white outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#C5D0DC] mb-1">Gas Limit</label>
              <input
                type="text"
                value={txGasLimit}
                onChange={(e) => setTxGasLimit(e.target.value)}
                className="w-full rounded bg-dc-bg-darkest px-3 py-1.5 text-xs font-mono text-white outline-none"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={txBusy}
              onClick={() => handleSignTx(false)}
              className="rounded bg-dc-brand px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-40 cursor-pointer"
            >
              Sign Offline (Preview Raw Tx)
            </button>
            <button
              type="button"
              disabled={txBusy}
              onClick={() => handleSignTx(true)}
              className="rounded bg-dc-green px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-40 cursor-pointer"
            >
              Sign & Broadcast via Private Mempool
            </button>
          </div>

          {txResult && (
            <div className="rounded bg-dc-bg-darkest p-3.5 font-mono text-xs text-[#DCE4EC] space-y-1 break-all">
              <div className="font-sans font-semibold text-dc-green">
                {txResult.broadcast_tx_hash
                  ? `Broadcasted (${txResult.via_private_mempool ? "Private Mempool" : "RPC"}): ${txResult.broadcast_tx_hash}`
                  : "Signed Offline (Not Broadcasted)"}
              </div>
              <div>Tx Hash: {txResult.signed.tx_hash}</div>
              <div>From: {txResult.signed.from_address}</div>
              <div>Raw RLP: {txResult.signed.raw_tx_hex}</div>
            </div>
          )}
        </section>
        </div>
      </div>
    </div>
  );
}
