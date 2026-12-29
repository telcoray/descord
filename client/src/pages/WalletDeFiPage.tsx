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
import { formatUnits, parseUnits } from "../lib/format";

const DEFAULT_USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const DEFAULT_WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";

type WalletTab = "send" | "swap" | "advanced";
type FeePreset = "slow" | "standard" | "fast";

const FEE_PRESETS: Record<FeePreset, { label: string; priority: string; maxFee: string }> = {
  slow: { label: "Slow", priority: "1", maxFee: "15" },
  standard: { label: "Standard", priority: "2", maxFee: "25" },
  fast: { label: "Fast", priority: "4", maxFee: "45" },
};

export function WalletDeFiPage() {
  const isTauri = isTauriRuntime();
  const [tab, setTab] = useState<WalletTab>("send");

  // Identity / Addresses
  const [metaUri, setMetaUri] = useState("");
  const [walletAddress, setWalletAddress] = useState("");
  const [copiedMeta, setCopiedMeta] = useState(false);

  // Tab 1: Send & Receive (Human-readable ETH + Stealth)
  const [txTo, setTxTo] = useState("");
  const [txAmountEth, setTxAmountEth] = useState("0.001");
  const [feePreset, setFeePreset] = useState<FeePreset>("standard");
  const [showGasAdvanced, setShowGasAdvanced] = useState(false);
  const [txNonce, setTxNonce] = useState("0");
  const [txPriorityGwei, setTxPriorityGwei] = useState(FEE_PRESETS.standard.priority);
  const [txMaxFeeGwei, setTxMaxFeeGwei] = useState(FEE_PRESETS.standard.maxFee);
  const [txGasLimit, setTxGasLimit] = useState("21000");
  const [txResult, setTxResult] = useState<BroadcastTxResult | null>(null);
  const [txBusy, setTxBusy] = useState(false);

  // Stealth generator (collapsible in Send & Receive)
  const [showStealthTool, setShowStealthTool] = useState(false);
  const [recipientMeta, setRecipientMeta] = useState("");
  const [stealthHint, setStealthHint] = useState("10 USDC");
  const [announcement, setAnnouncement] = useState<StealthAnnouncement | null>(null);
  const [scanResult, setScanResult] = useState<string | null>(null);

  // Tab 2: Private Swap (Human-readable USDC / ETH)
  const [usdcBalanceRaw, setUsdcBalanceRaw] = useState("0");
  const [notes, setNotes] = useState<ShieldedNote[]>([]);
  const [depositUsdc, setDepositUsdc] = useState("10");
  const [swapUsdc, setSwapUsdc] = useState("4");
  const [minOutEth, setMinOutEth] = useState("0.0015");
  const [relayerFeeUsdc, setRelayerFeeUsdc] = useState("0.05");
  const [swapIntent, setSwapIntent] = useState<ShieldedDefiSwapIntent | null>(null);
  const [showSwapDetails, setShowSwapDetails] = useState(false);

  // Tab 3: Advanced & Verification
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
      setUsdcBalanceRaw(bal);
      setNotes(allNotes);
      setMerkleRoot(root);
    } catch (err) {
      setError(String(err));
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

  const applyFeePreset = (preset: FeePreset) => {
    setFeePreset(preset);
    setTxPriorityGwei(FEE_PRESETS[preset].priority);
    setTxMaxFeeGwei(FEE_PRESETS[preset].maxFee);
  };

  const handleCopyMeta = async () => {
    if (!metaUri) return;
    await navigator.clipboard.writeText(metaUri);
    setCopiedMeta(true);
    setTimeout(() => setCopiedMeta(false), 1800);
  };

  const handleSignTx = async (broadcast: boolean) => {
    setError(null);
    if (!txTo.trim()) {
      setError("Enter a recipient 0x address.");
      return;
    }
    setTxBusy(true);
    try {
      const valueWei = parseUnits(txAmountEth, 18);
      const res = await rustCore.signAndBroadcastEip1559Tx({
        to: txTo.trim(),
        valueWei,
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

  const handleGenerateStealth = async () => {
    setError(null);
    setScanResult(null);
    try {
      const ann = await rustCore.prepareStealthPayment(
        recipientMeta.trim(),
        stealthHint.trim() || undefined
      );
      setAnnouncement(ann);
      setTxTo(ann.stealth_address);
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
          ? `Verified: this one-time address belongs to your vault (${owned[0].stealth_address}).`
          : "Not owned by this vault."
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDeposit = async () => {
    setError(null);
    try {
      const baseUnits = parseUnits(depositUsdc, 6);
      await rustCore.recordShieldedDeposit(1, DEFAULT_USDC, baseUnits);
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
        amountInWei: parseUnits(swapUsdc, 6),
        minAmountOutWei: parseUnits(minOutEth, 18),
        relayerFeeWei: parseUnits(relayerFeeUsdc, 6),
        dexRouter: "uniswap-v3-adapt",
      });
      setSwapIntent(intent);
      await refreshShielded();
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

  if (!isTauri) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-dc-text-muted">
        Launch Descord as the Tauri desktop app to access your local private wallet.
      </div>
    );
  }

  const tabClass = (active: boolean) =>
    `rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors cursor-pointer ${
      active
        ? "bg-dc-brand text-white"
        : "bg-dc-bg-darkest text-dc-text-normal hover:bg-dc-bg-hover"
    }`;

  return (
    <div className="flex h-full flex-col">
      {/* Header + 3 Tabs */}
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5">
        <span className="text-base font-semibold text-white">
          Private Wallet &amp; DeFi
        </span>
        <div className="flex items-center gap-2">
          <button type="button" onClick={() => setTab("send")} className={tabClass(tab === "send")}>
            Send &amp; Receive
          </button>
          <button type="button" onClick={() => setTab("swap")} className={tabClass(tab === "swap")}>
            Private Swap
          </button>
          <button type="button" onClick={() => setTab("advanced")} className={tabClass(tab === "advanced")}>
            Advanced &amp; Verify
          </button>
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto p-6">
        <div className="mx-auto max-w-3xl space-y-6">
          {error && (
            <div className="rounded-lg border border-dc-red/40 bg-red-950/60 px-4 py-3 text-xs text-red-100">
              {error}
            </div>
          )}

          {/* TAB 1: SEND & RECEIVE */}
          {tab === "send" && (
            <>
              <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-bold text-white">
                      Receive Privately (Stealth Address)
                    </h2>
                    <p className="text-xs text-dc-text-muted mt-0.5">
                      Share this reusable address in chat — every incoming payment automatically lands on a fresh, unlinkable address.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleCopyMeta}
                    className="rounded-lg bg-dc-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-brand-hover cursor-pointer"
                  >
                    {copiedMeta ? "Copied!" : "Copy Stealth Address"}
                  </button>
                </div>
                <div className="rounded-lg bg-dc-bg-darkest p-3 font-mono text-xs text-dc-text-normal break-all select-all">
                  {metaUri || "Loading..."}
                </div>

                <div>
                  <button
                    type="button"
                    onClick={() => setShowStealthTool((v) => !v)}
                    className="text-xs font-medium text-dc-text-link hover:underline cursor-pointer"
                  >
                    {showStealthTool
                      ? "Hide one-time stealth address generator"
                      : "Paying someone's st:eth: stealth address? Derive one-time address"}
                  </button>
                  {showStealthTool && (
                    <div className="mt-3 space-y-2.5 rounded-lg bg-dc-bg-darkest p-3.5">
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                        <input
                          type="text"
                          value={recipientMeta}
                          onChange={(e) => setRecipientMeta(e.target.value)}
                          placeholder="Recipient st:eth:0x..."
                          className="md:col-span-2 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white placeholder:text-dc-text-faint outline-none"
                        />
                        <div className="flex gap-2">
                          <input
                            type="text"
                            value={stealthHint}
                            onChange={(e) => setStealthHint(e.target.value)}
                            placeholder="Note (e.g. 10 USDC)"
                            className="flex-1 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-2.5 py-2 text-xs text-white placeholder:text-dc-text-faint outline-none"
                          />
                          <button
                            type="button"
                            onClick={handleGenerateStealth}
                            className="rounded-lg bg-dc-green px-3 py-2 text-xs font-semibold text-white hover:bg-dc-green-hover cursor-pointer whitespace-nowrap"
                          >
                            Derive
                          </button>
                        </div>
                      </div>
                      {announcement && (
                        <div className="space-y-1.5 pt-1 text-xs">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-white">
                              One-time address (auto-filled below):
                            </span>
                            <button
                              type="button"
                              onClick={handleScanAnnouncement}
                              className="rounded bg-dc-bg-active px-2.5 py-1 text-xs font-semibold text-white hover:bg-dc-brand cursor-pointer"
                            >
                              Verify Ownership
                            </button>
                          </div>
                          <div className="font-mono text-dc-green break-all">
                            {announcement.stealth_address}
                          </div>
                          {scanResult && (
                            <div className="text-dc-text-normal">{scanResult}</div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </section>

              <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-4">
                <div>
                  <h2 className="text-sm font-bold text-white">
                    Send ETH Privately
                  </h2>
                  <p className="text-xs text-dc-text-muted mt-0.5">
                    Signed locally in Rust and sent through a Private Mempool over Tor so your IP and transaction stay protected.
                  </p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div className="md:col-span-2">
                    <label className="mb-1 block text-xs font-semibold text-dc-text-muted">
                      Recipient Address (0x...)
                    </label>
                    <input
                      type="text"
                      value={txTo}
                      onChange={(e) => setTxTo(e.target.value)}
                      placeholder="0x..."
                      className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-semibold text-dc-text-muted">
                      Amount (ETH)
                    </label>
                    <input
                      type="text"
                      value={txAmountEth}
                      onChange={(e) => setTxAmountEth(e.target.value)}
                      placeholder="0.001"
                      className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-dc-text-muted">
                      Network Fee:
                    </span>
                    {(["slow", "standard", "fast"] as FeePreset[]).map((p) => (
                      <button
                        key={p}
                        type="button"
                        onClick={() => applyFeePreset(p)}
                        className={`rounded-lg px-3 py-1 text-xs font-semibold cursor-pointer ${
                          feePreset === p
                            ? "bg-dc-brand text-white"
                            : "bg-dc-bg-darkest text-dc-text-normal hover:bg-dc-bg-hover"
                        }`}
                      >
                        {FEE_PRESETS[p].label}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowGasAdvanced((v) => !v)}
                    className="text-xs font-medium text-dc-text-link hover:underline cursor-pointer"
                  >
                    {showGasAdvanced ? "Hide gas & nonce" : "Customize gas & nonce"}
                  </button>
                </div>

                {showGasAdvanced && (
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3 rounded-lg bg-dc-bg-darkest p-3.5">
                    <div>
                      <label className="mb-1 block text-xs text-dc-text-muted">Nonce</label>
                      <input
                        type="text"
                        value={txNonce}
                        onChange={(e) => setTxNonce(e.target.value)}
                        className="w-full rounded bg-dc-bg-input px-2.5 py-1.5 font-mono text-xs text-white outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs text-dc-text-muted">Priority (gwei)</label>
                      <input
                        type="text"
                        value={txPriorityGwei}
                        onChange={(e) => setTxPriorityGwei(e.target.value)}
                        className="w-full rounded bg-dc-bg-input px-2.5 py-1.5 font-mono text-xs text-white outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs text-dc-text-muted">Max Fee (gwei)</label>
                      <input
                        type="text"
                        value={txMaxFeeGwei}
                        onChange={(e) => setTxMaxFeeGwei(e.target.value)}
                        className="w-full rounded bg-dc-bg-input px-2.5 py-1.5 font-mono text-xs text-white outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs text-dc-text-muted">Gas Limit</label>
                      <input
                        type="text"
                        value={txGasLimit}
                        onChange={(e) => setTxGasLimit(e.target.value)}
                        className="w-full rounded bg-dc-bg-input px-2.5 py-1.5 font-mono text-xs text-white outline-none"
                      />
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap gap-2.5">
                  <button
                    type="button"
                    disabled={txBusy}
                    onClick={() => handleSignTx(true)}
                    className="rounded-lg bg-dc-green px-4 py-2 text-xs font-semibold text-white hover:bg-dc-green-hover disabled:opacity-40 cursor-pointer"
                  >
                    {txBusy ? "Signing..." : "Send via Private Mempool"}
                  </button>
                  <button
                    type="button"
                    disabled={txBusy}
                    onClick={() => handleSignTx(false)}
                    className="rounded-lg bg-dc-bg-darkest px-4 py-2 text-xs font-semibold text-dc-text-normal hover:bg-dc-bg-hover disabled:opacity-40 cursor-pointer"
                  >
                    Sign Offline (Preview)
                  </button>
                </div>

                {txResult && (
                  <div className="rounded-lg bg-dc-bg-darkest p-3.5 font-mono text-xs text-dc-text-normal space-y-1 break-all">
                    <div className="font-sans font-semibold text-dc-green">
                      {txResult.broadcast_tx_hash
                        ? `Sent (${txResult.via_private_mempool ? "Private Mempool" : "RPC"}): ${txResult.broadcast_tx_hash}`
                        : "Signed Offline — Ready to Broadcast"}
                    </div>
                    <div>Tx Hash: {txResult.signed.tx_hash}</div>
                    <div className="text-dc-text-muted">Raw RLP: {txResult.signed.raw_tx_hex}</div>
                  </div>
                )}
              </section>
            </>
          )}

          {/* TAB 2: PRIVATE SWAP */}
          {tab === "swap" && (
            <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold text-white">
                    Local Shielded Pool Simulator (UTXO)
                  </h2>
                  <p className="text-xs text-dc-text-muted mt-0.5">
                    Local commitment/nullifier UTXO ledger for prototyping private swaps. On-chain ZK circuit proving &amp; pool contracts are not yet wired.
                  </p>
                </div>
                <div className="rounded-lg bg-dc-bg-darkest px-4 py-2 text-right">
                  <div className="text-[11px] font-semibold uppercase text-dc-text-muted">
                    Available Shielded USDC
                  </div>
                  <div className="font-mono text-base font-bold text-white">
                    {formatUnits(usdcBalanceRaw, 6)} USDC
                  </div>
                </div>
              </div>

              {/* Deposit */}
              <div className="rounded-lg bg-dc-bg-darkest p-4 space-y-2.5">
                <div className="text-xs font-semibold text-white">
                  1. Record Shielded Deposit (USDC)
                </div>
                <div className="flex gap-2.5">
                  <input
                    type="text"
                    value={depositUsdc}
                    onChange={(e) => setDepositUsdc(e.target.value)}
                    placeholder="Amount in USDC (e.g. 10)"
                    className="flex-1 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                  />
                  <button
                    type="button"
                    onClick={handleDeposit}
                    className="rounded-lg bg-dc-brand px-4 py-2 text-xs font-semibold text-white hover:bg-dc-brand-hover cursor-pointer"
                  >
                    Deposit USDC
                  </button>
                </div>
              </div>

              {/* Swap */}
              <div className="rounded-lg bg-dc-bg-darkest p-4 space-y-3">
                <div className="text-xs font-semibold text-white">
                  2. Private Swap (USDC → WETH)
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="mb-1 block text-xs text-dc-text-muted">
                      Sell (USDC)
                    </label>
                    <input
                      type="text"
                      value={swapUsdc}
                      onChange={(e) => setSwapUsdc(e.target.value)}
                      className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-dc-text-muted">
                      Min Receive (WETH)
                    </label>
                    <input
                      type="text"
                      value={minOutEth}
                      onChange={(e) => setMinOutEth(e.target.value)}
                      className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-dc-text-muted">
                      Relayer Fee (USDC)
                    </label>
                    <input
                      type="text"
                      value={relayerFeeUsdc}
                      onChange={(e) => setRelayerFeeUsdc(e.target.value)}
                      className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                    />
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleSwap}
                  className="rounded-lg bg-dc-green px-4 py-2 text-xs font-semibold text-white hover:bg-dc-green-hover cursor-pointer"
                >
                  Prepare Private Swap
                </button>

                {swapIntent && (
                  <div className="rounded-lg border border-dc-green/40 bg-green-950/30 p-3 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-green-200">
                        Private swap intent ready ({formatUnits(swapIntent.amount_in_wei, 6)} USDC → min {formatUnits(swapIntent.min_amount_out_wei, 18)} WETH)
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowSwapDetails((v) => !v)}
                        className="text-dc-text-link hover:underline cursor-pointer"
                      >
                        {showSwapDetails ? "Hide ZK details" : "Show ZK details"}
                      </button>
                    </div>
                    {showSwapDetails && (
                      <div className="font-mono text-[11px] text-dc-text-muted space-y-1 break-all">
                        <div>Nullifier: {swapIntent.input_nullifier}</div>
                        <div>Output Commitment: {swapIntent.output_commitment}</div>
                        <div>Router: {swapIntent.dex_router}</div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </section>
          )}

          {/* TAB 3: ADVANCED & VERIFICATION */}
          {tab === "advanced" && (
            <>
              <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-bold text-white">
                      EIP-1186 Account Proof Verification
                    </h2>
                    <p className="text-xs text-dc-text-muted mt-0.5">
                      Verifies the EIP-1186 Merkle Patricia Trie proof chain against the block header&apos;s state root returned by your RPC (full consensus-verified Helios sync committee is planned).
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={heliosBusy}
                    onClick={handleVerifyHelios}
                    className="rounded-lg bg-dc-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-dc-brand-hover disabled:opacity-40 cursor-pointer"
                  >
                    {heliosBusy ? "Verifying..." : "Verify Account Proof"}
                  </button>
                </div>

                <div className="rounded-lg bg-dc-bg-darkest p-3.5 space-y-1.5 font-mono text-xs text-dc-text-normal break-all">
                  <div>
                    <span className="font-sans text-dc-text-muted mr-2">Vault EVM Address:</span>
                    {walletAddress || "Loading..."}
                  </div>
                  <div>
                    <span className="font-sans text-dc-text-muted mr-2">Shielded Tree Root (depth 20):</span>
                    {merkleRoot || "Empty tree"}
                  </div>
                </div>

                {heliosState && (
                  <div className="rounded-lg border border-dc-border-strong bg-dc-bg-darkest p-3.5 text-xs space-y-1">
                    <div className="font-semibold text-white">
                      Status: {heliosState.proof_verified ? "Verified MPT Proof" : "Proof Mismatch"} · Block #{heliosState.block_number} ({heliosState.proof_nodes_checked} nodes)
                    </div>
                    <div className="font-mono text-dc-text-muted">
                      Balance: {formatUnits(heliosState.balance_wei_hex, 18)} ETH · Nonce: {heliosState.nonce}
                    </div>
                  </div>
                )}
              </section>

              <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
                <h2 className="text-sm font-bold text-white">
                  Local Encrypted Shielded Notes ({notes.length})
                </h2>
                {notes.length === 0 ? (
                  <p className="text-xs text-dc-text-muted">
                    No shielded notes recorded yet.
                  </p>
                ) : (
                  <div className="space-y-2 max-h-60 overflow-y-auto">
                    {notes.map((n) => (
                      <div
                        key={n.commitment}
                        className="flex items-center justify-between rounded-lg bg-dc-bg-darkest px-3.5 py-2.5 text-xs"
                      >
                        <span className="font-mono text-dc-text-normal truncate max-w-[50%]">
                          {n.commitment.slice(0, 22)}...
                        </span>
                        <span className="font-mono text-white">
                          {formatUnits(n.amount_wei, 6)} USDC
                        </span>
                        <span
                          className={`rounded px-2 py-0.5 text-[10px] font-bold uppercase ${
                            n.spent
                              ? "bg-red-500/20 text-red-200"
                              : "bg-green-500/20 text-green-200"
                          }`}
                        >
                          {n.spent ? "Spent" : "Unspent"}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
