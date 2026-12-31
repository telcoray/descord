import { useEffect, useState } from "react";
import {
  isTauriRuntime,
  rustCore,
  type PrivacySettings,
  type Web3PrivacyConfig,
} from "../lib/tauri";

type PrivacyPresetId = "fast" | "balanced" | "max_tor";

export function PrivacySettingsPage() {
  const isTauri = isTauriRuntime();
  const [privacy, setPrivacy] = useState<PrivacySettings | null>(null);
  const [web3, setWeb3] = useState<Web3PrivacyConfig | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isTauri) return;
    Promise.all([
      rustCore.getPrivacySettings(),
      rustCore.getWeb3PrivacyConfig(),
    ])
      .then(([p, w]) => {
        setPrivacy(p);
        setWeb3(w);
      })
      .catch((err) => setError(String(err)));
  }, [isTauri]);

  const activePreset = (): PrivacyPresetId | null => {
    if (!privacy || !web3) return null;
    if (privacy.tor_enabled && web3.rpc_over_tor && web3.private_mempool_only) {
      return "max_tor";
    }
    if (!privacy.tor_enabled && privacy.jitter_max_ms === 0) {
      return "fast";
    }
    if (!privacy.tor_enabled && privacy.jitter_max_ms > 0) {
      return "balanced";
    }
    return null;
  };

  const applyPreset = async (preset: PrivacyPresetId) => {
    if (!privacy || !web3) return;
    let nextP: PrivacySettings;
    let nextW: Web3PrivacyConfig;

    if (preset === "fast") {
      nextP = {
        ...privacy,
        tor_enabled: false,
        jitter_min_ms: 0,
        jitter_max_ms: 0,
        cover_traffic_interval_secs: null,
        send_typing_indicators: false,
        send_read_receipts: false,
        broadcast_online_presence: false,
      };
      nextW = {
        ...web3,
        rpc_over_tor: false,
        private_mempool_only: true,
        use_helios_light_client: true,
      };
    } else if (preset === "balanced") {
      nextP = {
        ...privacy,
        tor_enabled: false,
        jitter_min_ms: 50,
        jitter_max_ms: 250,
        cover_traffic_interval_secs: 30,
        send_typing_indicators: false,
        send_read_receipts: false,
        broadcast_online_presence: false,
      };
      nextW = {
        ...web3,
        rpc_over_tor: false,
        private_mempool_only: true,
        use_helios_light_client: true,
      };
    } else {
      nextP = {
        ...privacy,
        tor_enabled: true,
        jitter_min_ms: 80,
        jitter_max_ms: 400,
        cover_traffic_interval_secs: 20,
        send_typing_indicators: false,
        send_read_receipts: false,
        broadcast_online_presence: false,
      };
      nextW = {
        ...web3,
        rpc_over_tor: true,
        private_mempool_only: true,
        use_helios_light_client: true,
      };
    }

    setPrivacy(nextP);
    setWeb3(nextW);
    await saveBoth(nextP, nextW);
  };

  const saveBoth = async (p: PrivacySettings, w: Web3PrivacyConfig) => {
    setError(null);
    setSavedMsg(null);
    try {
      const [sp, sw] = await Promise.all([
        rustCore.updatePrivacySettings(p),
        rustCore.updateWeb3PrivacyConfig(w),
      ]);
      setPrivacy(sp);
      setWeb3(sw);
      setSavedMsg("Privacy profile saved to encrypted vault.");
      setTimeout(() => setSavedMsg(null), 2500);
    } catch (err) {
      setError(String(err));
    }
  };

  if (!isTauri) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-dc-text-muted">
        Privacy &amp; Tor settings are available inside the Tauri desktop app.
      </div>
    );
  }

  const current = activePreset();

  const presets: {
    id: PrivacyPresetId;
    title: string;
    badge: string;
    desc: string;
  }[] = [
    {
      id: "fast",
      title: "Fast P2P",
      badge: "Lowest Latency",
      desc: "Encrypted libp2p with zero artificial delay. Best for everyday chats without a local Tor daemon.",
    },
    {
      id: "balanced",
      title: "Balanced Privacy",
      badge: "Recommended",
      desc: "E2EE + Sealed Sender + timing jitter + cover traffic, with typing/read receipts disabled.",
    },
    {
      id: "max_tor",
      title: "Maximum Privacy (Tor)",
      badge: "Requires Tor",
      desc: "Routes RPC, Private Mempool, and TCP/.onion endpoints via local Tor SOCKS5 (127.0.0.1:9050). Note: chat over libp2p uses direct or relayed connections, not Tor.",
    },
  ];

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5">
        <span className="text-base font-semibold text-white">
          Privacy &amp; Network Protection
        </span>
        {privacy && web3 && (
          <button
            type="button"
            onClick={() => saveBoth(privacy, web3)}
            className="rounded-lg bg-dc-green px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-green-hover cursor-pointer"
          >
            Save Changes
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto p-6">
        <div className="mx-auto max-w-3xl space-y-6">
          {error && (
            <div className="rounded-lg border border-dc-red/40 bg-red-950/60 px-4 py-3 text-xs text-red-100">
              {error}
            </div>
          )}
          {savedMsg && (
            <div className="rounded-lg border border-dc-green/40 bg-green-950/50 px-4 py-3 text-xs text-green-100">
              {savedMsg}
            </div>
          )}

          {/* 1-Click Privacy Profiles */}
          <section className="space-y-3">
            <div>
              <h2 className="text-sm font-bold text-white">
                Choose a Privacy Profile
              </h2>
              <p className="text-xs text-dc-text-muted mt-0.5">
                Pick a preset with one click — every profile keeps End-to-End Encryption and local vault storage always on.
              </p>
            </div>
            <div className="grid gap-3 md:grid-cols-3">
              {presets.map((p) => {
                const selected = current === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => applyPreset(p.id)}
                    className={`rounded-xl border p-4 text-left transition-all cursor-pointer ${
                      selected
                        ? "border-dc-brand bg-dc-brand/20"
                        : "border-dc-border-subtle bg-dc-bg-sidebar hover:border-dc-border-strong"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-bold text-white">
                        {p.title}
                      </span>
                      <span className="rounded bg-dc-bg-darkest px-2 py-0.5 text-[10px] font-semibold text-dc-text-normal">
                        {p.badge}
                      </span>
                    </div>
                    <p className="mt-2 text-xs text-dc-text-muted leading-relaxed">
                      {p.desc}
                    </p>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Collapsible Advanced Settings */}
          {privacy && web3 && (
            <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-bold text-white">
                    Advanced Network &amp; Web3 Settings
                  </h2>
                  <p className="text-xs text-dc-text-muted mt-0.5">
                    Fine-tune Tor SOCKS5 proxy, jitter, metadata leaks, RPC endpoint, and Private Mempool relay.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowAdvanced((v) => !v)}
                  className="rounded-lg bg-dc-bg-darkest px-3 py-1.5 text-xs font-semibold text-dc-text-normal hover:bg-dc-bg-hover cursor-pointer"
                >
                  {showAdvanced ? "Hide Advanced" : "Show Advanced"}
                </button>
              </div>

              {showAdvanced && (
                <div className="space-y-4 border-t border-dc-border-subtle pt-4">
                  <ToggleRow
                    label="Route TCP P2P over Tor SOCKS5"
                    description="Uses your local Tor / Arti proxy for .onion / TCP endpoints, not for libp2p chat."
                    checked={privacy.tor_enabled}
                    onChange={(v) => setPrivacy({ ...privacy, tor_enabled: v })}
                  />
                  <ToggleRow
                    label="Route Ethereum RPC over Tor"
                    description="Prevents RPC providers from seeing your IP address."
                    checked={web3.rpc_over_tor}
                    onChange={(v) => setWeb3({ ...web3, rpc_over_tor: v })}
                  />
                  <ToggleRow
                    label="Private Mempool Only (Flashbots / MEV Blocker)"
                    description="Never broadcast transactions to public mempools."
                    checked={web3.private_mempool_only}
                    onChange={(v) =>
                      setWeb3({ ...web3, private_mempool_only: v })
                    }
                  />
                  <ToggleRow
                    label="Typing Indicators (Opt-In)"
                    description="Off by default to avoid leaking activity timing."
                    checked={privacy.send_typing_indicators}
                    onChange={(v) =>
                      setPrivacy({ ...privacy, send_typing_indicators: v })
                    }
                  />
                  <ToggleRow
                    label="Read Receipts (Opt-In)"
                    description="Off by default."
                    checked={privacy.send_read_receipts}
                    onChange={(v) =>
                      setPrivacy({ ...privacy, send_read_receipts: v })
                    }
                  />

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2">
                    <div>
                      <label className="mb-1 block text-xs font-semibold text-dc-text-muted">
                        Tor SOCKS5 Proxy
                      </label>
                      <input
                        type="text"
                        value={privacy.tor_socks5_addr}
                        onChange={(e) => {
                          setPrivacy({ ...privacy, tor_socks5_addr: e.target.value });
                          setWeb3({ ...web3, tor_socks5_addr: e.target.value });
                        }}
                        className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-semibold text-dc-text-muted">
                        Jitter Min (ms)
                      </label>
                      <input
                        type="number"
                        value={privacy.jitter_min_ms}
                        onChange={(e) =>
                          setPrivacy({
                            ...privacy,
                            jitter_min_ms: Number(e.target.value) || 0,
                          })
                        }
                        className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-semibold text-dc-text-muted">
                        Jitter Max (ms)
                      </label>
                      <input
                        type="number"
                        value={privacy.jitter_max_ms}
                        onChange={(e) =>
                          setPrivacy({
                            ...privacy,
                            jitter_max_ms: Number(e.target.value) || 0,
                          })
                        }
                        className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <label className="mb-1 block text-xs font-semibold text-dc-text-muted">
                        RPC Endpoint
                      </label>
                      <input
                        type="text"
                        value={web3.rpc_endpoint}
                        onChange={(e) =>
                          setWeb3({ ...web3, rpc_endpoint: e.target.value })
                        }
                        className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-semibold text-dc-text-muted">
                        Private Mempool Endpoint
                      </label>
                      <input
                        type="text"
                        value={web3.private_mempool_endpoint}
                        onChange={(e) =>
                          setWeb3({
                            ...web3,
                            private_mempool_endpoint: e.target.value,
                          })
                        }
                        className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white outline-none"
                      />
                    </div>
                  </div>
                </div>
              )}
            </section>
          )}
        </div>
      </div>
    </div>
  );
}

function ToggleRow({
  label,
  description,
  checked,
  onChange,
}: {
  label: string;
  description: string;
  checked: boolean;
  onChange: (val: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-4">
      <div>
        <div className="text-sm font-medium text-white">{label}</div>
        <div className="text-xs text-dc-text-muted">{description}</div>
      </div>
      <button
        type="button"
        onClick={() => onChange(!checked)}
        className={`relative h-6 w-11 flex-shrink-0 rounded-full transition-colors cursor-pointer ${
          checked ? "bg-dc-green" : "bg-dc-bg-darkest border border-dc-border-strong"
        }`}
      >
        <span
          className={`block h-4 w-4 rounded-full bg-white transition-transform ${
            checked ? "translate-x-6" : "translate-x-1"
          }`}
        />
      </button>
    </div>
  );
}
