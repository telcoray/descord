import { useEffect, useState } from "react";
import {
  isTauriRuntime,
  rustCore,
  type PrivacySettings,
  type Web3PrivacyConfig,
} from "../lib/tauri";

export function PrivacySettingsPage() {
  const isTauri = isTauriRuntime();
  const [privacy, setPrivacy] = useState<PrivacySettings | null>(null);
  const [web3, setWeb3] = useState<Web3PrivacyConfig | null>(null);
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

  const handleSave = async () => {
    if (!privacy || !web3) return;
    setError(null);
    setSavedMsg(null);
    try {
      const [p, w] = await Promise.all([
        rustCore.updatePrivacySettings(privacy),
        rustCore.updateWeb3PrivacyConfig(web3),
      ]);
      setPrivacy(p);
      setWeb3(w);
      setSavedMsg("Encrypted vault settings saved.");
      setTimeout(() => setSavedMsg(null), 2500);
    } catch (err) {
      setError(String(err));
    }
  };

  if (!isTauri) {
    return (
      <div className="flex h-full items-center justify-center p-8 text-dc-text-muted">
        Privacy & Tor settings are available inside the Tauri desktop app.
      </div>
    );
  }

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5 shadow-[0_1px_0_rgba(0,0,0,0.16)]">
        <span className="text-base font-semibold text-dc-text-white">
          Privacy, Tor & Web3 Network Settings
        </span>
        <button
          onClick={handleSave}
          className="rounded bg-dc-green px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-green-hover transition-colors cursor-pointer"
        >
          Save Settings
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-8 py-7">
        <div className="mx-auto max-w-3xl space-y-6">
        {error && (
          <div className="rounded bg-dc-red/10 px-4 py-3 text-sm text-dc-red">
            {error}
          </div>
        )}
        {savedMsg && (
          <div className="rounded bg-dc-green/10 px-4 py-3 text-sm text-dc-green">
            {savedMsg}
          </div>
        )}

        {privacy && (
          <section className="rounded-lg border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-4">
            <h2 className="text-sm font-bold uppercase tracking-wide text-dc-text-white">
              P2P Transport & Metadata Hardening
            </h2>

            <ToggleRow
              label="Route P2P Traffic over Tor SOCKS5"
              description="Turn OFF for direct localhost loopback testing without a Tor daemon; keep ON for IP anonymity."
              checked={privacy.tor_enabled}
              onChange={(v) => setPrivacy({ ...privacy, tor_enabled: v })}
            />

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-[11px] uppercase text-dc-text-faint mb-1">
                  Tor / Arti SOCKS5 Proxy
                </label>
                <input
                  type="text"
                  value={privacy.tor_socks5_addr}
                  onChange={(e) =>
                    setPrivacy({ ...privacy, tor_socks5_addr: e.target.value })
                  }
                  className="w-full rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] uppercase text-dc-text-faint mb-1">
                  Timing Jitter Min (ms)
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
                  className="w-full rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] uppercase text-dc-text-faint mb-1">
                  Timing Jitter Max (ms)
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
                  className="w-full rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
            </div>

            <div className="border-t border-dc-border-subtle pt-3 space-y-3">
              <ToggleRow
                label="Typing Indicators (Opt-In)"
                description="Disabled by default to prevent temporal metadata leakage."
                checked={privacy.send_typing_indicators}
                onChange={(v) =>
                  setPrivacy({ ...privacy, send_typing_indicators: v })
                }
              />
              <ToggleRow
                label="Read Receipts (Opt-In)"
                description="Disabled by default."
                checked={privacy.send_read_receipts}
                onChange={(v) =>
                  setPrivacy({ ...privacy, send_read_receipts: v })
                }
              />
              <ToggleRow
                label="Online Presence Broadcast (Opt-In)"
                description="Disabled by default."
                checked={privacy.broadcast_online_presence}
                onChange={(v) =>
                  setPrivacy({ ...privacy, broadcast_online_presence: v })
                }
              />
            </div>
          </section>
        )}

        {web3 && (
          <section className="rounded-lg border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-4">
            <h2 className="text-sm font-bold uppercase tracking-wide text-dc-text-white">
              Web3 RPC & Private Mempool
            </h2>

            <ToggleRow
              label="Route JSON-RPC Calls over Tor"
              description="Prevents Infura/Alchemy/public nodes from linking your IP to queried addresses."
              checked={web3.rpc_over_tor}
              onChange={(v) => setWeb3({ ...web3, rpc_over_tor: v })}
            />
            <ToggleRow
              label="Helios Light Client Verification"
              description="Verify Ethereum state proofs locally instead of trusting RPC responses."
              checked={web3.use_helios_light_client}
              onChange={(v) => setWeb3({ ...web3, use_helios_light_client: v })}
            />
            <ToggleRow
              label="Private Mempool Only"
              description="Submit signed transactions exclusively to Flashbots Protect / MEV Blocker."
              checked={web3.private_mempool_only}
              onChange={(v) => setWeb3({ ...web3, private_mempool_only: v })}
            />

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] uppercase text-dc-text-faint mb-1">
                  RPC Endpoint
                </label>
                <input
                  type="text"
                  value={web3.rpc_endpoint}
                  onChange={(e) =>
                    setWeb3({ ...web3, rpc_endpoint: e.target.value })
                  }
                  className="w-full rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
              <div>
                <label className="block text-[11px] uppercase text-dc-text-faint mb-1">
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
                  className="w-full rounded bg-dc-bg-darkest px-3 py-2 text-xs font-mono text-dc-text-normal outline-none"
                />
              </div>
            </div>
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
  onChange: (value: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-4">
      <div>
        <div className="text-sm font-medium text-dc-text-white">{label}</div>
        <div className="text-xs text-dc-text-muted">{description}</div>
      </div>
      <button
        type="button"
        onClick={() => onChange(!checked)}
        className={`relative h-6 w-11 flex-shrink-0 rounded-full transition-colors cursor-pointer ${
          checked ? "bg-dc-green" : "bg-dc-bg-darkest"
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
