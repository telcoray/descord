import { useState, type FormEvent } from "react";
import { useAuth } from "../../context/AuthContext";

export function LoginPage() {
  const { vaultExists, isDesktop, createVault, unlockVault } = useAuth();
  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!passphrase.trim()) {
      setError("Enter a vault passphrase.");
      return;
    }

    if (!vaultExists && passphrase !== confirmPassphrase) {
      setError("Passphrases do not match.");
      return;
    }

    setSubmitting(true);
    try {
      if (vaultExists) {
        await unlockVault(passphrase);
      } else {
        await createVault(passphrase, displayName.trim() || undefined);
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex h-screen w-screen items-center justify-center bg-dc-bg-darkest p-6">
      <div className="w-full max-w-md rounded-xl border border-dc-border-strong bg-dc-bg-sidebar p-7 shadow-2xl">
        <div className="mb-6">
          <div className="mb-3 inline-flex items-center gap-2 rounded-md bg-dc-brand/25 px-2.5 py-1 text-xs font-semibold text-white">
            Zero-Trust P2P &amp; Private Web3
          </div>
          <h1 className="text-2xl font-bold text-white">
            {vaultExists ? "Unlock Local Vault" : "Create Encrypted Vault"}
          </h1>
          <p className="mt-1 text-sm text-dc-text-muted">
            {vaultExists
              ? "Decrypt your on-device Ed25519/X25519 identity and start the go-libp2p P2P node."
              : "Generate a local Argon2id + ChaCha20-Poly1305 vault. Keys never leave this machine."}
          </p>
        </div>

        {!isDesktop ? (
          <div className="rounded-lg border border-dc-yellow/40 bg-dc-bg-darkest p-4 text-sm text-dc-text-normal">
            Descord requires the Go + Wails desktop host to access the local encrypted vault and go-libp2p transport.
            Run <code className="rounded bg-dc-bg-primary px-1.5 py-0.5 text-white">go run -tags production .</code> (after building <code className="rounded bg-dc-bg-primary px-1.5 py-0.5 text-white">client/dist</code>).
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            {!vaultExists && (
              <div>
                <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-dc-text-muted">
                  Display Handle (Optional)
                </label>
                <input
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="e.g. alice"
                  disabled={submitting}
                  className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3.5 py-2.5 text-sm text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
                />
              </div>
            )}

            <div>
              <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-dc-text-muted">
                Vault Passphrase
              </label>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Strong passphrase..."
                autoFocus
                disabled={submitting}
                className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3.5 py-2.5 text-sm text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
              />
            </div>

            {!vaultExists && (
              <div>
                <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-dc-text-muted">
                  Confirm Passphrase
                </label>
                <input
                  type="password"
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  placeholder="Repeat passphrase..."
                  disabled={submitting}
                  className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3.5 py-2.5 text-sm text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
                />
              </div>
            )}

            {error && (
              <div className="rounded-lg border border-dc-red/40 bg-red-950/60 px-3.5 py-2.5 text-xs text-red-100">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-dc-brand py-2.5 text-sm font-semibold text-white hover:bg-dc-brand-hover disabled:opacity-50 transition-colors cursor-pointer"
            >
              {submitting
                ? vaultExists
                  ? "Unlocking & Binding libp2p Node..."
                  : "Creating Vault & Binding libp2p Node..."
                : vaultExists
                  ? "Unlock Vault"
                  : "Create Local Vault"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
