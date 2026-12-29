import { useEffect, useState, type FormEvent } from "react";
import {
  rustCore,
  type ContactTicket,
  type StoredContact,
} from "../lib/tauri";

interface FriendsPageProps {
  contacts: StoredContact[];
  onContactsChanged: () => Promise<void>;
  onOpenChat: (peerId: string) => void;
}

export function FriendsPage({
  contacts,
  onContactsChanged,
  onOpenChat,
}: FriendsPageProps) {
  const [myTicketJson, setMyTicketJson] = useState("");
  const [copied, setCopied] = useState(false);
  const [importInput, setImportInput] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadTicket = async () => {
    try {
      const ticket = await rustCore.exportContactTicket();
      setMyTicketJson(JSON.stringify(ticket, null, 2));
    } catch (err) {
      setError(String(err));
    }
  };

  useEffect(() => {
    loadTicket();
  }, []);

  const handleCopyTicket = async () => {
    if (!myTicketJson) return;
    await navigator.clipboard.writeText(myTicketJson);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleImport = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatus(null);
    const raw = importInput.trim();
    if (!raw) return;

    setBusy(true);
    try {
      const parsed = JSON.parse(raw) as ContactTicket;
      const added = await rustCore.importContactTicket(parsed);
      await onContactsChanged();
      setImportInput("");
      setStatus(
        `Verified and added ${added.identity.display_name || added.identity.peer_id.slice(0, 12)}.`
      );
    } catch (err) {
      setError(`Import failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5">
        <span className="text-base font-semibold text-white">
          P2P Contacts &amp; Signed Tickets
        </span>
        <span className="rounded bg-dc-bg-darkest px-2.5 py-1 text-xs font-medium text-dc-text-muted">
          Out-of-Band Ed25519 Verification
        </span>
      </div>

      <div className="flex-1 overflow-y-auto p-6">
        <div className="mx-auto max-w-4xl space-y-6">
          {error && (
            <div className="rounded-lg border border-dc-red/40 bg-red-950/60 px-4 py-3 text-xs text-red-100">
              {error}
            </div>
          )}
          {status && (
            <div className="rounded-lg border border-dc-green/40 bg-green-950/50 px-4 py-3 text-xs text-green-100">
              {status}
            </div>
          )}

          {/* Export My Ticket */}
          <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold uppercase tracking-wide text-white">
                  Your Signed Contact Ticket
                </h2>
                <p className="text-xs text-dc-text-muted mt-0.5">
                  Share this JSON out-of-band. It includes your Ed25519/X25519 public keys and live Iroh P2P endpoint.
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={loadTicket}
                  className="rounded-lg bg-dc-bg-darkest px-3 py-1.5 text-xs font-semibold text-dc-text-normal hover:bg-dc-bg-hover cursor-pointer"
                >
                  Refresh Endpoint
                </button>
                <button
                  type="button"
                  onClick={handleCopyTicket}
                  className="rounded-lg bg-dc-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-brand-hover cursor-pointer"
                >
                  {copied ? "Copied!" : "Copy Ticket"}
                </button>
              </div>
            </div>
            <pre className="max-h-40 overflow-auto rounded-lg bg-dc-bg-darkest p-3 font-mono text-xs text-dc-text-normal">
              {myTicketJson || "Loading ticket..."}
            </pre>
          </section>

          {/* Import Peer Ticket */}
          <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
            <div>
              <h2 className="text-sm font-bold uppercase tracking-wide text-white">
                Add Contact via Ticket
              </h2>
              <p className="text-xs text-dc-text-muted mt-0.5">
                Paste a peer&apos;s Contact Ticket JSON. Descord verifies its Ed25519 signature before saving to your encrypted vault.
              </p>
            </div>
            <form onSubmit={handleImport} className="space-y-3">
              <textarea
                rows={4}
                value={importInput}
                onChange={(e) => setImportInput(e.target.value)}
                placeholder='{"identity": {...}, "endpoint": "iroh://...", "signature": "..."}'
                className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input p-3 font-mono text-xs text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
              />
              <button
                type="submit"
                disabled={!importInput.trim() || busy}
                className="rounded-lg bg-dc-green px-4 py-2 text-xs font-semibold text-white hover:bg-dc-green-hover disabled:opacity-40 cursor-pointer"
              >
                {busy ? "Verifying..." : "Verify & Add Contact"}
              </button>
            </form>
          </section>

          {/* Contacts List */}
          <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
            <h2 className="text-sm font-bold uppercase tracking-wide text-white">
              Verified Contacts ({contacts.length})
            </h2>
            {contacts.length === 0 ? (
              <p className="text-xs text-dc-text-muted">
                No contacts yet. Import a peer&apos;s ticket above to start chatting over Iroh QUIC.
              </p>
            ) : (
              <div className="space-y-2">
                {contacts.map((c) => {
                  const name =
                    c.identity.display_name || c.identity.peer_id.slice(0, 12);
                  return (
                    <div
                      key={c.identity.peer_id}
                      className="flex items-center justify-between rounded-lg bg-dc-bg-darkest px-4 py-3"
                    >
                      <div className="min-w-0">
                        <div className="text-sm font-semibold text-white">
                          {name}
                        </div>
                        <div className="truncate font-mono text-xs text-dc-text-muted">
                          {c.identity.peer_id}
                          {c.endpoint
                            ? ` · ${c.endpoint.startsWith("iroh://") ? "Iroh P2P" : c.endpoint}`
                            : ""}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onOpenChat(c.identity.peer_id)}
                        className="ml-3 rounded-lg bg-dc-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-brand-hover cursor-pointer"
                      >
                        Message
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
