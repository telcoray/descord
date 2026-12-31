import { useEffect, useState, type FormEvent } from "react";
import {
  rustCore,
  type ContactTicket,
  type StoredContact,
} from "../lib/tauri";
import { decodeInviteCode, encodeInviteCode } from "../lib/format";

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
  const [ticket, setTicket] = useState<ContactTicket | null>(null);
  const [inviteCode, setInviteCode] = useState("");
  const [showRawJson, setShowRawJson] = useState(false);
  const [copied, setCopied] = useState(false);
  const [importInput, setImportInput] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadTicket = async () => {
    try {
      const exported = await rustCore.exportContactTicket();
      setTicket(exported);
      setInviteCode(encodeInviteCode(exported));
    } catch (err) {
      setError(String(err));
    }
  };

  useEffect(() => {
    loadTicket();
  }, []);

  const handleCopyInvite = async () => {
    if (!inviteCode) return;
    await navigator.clipboard.writeText(inviteCode);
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
      const parsed = decodeInviteCode(raw);
      const added = await rustCore.importContactTicket(parsed);
      await onContactsChanged();
      setImportInput("");
      setStatus(
        `Added ${added.identity.display_name || added.identity.peer_id.slice(0, 12)}. You can now start an encrypted chat.`
      );
    } catch (err) {
      setError(
        `Could not verify invite code. Make sure you pasted the full descord1:... code or ticket JSON. (${String(err)})`
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5">
        <span className="text-base font-semibold text-white">
          Contacts &amp; Invite Codes
        </span>
        <span className="rounded bg-dc-bg-darkest px-2.5 py-1 text-xs font-medium text-dc-text-muted">
          No Central Server · Direct P2P
        </span>
      </div>

      <div className="flex-1 overflow-y-auto p-6">
        <div className="mx-auto max-w-4xl space-y-6">
          {/* Guided 3-step onboarding when the user has no contacts yet */}
          {contacts.length === 0 && (
            <section className="rounded-xl border border-dc-brand/40 bg-dc-brand/15 p-5">
              <h2 className="text-sm font-bold text-white">
                Getting Started in 3 Steps
              </h2>
              <div className="mt-3 grid gap-3 sm:grid-cols-3 text-xs text-dc-text-normal">
                <div className="rounded-lg bg-dc-bg-darkest/80 p-3">
                  <div className="font-bold text-white">1. Copy your invite code</div>
                  <p className="mt-1 text-dc-text-muted">
                    Send your single-line <code className="text-white">descord1:</code> code to a friend over any channel.
                  </p>
                </div>
                <div className="rounded-lg bg-dc-bg-darkest/80 p-3">
                  <div className="font-bold text-white">2. Paste theirs below</div>
                  <p className="mt-1 text-dc-text-muted">
                    Descord verifies their cryptographic signature automatically before saving.
                  </p>
                </div>
                <div className="rounded-lg bg-dc-bg-darkest/80 p-3">
                  <div className="font-bold text-white">3. Chat or create a group</div>
                  <p className="mt-1 text-dc-text-muted">
                    Messages travel peer-to-peer, end-to-end encrypted. No central server can read them.
                  </p>
                </div>
              </div>
            </section>
          )}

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

          {/* Share My Invite Code */}
          <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-bold text-white">
                  Your Invite Code
                </h2>
                <p className="text-xs text-dc-text-muted mt-0.5">
                  Share this code with someone you trust so they can message you directly.
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={loadTicket}
                  className="rounded-lg bg-dc-bg-darkest px-3 py-1.5 text-xs font-semibold text-dc-text-normal hover:bg-dc-bg-hover cursor-pointer"
                >
                  Refresh
                </button>
                <button
                  type="button"
                  onClick={handleCopyInvite}
                  className="rounded-lg bg-dc-brand px-4 py-1.5 text-xs font-semibold text-white hover:bg-dc-brand-hover cursor-pointer"
                >
                  {copied ? "Copied!" : "Copy Invite Code"}
                </button>
              </div>
            </div>

            <div className="rounded-lg bg-dc-bg-darkest px-3.5 py-2.5 font-mono text-xs text-dc-text-normal break-all select-all">
              {inviteCode ? `${inviteCode.slice(0, 96)}...` : "Generating invite code..."}
            </div>

            <div>
              <button
                type="button"
                onClick={() => setShowRawJson((v) => !v)}
                className="text-xs font-medium text-dc-text-link hover:underline cursor-pointer"
              >
                {showRawJson ? "Hide technical details (JSON)" : "Show technical details (JSON)"}
              </button>
              {showRawJson && ticket && (
                <pre className="mt-2 max-h-44 overflow-auto rounded-lg bg-dc-bg-darkest p-3 font-mono text-xs text-dc-text-muted">
                  {JSON.stringify(ticket, null, 2)}
                </pre>
              )}
            </div>
          </section>

          {/* Add a Friend */}
          <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
            <div>
              <h2 className="text-sm font-bold text-white">
                Add a Contact
              </h2>
              <p className="text-xs text-dc-text-muted mt-0.5">
                Paste a friend&apos;s <code className="text-white">descord1:...</code> invite code (raw JSON tickets also work).
              </p>
            </div>
            <form onSubmit={handleImport} className="flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={importInput}
                onChange={(e) => setImportInput(e.target.value)}
                placeholder="Paste descord1:... invite code here"
                className="flex-1 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3.5 py-2.5 font-mono text-xs text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
              />
              <button
                type="submit"
                disabled={!importInput.trim() || busy}
                className="rounded-lg bg-dc-green px-4 py-2.5 text-xs font-semibold text-white hover:bg-dc-green-hover disabled:opacity-40 cursor-pointer whitespace-nowrap"
              >
                {busy ? "Verifying..." : "Add Contact"}
              </button>
            </form>
          </section>

          {/* Contacts List */}
          <section className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5 space-y-3">
            <h2 className="text-sm font-bold text-white">
              Your Contacts ({contacts.length})
            </h2>
            {contacts.length === 0 ? (
              <p className="text-xs text-dc-text-muted">
                No contacts yet. Once you add someone above, they will appear here and in your sidebar.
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
                        <div className="truncate text-xs text-dc-text-muted">
                          {c.endpoint?.startsWith("libp2p://")
                            ? "Internet P2P (libp2p)"
                            : c.endpoint || "Verified local contact"}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onOpenChat(c.identity.peer_id)}
                        className="ml-3 rounded-lg bg-dc-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-brand-hover cursor-pointer"
                      >
                        Open Chat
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
