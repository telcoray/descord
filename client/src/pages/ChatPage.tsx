import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  rustCore,
  type StoredContact,
  type StoredMessage,
} from "../lib/tauri";

interface ChatPageProps {
  peerId: string;
  contact: StoredContact | null;
}

export function ChatPage({ peerId, contact }: ChatPageProps) {
  const [messages, setMessages] = useState<StoredMessage[]>([]);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const endRef = useRef<HTMLDivElement>(null);

  const peerLabel = contact?.identity.display_name || peerId.slice(0, 12);

  useEffect(() => {
    setError(null);
    rustCore
      .getMessages(peerId)
      .then(setMessages)
      .catch((err) => setError(String(err)));

    const unlisten = rustCore.onIncomingMessage((msg) => {
      if (msg.peer_id !== peerId) return;
      setMessages((prev) =>
        prev.some((m) => m.id === msg.id) ? prev : [...prev, msg]
      );
    });
    return unlisten;
  }, [peerId]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  const handleSend = async (e: FormEvent) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || sending) return;
    setError(null);
    setSending(true);
    try {
      const saved = await rustCore.sendP2pMessage(peerId, text);
      setMessages((prev) =>
        prev.some((m) => m.id === saved.id) ? prev : [...prev, saved]
      );
      setDraft("");
    } catch (err) {
      setError(String(err));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5">
        <div className="flex items-center gap-2.5">
          <span className="text-base font-semibold text-white">
            @{peerLabel}
          </span>
          <span className="font-mono text-xs text-dc-text-muted">
            {peerId.slice(0, 12)}...
          </span>
        </div>
        <span className="rounded bg-dc-brand/25 px-2.5 py-1 text-xs font-semibold text-white">
          Sealed Sender · E2EE P2P
        </span>
      </div>

      {error && (
        <div className="border-b border-dc-red/40 bg-red-950/60 px-5 py-2 text-xs text-red-100">
          {error}
        </div>
      )}

      <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3">
        {messages.length === 0 ? (
          <div className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5">
            <h2 className="text-sm font-bold text-white">
              Encrypted P2P chat with {peerLabel}
            </h2>
            <p className="mt-1 text-xs text-dc-text-muted">
              Messages are sealed with X25519 + ChaCha20-Poly1305 + Ed25519 and routed directly over Iroh QUIC (or Tor SOCKS5).
            </p>
          </div>
        ) : (
          messages.map((m) => (
            <div key={m.id} className="flex items-start gap-3">
              <div className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full bg-dc-brand text-xs font-bold text-white">
                {(m.outgoing ? "Y" : peerLabel[0]).toUpperCase()}
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-baseline gap-2">
                  <span className="text-sm font-semibold text-white">
                    {m.outgoing ? "You" : peerLabel}
                  </span>
                  <span className="text-xs text-dc-text-muted">
                    {new Date(m.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <p className="mt-0.5 text-sm text-dc-text-normal whitespace-pre-wrap break-words">
                  {m.content}
                </p>
              </div>
            </div>
          ))
        )}
        <div ref={endRef} />
      </div>

      <form onSubmit={handleSend} className="flex-shrink-0 px-5 pb-4 pt-2">
        <div className="flex items-center gap-2 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3.5 py-2">
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={`Message @${peerLabel} (E2EE)`}
            disabled={sending}
            className="flex-1 bg-transparent text-sm text-white placeholder:text-dc-text-faint outline-none"
          />
          <button
            type="submit"
            disabled={!draft.trim() || sending}
            className="rounded-lg bg-dc-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-brand-hover disabled:opacity-40 cursor-pointer"
          >
            {sending ? "Sending..." : "Send"}
          </button>
        </div>
      </form>
    </div>
  );
}
