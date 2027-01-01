import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  rustCore,
  type MessageDeliveryStatus,
  type StealthAnnouncement,
  type StoredContact,
  type StoredMessage,
} from "../lib/tauri";

interface ChatPageProps {
  peerId: string;
  contact: StoredContact | null;
  /** Set when this person wrote to us but is not a contact yet. */
  request?: StoredContact | null;
  onRequestHandled?: (accepted: boolean) => void;
}

const STEALTH_NOTICE_PREFIX = "[ERC-5564 Stealth Payment Notice]";

function parseStealthNotice(content: string): StealthAnnouncement | null {
  if (!content.startsWith(STEALTH_NOTICE_PREFIX)) return null;
  const addrMatch = content.match(/address=(\S+)/);
  const ephMatch = content.match(/ephemeral=(\S+)/);
  const tagMatch = content.match(/view_tag=(\d+)/);
  const metaMatch = content.match(/meta=(.+)$/);
  if (!addrMatch || !ephMatch || !tagMatch) return null;

  const metaVal = metaMatch?.[1]?.trim();
  return {
    scheme_id: 1,
    stealth_address: addrMatch[1],
    ephemeral_pub_key: ephMatch[1],
    view_tag: Number(tagMatch[1]) || 0,
    metadata: metaVal && metaVal !== "-" ? metaVal : null,
  };
}

export function ChatPage({
  peerId,
  contact,
  request = null,
  onRequestHandled,
}: ChatPageProps) {
  const [messages, setMessages] = useState<StoredMessage[]>([]);
  const [draft, setDraft] = useState("");
  const [requestBusy, setRequestBusy] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Contextual In-Chat Private Payment composer
  const [payOpen, setPayOpen] = useState(false);
  const [payMetaUri, setPayMetaUri] = useState("");
  const [payHint, setPayHint] = useState("10 USDC");
  const [payBusy, setPayBusy] = useState(false);

  const endRef = useRef<HTMLDivElement>(null);
  const peerLabel =
    (contact ?? request)?.identity.display_name || peerId.slice(0, 12);

  useEffect(() => {
    setError(null);
    setPayOpen(false);
    rustCore
      .getMessages(peerId)
      .then(setMessages)
      .catch((err) => setError(String(err)));

    const unlistenIncoming = rustCore.onIncomingMessage((msg) => {
      if (msg.peer_id !== peerId) return;
      setMessages((prev) =>
        prev.some((m) => m.id === msg.id) ? prev : [...prev, msg]
      );
    });
    const unlistenStatus = rustCore.onMessageStatusUpdated((updated) => {
      if (updated.peer_id !== peerId) return;
      // The update can arrive before the reply to sendP2pMessage.
      setMessages((prev) =>
        prev.some((m) => m.id === updated.id)
          ? prev.map((m) => (m.id === updated.id ? updated : m))
          : [...prev, updated]
      );
    });
    return () => {
      unlistenIncoming();
      unlistenStatus();
    };
  }, [peerId]);

  const handleRetryQueued = async () => {
    if (retrying) return;
    setRetrying(true);
    try {
      await rustCore.retryQueuedMessages(peerId);
      const refreshed = await rustCore.getMessages(peerId);
      setMessages(refreshed);
    } catch (err) {
      setError(String(err));
    } finally {
      setRetrying(false);
    }
  };

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  const handleSend = async (e: FormEvent) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text) return;
    setError(null);
    setDraft("");
    try {
      const saved = await rustCore.sendP2pMessage(peerId, text);
      setMessages((prev) =>
        prev.some((m) => m.id === saved.id) ? prev : [...prev, saved]
      );
    } catch (err) {
      setError(String(err));
      setDraft((current) => current || text);
    }
  };

  const handleRequest = async (accept: boolean) => {
    if (requestBusy) return;
    setError(null);
    setRequestBusy(true);
    try {
      if (accept) await rustCore.acceptMessageRequest(peerId);
      else await rustCore.deleteMessageRequest(peerId);
      onRequestHandled?.(accept);
    } catch (err) {
      setError(String(err));
    } finally {
      setRequestBusy(false);
    }
  };

  const handleSendStealthNotice = async (e: FormEvent) => {
    e.preventDefault();
    const uri = payMetaUri.trim();
    if (!uri || payBusy) return;
    setError(null);
    setPayBusy(true);
    try {
      await rustCore.sendStealthPaymentNotice(
        peerId,
        uri,
        payHint.trim() || undefined
      );
      const updated = await rustCore.getMessages(peerId);
      setMessages(updated);
      setPayOpen(false);
      setPayMetaUri("");
    } catch (err) {
      setError(String(err));
    } finally {
      setPayBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col">
      {/* Header */}
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5">
        <div className="flex items-center gap-2.5">
          <span className="text-base font-semibold text-white">
            @{peerLabel}
          </span>
          <span className="font-mono text-xs text-dc-text-muted">
            {peerId.slice(0, 12)}...
          </span>
        </div>
        <div className="flex items-center gap-2">
          {!request && (
            <button
              type="button"
              onClick={() => setPayOpen((v) => !v)}
              className="rounded-lg bg-dc-green px-3 py-1 text-xs font-semibold text-white hover:bg-dc-green-hover cursor-pointer"
            >
              {payOpen ? "Close Payment" : "Pay Privately"}
            </button>
          )}
          <span className="rounded bg-dc-brand/25 px-2.5 py-1 text-xs font-semibold text-white">
            E2EE P2P
          </span>
        </div>
      </div>

      {/* Inline Private Payment Drawer */}
      {payOpen && (
        <form
          onSubmit={handleSendStealthNotice}
          className="border-b border-dc-border-subtle bg-dc-bg-sidebar px-5 py-4 space-y-3"
        >
          <div>
            <h3 className="text-xs font-bold uppercase tracking-wide text-white">
              Send Private Stealth Payment Notice to @{peerLabel}
            </h3>
            <p className="text-xs text-dc-text-muted mt-0.5">
              Derives a fresh one-time ERC-5564 address and shares the payment notice inside this encrypted chat.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            <input
              type="text"
              value={payMetaUri}
              onChange={(e) => setPayMetaUri(e.target.value)}
              placeholder="Recipient st:eth:0x... stealth meta-address"
              className="md:col-span-2 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 font-mono text-xs text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
            />
            <div className="flex gap-2">
              <input
                type="text"
                value={payHint}
                onChange={(e) => setPayHint(e.target.value)}
                placeholder="Note (e.g. 25 USDC)"
                className="flex-1 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 text-xs text-white placeholder:text-dc-text-faint outline-none"
              />
              <button
                type="submit"
                disabled={!payMetaUri.trim() || payBusy}
                className="rounded-lg bg-dc-green px-3.5 py-2 text-xs font-semibold text-white hover:bg-dc-green-hover disabled:opacity-40 cursor-pointer whitespace-nowrap"
              >
                {payBusy ? "Sending..." : "Send Notice"}
              </button>
            </div>
          </div>
        </form>
      )}

      {error && (
        <div className="border-b border-dc-red/40 bg-red-950/60 px-5 py-2 text-xs text-red-100">
          {error}
        </div>
      )}

      {/* Message Feed */}
      <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3">
        {messages.length === 0 ? (
          <div className="rounded-xl border border-dc-border-subtle bg-dc-bg-sidebar p-5">
            <h2 className="text-sm font-bold text-white">
              Encrypted P2P chat with {peerLabel}
            </h2>
            <p className="mt-1 text-xs text-dc-text-muted">
              Messages are end-to-end encrypted with Sealed Sender and sent peer-to-peer over libp2p. Use{" "}
              <strong className="text-white">Pay Privately</strong> above to send an unlinkable stealth payment notice.
            </p>
          </div>
        ) : (
          messages.map((m) => {
            const stealthNotice = parseStealthNotice(m.content);
            return (
              <div key={m.id} className="flex items-start gap-3">
                <div className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full bg-dc-brand text-xs font-bold text-white">
                  {(m.outgoing ? "Y" : peerLabel[0]).toUpperCase()}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-white">
                      {m.outgoing ? "You" : peerLabel}
                    </span>
                    <span className="text-xs text-dc-text-muted">
                      {new Date(m.timestamp).toLocaleTimeString()}
                    </span>
                    {m.outgoing && (
                      <DeliveryBadge
                        status={m.delivery_status ?? "sent"}
                        retrying={retrying}
                        onRetry={handleRetryQueued}
                      />
                    )}
                  </div>
                  {stealthNotice ? (
                    <StealthPaymentCard
                      notice={stealthNotice}
                      outgoing={m.outgoing}
                    />
                  ) : (
                    <p className="mt-0.5 text-sm text-dc-text-normal whitespace-pre-wrap break-words">
                      {m.content}
                    </p>
                  )}
                </div>
              </div>
            );
          })
        )}
        <div ref={endRef} />
      </div>

      {request && (
        <div className="flex-shrink-0 border-t border-dc-border-subtle bg-dc-bg-sidebar px-5 py-4">
          <h2 className="text-sm font-bold text-white">
            {peerLabel} is not in your contacts
          </h2>
          <p className="mt-1 text-xs text-dc-text-muted">
            Anyone can choose any name: accept only if you know who this is.
            {!request.endpoint &&
              " Their version of Descord did not send an address, so to reply you also need their invite code."}
          </p>
          <div className="mt-3 flex gap-2">
            <button
              type="button"
              disabled={requestBusy}
              onClick={() => handleRequest(true)}
              className="rounded-lg bg-dc-brand px-4 py-2 text-xs font-semibold text-white hover:bg-dc-brand-hover disabled:opacity-40 cursor-pointer"
            >
              Accept
            </button>
            <button
              type="button"
              disabled={requestBusy}
              onClick={() => handleRequest(false)}
              className="rounded-lg bg-dc-bg-darkest px-4 py-2 text-xs font-semibold text-dc-text-normal hover:bg-dc-bg-hover disabled:opacity-40 cursor-pointer"
            >
              Delete messages
            </button>
          </div>
        </div>
      )}

      {/* Composer */}
      {!request && (
      <form onSubmit={handleSend} className="flex-shrink-0 px-5 pb-4 pt-2">
        <div className="flex items-center gap-2 rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3.5 py-2">
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={`Message @${peerLabel} (E2EE)`}
            className="flex-1 bg-transparent text-sm text-white placeholder:text-dc-text-faint outline-none"
          />
          <button
            type="submit"
            disabled={!draft.trim()}
            className="rounded-lg bg-dc-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-dc-brand-hover disabled:opacity-40 cursor-pointer"
          >
            Send
          </button>
        </div>
      </form>
      )}
    </div>
  );
}

function DeliveryBadge({
  status,
  retrying,
  onRetry,
}: {
  status: MessageDeliveryStatus;
  retrying: boolean;
  onRetry: () => void;
}) {
  if (status === "sent") {
    return (
      <span className="rounded bg-green-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-green-200">
        Sent
      </span>
    );
  }
  if (status === "sending") {
    return (
      <span className="rounded bg-dc-bg-hover px-1.5 py-0.5 text-[10px] font-semibold text-dc-text-muted">
        Sending...
      </span>
    );
  }
  if (status === "queued") {
    return (
      <span className="inline-flex items-center gap-1.5">
        <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-200">
          Waiting · contact offline
        </span>
        <button
          type="button"
          disabled={retrying}
          onClick={onRetry}
          className="text-[11px] font-semibold text-dc-text-link hover:underline disabled:opacity-40 cursor-pointer"
        >
          {retrying ? "Retrying..." : "Retry now"}
        </button>
      </span>
    );
  }
  // No longer in the queue, so there is nothing to retry: it has to be written again.
  return (
    <span className="rounded bg-red-500/25 px-1.5 py-0.5 text-[10px] font-semibold text-red-200">
      Not delivered · send it again
    </span>
  );
}

function StealthPaymentCard({
  notice,
  outgoing,
}: {
  notice: StealthAnnouncement;
  outgoing: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const [showDetails, setShowDetails] = useState(false);
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(notice.stealth_address);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const handleVerify = async () => {
    try {
      const owned = await rustCore.scanStealthAnnouncements([notice]);
      setVerifyMsg(
        owned.length > 0
          ? "Owned by your local vault (private key derivable)."
          : "Not owned by this vault."
      );
    } catch (err) {
      setVerifyMsg(String(err));
    }
  };

  return (
    <div className="mt-1.5 max-w-lg rounded-xl border border-dc-green/40 bg-dc-bg-sidebar p-3.5 space-y-2 text-xs">
      <div className="flex items-center justify-between gap-2">
        <span className="font-bold text-white">
          {outgoing ? "Stealth Address Shared (Notice Only)" : "Stealth Notice Received (Off-Chain)"}
          {notice.metadata ? ` · ${notice.metadata}` : ""}
        </span>
        <span className="rounded bg-dc-green/20 px-2 py-0.5 text-[10px] font-bold uppercase text-green-200">
          ERC-5564
        </span>
      </div>
      <p className="text-[11px] text-dc-text-muted">
        Off-chain payment notice only — send on-chain ETH/tokens separately from Private Wallet.
      </p>

      <div className="rounded-lg bg-dc-bg-darkest px-3 py-2 font-mono text-xs text-dc-text-normal break-all">
        {notice.stealth_address}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={handleCopy}
          className="rounded-lg bg-dc-bg-darkest px-2.5 py-1 text-xs font-semibold text-white hover:bg-dc-bg-hover cursor-pointer"
        >
          {copied ? "Copied!" : "Copy Address"}
        </button>
        {!outgoing && (
          <button
            type="button"
            onClick={handleVerify}
            className="rounded-lg bg-dc-brand px-2.5 py-1 text-xs font-semibold text-white hover:bg-dc-brand-hover cursor-pointer"
          >
            Verify with My Vault
          </button>
        )}
        <button
          type="button"
          onClick={() => setShowDetails((v) => !v)}
          className="text-xs font-medium text-dc-text-link hover:underline cursor-pointer"
        >
          {showDetails ? "Hide details" : "Technical details"}
        </button>
      </div>

      {verifyMsg && (
        <div className="text-xs font-medium text-green-200">{verifyMsg}</div>
      )}

      {showDetails && (
        <div className="rounded-lg bg-dc-bg-darkest p-2.5 font-mono text-[11px] text-dc-text-muted space-y-1 break-all">
          <div>View Tag: {notice.view_tag}</div>
          <div>Ephemeral PubKey: {notice.ephemeral_pub_key}</div>
        </div>
      )}
    </div>
  );
}
