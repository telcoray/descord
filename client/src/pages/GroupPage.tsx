import { useEffect, useRef, useState } from "react";
import {
  isTauriRuntime,
  rustCore,
  type GroupInfo,
  type StoredContact,
  type StoredGroupMessage,
} from "../lib/tauri";

interface GroupPageProps {
  group: GroupInfo;
  onGroupUpdated?: (group: GroupInfo) => void;
}

export function GroupPage({ group, onGroupUpdated }: GroupPageProps) {
  const [messages, setMessages] = useState<StoredGroupMessage[]>([]);
  const [contacts, setContacts] = useState<StoredContact[]>([]);
  const [selfPeerId, setSelfPeerId] = useState<string | null>(null);
  const [selectedPeerId, setSelectedPeerId] = useState("");
  const [showMembers, setShowMembers] = useState(false);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const endRef = useRef<HTMLDivElement>(null);

  const members = Object.values(group.members);
  const availableContacts = contacts.filter(
    (c) => !group.members[c.identity.peer_id]
  );

  useEffect(() => {
    if (!isTauriRuntime()) return;
    rustCore
      .getIdentity()
      .then((id) => setSelfPeerId(id.peer_id))
      .catch(console.error);
    rustCore.listContacts().then(setContacts).catch(console.error);
  }, []);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    rustCore
      .getGroupMessages(group.group_id)
      .then(setMessages)
      .catch((err) => setError(String(err)));

    const unlisten = rustCore.onIncomingGroupMessage((incoming) => {
      if (incoming.group_id !== group.group_id) return;
      setMessages((prev) =>
        prev.some((m) => m.id === incoming.id) ? prev : [...prev, incoming]
      );
    });
    return unlisten;
  }, [group.group_id]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  const resolveSenderName = (peerId: string) => {
    if (peerId === selfPeerId) return "You";
    const member = group.members[peerId];
    return member?.display_name || peerId.slice(0, 12);
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || busy) return;
    setError(null);
    setBusy(true);
    try {
      const saved = await rustCore.sendGroupMessage(group.group_id, text);
      setMessages((prev) =>
        prev.some((m) => m.id === saved.id) ? prev : [...prev, saved]
      );
      setDraft((current) => (current.trim() === text ? "" : current));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleAddMember = async () => {
    if (!selectedPeerId || busy) return;
    setError(null);
    setBusy(true);
    try {
      const updated = await rustCore.addGroupMember(
        group.group_id,
        selectedPeerId
      );
      onGroupUpdated?.(updated);
      setSelectedPeerId("");
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveMember = async (peerId: string) => {
    if (busy) return;
    setError(null);
    setBusy(true);
    try {
      const updated = await rustCore.removeGroupMember(group.group_id, peerId);
      onGroupUpdated?.(updated);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col">
      {/* Header */}
      <div className="flex h-12 flex-shrink-0 items-center justify-between border-b border-dc-border-subtle px-5 shadow-[0_1px_0_rgba(0,0,0,0.16)]">
        <div className="flex items-center gap-2.5 text-white">
          <span className="text-lg font-bold text-[#C5D0DC]">#</span>
          <span className="text-base font-semibold">{group.name}</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="rounded bg-dc-brand/25 px-2.5 py-1 text-xs font-semibold text-[#DCE4EC]">
            Epoch {group.epoch}
          </span>
          <button
            type="button"
            onClick={() => setShowMembers((v) => !v)}
            className="rounded bg-dc-bg-darkest px-2.5 py-1 text-xs font-medium text-[#DCE4EC] hover:bg-dc-bg-hover transition-colors cursor-pointer"
          >
            {members.length} {members.length === 1 ? "Member" : "Members"}
          </button>
        </div>
      </div>

      {/* Collapsible Member Management Drawer */}
      {showMembers && (
        <div className="border-b border-dc-border-subtle bg-dc-bg-sidebar px-5 py-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-bold uppercase tracking-wide text-white">
                Active Epoch Members ({members.length})
              </h3>
              <p className="text-xs text-[#C5D0DC]">
                Adding or removing a member rotates the epoch secret and broadcasts encrypted shares over P2P.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <select
                value={selectedPeerId}
                onChange={(e) => setSelectedPeerId(e.target.value)}
                disabled={availableContacts.length === 0 || busy}
                className="rounded bg-dc-bg-darkest px-3 py-1.5 text-xs text-[#DCE4EC] border border-dc-border-subtle outline-none"
              >
                <option value="">
                  {availableContacts.length === 0
                    ? "No contacts available to add"
                    : "Select contact to add..."}
                </option>
                {availableContacts.map((c) => (
                  <option key={c.identity.peer_id} value={c.identity.peer_id}>
                    {c.identity.display_name || c.identity.peer_id.slice(0, 12)}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={handleAddMember}
                disabled={!selectedPeerId || busy}
                className="rounded bg-dc-brand px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-40 cursor-pointer"
              >
                Add & Rotate
              </button>
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            {members.map((m) => (
              <div
                key={m.peer_id}
                className="flex items-center justify-between rounded bg-dc-bg-darkest px-3 py-2"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <div className="flex h-7 w-7 flex-shrink-0 items-center justify-center rounded-full bg-dc-brand text-xs font-bold text-white">
                    {(m.display_name || m.peer_id)[0].toUpperCase()}
                  </div>
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium text-white">
                      {m.display_name || m.peer_id.slice(0, 12)}
                      {m.peer_id === selfPeerId && " (You)"}
                    </div>
                    <div className="truncate text-xs font-mono text-[#C5D0DC]">
                      {m.peer_id}
                    </div>
                  </div>
                </div>
                {m.peer_id !== selfPeerId && (
                  <button
                    type="button"
                    onClick={() => handleRemoveMember(m.peer_id)}
                    disabled={busy}
                    className="ml-2 rounded bg-red-500/20 px-2 py-1 text-xs font-semibold text-red-200 hover:bg-red-500/35 disabled:opacity-40 cursor-pointer"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {error && (
        <div className="border-b border-red-500/40 bg-red-950/60 px-5 py-2 text-xs text-red-100">
          {error}
        </div>
      )}

      {/* Message Feed */}
      <div className="flex-1 overflow-y-auto px-5 py-4 space-y-3">
        {messages.length === 0 ? (
          <div className="rounded-lg border border-dc-border-subtle bg-dc-bg-sidebar p-5">
            <h2 className="text-sm font-bold text-white mb-1">
              Welcome to #{group.name}
            </h2>
            <p className="text-xs text-[#C5D0DC] leading-relaxed">
              Messages here are encrypted per-generation under Epoch {group.epoch} and signed with Ed25519.
              Use the Members button above to invite P2P contacts.
            </p>
          </div>
        ) : (
          messages.map((m) => (
            <div key={m.id} className="flex items-start gap-3">
              <div className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full bg-dc-brand text-xs font-bold text-white">
                {resolveSenderName(m.sender_peer_id)[0].toUpperCase()}
              </div>
              <div className="min-w-0 flex-1">
                <div className="flex items-baseline gap-2">
                  <span className="text-sm font-semibold text-white">
                    {resolveSenderName(m.sender_peer_id)}
                  </span>
                  <span className="text-xs text-[#C5D0DC]">
                    Epoch {m.epoch} · {new Date(m.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <p className="mt-0.5 text-sm text-[#DCE4EC] whitespace-pre-wrap break-words">
                  {m.content}
                </p>
              </div>
            </div>
          ))
        )}
        <div ref={endRef} />
      </div>

      {/* Composer */}
      <form
        onSubmit={handleSend}
        className="flex-shrink-0 px-5 pb-4 pt-2"
      >
        <div className="flex items-center gap-2 rounded-lg bg-dc-bg-darkest px-3.5 py-2 border border-dc-border-subtle">
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={`Message #${group.name} (E2EE Epoch ${group.epoch})`}
            className="flex-1 bg-transparent text-sm text-white placeholder:text-[#C5D0DC] outline-none"
          />
          <button
            type="submit"
            disabled={!draft.trim() || busy}
            className="rounded bg-dc-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-40 cursor-pointer"
          >
            Send
          </button>
        </div>
      </form>
    </div>
  );
}
