import { useState, type FormEvent } from "react";
import type { GroupInfo } from "../../lib/tauri";
import { UnreadBadge } from "./UnreadBadge";

interface ServerListProps {
  groups: GroupInfo[];
  unread: Record<string, number>;
  activeGroupId: string | null;
  isHomeActive: boolean;
  onHomeClick: () => void;
  onSelectGroup: (groupId: string) => void;
  onCreateGroup: (name: string) => Promise<void>;
}

export function ServerList({
  groups,
  unread,
  activeGroupId,
  isHomeActive,
  onHomeClick,
  onSelectGroup,
  onCreateGroup,
}: ServerListProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [groupName, setGroupName] = useState("");
  const [creating, setCreating] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmed = groupName.trim();
    if (!trimmed || creating) return;
    setCreating(true);
    try {
      await onCreateGroup(trimmed);
      setGroupName("");
      setModalOpen(false);
    } finally {
      setCreating(false);
    }
  };

  return (
    <>
      <nav
        aria-label="Spaces"
        className="flex w-[72px] flex-shrink-0 flex-col items-center gap-2.5 bg-dc-bg-darkest py-3 border-r border-dc-border-subtle"
      >
        <button
          type="button"
          title="Direct Messages & Contacts"
          onClick={onHomeClick}
          className={`flex h-12 w-12 items-center justify-center rounded-2xl text-sm font-bold transition-all cursor-pointer ${
            isHomeActive
              ? "bg-dc-brand text-white"
              : "bg-dc-bg-sidebar text-dc-text-normal hover:bg-dc-brand/70 hover:text-white"
          }`}
        >
          D
        </button>

        <div className="h-px w-8 bg-dc-border-strong" />

        <div className="flex flex-1 flex-col items-center gap-2 overflow-y-auto py-1">
          {groups.map((g) => {
            const active = activeGroupId === g.group_id;
            const initials = g.name.slice(0, 2).toUpperCase();
            return (
              <button
                key={g.group_id}
                type="button"
                title={`${g.name} (Epoch ${g.epoch})`}
                onClick={() => onSelectGroup(g.group_id)}
                className={`relative flex h-12 w-12 flex-shrink-0 items-center justify-center rounded-2xl text-xs font-bold transition-all cursor-pointer ${
                  active
                    ? "bg-dc-brand text-white ring-2 ring-white/40"
                    : "bg-dc-bg-sidebar text-dc-text-normal hover:bg-dc-brand/70 hover:text-white"
                }`}
              >
                {initials}
                <span className="absolute -right-1 -top-1">
                  <UnreadBadge count={unread[g.group_id] ?? 0} />
                </span>
              </button>
            );
          })}

          <button
            type="button"
            title="Create Encrypted Group"
            onClick={() => setModalOpen(true)}
            className="flex h-12 w-12 items-center justify-center rounded-2xl border border-dashed border-dc-border-strong bg-dc-bg-sidebar text-xl font-semibold text-dc-green hover:bg-dc-green hover:text-white transition-colors cursor-pointer"
          >
            +
          </button>
        </div>
      </nav>

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <form
            onSubmit={handleSubmit}
            className="w-full max-w-sm rounded-xl border border-dc-border-strong bg-dc-bg-sidebar p-6 space-y-4 shadow-2xl"
          >
            <div>
              <h2 className="text-lg font-bold text-white">
                New Encrypted Group
              </h2>
              <p className="mt-1 text-xs text-dc-text-muted">
                Creates an epoch-based encrypted channel stored in your local vault.
              </p>
            </div>
            <input
              type="text"
              value={groupName}
              onChange={(e) => setGroupName(e.target.value)}
              placeholder="Channel name (e.g. Core Ops)"
              autoFocus
              className="w-full rounded-lg border border-dc-border-subtle bg-dc-bg-input px-3 py-2 text-sm text-white placeholder:text-dc-text-faint outline-none focus:border-dc-brand"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-lg bg-dc-bg-darkest px-3.5 py-2 text-xs font-semibold text-dc-text-normal hover:bg-dc-bg-hover cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={!groupName.trim() || creating}
                className="rounded-lg bg-dc-brand px-4 py-2 text-xs font-semibold text-white hover:bg-dc-brand-hover disabled:opacity-40 cursor-pointer"
              >
                {creating ? "Creating..." : "Create"}
              </button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}
