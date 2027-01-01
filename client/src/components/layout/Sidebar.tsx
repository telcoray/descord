import { useAuth } from "../../context/AuthContext";
import type { StoredContact } from "../../lib/tauri";
import { UnreadBadge } from "./UnreadBadge";

export type NavView = "friends" | "chat" | "wallet" | "privacy" | "group";

interface SidebarProps {
  activeView: NavView;
  activeChatId: string | null;
  contacts: StoredContact[];
  requests: StoredContact[];
  unread: Record<string, number>;
  onNavigate: (view: NavView, chatId?: string) => void;
}

function PersonButton({
  person,
  unread,
  className,
  onClick,
}: {
  person: StoredContact;
  unread: number;
  className: string;
  onClick: () => void;
}) {
  const label =
    person.identity.display_name || person.identity.peer_id.slice(0, 12);
  return (
    <button type="button" onClick={onClick} className={className}>
      <span className="flex h-7 w-7 flex-shrink-0 items-center justify-center rounded-full bg-dc-brand text-xs font-bold text-white">
        {label[0].toUpperCase()}
      </span>
      <span className="min-w-0 flex-1 truncate text-left">{label}</span>
      <UnreadBadge count={unread} />
    </button>
  );
}

export function Sidebar({
  activeView,
  activeChatId,
  contacts,
  requests,
  unread,
  onNavigate,
}: SidebarProps) {
  const { identity, lockSession } = useAuth();

  const navBtnClass = (active: boolean) =>
    `flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors cursor-pointer ${
      active
        ? "bg-dc-bg-active text-white"
        : "text-dc-text-normal hover:bg-dc-bg-hover hover:text-white"
    }`;

  return (
    <aside className="flex w-60 flex-shrink-0 flex-col bg-dc-bg-sidebar border-r border-dc-border-subtle">
      <div className="flex h-12 items-center justify-between border-b border-dc-border-subtle px-4">
        <span className="text-sm font-bold tracking-wide text-white">
          Descord P2P
        </span>
        <span className="rounded bg-dc-green/20 px-2 py-0.5 text-[10px] font-bold uppercase text-dc-green">
          libp2p
        </span>
      </div>

      <div className="p-2.5 space-y-1">
        <button
          type="button"
          onClick={() => onNavigate("friends")}
          className={navBtnClass(activeView === "friends")}
        >
          <span>Contacts &amp; Tickets</span>
        </button>
        <button
          type="button"
          onClick={() => onNavigate("wallet")}
          className={navBtnClass(activeView === "wallet")}
        >
          <span>Wallet &amp; Shielded DeFi</span>
        </button>
        <button
          type="button"
          onClick={() => onNavigate("privacy")}
          className={navBtnClass(activeView === "privacy")}
        >
          <span>Privacy &amp; Tor</span>
        </button>
      </div>

      {requests.length > 0 && (
        <>
          <div className="px-4 pt-3 pb-1.5 text-[11px] font-bold uppercase tracking-wider text-dc-yellow">
            Message Requests ({requests.length})
          </div>
          <div className="max-h-40 flex-shrink-0 overflow-y-auto px-2.5 space-y-1">
            {requests.map((r) => (
              <PersonButton
                key={r.identity.peer_id}
                person={r}
                unread={unread[r.identity.peer_id] ?? 0}
                className={navBtnClass(
                  activeView === "chat" && activeChatId === r.identity.peer_id
                )}
                onClick={() => onNavigate("chat", r.identity.peer_id)}
              />
            ))}
          </div>
        </>
      )}

      <div className="px-4 pt-3 pb-1.5 text-[11px] font-bold uppercase tracking-wider text-dc-text-muted">
        Direct Messages ({contacts.length})
      </div>

      <div className="flex-1 overflow-y-auto px-2.5 space-y-1">
        {contacts.length === 0 ? (
          <p className="px-2 py-2 text-xs text-dc-text-muted">
            Import a Contact Ticket to start an E2EE chat.
          </p>
        ) : (
          contacts.map((c) => (
            <PersonButton
              key={c.identity.peer_id}
              person={c}
              unread={unread[c.identity.peer_id] ?? 0}
              className={navBtnClass(
                activeView === "chat" && activeChatId === c.identity.peer_id
              )}
              onClick={() => onNavigate("chat", c.identity.peer_id)}
            />
          ))
        )}
      </div>

      {/* Identity Footer */}
      {identity && (
        <div className="flex items-center justify-between gap-2 border-t border-dc-border-subtle bg-dc-bg-tertiary px-3 py-2.5">
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold text-white">
              {identity.display_name || "Local Peer"}
            </div>
            <div className="truncate font-mono text-[11px] text-dc-text-muted">
              {identity.peer_id.slice(0, 14)}...
            </div>
          </div>
          <button
            type="button"
            onClick={lockSession}
            title="Lock session view"
            className="rounded bg-dc-bg-darkest px-2.5 py-1 text-xs font-semibold text-dc-text-normal hover:bg-dc-bg-hover hover:text-white cursor-pointer"
          >
            Lock
          </button>
        </div>
      )}
    </aside>
  );
}
