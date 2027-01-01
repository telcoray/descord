import { useCallback, useEffect, useRef, useState } from "react";
import { ServerList } from "./ServerList";
import { Sidebar, type NavView } from "./Sidebar";
import { FriendsPage } from "../../pages/FriendsPage";
import { ChatPage } from "../../pages/ChatPage";
import { WalletDeFiPage } from "../../pages/WalletDeFiPage";
import { PrivacySettingsPage } from "../../pages/PrivacySettingsPage";
import { GroupPage } from "../../pages/GroupPage";
import {
  isTauriRuntime,
  rustCore,
  setWindowTitle,
  type GroupInfo,
  type StoredContact,
} from "../../lib/tauri";

interface Toast {
  id: string;
  chatId: string;
  isGroup: boolean;
  title: string;
  text: string;
}

const WINDOW_TITLE = "Descord";
const MAX_TOASTS = 3;
const TOAST_MS = 6000;

export function AppLayout() {
  const [activeView, setActiveView] = useState<NavView>("friends");
  const [activeChatId, setActiveChatId] = useState<string | null>(null);
  const [contacts, setContacts] = useState<StoredContact[]>([]);
  const [groups, setGroups] = useState<GroupInfo[]>([]);
  const [activeGroupId, setActiveGroupId] = useState<string | null>(null);
  const [requests, setRequests] = useState<StoredContact[]>([]);
  // Unread messages by contact or group id, since the app was opened.
  const [unread, setUnread] = useState<Record<string, number>>({});
  const [toasts, setToasts] = useState<Toast[]>([]);

  const refreshContacts = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      setContacts(await rustCore.listContacts());
      setRequests(await rustCore.listMessageRequests());
    } catch (err) {
      console.error(err);
    }
  }, []);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    refreshContacts();
    rustCore.listGroups().then(setGroups).catch(console.error);

    const unlistenGroups = rustCore.onGroupUpdated((updated) => {
      setGroups((prev) => {
        const exists = prev.some((g) => g.group_id === updated.group_id);
        return exists
          ? prev.map((g) => (g.group_id === updated.group_id ? updated : g))
          : [...prev, updated];
      });
    });

    return unlistenGroups;
  }, [refreshContacts]);

  const markRead = useCallback((chatId: string | null) => {
    if (!chatId) return;
    setUnread((prev) => {
      if (!prev[chatId]) return prev;
      const next = { ...prev };
      delete next[chatId];
      return next;
    });
    setToasts((prev) => prev.filter((t) => t.chatId !== chatId));
  }, []);

  const handleNavigate = (view: NavView, chatId?: string) => {
    setActiveView(view);
    if (chatId) {
      setActiveChatId(chatId);
      markRead(chatId);
    }
    if (view !== "group") setActiveGroupId(null);
  };

  const handleSelectGroup = (groupId: string) => {
    markRead(groupId);
    setActiveGroupId(groupId);
    setActiveView("group");
  };

  const handleCreateGroup = async (name: string) => {
    if (!isTauriRuntime()) return;
    const id = `grp-${Date.now()}`;
    const created = await rustCore.createGroup(id, name);
    setGroups((prev) => [...prev, created]);
    setActiveGroupId(created.group_id);
    setActiveView("group");
  };

  const handleGroupUpdated = (updated: GroupInfo) => {
    setGroups((prev) =>
      prev.map((g) => (g.group_id === updated.group_id ? updated : g))
    );
  };

  const openChatId =
    activeView === "chat"
      ? activeChatId
      : activeView === "group"
        ? activeGroupId
        : null;

  // Event handlers are registered once, so they read the current state from here.
  const current = useRef({ openChatId, contacts, requests, groups });
  useEffect(() => {
    current.current = { openChatId, contacts, requests, groups };
  }, [openChatId, contacts, requests, groups]);

  useEffect(() => {
    const onFocus = () => markRead(openChatId);
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [openChatId, markRead]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    const notify = (toast: Toast) => {
      if (current.current.openChatId === toast.chatId && document.hasFocus()) {
        return;
      }
      setUnread((prev) => ({
        ...prev,
        [toast.chatId]: (prev[toast.chatId] ?? 0) + 1,
      }));
      setToasts((prev) => [...prev, toast].slice(-MAX_TOASTS));
      setTimeout(
        () => setToasts((prev) => prev.filter((t) => t.id !== toast.id)),
        TOAST_MS
      );
    };
    const nameOf = (list: StoredContact[], id: string) =>
      list.find((p) => p.identity.peer_id === id)?.identity.display_name ||
      id.slice(0, 12);

    const unlistenDirect = rustCore.onIncomingMessage((msg) => {
      const { contacts: known } = current.current;
      const isContact = known.some((c) => c.identity.peer_id === msg.peer_id);
      if (!isContact) refreshContacts();
      notify({
        id: msg.id,
        chatId: msg.peer_id,
        isGroup: false,
        title: isContact ? nameOf(known, msg.peer_id) : "New message request",
        text: msg.content,
      });
    });
    const unlistenGroup = rustCore.onIncomingGroupMessage((msg) => {
      const group = current.current.groups.find(
        (g) => g.group_id === msg.group_id
      );
      const sender =
        group?.members[msg.sender_peer_id]?.display_name ||
        msg.sender_peer_id.slice(0, 12);
      notify({
        id: msg.id,
        chatId: msg.group_id,
        isGroup: true,
        title: `${sender} in #${group?.name ?? "group"}`,
        text: msg.content,
      });
    });
    return () => {
      unlistenDirect();
      unlistenGroup();
    };
  }, [refreshContacts]);

  const totalUnread = Object.values(unread).reduce((sum, n) => sum + n, 0);
  useEffect(() => {
    setWindowTitle(
      totalUnread > 0 ? `(${totalUnread}) ${WINDOW_TITLE}` : WINDOW_TITLE
    );
  }, [totalUnread]);

  const handleRequestHandled = async (accepted: boolean) => {
    await refreshContacts();
    if (!accepted) {
      setActiveChatId(null);
      setActiveView("friends");
    }
  };

  const activeGroup = groups.find((g) => g.group_id === activeGroupId) || null;
  const activeContact =
    contacts.find((c) => c.identity.peer_id === activeChatId) || null;
  const activeRequest = activeContact
    ? null
    : requests.find((r) => r.identity.peer_id === activeChatId) || null;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-dc-bg-darkest">
      <ServerList
        groups={groups}
        unread={unread}
        activeGroupId={activeView === "group" ? activeGroupId : null}
        isHomeActive={activeView !== "group"}
        onHomeClick={() => handleNavigate("friends")}
        onSelectGroup={handleSelectGroup}
        onCreateGroup={handleCreateGroup}
      />
      <Sidebar
        activeView={activeView}
        activeChatId={activeChatId}
        contacts={contacts}
        requests={requests}
        unread={unread}
        onNavigate={handleNavigate}
      />
      <main className="flex flex-1 flex-col overflow-hidden bg-dc-bg-primary">
        {activeView === "friends" && (
          <FriendsPage
            contacts={contacts}
            onContactsChanged={refreshContacts}
            onOpenChat={(peerId) => handleNavigate("chat", peerId)}
          />
        )}
        {activeView === "wallet" && <WalletDeFiPage />}
        {activeView === "privacy" && <PrivacySettingsPage />}
        {activeView === "group" && activeGroup && (
          <GroupPage group={activeGroup} onGroupUpdated={handleGroupUpdated} />
        )}
        {activeView === "chat" && activeChatId && (
          <ChatPage
            key={activeChatId}
            peerId={activeChatId}
            contact={activeContact}
            request={activeRequest}
            onRequestHandled={handleRequestHandled}
          />
        )}
        {activeView === "chat" && !activeChatId && (
          <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
            <h2 className="text-base font-semibold text-white">
              No conversation selected
            </h2>
            <p className="mt-1 text-sm text-dc-text-muted max-w-sm">
              Pick a contact from the sidebar or import a signed Contact Ticket to start an E2EE P2P chat.
            </p>
          </div>
        )}
      </main>
      <div
        aria-live="polite"
        className="pointer-events-none fixed right-4 top-16 z-40 flex w-80 flex-col gap-2"
      >
        {toasts.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() =>
              t.isGroup
                ? handleSelectGroup(t.chatId)
                : handleNavigate("chat", t.chatId)
            }
            className="pointer-events-auto rounded-xl border border-dc-border-strong bg-dc-bg-darkest px-4 py-3 text-left shadow-2xl hover:border-dc-brand cursor-pointer"
          >
            <div className="truncate text-sm font-semibold text-white">
              {t.title}
            </div>
            <div className="truncate text-xs text-dc-text-muted">{t.text}</div>
          </button>
        ))}
      </div>
    </div>
  );
}
