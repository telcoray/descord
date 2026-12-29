import { useCallback, useEffect, useState } from "react";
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
  type GroupInfo,
  type StoredContact,
} from "../../lib/tauri";

export function AppLayout() {
  const [activeView, setActiveView] = useState<NavView>("friends");
  const [activeChatId, setActiveChatId] = useState<string | null>(null);
  const [contacts, setContacts] = useState<StoredContact[]>([]);
  const [groups, setGroups] = useState<GroupInfo[]>([]);
  const [activeGroupId, setActiveGroupId] = useState<string | null>(null);

  const refreshContacts = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const list = await rustCore.listContacts();
      setContacts(list);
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

  const handleNavigate = (view: NavView, chatId?: string) => {
    setActiveView(view);
    if (chatId) setActiveChatId(chatId);
    if (view !== "group") setActiveGroupId(null);
  };

  const handleSelectGroup = (groupId: string) => {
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

  const activeGroup = groups.find((g) => g.group_id === activeGroupId) || null;
  const activeContact =
    contacts.find((c) => c.identity.peer_id === activeChatId) || null;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-dc-bg-darkest">
      <ServerList
        groups={groups}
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
          <ChatPage peerId={activeChatId} contact={activeContact} />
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
    </div>
  );
}
