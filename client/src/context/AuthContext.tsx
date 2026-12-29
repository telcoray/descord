import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { isTauriRuntime, rustCore, type PeerIdentity } from "../lib/tauri";

interface VaultContextValue {
  identity: PeerIdentity | null;
  vaultExists: boolean;
  initializing: boolean;
  isDesktop: boolean;
  createVault: (passphrase: string, displayName?: string) => Promise<void>;
  unlockVault: (passphrase: string) => Promise<void>;
  lockSession: () => void;
}

const VaultContext = createContext<VaultContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const isDesktop = isTauriRuntime();
  const [identity, setIdentity] = useState<PeerIdentity | null>(null);
  const [vaultExists, setVaultExists] = useState(false);
  const [initializing, setInitializing] = useState(true);

  useEffect(() => {
    if (!isDesktop) {
      setInitializing(false);
      return;
    }

    let active = true;
    (async () => {
      try {
        const exists = await rustCore.vaultExists();
        if (!active) return;
        setVaultExists(exists);
        if (exists) {
          try {
            const current = await rustCore.getIdentity();
            if (active) setIdentity(current);
          } catch {
            // Vault exists on disk and is locked until user supplies passphrase.
          }
        }
      } finally {
        if (active) setInitializing(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [isDesktop]);

  const createVault = async (passphrase: string, displayName?: string) => {
    const id = await rustCore.createVault(passphrase, displayName);
    setVaultExists(true);
    setIdentity(id);
  };

  const unlockVault = async (passphrase: string) => {
    const id = await rustCore.unlockVault(passphrase);
    setIdentity(id);
  };

  const lockSession = () => {
    setIdentity(null);
  };

  return (
    <VaultContext.Provider
      value={{
        identity,
        vaultExists,
        initializing,
        isDesktop,
        createVault,
        unlockVault,
        lockSession,
      }}
    >
      {children}
    </VaultContext.Provider>
  );
}

export function useAuth(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside <AuthProvider>");
  }
  return ctx;
}
