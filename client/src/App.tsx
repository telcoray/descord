import { AuthProvider, useAuth } from "./context/AuthContext";
import { LoginPage } from "./components/auth/LoginPage";
import { AppLayout } from "./components/layout/AppLayout";

function RootRouter() {
  const { identity, initializing } = useAuth();

  if (initializing) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-dc-bg-darkest text-sm text-dc-text-muted">
        Initializing local Rust vault...
      </div>
    );
  }

  return identity ? <AppLayout /> : <LoginPage />;
}

export function App() {
  return (
    <AuthProvider>
      <RootRouter />
    </AuthProvider>
  );
}
