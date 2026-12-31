import { createContext, useContext, useMemo, useState, type ReactNode } from 'react';

interface AuthCtx {
  token: string | null;
  role: string | null;
  login: (token: string, role: string) => void;
  logout: () => void;
}

const Ctx = createContext<AuthCtx>({
  token: null, role: null,
  login: () => undefined, logout: () => undefined
});

const KEY = 'tfm.token';
const KEY_ROLE = 'tfm.role';

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(sessionStorage.getItem(KEY));
  const [role,  setRole]  = useState<string | null>(sessionStorage.getItem(KEY_ROLE));

  const value = useMemo<AuthCtx>(() => ({
    token, role,
    login: (t, r) => {
      sessionStorage.setItem(KEY, t);
      sessionStorage.setItem(KEY_ROLE, r);
      setToken(t); setRole(r);
    },
    logout: () => {
      sessionStorage.removeItem(KEY);
      sessionStorage.removeItem(KEY_ROLE);
      setToken(null); setRole(null);
    }
  }), [token, role]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export const useAuth = () => useContext(Ctx);
