import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '../services/api';
import { useAuth } from '../state/AuthContext';

export function LoginPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const { login } = useAuth();
  const nav = useNavigate();

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true); setError(null);
    try {
      const r = await api.login(email, password);
      login(r.token, r.role);
      nav('/tickets');
    } catch (err) {
      setError((err as Error).message);
    } finally { setLoading(false); }
  }

  return (
    <main style={{ maxWidth: 360, margin: '4rem auto', fontFamily: 'system-ui' }}>
      <h1>Iniciar sesión</h1>
      <form onSubmit={onSubmit}>
        <label>Email
          <input type="email" autoComplete="username" value={email}
            onChange={(e) => setEmail(e.target.value)} required style={{ width: '100%' }} />
        </label>
        <label>Contraseña
          <input type="password" autoComplete="current-password" value={password}
            onChange={(e) => setPassword(e.target.value)} required style={{ width: '100%' }} />
        </label>
        <button type="submit" disabled={loading}>{loading ? 'Entrando…' : 'Entrar'}</button>
        {error && <p role="alert" style={{ color: 'crimson' }}>{error}</p>}
      </form>
    </main>
  );
}
