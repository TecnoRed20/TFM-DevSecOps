import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, type Ticket } from '../services/api';
import { useAuth } from '../state/AuthContext';

export function TicketsPage() {
  const { token, logout } = useAuth();
  const [tickets, setTickets] = useState<Ticket[]>([]);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!token) return;
    api.listTickets(token).then((r) => setTickets(r.items)).catch((e) => setErr(e.message));
  }, [token]);

  return (
    <main style={{ maxWidth: 800, margin: '2rem auto', fontFamily: 'system-ui' }}>
      <header style={{ display: 'flex', justifyContent: 'space-between' }}>
        <h1>Tickets</h1>
        <button onClick={logout}>Salir</button>
      </header>
      {err && <p role="alert">{err}</p>}
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead><tr><th>ID</th><th>Título</th><th>Severidad</th><th>Estado</th></tr></thead>
        <tbody>
          {tickets.map((t) => (
            <tr key={t.id}>
              <td>{t.id}</td>
              <td><Link to={`/tickets/${t.id}`}>{t.title}</Link></td>
              <td>{t.severity}</td>
              <td>{t.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
