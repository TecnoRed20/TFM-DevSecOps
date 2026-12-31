const API_BASE = import.meta.env.VITE_API_BASE ?? '/api';

async function request<T>(path: string, init: RequestInit = {}, token?: string | null): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init.headers as Record<string, string> | undefined)
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!r.ok) {
    const text = await r.text().catch(() => '');
    throw new Error(`HTTP ${r.status}: ${text}`);
  }
  return (await r.json()) as T;
}

export interface Ticket {
  id: number;
  title: string;
  description?: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: 'open' | 'in_progress' | 'closed';
  createdAt: string;
}

export const api = {
  login: (email: string, password: string) =>
    request<{ token: string; role: string }>('/v1/auth/login', {
      method: 'POST', body: JSON.stringify({ email, password })
    }),
  listTickets: (token: string) =>
    request<{ items: Ticket[]; total: number }>('/v1/tickets', {}, token),
  getTicket: (id: number, token: string) =>
    request<Ticket>(`/v1/tickets/${id}`, {}, token),
  createTicket: (data: Partial<Ticket>, token: string) =>
    request<Ticket>('/v1/tickets', { method: 'POST', body: JSON.stringify(data) }, token),
  listComments: (ticketId: number, token: string) =>
    request<{ items: Array<{ _id: string; body: string; author: string; createdAt: string }>; total: number }>(
      `/comments/v1/comments?ticketId=${ticketId}`, {}, token),
  postComment: (ticketId: number, body: string, token: string) =>
    request(`/comments/v1/comments`, {
      method: 'POST', body: JSON.stringify({ ticketId, body })
    }, token)
};
