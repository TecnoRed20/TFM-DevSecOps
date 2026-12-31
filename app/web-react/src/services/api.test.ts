import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from './api';

afterEach(() => vi.unstubAllGlobals());

describe('API contract', () => {
  it('posts login credentials to the .NET proxy without a bearer token', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ token: 'test', role: 'user' })));
    vi.stubGlobal('fetch', fetchMock);
    await expect(api.login('test@example.invalid', 'synthetic')).resolves.toEqual({ token: 'test', role: 'user' });
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/auth/login', expect.objectContaining({
      method: 'POST', body: JSON.stringify({ email: 'test@example.invalid', password: 'synthetic' }),
      headers: { 'Content-Type': 'application/json' }
    }));
  });

  it('routes comments through the Node proxy with authorization', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ items: [], total: 0 })));
    vi.stubGlobal('fetch', fetchMock);
    await api.listComments(7, 'synthetic-token');
    expect(fetchMock).toHaveBeenCalledWith('/api/comments/v1/comments?ticketId=7', expect.objectContaining({
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer synthetic-token' }
    }));
  });

  it('rejects failed HTTP requests', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('Unauthorized', { status: 401 })));
    await expect(api.listTickets('invalid')).rejects.toThrow('HTTP 401');
  });
});