import '@testing-library/jest-dom/vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../services/api';
import { TicketDetailPage } from './TicketDetailPage';

vi.mock('../services/api', () => ({
  api: { getTicket: vi.fn(), listComments: vi.fn(), postComment: vi.fn() }
}));
vi.mock('../state/AuthContext', () => ({ useAuth: () => ({ token: 'synthetic-test-token' }) }));

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/tickets/1']}>
      <Routes><Route path="/tickets/:id" element={<TicketDetailPage />} /></Routes>
    </MemoryRouter>
  );
}

beforeEach(() => {
  vi.mocked(api.getTicket).mockResolvedValue({
    id: 1, title: 'Test ticket', severity: 'low', status: 'open', createdAt: '2026-01-01',
    description: '<img src="x" onerror="alert(1)"><strong>Safe description</strong>'
  });
  vi.mocked(api.listComments).mockResolvedValue({ items: [], total: 0 });
});

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

describe('TicketDetailPage', () => {
  it('sanitizes descriptions and disables empty submissions', async () => {
    const view = renderPage();
    expect(await screen.findByRole('heading', { name: 'Test ticket' })).toBeInTheDocument();
    expect(view.container.querySelector('img')).not.toHaveAttribute('onerror');
    expect(screen.getByRole('button', { name: 'Comentar' })).toBeDisabled();
  });

  it('shows a load error instead of an endless loading state', async () => {
    vi.mocked(api.getTicket).mockRejectedValue(new Error('Ticket unavailable'));
    renderPage();
    expect(await screen.findByRole('alert')).toHaveTextContent('Ticket unavailable');
    expect(screen.queryByText(/Cargando/)).not.toBeInTheDocument();
  });

  it('preserves the draft and shows a failed submission', async () => {
    vi.mocked(api.postComment).mockRejectedValue(new Error('Submission failed'));
    renderPage();
    await screen.findByRole('heading', { name: 'Test ticket' });
    fireEvent.change(screen.getByRole('textbox', { name: 'Comentario' }), { target: { value: 'Test comment' } });
    fireEvent.click(screen.getByRole('button', { name: 'Comentar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Submission failed');
    expect(screen.getByRole('textbox')).toHaveValue('Test comment');
  });
});