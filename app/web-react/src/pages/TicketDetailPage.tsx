import { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import DOMPurify from 'dompurify';
import { api, type Ticket } from '../services/api';
import { useAuth } from '../state/AuthContext';

interface Comment { _id: string; body: string; author: string; createdAt: string; }

export function TicketDetailPage() {
  const { id } = useParams();
  const { token } = useAuth();
  const [ticket, setTicket] = useState<Ticket | null>(null);
  const [comments, setComments] = useState<Comment[]>([]);
  const [draft, setDraft] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!token || !id) return;
    let cancelled = false;
    setTicket(null);
    setError('');
    const ticketId = Number(id);
    Promise.all([api.getTicket(ticketId, token), api.listComments(ticketId, token)])
      .then(([loadedTicket, loadedComments]) => {
        if (cancelled) return;
        setTicket(loadedTicket);
        setComments(loadedComments.items);
      })
      .catch((reason: unknown) => {
        if (!cancelled) setError(reason instanceof Error ? reason.message : 'No se pudo cargar el ticket.');
      });
    return () => { cancelled = true; };
  }, [token, id]);

  async function postComment() {
    if (!token || !id || !draft.trim() || submitting) return;
    setSubmitting(true);
    setError('');
    try {
      await api.postComment(Number(id), draft, token);
      const result = await api.listComments(Number(id), token);
      setDraft('');
      setComments(result.items);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo enviar el comentario.');
    } finally {
      setSubmitting(false);
    }
  }

  if (error && !ticket) return <p role="alert">{error}</p>;
  if (!ticket) return <p>Cargando…</p>;
  return (
    <main style={{ maxWidth: 720, margin: '2rem auto', fontFamily: 'system-ui' }}>
      <h1>{ticket.title}</h1>
      <p><strong>Severidad:</strong> {ticket.severity} — <strong>Estado:</strong> {ticket.status}</p>
      {/* Sanitización con DOMPurify; los comentarios pueden contener formato. */}
      {ticket.description && (
        <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(ticket.description) }} />
      )}
      <h2>Comentarios</h2>
      <ul>
        {comments.map((c) => (
          <li key={c._id}>
            <strong>{c.author}</strong>:{' '}
            <span dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(c.body) }} />
          </li>
        ))}
      </ul>
      {error && <p role="alert">{error}</p>}
      <label htmlFor="comment-body">Comentario</label>
      <textarea id="comment-body" rows={3} value={draft} onChange={(e) => setDraft(e.target.value)}
        style={{ width: '100%' }} maxLength={2000} />
      <button onClick={postComment} disabled={submitting || !draft.trim()}>
        {submitting ? 'Enviando...' : 'Comentar'}
      </button>
    </main>
  );
}
