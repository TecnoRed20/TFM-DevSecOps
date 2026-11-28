import { Router } from 'express';
import { z } from 'zod';
import { Comment } from '../models/comment.model.js';
import { requireAuth, requireRole, type AuthedRequest } from '../middleware/auth.js';

export const commentsRouter = Router();

const createSchema = z.object({
  ticketId: z.number().int().positive(),
  body: z.string().min(1).max(2000)
});

const listQuery = z.object({
  ticketId: z.coerce.number().int().positive(),
  page: z.coerce.number().int().min(1).max(1000).default(1),
  size: z.coerce.number().int().min(1).max(100).default(20)
});

commentsRouter.get('/', requireAuth, async (req, res, next) => {
  try {
    const { ticketId, page, size } = listQuery.parse(req.query);
    // Uso de filtro tipado y `.lean()` — Mongoose serializa de forma segura.
    const filter = { ticketId };
    const [items, total] = await Promise.all([
      Comment.find(filter).sort({ createdAt: -1 }).skip((page - 1) * size).limit(size).lean(),
      Comment.countDocuments(filter)
    ]);
    res.json({ items, total, page, size });
  } catch (e) {
    next(e);
  }
});

commentsRouter.post('/', requireAuth, async (req: AuthedRequest, res, next) => {
  try {
    const { ticketId, body } = createSchema.parse(req.body);
    const doc = await Comment.create({
      ticketId,
      body,
      author: req.user?.email ?? 'unknown'
    });
    res.status(201).json(doc);
  } catch (e) {
    next(e);
  }
});

commentsRouter.delete('/:id', requireAuth, requireRole('admin'), async (req, res, next) => {
  try {
    const id = z.string().regex(/^[a-f0-9]{24}$/i).parse(req.params.id);
    const r = await Comment.findByIdAndDelete(id);
    if (!r) {
      res.status(404).json({ error: 'not found' });
      return;
    }
    res.status(204).send();
  } catch (e) {
    next(e);
  }
});
