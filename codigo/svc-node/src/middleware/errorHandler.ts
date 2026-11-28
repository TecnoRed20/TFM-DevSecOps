import type { Request, Response, NextFunction } from 'express';
import { ZodError } from 'zod';
import { logger } from '../logger.js';

export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err instanceof ZodError) {
    res.status(400).json({ error: 'validation', details: err.flatten().fieldErrors });
    return;
  }
  logger.error({ err }, 'unhandled error');
  res.status(500).json({ error: 'internal' });
}
