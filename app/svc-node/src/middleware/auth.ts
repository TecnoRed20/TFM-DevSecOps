import type { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config.js';

export interface AuthedRequest extends Request {
  user?: { email: string; role: string };
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) {
    res.status(401).json({ error: 'missing or malformed Authorization header' });
    return;
  }
  try {
    const payload = jwt.verify(h.slice(7), config.JWT_SECRET, {
      issuer: config.JWT_ISSUER,
      audience: config.JWT_AUDIENCE,
      algorithms: ['HS256']
    });
    if (typeof payload === 'string') throw new Error('Missing JWT claims');
    const { sub, role, exp } = payload;
    if (typeof sub !== 'string' || !sub || typeof exp !== 'number' || (role !== 'user' && role !== 'admin')) {
      throw new Error('Invalid JWT claims');
    }
    req.user = { email: sub, role };
    next();
  } catch {
    res.status(401).json({ error: 'invalid token' });
  }
}

export function requireRole(...roles: string[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.user || !roles.includes(req.user.role)) {
      res.status(403).json({ error: 'forbidden' });
      return;
    }
    next();
  };
}
