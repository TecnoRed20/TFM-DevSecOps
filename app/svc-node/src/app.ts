import express, { type Express } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import compression from 'compression';
import pinoHttp from 'pino-http';
import { config } from './config.js';
import { logger } from './logger.js';
import { healthRouter } from './routes/health.routes.js';
import { commentsRouter } from './routes/comments.routes.js';
import { rateLimiter } from './middleware/rateLimit.js';
import { errorHandler } from './middleware/errorHandler.js';

export function buildApp(): Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        'default-src': ["'self'"],
        'object-src': ["'none'"],
        'frame-ancestors': ["'none'"]
      }
    },
    crossOriginEmbedderPolicy: false
  }));
  app.use(cors({
    origin: [config.WEB_ORIGIN],
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    credentials: false,
    maxAge: 600
  }));
  app.use(compression());
  app.use(express.json({ limit: '64kb' }));
  app.use(rateLimiter);
  app.use(pinoHttp({ logger }));

  app.use(healthRouter);
  app.use('/api/v1/comments', commentsRouter);

  // 404
  app.use((_req, res) => res.status(404).json({ error: 'not found' }));

  // Error handler
  app.use(errorHandler);

  return app;
}
