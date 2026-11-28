import mongoose from 'mongoose';
import { buildApp } from './app.js';
import { config } from './config.js';
import { logger } from './logger.js';

async function main(): Promise<void> {
  mongoose.set('strictQuery', true);
  await mongoose.connect(config.MONGO_URI, {
    serverSelectionTimeoutMS: 8000,
    autoIndex: config.NODE_ENV !== 'production'
  });
  logger.info('mongo connected');

  const app = buildApp();
  const server = app.listen(config.PORT, () => {
    logger.info({ port: config.PORT }, 'svc-node listening');
  });

  const shutdown = async (signal: string): Promise<void> => {
    logger.info({ signal }, 'shutting down');
    server.close();
    await mongoose.disconnect();
    process.exit(0);
  };
  process.on('SIGINT',  () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((err) => {
  logger.fatal({ err }, 'fatal startup error');
  process.exit(1);
});
