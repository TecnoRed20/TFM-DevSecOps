import { z } from 'zod';

const schema = z.object({
  PORT: z.coerce.number().int().positive().default(5081),
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  MONGO_URI: z.string().min(8),
  API_DOTNET_URL: z.string().url().default('http://api-dotnet:5080'),
  JWT_SECRET: z.string().min(32, 'JWT_SECRET must be ≥ 32 chars'),
  JWT_ISSUER: z.string().default('tfm-issuer'),
  JWT_AUDIENCE: z.string().default('tfm-audience'),
  WEB_ORIGIN: z.string().default('http://localhost:8080'),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info')
});

export type Config = z.infer<typeof schema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    console.error('Config validation error:', parsed.error.flatten().fieldErrors);
    process.exit(1);
  }
  return parsed.data;
}

export const config: Config = loadConfig();
