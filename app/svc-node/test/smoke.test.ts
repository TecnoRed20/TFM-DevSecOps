import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import mongoose from 'mongoose';
import { MongoMemoryServer } from 'mongodb-memory-server';
import jwt from 'jsonwebtoken';

process.env.JWT_SECRET = 'test-secret-test-secret-test-secret-test-secret-32+';
process.env.MONGO_URI  = 'mongodb://placeholder';
process.env.NODE_ENV   = 'test';

const { buildApp } = await import('../src/app.js');

let mongo: MongoMemoryServer;

function testToken(role?: string) {
  return jwt.sign({ sub: 'test@example.invalid', ...(role ? { role } : {}) }, process.env.JWT_SECRET!, {
    algorithm: 'HS256', issuer: 'tfm-issuer', audience: 'tfm-audience', expiresIn: '1h'
  });
}

beforeAll(async () => {
  mongo = await MongoMemoryServer.create();
  await mongoose.connect(mongo.getUri());
});

afterAll(async () => {
  await mongoose.disconnect();
  await mongo.stop();
});

describe('svc-node smoke', () => {
  it('healthz returns 200', async () => {
    const app = buildApp();
    const r = await request(app).get('/healthz');
    expect(r.status).toBe(200);
  });

  it('comments without token returns 401', async () => {
    const app = buildApp();
    const r = await request(app).get('/api/v1/comments?ticketId=1');
    expect(r.status).toBe(401);
  });

  it('accepts the admin role contract emitted by .NET', async () => {
    const response = await request(buildApp()).delete('/api/v1/comments/000000000000000000000000')
      .set('Authorization', `Bearer ${testToken('admin')}`);
    expect(response.status).toBe(404);
  });

  it('forbids ordinary users from deleting comments', async () => {
    const response = await request(buildApp()).delete('/api/v1/comments/000000000000000000000000')
      .set('Authorization', `Bearer ${testToken('user')}`);
    expect(response.status).toBe(403);
  });

  it('rejects a signed token with missing role claims', async () => {
    const response = await request(buildApp()).get('/api/v1/comments?ticketId=1')
      .set('Authorization', `Bearer ${testToken()}`);
    expect(response.status).toBe(401);
  });
});
