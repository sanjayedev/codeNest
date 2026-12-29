const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'auth-github-test-secret';
delete process.env.GITHUB_CLIENT_ID;
delete process.env.GITHUB_CLIENT_SECRET;

const app = require('../app');

describe('GitHub OAuth Security (Fail-Closed)', () => {
  it('GET /api/auth/github/url returns 503 when OAuth credentials are not configured', async () => {
    const res = await request(app).get('/api/auth/github/url');
    assert.equal(res.status, 503);
    assert.equal(res.body.configured, false);
    assert.match(res.body.message, /not configured/i);
  });

  it('POST /api/auth/github/callback rejects missing code with 400', async () => {
    const res = await request(app).post('/api/auth/github/callback').send({});
    assert.equal(res.status, 400);
    assert.match(res.body.message, /code/i);
  });

  it('POST /api/auth/github/callback fails closed (503) instead of minting mock octocat JWTs', async () => {
    const res = await request(app)
      .post('/api/auth/github/callback')
      .send({ code: 'arbitrary_attacker_code', state: 'any' });
    assert.equal(res.status, 503);
    assert.equal(res.body.token, undefined);
    assert.equal(res.body.githubToken, undefined);
  });
});
