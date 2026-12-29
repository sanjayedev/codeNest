const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'twinspace-test-secret';

const app = require('../app');

describe('TwinSpace Real Intelligence API & Path Hardening', () => {
  it('GET /api/twinspace/users returns workspace accounts', async () => {
    const res = await request(app).get('/api/twinspace/users');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.body.users));
    assert.equal(res.body.users.length, 5);
    assert.ok(res.body.users.some(u => u.username === 'Vikash'));
  });

  it('GET /api/twinspace/repositories returns repository list', async () => {
    const res = await request(app).get('/api/twinspace/repositories');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.body.repositories));
    assert.ok(res.body.repositories.some(r => r.name === 'ShopSphere'));
  });

  it('POST /api/twinspace/sync returns progress stages', async () => {
    const res = await request(app)
      .post('/api/twinspace/sync')
      .send({ repoId: 'repo_shopsphere' });
    assert.equal(res.status, 200);
    assert.equal(res.body.status, 'success');
    assert.equal(res.body.stages.length, 6);
  });

  it('GET /api/twinspace/file reads valid file and rejects traversal / prototype pollution', async () => {
    const ok = await request(app)
      .get('/api/twinspace/file')
      .query({ path: 'backend/payments/PaymentService.ts' });
    assert.equal(ok.status, 200);
    assert.ok(ok.body.content.includes('PaymentService'));

    const traversal = await request(app)
      .get('/api/twinspace/file')
      .query({ path: '../../etc/passwd' });
    assert.equal(traversal.status, 400);

    const proto = await request(app)
      .post('/api/twinspace/file')
      .send({ path: '__proto__/polluted', content: 'x' });
    assert.equal(proto.status, 400);
  });

  it('GET /api/twinspace/analysis/duplicates detects real structural clones via token shingling', async () => {
    const res = await request(app).get('/api/twinspace/analysis/duplicates');
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(res.body.duplicates));
    assert.ok(res.body.duplicates.length >= 1, 'should detect real duplicate validators');
    const pair = res.body.duplicates[0];
    assert.ok(pair.similarity >= 70, `expected high clone similarity, got ${pair.similarity}`);
    assert.ok(pair.sharedShingles > 0);
  });

  it('GET /api/twinspace/analysis/impact computes real BFS reverse-dependency blast radius', async () => {
    const res = await request(app)
      .get('/api/twinspace/analysis/impact')
      .query({ path: 'backend/auth/JWTMiddleware.ts' });
    assert.equal(res.status, 200);
    assert.equal(res.body.source, 'static-import-graph');
    assert.equal(res.body.risk, 'HIGH');
    assert.ok(res.body.affectedNodes.includes('backend/auth/AuthService.ts'));
  });

  it('GET /api/twinspace/analysis/report computes live stats dynamically from workspace files', async () => {
    const res = await request(app).get('/api/twinspace/analysis/report');
    assert.equal(res.status, 200);
    assert.equal(res.body.project, 'ShopSphere');
    assert.ok(res.body.filesCount > 0 && res.body.filesCount < 100);
    assert.ok(res.body.linesCount > 0);
    assert.ok(typeof res.body.securityScore === 'number');
    assert.ok(typeof res.body.grade === 'string');
  });

  it('POST /api/twinspace/analysis/changes returns live graph + clone + security intelligence', async () => {
    const res = await request(app)
      .post('/api/twinspace/analysis/changes')
      .send({ files: ['backend/payments/PaymentValidator.ts'] });
    assert.equal(res.status, 200);
    assert.ok(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(res.body.risk));
    assert.ok(Array.isArray(res.body.duplicates));
    assert.ok(Array.isArray(res.body.securityFindings));
  });
});
