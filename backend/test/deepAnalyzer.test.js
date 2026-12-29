const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const request = require('supertest');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'deep-analyzer-test-secret';

const app = require('../app');
const {
    buildDependencyGraph,
    compareTwins,
    computeQualityGates,
    detectCodeClones,
    renderBadgeSvg,
    scanSecuritySignals,
    scoreToGrade,
    toMarkdownReport,
    toSarif
} = require('../services/deepAnalyzer');
const { analyzeLocalDirectory } = require('../services/repositoryAnalyzer');

describe('Deep Static Analysis Engine (Project Twin v2)', () => {
    it('builds dependency graph, detects circular cycles via DFS, and computes BFS blast radius', () => {
        const evidence = {
            'src/a.js': "import { b } from './b'; export const a = () => b();",
            'src/b.js': "import { c } from './c'; export const b = () => c();",
            'src/c.js': "import { a } from './a'; export const c = () => a();",
            'src/leaf.js': "export const leaf = 42;",
            'src/consumer.js': "import { leaf } from './leaf'; export const run = () => leaf;"
        };

        const graph = buildDependencyGraph(evidence);
        assert.equal(graph.stats.indexedModules, 5);
        assert.equal(graph.stats.internalEdges, 4);
        assert.equal(graph.stats.cycleCount, 1);

        const leafNode = graph.nodes.find((n) => n.id === 'src/leaf.js');
        assert.equal(leafNode.fanIn, 1);
        assert.deepEqual(leafNode.blastRadius, ['src/consumer.js']);
    });

    it('detects security anti-patterns and redacts hardcoded secrets', () => {
        const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
        const evidence = {
            'src/config.js': `
const key = "${fakeAws}";
const secret = process.env.JWT_SECRET || 'hardcoded-dev';
const corsConfig = { origin: '*' };
const out = eval('1 + 1');
`
        };

        const scan = scanSecuritySignals(evidence);
        assert.ok(scan.totalFindings >= 4);
        assert.ok(scan.findings.some((f) => f.ruleId === 'SEC-AWS-KEY' && f.cwe === 'CWE-798'));
        assert.ok(scan.findings.some((f) => f.ruleId === 'SEC-JWT-FALLBACK'));
        assert.ok(scan.findings.some((f) => f.ruleId === 'SEC-WILDCARD-CORS'));
        assert.ok(scan.findings.some((f) => f.ruleId === 'SEC-DYNAMIC-EVAL'));

        const awsFinding = scan.findings.find((f) => f.ruleId === 'SEC-AWS-KEY');
        assert.ok(!awsFinding.snippet.includes(fakeAws), 'raw secret must never appear in finding snippet');
        assert.ok(awsFinding.snippet.includes('[REDACTED]') || awsFinding.snippet.includes('************'));
    });

    it('detects structural code clones with token-normalized shingling', () => {
        const files = {
            'src/validatePayment.js': `
export function validatePayment(input) {
  if (!input.orderId || typeof input.orderId !== 'string') return false;
  if (!input.amount || input.amount <= 0) return false;
  if (!input.currency || input.currency.length !== 3) return false;
  if (!input.cardToken || input.cardToken.length < 10) return false;
  return true;
}`,
            'src/validateOrder.js': `
export function validateOrder(payload) {
  if (!payload.orderId || typeof payload.orderId !== 'string') return false;
  if (!payload.amount || payload.amount <= 0) return false;
  if (!payload.currency || payload.currency.length !== 3) return false;
  if (!payload.cardToken || payload.cardToken.length < 10) return false;
  return true;
}`,
            'src/unrelated.js': `
export const addNumbers = (a, b) => a + b;
`
        };

        const clones = detectCodeClones(files, { minSimilarity: 0.7 });
        assert.equal(clones.length, 1);
        assert.ok(clones[0].similarity >= 90);
    });

    it('computes real quality gates, letter grades, SARIF 2.1.0, Markdown, and SVG badge', () => {
        assert.equal(scoreToGrade(96), 'A+');
        assert.equal(scoreToGrade(78), 'B');
        assert.equal(scoreToGrade(42), 'F');

        const gates = computeQualityGates(
            [
                { area: 'Build', weight: 10, pass: true },
                { area: 'Security', weight: 10, pass: true },
                { area: 'Code quality', weight: 10, pass: false },
                { area: 'Documentation', weight: 10, pass: true },
                { area: 'Deployment readiness', weight: 10, pass: true }
            ],
            { score: 100 },
            { stats: { cycleCount: 0 } }
        );
        assert.equal(gates.length, 5);
        assert.equal(gates.find((g) => g.id === 'code-quality').score, 0);

        const twin = {
            project: { name: 'demo', fullName: 'org/demo' },
            readiness: { score: 88, grade: 'A-', qualityGates: gates, findings: [] },
            security: {
                score: 85,
                totalFindings: 1,
                findings: [{ ruleId: 'SEC-WILDCARD-CORS', title: 'Wildcard CORS', severity: 'medium', cwe: 'CWE-942', file: 'server.js', line: 12, why: 'Too broad', fix: 'Allowlist origins' }]
            },
            dependencyGraph: { cycles: [], hotspots: [], stats: { internalEdges: 4, cycleCount: 0 } },
            duplicates: [],
            frameworks: ['Express']
        };

        const sarif = toSarif(twin);
        assert.equal(sarif.version, '2.1.0');
        assert.equal(sarif.runs[0].results.length, 1);
        assert.equal(sarif.runs[0].results[0].ruleId, 'SEC-WILDCARD-CORS');

        const md = toMarkdownReport(twin);
        assert.match(md, /org\/demo/);
        assert.match(md, /88\/100/);

        const svg = renderBadgeSvg({ label: 'project twin', score: 88, grade: 'A-' });
        assert.match(svg, /^<svg/);
        assert.match(svg, /88\/100/);
    });

    it('compares two Project Twins accurately', () => {
        const result = compareTwins(
            { project: { name: 'A', fullName: 'x/A' }, readiness: { score: 92 }, security: { score: 95 }, frameworks: ['React', 'Express'], dependencies: ['a', 'b'] },
            { project: { name: 'B', fullName: 'x/B' }, readiness: { score: 74 }, security: { score: 80 }, frameworks: ['React', 'Fastify'], dependencies: ['a', 'b', 'c', 'd'] }
        );
        assert.equal(result.winner, 'A');
        assert.equal(result.deltas.readiness, 18);
        assert.deepEqual(result.frameworks.shared, ['React']);
        assert.deepEqual(result.frameworks.uniqueToA, ['Express']);
        assert.deepEqual(result.frameworks.uniqueToB, ['Fastify']);
    });

    it('self-audits CodeNest repository locally with zero critical secrets and zero cycles', async () => {
        const repoRoot = path.resolve(__dirname, '../..');
        const twin = await analyzeLocalDirectory(repoRoot, { owner: 'sanjayedev' });
        assert.equal(twin.analysisMeta.engine, 'project-twin-v2');
        assert.ok(twin.readiness.score >= 85);
        assert.equal(twin.security.counts.critical, 0, 'CodeNest itself must contain zero critical hardcoded secrets');
        assert.equal(twin.dependencyGraph.stats.cycleCount, 0, 'CodeNest itself should have zero circular dependencies');
    });

    it('exposes /health/live, /health/ready, /api/metrics, X-Request-Id, and POST /api/analysis/compare', async () => {
        const live = await request(app).get('/health/live');
        assert.equal(live.status, 200);
        assert.ok(live.headers['x-request-id']);

        const ready = await request(app).get('/health/ready');
        assert.equal(ready.status, 200);
        assert.ok(ready.body.cache);

        const metrics = await request(app).get('/api/metrics');
        assert.equal(metrics.status, 200);
        assert.equal(metrics.body.version, '2.0.0');

        const cmp = await request(app).post('/api/analysis/compare').send({
            twinA: { project: { name: 'Alpha' }, readiness: { score: 90 } },
            twinB: { project: { name: 'Beta' }, readiness: { score: 70 } }
        });
        assert.equal(cmp.status, 200);
        assert.equal(cmp.body.winner, 'Alpha');
        assert.equal(cmp.body.deltas.readiness, 20);
    });
});
