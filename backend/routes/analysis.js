const path = require('path');
const express = require('express');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');
const logger = require('../utils/logger');
const {
    analyzeLocalDirectory,
    analyzeRepository,
    parseRepository
} = require('../services/repositoryAnalyzer');
const {
    compareTwins,
    renderBadgeSvg,
    toMarkdownReport,
    toSarif
} = require('../services/deepAnalyzer');
const { diagnoseDeploymentFailure } = require('../services/deploymentDoctor');
const { answerProjectQuestion } = require('../services/askTwinService');

const router = express.Router();

// Jobs are held in memory, so the store has to be bounded: each completed job
// carries a full twin object, and an unbounded Map grows until the process is
// killed. Entries expire, and the oldest is dropped once the cap is reached.
const JOB_TTL_MS = Number(process.env.ANALYSIS_JOB_TTL_MS) || 30 * 60 * 1000;
const MAX_JOBS = Number(process.env.ANALYSIS_MAX_JOBS) || 500;
const jobs = new Map();

function pruneJobs() {
    const cutoff = Date.now() - JOB_TTL_MS;
    for (const [id, job] of jobs) {
        if (new Date(job.createdAt).getTime() < cutoff) jobs.delete(id);
    }
    while (jobs.size > MAX_JOBS) {
        jobs.delete(jobs.keys().next().value);
    }
}

const analysisLimiter = rateLimit({
    windowMs: Number(process.env.ANALYSIS_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
    max: Number(process.env.ANALYSIS_RATE_LIMIT_MAX) || 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many analysis requests. Try again shortly.' }
});

const auxiliaryLimiter = rateLimit({
    windowMs: Number(process.env.AUX_RATE_LIMIT_WINDOW_MS) || 5 * 60 * 1000,
    max: Number(process.env.AUX_RATE_LIMIT_MAX) || 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many requests. Please slow down.' }
});

router.post('/', analysisLimiter, (req, res) => {
    const repository = req.body?.repository;
    if (typeof repository !== 'string' || !repository.trim()) {
        return res.status(400).json({ message: 'Repository URL is required.' });
    }
    if (repository.length > 200) {
        return res.status(400).json({ message: 'Repository reference is too long.' });
    }

    try {
        parseRepository(repository);
    } catch (err) {
        return res.status(400).json({ message: err.message });
    }

    pruneJobs();

    const id = crypto.randomUUID();
    const job = {
        id,
        repository: repository.trim(),
        status: 'queued',
        progress: 5,
        stage: 'Preparing analysis',
        createdAt: new Date().toISOString()
    };
    jobs.set(id, job);
    res.status(202).json(job);

    setImmediate(async () => {
        try {
            const queued = jobs.get(id);
            if (!queued) return;
            jobs.set(id, { ...queued, status: 'analyzing', progress: 24, stage: 'Classifying repository files & scanning AST/imports' });

            const twin = await analyzeRepository(repository);

            const current = jobs.get(id);
            if (!current) return;
            jobs.set(id, {
                ...current,
                status: 'complete',
                progress: 100,
                stage: 'Project Twin ready',
                twin,
                completedAt: new Date().toISOString()
            });
            logger.info('analysis_complete', {
                requestId: req.requestId,
                jobId: id,
                repository: twin.project.fullName,
                score: twin.readiness.score,
                cache: twin.analysisMeta?.cache
            });
        } catch (error) {
            const current = jobs.get(id);
            if (!current) return;
            const safe = error instanceof Error && error.message && error.message.length < 200
                ? error.message
                : 'Analysis failed.';
            logger.error('analysis_failed', { requestId: req.requestId, jobId: id, err: error });
            jobs.set(id, { ...current, status: 'failed', progress: 100, stage: 'Analysis failed', error: safe });
        }
    });
});

// Live dogfooding endpoint: runs Project Twin v2 on CodeNest's own repository directory.
router.post('/self-audit', auxiliaryLimiter, async (req, res, next) => {
    try {
        const repoRoot = path.resolve(__dirname, '../..');
        const twin = await analyzeLocalDirectory(repoRoot, {
            owner: 'sanjayedev',
            repositoryUrl: 'https://github.com/sanjayedev/codeNest',
            branch: 'main'
        });
        res.setHeader('X-Twin-Cache', 'BYPASS');
        res.json({ status: 'complete', twin });
    } catch (err) {
        next(err);
    }
});

// Side-by-side comparison between two Project Twin objects.
router.post('/compare', auxiliaryLimiter, (req, res) => {
    const { twinA, twinB } = req.body || {};
    if (!twinA || !twinB || typeof twinA !== 'object' || typeof twinB !== 'object') {
        return res.status(400).json({ message: 'Both twinA and twinB objects are required.' });
    }
    res.json(compareTwins(twinA, twinB));
});

// Embeddable SVG Readiness Badge for a completed job (e.g., in READMEs).
router.get('/:id/badge.svg', auxiliaryLimiter, (req, res) => {
    const job = jobs.get(req.params.id);
    if (!job || job.status !== 'complete' || !job.twin) {
        return res.status(404).type('image/svg+xml').send(renderBadgeSvg({ label: 'project twin', score: 0, grade: 'N/A' }));
    }
    const svg = renderBadgeSvg({
        label: 'project twin',
        score: job.twin.readiness.score,
        grade: job.twin.readiness.grade
    });
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.type('image/svg+xml').send(svg);
});

// Export a completed analysis job as SARIF 2.1.0, Markdown, or JSON.
router.get('/:id/export', auxiliaryLimiter, (req, res) => {
    const job = jobs.get(req.params.id);
    if (!job) return res.status(404).json({ message: 'Analysis job not found.' });
    if (job.status !== 'complete' || !job.twin) {
        return res.status(409).json({ message: 'Analysis job is not yet complete.' });
    }

    const format = String(req.query.format || 'json').toLowerCase();
    const safeName = String(job.twin.project?.name || 'project-twin').replace(/[^A-Za-z0-9._-]/g, '-');

    if (format === 'sarif') {
        res.setHeader('Content-Disposition', `attachment; filename="${safeName}.sarif.json"`);
        return res.type('application/sarif+json').json(toSarif(job.twin));
    }
    if (format === 'markdown' || format === 'md') {
        res.setHeader('Content-Disposition', `attachment; filename="${safeName}-audit.md"`);
        return res.type('text/markdown; charset=utf-8').send(toMarkdownReport(job.twin));
    }
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}-twin.json"`);
    return res.json(job.twin);
});

router.get('/:id', (req, res) => {
    const job = jobs.get(req.params.id);
    if (!job) return res.status(404).json({ message: 'Analysis job not found.' });
    if (job.twin?.analysisMeta?.cache) {
        res.setHeader('X-Twin-Cache', job.twin.analysisMeta.cache);
    }
    res.json(job);
});

router.post('/deployment/diagnose', auxiliaryLimiter, (req, res) => {
    const { logs = '', repositoryTwin = null, environment = [], requiredEnvironment = [] } = req.body || {};
    const diagnosis = diagnoseDeploymentFailure({ logs, repositoryTwin, environment, requiredEnvironment });

    res.json({
        ...diagnosis,
        cause: diagnosis.rootCause,
        affected: diagnosis.affectedFile,
        explanation: diagnosis.sideEffects,
        actions: diagnosis.recommendedFix
    });
});

router.post('/ask', auxiliaryLimiter, (req, res) => {
    const { question = '', repositoryTwin = null, role = 'public' } = req.body || {};
    if (!question || typeof question !== 'string' || !question.trim()) {
        return res.status(400).json({ message: 'Question parameter is required.' });
    }
    if (question.length > 500) {
        return res.status(400).json({ message: 'Question must be 500 characters or fewer.' });
    }

    const normalizedRole = role === 'owner' || role === 'member' ? role : 'public';
    const answerData = answerProjectQuestion({ question: question.trim(), repositoryTwin, role: normalizedRole });
    res.json(answerData);
});

module.exports = router;
module.exports.__jobs = jobs;
