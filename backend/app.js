const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const mongoose = require('mongoose');
const logger = require('./utils/logger');
const { getCacheStats } = require('./services/repositoryAnalyzer');

// The Express app is built here and started in server.js, so tests can mount it
// without opening a port or connecting to a database.
const app = express();

// Behind a proxy (Render, Railway, Fly, Nginx) req.ip is the proxy's address
// unless this is set, which would put every client in one rate-limit bucket.
// Opt in explicitly — trusting the header unconditionally allows IP spoofing.
if (process.env.TRUST_PROXY) {
    app.set('trust proxy', Number(process.env.TRUST_PROXY) || process.env.TRUST_PROXY);
}

// Query operators ($gt, $ne, ...) arriving inside a request body must never
// reach a filter. Set here rather than in server.js so it travels with the app
// and the test suite exercises the real wiring.
mongoose.set('sanitizeFilter', true);

// Comma-separated allowlist so a deployed frontend (for example GitHub Pages)
// can be permitted alongside the local dev server.
const allowedOrigins = (process.env.CLIENT_URL || 'http://localhost:5173')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);

// Request correlation ID for tracing logs across async analysis jobs.
app.use((req, res, next) => {
    const incoming = req.header('X-Request-Id');
    req.requestId = incoming && /^[A-Za-z0-9._-]{1,64}$/.test(incoming)
        ? incoming
        : crypto.randomUUID();
    res.setHeader('X-Request-Id', req.requestId);
    next();
});

app.use(helmet({
    // Allow embedding the SVG readiness badge inside external READMEs (GitHub).
    crossOriginResourcePolicy: { policy: 'cross-origin' }
}));
app.use(cors({
    origin(origin, callback) {
        if (!origin || allowedOrigins.includes('*') || allowedOrigins.includes(origin)) {
            return callback(null, true);
        }
        return callback(null, false);
    },
    credentials: true,
    exposedHeaders: ['X-Request-Id', 'X-Twin-Cache']
}));
app.use(express.json({ limit: '200kb' }));
if (process.env.NODE_ENV !== 'test') app.use(morgan('dev'));

const analysisRouter = require('./routes/analysis');
app.use('/api/auth', require('./routes/auth'));
app.use('/api/projects', require('./routes/projects'));
app.use('/api/analysis', analysisRouter);
app.use('/api/twinspace', require('./routes/twinspace'));
app.use('/api/deployment', require('./routes/deployment'));
app.use('/api/collaboration', require('./routes/collaboration'));

app.get('/', (req, res) => {
    res.json({ name: 'CodeNest Project Twin API', version: '2.0.0', status: 'running' });
});

app.get('/health', (req, res) => {
    res.json({
        status: 'ok',
        db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
        uptimeSec: Math.round(process.uptime())
    });
});

app.get('/health/live', (req, res) => {
    res.json({ status: 'alive' });
});

app.get('/health/ready', (req, res) => {
    res.json({
        status: 'ready',
        db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
        analysisJobs: analysisRouter.__jobs.size,
        cache: getCacheStats()
    });
});

app.get('/api/metrics', (req, res) => {
    const mem = process.memoryUsage();
    res.json({
        service: 'codenest-project-twin-api',
        version: '2.0.0',
        uptimeSec: Math.round(process.uptime()),
        memoryMb: {
            rss: Math.round(mem.rss / 1024 / 1024),
            heapUsed: Math.round(mem.heapUsed / 1024 / 1024),
            heapTotal: Math.round(mem.heapTotal / 1024 / 1024)
        },
        db: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
        analysisJobs: analysisRouter.__jobs.size,
        cache: getCacheStats()
    });
});

app.use((req, res) => {
    res.status(404).json({ message: 'Not found' });
});

// Central error handler: log the detail, return a safe message.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
    logger.error('request_error', {
        requestId: req.requestId,
        method: req.method,
        url: req.originalUrl,
        err
    });
    if (err.type === 'entity.parse.failed' || err instanceof SyntaxError) {
        return res.status(400).json({ message: 'Malformed JSON in request body.' });
    }
    if (err.type === 'entity.too.large') {
        return res.status(413).json({ message: 'Request body is too large.' });
    }
    res.status(err.status && err.status >= 400 && err.status < 600 ? err.status : 500)
        .json({ message: 'Server error', requestId: req.requestId });
});

app.locals.allowedOrigins = allowedOrigins;
module.exports = app;
