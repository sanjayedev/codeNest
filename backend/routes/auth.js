const crypto = require('crypto');
const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');
const User = require('../models/User');

// Credentials must be strings — objects here become NoSQL query operators.
const isCredential = (v) => typeof v === 'string' && v.length > 0;

// A real bcrypt hash to compare against when no user matches. Returning early
// instead would make an unknown email answer in ~25ms and a known one in
// ~200ms, which tells an attacker which addresses are registered.
const DUMMY_HASH = bcrypt.hashSync('timing-equalisation-placeholder', 10);

// Configurable so the test suite can raise it; 10 per 15 minutes in normal use.
const authLimiter = rateLimit({
    windowMs: Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
    max: Number(process.env.AUTH_RATE_LIMIT_MAX) || 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many attempts. Try again in 15 minutes.' }
});

// Bounded short-lived CSRF state tokens for GitHub OAuth.
const STATE_TTL_MS = 10 * 60 * 1000;
const oauthStates = new Map();

function pruneOAuthStates() {
    const cutoff = Date.now() - STATE_TTL_MS;
    for (const [key, createdAt] of oauthStates) {
        if (createdAt < cutoff) oauthStates.delete(key);
    }
    while (oauthStates.size > 500) {
        oauthStates.delete(oauthStates.keys().next().value);
    }
}

const getJwtSecret = () => {
    if (!process.env.JWT_SECRET) {
        const err = new Error('Server signing secret is not configured.');
        err.status = 503;
        throw err;
    }
    return process.env.JWT_SECRET;
};

const signToken = (userId) =>
    jwt.sign({ id: String(userId) }, getJwtSecret(), {
        algorithm: 'HS256',
        expiresIn: '1d'
    });

const publicUser = (user) => ({
    id: user._id,
    name: user.name,
    email: user.email,
    role: user.role
});

const isGitHubOAuthConfigured = () =>
    Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET);

// Register
router.post('/register', authLimiter, async (req, res, next) => {
    const { name, email, password } = req.body || {};

    if (!isCredential(name) || !isCredential(email) || !isCredential(password)) {
        return res.status(400).json({ message: 'Name, email and password are required.' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ message: 'Enter a valid email address.' });
    }
    if (password.length < 8) {
        return res.status(400).json({ message: 'Password must be at least 8 characters.' });
    }

    try {
        const normalisedEmail = email.toLowerCase().trim();
        const existing = await User.findOne({ email: normalisedEmail });
        if (existing) return res.status(400).json({ message: 'User already exists' });

        const hashed = await bcrypt.hash(password, await bcrypt.genSalt(10));
        const user = await User.create({ name, email: normalisedEmail, password: hashed });

        res.status(201).json({ token: signToken(user._id), user: publicUser(user) });
    } catch (err) {
        if (err.code === 11000) return res.status(400).json({ message: 'User already exists' });
        next(err);
    }
});

// Login
router.post('/login', authLimiter, async (req, res, next) => {
    const { email, password } = req.body || {};

    if (!isCredential(email) || !isCredential(password)) {
        return res.status(400).json({ message: 'Invalid credentials' });
    }

    try {
        const user = await User.findOne({ email: email.toLowerCase().trim() });
        const isMatch = await bcrypt.compare(password, user ? user.password : DUMMY_HASH);
        if (!user || !isMatch) return res.status(400).json({ message: 'Invalid credentials' });

        res.json({ token: signToken(user._id), user: publicUser(user) });
    } catch (err) {
        next(err);
    }
});

// Current user — lets the client verify a stored token is still good.
router.get('/me', require('../middleware/auth'), async (req, res, next) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ message: 'User not found' });
        res.json({ user: publicUser(user) });
    } catch (err) {
        next(err);
    }
});

// GitHub OAuth Authorization URL (with CSRF state token)
router.get('/github/url', authLimiter, (req, res) => {
    if (!isGitHubOAuthConfigured()) {
        return res.status(503).json({
            configured: false,
            message: 'GitHub OAuth is not configured on this server. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET.'
        });
    }

    pruneOAuthStates();
    const state = crypto.randomBytes(24).toString('hex');
    oauthStates.set(state, Date.now());

    const clientId = encodeURIComponent(process.env.GITHUB_CLIENT_ID);
    const redirectUri = encodeURIComponent(process.env.GITHUB_REDIRECT_URI || 'http://localhost:5173/auth/callback');
    const scope = encodeURIComponent('read:user user:email');
    const url = `https://github.com/login/oauth/authorize?client_id=${clientId}&redirect_uri=${redirectUri}&scope=${scope}&state=${state}`;
    res.json({ configured: true, url, state });
});

// GitHub OAuth Code Exchange Callback (fail closed — never mint mock sessions)
router.post('/github/callback', authLimiter, async (req, res, next) => {
    const { code, state } = req.body || {};
    if (!isCredential(code)) {
        return res.status(400).json({ message: 'Authorization code is required.' });
    }
    if (!isGitHubOAuthConfigured()) {
        return res.status(503).json({
            message: 'GitHub OAuth is not configured on this server. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET.'
        });
    }
    if (!isCredential(state)) {
        return res.status(400).json({ message: 'OAuth state parameter is required.' });
    }

    pruneOAuthStates();
    if (!oauthStates.has(state)) {
        return res.status(403).json({ message: 'Invalid or expired OAuth state parameter.' });
    }
    oauthStates.delete(state);

    try {
        const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
            method: 'POST',
            signal: AbortSignal.timeout(10000),
            headers: {
                'Content-Type': 'application/json',
                Accept: 'application/json'
            },
            body: JSON.stringify({
                client_id: process.env.GITHUB_CLIENT_ID,
                client_secret: process.env.GITHUB_CLIENT_SECRET,
                code
            })
        });

        const tokenData = await tokenRes.json().catch(() => ({}));
        if (!tokenRes.ok || !tokenData.access_token) {
            return res.status(401).json({ message: 'GitHub authorization failed.' });
        }

        const profileRes = await fetch('https://api.github.com/user', {
            signal: AbortSignal.timeout(10000),
            headers: {
                Authorization: `Bearer ${tokenData.access_token}`,
                'User-Agent': 'codenest-project-twin/2.0',
                Accept: 'application/vnd.github+json'
            }
        });
        if (!profileRes.ok) {
            return res.status(502).json({ message: 'Could not load GitHub user profile.' });
        }
        const ghProfile = await profileRes.json();
        const email = (ghProfile.email || `${ghProfile.login}@users.noreply.github.com`).toLowerCase();

        let userId = `usr_gh_${ghProfile.id}`;
        let role = 'developer';

        if (mongoose.connection.readyState === 1) {
            let user = await User.findOne({ email });
            if (!user) {
                const randomSecret = crypto.randomBytes(32).toString('hex');
                user = await User.create({
                    name: ghProfile.name || ghProfile.login,
                    email,
                    password: await bcrypt.hash(randomSecret, await bcrypt.genSalt(10)),
                    role: 'developer'
                });
            }
            userId = user._id.toString();
            role = user.role;
        }

        const token = signToken(userId);
        // Never leak the raw GitHub OAuth access token to the browser.
        res.json({
            status: 'success',
            token,
            user: {
                id: userId,
                name: ghProfile.name || ghProfile.login,
                email,
                role,
                avatar: ghProfile.avatar_url,
                username: ghProfile.login
            }
        });
    } catch (err) {
        next(err);
    }
});

module.exports = router;
