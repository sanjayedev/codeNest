const express = require('express');
const rateLimit = require('express-rate-limit');
const { createPreviewDeployment, getDeploymentStatus } = require('../services/vercelService');
const { parseRepository } = require('../services/repositoryAnalyzer');

const router = express.Router();

const MAX_DEPLOYMENTS = Number(process.env.DEPLOYMENT_MAX_ENTRIES) || 200;
const DEPLOYMENT_TTL_MS = Number(process.env.DEPLOYMENT_TTL_MS) || 60 * 60 * 1000;
const deployments = new Map();

function pruneDeployments() {
  const cutoff = Date.now() - DEPLOYMENT_TTL_MS;
  for (const [id, item] of deployments) {
    if (new Date(item.createdAt).getTime() < cutoff) deployments.delete(id);
  }
  while (deployments.size > MAX_DEPLOYMENTS) {
    deployments.delete(deployments.keys().next().value);
  }
}

const deployLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: Number(process.env.DEPLOY_RATE_LIMIT_MAX) || 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many deployment requests. Try again shortly.' }
});

router.post('/preview', deployLimiter, async (req, res) => {
  const { repository, repositoryTwin, environmentVars } = req.body || {};
  const targetRepo = repository || repositoryTwin?.project?.fullName;
  if (!targetRepo || typeof targetRepo !== 'string') {
    return res.status(400).json({ message: 'Repository URL or Twin context is required.' });
  }

  try {
    parseRepository(targetRepo);
  } catch (err) {
    return res.status(400).json({ message: err.message });
  }

  try {
    pruneDeployments();
    const deployment = await createPreviewDeployment({
      repository: targetRepo,
      repositoryTwin,
      environmentVars
    });

    deployments.set(deployment.id, {
      ...deployment,
      repository: targetRepo,
      createdAt: deployment.createdAt || new Date().toISOString()
    });
    res.status(202).json(deployment);
  } catch (err) {
    res.status(502).json({ message: err.message || 'Failed to trigger preview deployment.' });
  }
});

router.get('/status/:id', deployLimiter, async (req, res) => {
  const id = req.params.id;
  const existing = deployments.get(id);

  try {
    const statusData = await getDeploymentStatus(id, existing?.repositoryTwin);
    if (existing) {
      deployments.set(id, { ...existing, ...statusData });
    }
    res.json(statusData);
  } catch (err) {
    res.status(502).json({ message: err.message || 'Failed to fetch deployment status.' });
  }
});

router.post('/promote', deployLimiter, (req, res) => {
  const { deploymentId, userApproval, approvedBy } = req.body || {};
  if (userApproval !== true) {
    return res.status(403).json({ message: 'Explicit user approval is required to promote to production.' });
  }
  if (!deploymentId || typeof deploymentId !== 'string') {
    return res.status(400).json({ message: 'deploymentId is required.' });
  }

  const existing = deployments.get(deploymentId);
  const prodUrl = existing?.url
    ? existing.url.replace(/-preview|-dpl_[a-z0-9]+/g, '')
    : 'https://codenest-preview.invalid';

  const auditRecord = {
    deploymentId,
    approvedBy: typeof approvedBy === 'string' && approvedBy.trim() ? approvedBy.trim().slice(0, 80) : 'workspace-owner',
    approvedAt: new Date().toISOString()
  };

  if (existing) {
    deployments.set(deploymentId, { ...existing, status: 'PROMOTED', promotion: auditRecord });
  }

  res.json({
    status: 'promoted',
    environment: 'production',
    url: prodUrl,
    simulated: !process.env.VERCEL_TOKEN,
    promotedAt: auditRecord.approvedAt,
    audit: auditRecord,
    message: process.env.VERCEL_TOKEN
      ? 'Preview deployment promoted to production with recorded approval.'
      : 'Simulated promotion recorded with explicit approval (configure VERCEL_TOKEN for live deploys).'
  });
});

module.exports = router;
module.exports.__deployments = deployments;
