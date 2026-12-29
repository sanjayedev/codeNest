const express = require('express');
const router = express.Router();
const twinspaceService = require('../services/twinspaceService');
const { generatePublicShowcase } = require('../services/showcaseGenerator');

// Get all demo accounts
router.get('/users', (req, res) => {
  res.json({ users: twinspaceService.getDemoUsers() });
});

// POST connect developer from GitHub profile
router.post('/developers/github', async (req, res) => {
  try {
    const { username } = req.body || {};
    if (!username || typeof username !== 'string') {
      return res.status(400).json({ message: 'GitHub username or profile URL required' });
    }
    const developer = await twinspaceService.fetchGitHubDeveloper(username);
    res.json({ status: 'success', developer, users: twinspaceService.getState().users });
  } catch (err) {
    const status = /not found/i.test(err.message) ? 404 : 400;
    res.status(status).json({ message: err.message || 'Failed to fetch GitHub developer profile' });
  }
});

// Get user repositories
router.get('/repositories', (req, res) => {
  res.json({ repositories: twinspaceService.getRepositories() });
});

// Repository synchronization stages
router.post('/sync', (req, res) => {
  const { repoId } = req.body || {};
  const stages = [
    'Downloading repository metadata',
    'Indexing files',
    'Reading Git history',
    'Detecting dependencies',
    'Mapping components',
    'Building project relationships'
  ];
  res.json({ status: 'success', repoId, stages, ready: true });
});

// Get current TwinSpace workspace state
router.get('/state', (req, res) => {
  res.json(twinspaceService.getState());
});

// Read file content (prototype-pollution and traversal safe)
router.get('/file', (req, res) => {
  const filePath = req.query.path;
  if (!twinspaceService.isSafeFilePath(filePath)) {
    return res.status(400).json({ message: 'Invalid file path' });
  }
  const state = twinspaceService.getState();
  if (!Object.prototype.hasOwnProperty.call(state.files, filePath)) {
    return res.status(404).json({ message: 'File not found' });
  }
  res.json({ path: filePath, content: state.files[filePath] });
});

// Save file content
router.post('/file', (req, res) => {
  const { path: filePath, content } = req.body || {};
  if (!twinspaceService.isSafeFilePath(filePath)) {
    return res.status(400).json({ message: 'Invalid file path' });
  }
  if (typeof content !== 'string') {
    return res.status(400).json({ message: 'File content must be a string' });
  }
  const ok = twinspaceService.updateFileContent(filePath, content);
  if (!ok) {
    return res.status(400).json({ message: 'Unable to save file content (invalid path or exceeds 200KB limit)' });
  }
  res.json({ status: 'success', path: filePath });
});

// Create branch
router.post('/branches', (req, res) => {
  const { name } = req.body || {};
  if (!name || typeof name !== 'string') {
    return res.status(400).json({ message: 'Branch name required' });
  }
  const ok = twinspaceService.createBranch(name);
  if (!ok) return res.status(400).json({ message: 'Branch already exists or name is invalid' });
  res.json({ status: 'success', branch: name, branches: twinspaceService.getState().branches });
});

// Switch branch
router.post('/branches/switch', (req, res) => {
  const { name } = req.body || {};
  const ok = twinspaceService.switchBranch(name);
  if (!ok) return res.status(404).json({ message: 'Branch not found' });
  res.json({ status: 'success', currentBranch: name });
});

// Create commit
router.post('/commit', (req, res) => {
  const { author, message, branch } = req.body || {};
  if (!message || typeof message !== 'string') {
    return res.status(400).json({ message: 'Commit message required' });
  }
  const commit = twinspaceService.createCommit(author || 'Developer', message, branch);
  res.json({ status: 'success', commit });
});

// Push metadata (local workspace simulation notice)
router.post('/push', (req, res) => {
  const { branch, commit } = req.body || {};
  res.json({
    status: 'success',
    simulated: true,
    branch: branch || twinspaceService.getState().currentBranch,
    commit: commit || twinspaceService.getState().commits[0]?.hash || 'a83f21c',
    remote: 'origin',
    message: 'Workspace snapshot recorded (connect GitHub App for remote push).'
  });
});

// Get or Create Pull Request
router.get('/pull-requests', (req, res) => {
  res.json({ pullRequests: twinspaceService.getState().pullRequests });
});

router.post('/pull-requests', (req, res) => {
  const pr = twinspaceService.createPR(req.body || {});
  res.json({ status: 'success', pullRequest: pr });
});

router.post('/pull-requests/merge', (req, res) => {
  const { prNumber, user } = req.body || {};
  const ok = twinspaceService.mergePR(prNumber, user || 'Maintainer');
  if (!ok) return res.status(404).json({ message: 'Pull request not found' });
  res.json({ status: 'success', message: `Pull Request #${prNumber} merged cleanly into main.` });
});

// Real change impact analysis (BFS reverse-dependency graph)
router.get('/analysis/impact', (req, res) => {
  const filePath = typeof req.query.path === 'string' ? req.query.path : '';
  res.json(twinspaceService.analyzeImpact(filePath));
});

// Real comprehensive change analysis (graph + clone + security scanners)
router.post('/analysis/changes', (req, res) => {
  const { files } = req.body || {};
  res.json(twinspaceService.analyzeChanges(files));
});

// Real token-shingled duplicate code detection
router.get('/analysis/duplicates', (req, res) => {
  res.json({ duplicates: twinspaceService.detectDuplicates() });
});

// Real whole repository code intelligence report
router.get('/analysis/report', (req, res) => {
  res.json(twinspaceService.getWholeRepoReport());
});

// Auto Showcase Generator Endpoint
router.post('/showcase/generate', (req, res) => {
  const { repositoryTwin, deploymentUrl } = req.body || {};
  if (!repositoryTwin) {
    return res.status(400).json({ message: 'repositoryTwin context is required.' });
  }

  try {
    const showcase = generatePublicShowcase({ repositoryTwin, deploymentUrl });
    res.json(showcase);
  } catch (err) {
    res.status(500).json({ message: err.message || 'Failed to generate showcase.' });
  }
});

module.exports = router;
