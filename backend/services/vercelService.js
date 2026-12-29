const { diagnoseDeploymentFailure } = require('./deploymentDoctor');

const VERCEL_API_BASE = 'https://api.vercel.com';

function getHeaders() {
  const token = process.env.VERCEL_TOKEN;
  if (!token) return null;
  return {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json'
  };
}

async function createPreviewDeployment({ repository = '', repositoryTwin = null }) {
  const headers = getHeaders();
  const repoParts = String(repository || 'sanjayedev/codeNest').replace(/\.git$/, '').split('/').slice(-2);
  const repoName = repoParts.join('/') || 'sanjayedev/codeNest';
  const projectName = (repoParts[1] || 'codenest').toLowerCase().replace(/[^a-z0-9-]/g, '-');

  // Explicit simulation mode when VERCEL_TOKEN is not configured — never masquerade as a live deploy.
  if (!headers) {
    const deploymentId = 'dpl_sim_' + Date.now().toString(36);
    const hasCriticalGap = Boolean(repositoryTwin?.readiness?.score && repositoryTwin.readiness.score < 60);

    return {
      id: deploymentId,
      provider: 'simulation',
      simulated: true,
      status: hasCriticalGap ? 'ERROR' : 'READY',
      url: `https://${projectName}-preview.local.invalid`,
      createdAt: new Date().toISOString(),
      note: 'Configure VERCEL_TOKEN on the backend to execute real Vercel preview deployments.',
      logs: hasCriticalGap
        ? 'Build simulation flagged missing readiness requirements.\nERROR VITE_API_URL is undefined\nBuild exited with code 1'
        : null
    };
  }

  const teamIdParam = process.env.VERCEL_TEAM_ID ? `?teamId=${encodeURIComponent(process.env.VERCEL_TEAM_ID)}` : '';

  const response = await fetch(`${VERCEL_API_BASE}/v13/deployments${teamIdParam}`, {
    method: 'POST',
    signal: AbortSignal.timeout(15000),
    headers,
    body: JSON.stringify({
      name: projectName,
      gitSource: {
        type: 'github',
        repo: repoName,
        ref: repositoryTwin?.project?.defaultBranch || 'main'
      },
      target: 'preview'
    })
  });

  if (!response.ok) {
    const errData = await response.json().catch(() => ({}));
    throw new Error(errData.error?.message || `Vercel API returned ${response.status}`);
  }

  const data = await response.json();
  return {
    id: data.id,
    provider: 'vercel',
    simulated: false,
    status: data.readyState || 'BUILDING',
    url: data.url ? `https://${data.url}` : null,
    createdAt: new Date().toISOString()
  };
}

async function getDeploymentStatus(deploymentId, repositoryTwin = null) {
  const headers = getHeaders();

  if (!headers || String(deploymentId).startsWith('dpl_sim_') || String(deploymentId).startsWith('dpl_runner_')) {
    const isFailed = String(deploymentId).includes('failed') || (repositoryTwin?.readiness?.score && repositoryTwin.readiness.score < 60);
    const simLogs = '12:42:08 Running vite build\n12:42:11 Transforming modules\n12:42:13 ERROR VITE_API_URL is undefined\n12:42:13 Build exited with code 1';

    if (isFailed) {
      return {
        id: deploymentId,
        provider: 'simulation',
        simulated: true,
        status: 'ERROR',
        logs: simLogs,
        diagnosis: diagnoseDeploymentFailure({ logs: simLogs, repositoryTwin }),
        createdAt: new Date().toISOString()
      };
    }

    return {
      id: deploymentId,
      provider: 'simulation',
      simulated: true,
      status: 'READY',
      url: 'https://preview.local.invalid',
      createdAt: new Date().toISOString()
    };
  }

  const teamIdParam = process.env.VERCEL_TEAM_ID ? `?teamId=${encodeURIComponent(process.env.VERCEL_TEAM_ID)}` : '';
  const response = await fetch(`${VERCEL_API_BASE}/v13/deployments/${encodeURIComponent(deploymentId)}${teamIdParam}`, {
    signal: AbortSignal.timeout(10000),
    headers
  });

  if (!response.ok) {
    throw new Error(`Vercel status request returned ${response.status}`);
  }

  const data = await response.json();
  const status = data.readyState;

  if (status === 'ERROR' || status === 'CANCELED') {
    const logsResponse = await fetch(`${VERCEL_API_BASE}/v2/deployments/${encodeURIComponent(deploymentId)}/events${teamIdParam}`, {
      signal: AbortSignal.timeout(10000),
      headers
    }).catch(() => null);

    let logs = 'Build failed during Vercel runner execution.';
    if (logsResponse && logsResponse.ok) {
      const events = await logsResponse.json().catch(() => []);
      if (Array.isArray(events)) {
        logs = events.map(e => e.payload?.text || e.text || '').filter(Boolean).join('\n') || logs;
      }
    }

    return {
      id: deploymentId,
      provider: 'vercel',
      simulated: false,
      status: 'ERROR',
      logs,
      diagnosis: diagnoseDeploymentFailure({ logs, repositoryTwin }),
      createdAt: new Date().toISOString()
    };
  }

  return {
    id: deploymentId,
    provider: 'vercel',
    simulated: false,
    status: status === 'READY' ? 'READY' : 'BUILDING',
    url: data.url ? `https://${data.url}` : null,
    createdAt: new Date().toISOString()
  };
}

module.exports = {
  createPreviewDeployment,
  getDeploymentStatus
};
