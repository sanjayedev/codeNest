const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const {
    buildDependencyGraph,
    computeQualityGates,
    detectCodeClones,
    scanSecuritySignals,
    scoreToGrade
} = require('./deepAnalyzer');

const SOURCE_EXTENSIONS = new Set([
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.go', '.rs', '.java',
    '.kt', '.rb', '.php', '.cs', '.vue', '.svelte', '.sql', '.prisma'
]);

const LANGUAGE_BY_EXTENSION = {
    '.js': 'JavaScript', '.jsx': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript',
    '.ts': 'TypeScript', '.tsx': 'TypeScript', '.py': 'Python', '.go': 'Go',
    '.rs': 'Rust', '.java': 'Java', '.kt': 'Kotlin', '.rb': 'Ruby', '.php': 'PHP',
    '.cs': 'C#', '.vue': 'Vue', '.svelte': 'Svelte', '.sql': 'SQL', '.prisma': 'Prisma'
};

const FRAMEWORK_SIGNALS = {
    next: 'Next.js', react: 'React', vite: 'Vite', express: 'Express', fastify: 'Fastify',
    '@nestjs/core': 'NestJS', vue: 'Vue', nuxt: 'Nuxt', svelte: 'Svelte',
    '@sveltejs/kit': 'SvelteKit', angular: 'Angular', django: 'Django', flask: 'Flask',
    tailwindcss: 'Tailwind CSS', prisma: 'Prisma', mongoose: 'Mongoose', pg: 'PostgreSQL',
    mysql2: 'MySQL', redis: 'Redis', '@supabase/supabase-js': 'Supabase',
    'socket.io': 'Socket.IO', helmet: 'Helmet', 'framer-motion': 'Framer Motion'
};

// GitHub's own rules: owners are alphanumeric with single hyphens (max 39);
// repository names allow dot, underscore and hyphen (max 100).
const OWNER_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPO_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;

function parseRepository(input) {
    const normalized = String(input || '').trim().replace(/\.git$/, '').replace(/\/$/, '');
    const match = normalized.match(/(?:github\.com[/:])?([\w.-]+)\/([\w.-]+)$/i);
    if (!match) throw new Error('Enter a GitHub repository as owner/name or a GitHub URL.');

    const [, owner, repo] = match;

    // Without this, an owner of ".." makes the request URL collapse under path
    // normalisation: /repos/../user becomes /user, which would send the
    // server's GitHub token to an endpoint the caller chose.
    if (!OWNER_PATTERN.test(owner) || !REPO_PATTERN.test(repo) || repo === '.' || repo === '..') {
        throw new Error('Enter a GitHub repository as owner/name or a GitHub URL.');
    }

    return { owner, repo };
}

const GITHUB_API = 'https://api.github.com';
const REQUEST_TIMEOUT_MS = Number(process.env.GITHUB_TIMEOUT_MS) || 15000;
const MAX_BLOB_BYTES = 256 * 1024;
const CACHE_TTL_MS = Number(process.env.ANALYSIS_CACHE_TTL_MS) || 10 * 60 * 1000;
const CACHE_MAX_ENTRIES = Number(process.env.ANALYSIS_CACHE_MAX) || 100;

const analysisCache = new Map();
const inflightRequests = new Map();

function pruneCache() {
    const cutoff = Date.now() - CACHE_TTL_MS;
    for (const [key, entry] of analysisCache) {
        if (entry.storedAt < cutoff) analysisCache.delete(key);
    }
    while (analysisCache.size > CACHE_MAX_ENTRIES) {
        analysisCache.delete(analysisCache.keys().next().value);
    }
}

async function githubRequest(url, token) {
    const target = new URL(url);
    if (target.origin !== GITHUB_API) {
        throw new Error('Refusing to send an authenticated request off github.com.');
    }

    const response = await fetch(target, {
        redirect: 'error',
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        headers: {
            Accept: 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'codenest-project-twin/2.0',
            ...(token ? { Authorization: `Bearer ${token}` } : {})
        }
    }).catch((err) => {
        if (err.name === 'TimeoutError') throw new Error('GitHub did not respond in time.');
        throw new Error('Could not reach GitHub.');
    });

    if (!response.ok) {
        if (response.status === 403 && response.headers.get('x-ratelimit-remaining') === '0') {
            throw new Error('GitHub API rate limit reached. Try again shortly or configure GITHUB_TOKEN.');
        }
        const message = response.status === 404
            ? 'Repository not found or it is private.'
            : `GitHub returned ${response.status} while reading the repository.`;
        throw new Error(message);
    }
    return response.json();
}

function classifyFiles(entries) {
    const files = entries.filter((entry) => entry.type === 'blob');
    const sourceFiles = files.filter((file) => SOURCE_EXTENSIONS.has(path.extname(file.path).toLowerCase()));
    const components = sourceFiles.filter((file) => {
        const name = path.basename(file.path, path.extname(file.path));
        return /(^|\/)(components?|ui)\//i.test(file.path) || (
            !/(^|\/)(pages|app|routes)\//i.test(file.path) &&
            /^[A-Z]/.test(name) &&
            /\.(jsx|tsx|vue|svelte)$/i.test(file.path)
        );
    });
    const pages = sourceFiles.filter((file) => /(^|\/)(pages|app|routes)\//i.test(file.path) && !/api/i.test(file.path));
    const apiFiles = sourceFiles.filter((file) => /(^|\/)(api|routes?|controllers?)\//i.test(file.path));
    const models = sourceFiles.filter((file) => /(^|\/)(models?|schemas?|entities)\//i.test(file.path) || /schema\.prisma$/i.test(file.path));

    return { files, sourceFiles, components, pages, apiFiles, models };
}

function selectEvidenceFiles(files, maxFiles = 40) {
    const priority = [
        /(^|\/)package\.json$/i, /requirements\.txt$/i, /pyproject\.toml$/i,
        /schema\.prisma$/i, /dockerfile$/i, /vercel\.json$/i, /render\.yaml$/i,
        /(^|\/)readme/i, /\.env\.example$/i, /(^|\/)(routes?|api|models?|schemas?)\//i,
        /(^|\/)(auth|middleware|config|services?|utils?)\//i, /(vite|next|webpack|tailwind)\.config/i,
        /(^|\/)(app|server|index|main)\.(js|jsx|ts|tsx|mjs|py|go)$/i,
        /\.(js|jsx|ts|tsx|py|go)$/i
    ];

    return files
        .filter((file) => (file.size || 0) < 120000 && !/(^|\/)(node_modules|dist|build|coverage|\.git)\//i.test(file.path))
        .map((file) => ({ file, rank: priority.findIndex((rule) => rule.test(file.path)) }))
        .filter(({ rank }) => rank !== -1)
        .sort((a, b) => a.rank - b.rank || (a.file.size || 0) - (b.file.size || 0))
        .slice(0, maxFiles)
        .map(({ file }) => file);
}

async function fetchEvidence(owner, repo, files, token) {
    const evidence = {};
    let cursor = 0;
    const workers = Array.from({ length: 6 }, async () => {
        while (cursor < files.length) {
            const file = files[cursor++];
            if (file.size && file.size > MAX_BLOB_BYTES) continue;

            const blob = await githubRequest(`${GITHUB_API}/repos/${owner}/${repo}/git/blobs/${file.sha}`, token);
            if (blob.encoding === 'base64') {
                evidence[file.path] = Buffer.from(blob.content, 'base64')
                    .toString('utf8')
                    .slice(0, MAX_BLOB_BYTES);
            }
        }
    });
    await Promise.all(workers);
    return evidence;
}

function readPackageFiles(evidence) {
    const packages = [];
    for (const [filePath, content] of Object.entries(evidence)) {
        if (!/(^|\/)package\.json$/i.test(filePath)) continue;
        try {
            const manifest = JSON.parse(content);
            packages.push({ filePath, manifest });
        } catch {
            // Invalid manifests are surfaced by build tooling; analysis continues with file evidence.
        }
    }
    return packages;
}

function collectDependencies(packages) {
    const values = new Set();
    for (const { manifest } of packages) {
        Object.keys(manifest.dependencies || {}).forEach((name) => values.add(name));
        Object.keys(manifest.devDependencies || {}).forEach((name) => values.add(name));
    }
    return [...values].sort();
}

function extractApiRoutes(evidence, apiFiles) {
    const routes = [];
    const routePattern = /\.(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/gi;
    for (const file of apiFiles) {
        const content = evidence[file.path];
        if (!content) continue;
        routePattern.lastIndex = 0;
        let match;
        while ((match = routePattern.exec(content)) && routes.length < 80) {
            routes.push({ method: match[1].toUpperCase(), path: match[2], file: file.path });
        }
    }
    return routes;
}

function extractEnvironment(evidence) {
    const found = new Map();
    const patterns = [
        /process\.env\.([A-Z][A-Z0-9_]*)/g,
        /import\.meta\.env\.([A-Z][A-Z0-9_]*)/g,
        /(?:Deno|Bun)\.env\.get\(['"]([A-Z][A-Z0-9_]*)['"]\)/g
    ];
    for (const [filePath, content] of Object.entries(evidence)) {
        for (const pattern of patterns) {
            pattern.lastIndex = 0;
            let match;
            while ((match = pattern.exec(content))) found.set(match[1], filePath);
        }
    }
    return [...found].map(([name, file]) => ({ name, file, sensitive: /KEY|SECRET|TOKEN|PASSWORD|URI/.test(name) }));
}

function inferFeatures(files, dependencies) {
    const corpus = `${files.map((file) => file.path).join(' ')} ${dependencies.join(' ')}`.toLowerCase();
    const signals = [
        ['Authentication', /auth|passport|next-auth|clerk|jwt/],
        ['Project management', /projects?|workspace/],
        ['Real-time collaboration', /socket\.io|websocket|collab|presence/],
        ['Payments', /stripe|payments?|checkout/],
        ['File uploads', /upload|multer|storage|s3/],
        ['AI assistance', /openai|anthropic|ai-sdk|@google\/genai|chat|assistant/],
        ['Analytics', /analytics|insights|metrics/],
        ['Email', /resend|sendgrid|nodemailer|email/],
        ['Deployment', /vercel|deploy|docker|render\.yaml/],
        ['Testing', /test|spec|vitest|jest|playwright/]
    ];
    return signals.filter(([, matcher]) => matcher.test(corpus)).map(([name]) => name);
}

function buildReadiness({ files, packages, environments, frameworks, security = null, dependencyGraph = null }) {
    const paths = files.map((file) => file.path.toLowerCase());
    const scripts = Object.assign({}, ...packages.map(({ manifest }) => manifest.scripts || {}));
    const checks = [
        { id: 'build', area: 'Build', weight: 16, pass: Boolean(scripts.build), severity: 'critical', problem: 'No build command is defined', why: 'Preview and production deployments need a repeatable build.', solution: 'Add a deterministic build script and verify it in CI.' },
        { id: 'lockfile', area: 'Dependency health', weight: 10, pass: paths.some((item) => /(^|\/)(package-lock|pnpm-lock|yarn\.lock|bun\.lock)/.test(item)), severity: 'high', problem: 'No dependency lockfile was detected', why: 'Unpinned dependency trees can change between builds.', solution: 'Commit the lockfile produced by the selected package manager.' },
        { id: 'tests', area: 'Code quality', weight: 12, pass: Boolean(scripts.test) || paths.some((item) => /(__tests__|\.test\.|\.spec\.)/.test(item)), severity: 'high', problem: 'Automated tests were not detected', why: 'Changes cannot be verified confidently before release.', solution: 'Add focused tests for the critical user flow and run them in CI.' },
        { id: 'ci', area: 'Deployment readiness', weight: 10, pass: paths.some((item) => item.startsWith('.github/workflows/') || /gitlab-ci|circleci|azure-pipelines/.test(item)), severity: 'medium', problem: 'No continuous integration workflow was detected', why: 'Build and test checks may be skipped before merging.', solution: 'Add a workflow that installs, lints, tests, and builds the project.' },
        { id: 'env', area: 'Configuration', weight: 12, pass: environments.length === 0 || paths.some((item) => /\.env\.example$|\.env\.sample$/.test(item)), severity: 'high', problem: 'Environment variables are used but no example file was detected', why: 'Missing configuration is a common cause of failed deployments.', solution: 'Document variable names in .env.example without including secret values.' },
        { id: 'readme', area: 'Documentation', weight: 10, pass: paths.some((item) => /(^|\/)readme(\.|$)/.test(item)), severity: 'medium', problem: 'Project setup documentation was not detected', why: 'Contributors and deployment systems need reproducible setup steps.', solution: 'Add setup, build, test, and deployment instructions to the README.' },
        { id: 'gitignore', area: 'Security', weight: 8, pass: paths.includes('.gitignore'), severity: 'high', problem: 'No .gitignore file was detected', why: 'Secrets and generated files can be committed accidentally.', solution: 'Add a framework-appropriate .gitignore including environment files.' },
        { id: 'lint', area: 'Code quality', weight: 8, pass: Boolean(scripts.lint), severity: 'medium', problem: 'No lint command is defined', why: 'Common correctness and consistency problems may reach production.', solution: 'Configure a linter and expose it through the lint script.' },
        { id: 'deploy', area: 'Deployment readiness', weight: 8, pass: paths.some((item) => /vercel\.json|netlify\.toml|render\.yaml|dockerfile|fly\.toml/.test(item)) || frameworks.includes('Next.js'), severity: 'low', problem: 'No explicit deployment configuration was detected', why: 'Platform defaults may not capture runtime and routing requirements.', solution: 'Add provider configuration and document the deployment target.' },
        { id: 'license', area: 'Documentation', weight: 6, pass: paths.some((item) => /(^|\/)license(\.|$)/.test(item)), severity: 'low', problem: 'No license was detected', why: 'Reuse and contribution terms are unclear.', solution: 'Choose and add a license appropriate for the project.' }
    ];
    const total = checks.reduce((sum, check) => sum + check.weight, 0);
    const earned = checks.filter((check) => check.pass).reduce((sum, check) => sum + check.weight, 0);
    const score = Math.round((earned / total) * 100);
    const findings = checks.filter((check) => !check.pass).map((check) => ({
        ...check,
        file: check.id === 'env' ? environments[0]?.file || 'repository root' : 'repository root',
        risk: check.severity === 'critical' ? 'Release blocked' : check.severity === 'high' ? 'Likely release failure' : 'Reduced confidence',
        confidence: 96
    }));

    const qualityGates = computeQualityGates(checks, security, dependencyGraph);
    return {
        score,
        grade: scoreToGrade(score),
        qualityGates,
        checks,
        findings
    };
}

function buildRecommendations({ dependencies, frameworks, readiness, security = null, dependencyGraph = null }) {
    const recommendations = [];
    const stackStr = frameworks.slice(0, 2).join(' + ') || 'repository';

    // 1. Security Category (prioritize real static security scan findings!)
    const topSecScan = security?.findings?.[0];
    const secFinding = readiness.findings.find(f => f.id === 'env' || f.id === 'gitignore');
    if (topSecScan) {
        recommendations.push({
            category: 'Security',
            title: topSecScan.title,
            current: `${topSecScan.ruleId} (${topSecScan.cwe}) detected at ${topSecScan.file}:${topSecScan.line}`,
            recommended: topSecScan.fix,
            why: topSecScan.why,
            benefit: `Eliminates ${topSecScan.severity.toUpperCase()} static security finding (${topSecScan.cwe})`,
            compatibility: `Fits ${stackStr}`,
            migrationRisk: topSecScan.severity === 'critical' ? 'High' : 'Low',
            migrationPlan: [`Inspect ${topSecScan.file}:${topSecScan.line}`, topSecScan.fix, 'Re-run CodeNest security scan & SARIF export'],
            evidence: `${topSecScan.file}:${topSecScan.line}`
        });
    } else if (secFinding) {
        recommendations.push({
            category: 'Security',
            title: secFinding.solution.replace(/\.$/, ''),
            current: secFinding.problem,
            recommended: secFinding.solution,
            why: secFinding.why,
            benefit: 'Prevents secret leaks & deployment configuration failures',
            compatibility: `Fits ${stackStr} environment requirements`,
            migrationRisk: 'Low',
            migrationPlan: ['Audit environment variables', 'Add .env.example without secret values', 'Verify in CI'],
            evidence: secFinding.file || 'repository root'
        });
    } else {
        recommendations.push({
            category: 'Security',
            title: 'Enforce Automated SARIF Code Scanning in CI',
            current: 'No critical static security findings in indexed source',
            recommended: 'Upload CodeNest SARIF 2.1.0 report to GitHub Code Scanning on every PR',
            why: 'Continuous automated gating prevents regressions and secret leaks before merge.',
            benefit: 'Automated security regressions caught in pull requests',
            compatibility: `Compatible with ${stackStr}`,
            migrationRisk: 'Low',
            migrationPlan: ['Add CodeNest audit step in GitHub Actions', 'Upload SARIF artifact', 'Enable PR branch protection'],
            evidence: '.github/workflows'
        });
    }

    // 2. Dependencies Category
    const depFinding = readiness.findings.find(f => f.id === 'lockfile');
    if (depFinding) {
        recommendations.push({
            category: 'Dependencies',
            title: depFinding.solution.replace(/\.$/, ''),
            current: depFinding.problem,
            recommended: depFinding.solution,
            why: depFinding.why,
            benefit: 'Ensures deterministic builds across development & production environments',
            compatibility: `Native fit for ${stackStr}`,
            migrationRisk: 'Low',
            migrationPlan: ['Generate package lockfile locally', 'Commit lockfile to git', 'Enforce frozen lockfile in CI'],
            evidence: depFinding.file || 'package.json'
        });
    } else {
        recommendations.push({
            category: 'Dependencies',
            title: 'Pin Exact Dependency Lockfile & Audit Advisories',
            current: `${dependencies.length} dependencies configured via manifests`,
            recommended: 'Enforce npm ci and npm audit --omit=dev --audit-level=high in CI',
            why: 'Unpinned dependency trees and stale lockfiles pull vulnerable transitive packages.',
            benefit: '100% reproducible deployment builds',
            compatibility: `Fits ${stackStr} setup`,
            migrationRisk: 'Low',
            migrationPlan: ['Lock package versions', 'Run npm audit fix carefully', 'Verify clean npm ci build'],
            evidence: 'package.json'
        });
    }

    // 3. Code / Architecture Category (highlight real circular dependencies!)
    const firstCycle = dependencyGraph?.cycles?.[0];
    const codeFinding = readiness.findings.find(f => f.id === 'tests' || f.id === 'lint' || f.id === 'build');
    if (firstCycle) {
        recommendations.push({
            category: 'Code',
            title: 'Break Circular Module Dependency',
            current: `Cycle detected: ${firstCycle.join(' → ')}`,
            recommended: 'Extract shared types/helpers into a leaf module imported by both sides',
            why: 'Circular imports cause undefined initialization bugs and tight coupling.',
            benefit: 'Cleaner module boundaries and smaller blast radius',
            compatibility: `Fits ${stackStr}`,
            migrationRisk: 'Medium',
            migrationPlan: ['Identify shared contract in cycle', 'Extract leaf helper module', 'Verify zero cycles in Dependency Graph'],
            evidence: firstCycle[0]
        });
    } else if (codeFinding) {
        recommendations.push({
            category: 'Code',
            title: codeFinding.solution.replace(/\.$/, ''),
            current: codeFinding.problem,
            recommended: codeFinding.solution,
            why: codeFinding.why,
            benefit: 'Higher release confidence and automated regression signals',
            compatibility: `Fits ${stackStr}`,
            migrationRisk: codeFinding.severity === 'critical' ? 'Medium' : 'Low',
            migrationPlan: ['Add configuration file', 'Write initial test suite', 'Verify in CI pipeline'],
            evidence: codeFinding.file || 'package.json'
        });
    } else {
        const hotspot = dependencyGraph?.hotspots?.[0];
        recommendations.push({
            category: 'Code',
            title: hotspot ? `Add Focused Regression Tests for ${path.basename(hotspot.file)}` : 'Expand Integration Test Coverage',
            current: hotspot ? `${hotspot.file} has a blast radius of ${hotspot.blastRadiusCount} module(s)` : 'Core checks passing',
            recommended: 'Target automated tests at highest fan-in / blast-radius modules first',
            why: 'High blast-radius modules amplify the cost of any single regression.',
            benefit: 'Maximum risk reduction per test written',
            compatibility: `Fits ${stackStr}`,
            migrationRisk: 'Low',
            migrationPlan: ['Prioritize top hotspot modules', 'Add contract/unit tests', 'Track coverage in CI'],
            evidence: hotspot?.file || 'package.json'
        });
    }

    // 4. AI Models Category
    const hasAI = dependencies.some(d => /openai|anthropic|ai-sdk|@google\/genai/.test(d));
    if (hasAI) {
        recommendations.push({
            category: 'AI Models',
            title: 'Upgrade to Grounded Structured AI Output',
            current: 'AI integration detected in manifests',
            recommended: 'Adopt strict JSON schema output & citation-grounded evidence injection',
            why: 'Unstructured LLM responses can introduce schema hallucinations or format errors.',
            benefit: 'Deterministic JSON parsing with verifiable file citations',
            compatibility: `Native fit for ${stackStr} AI provider`,
            migrationRisk: 'Low',
            migrationPlan: ['Define response JSON schema', 'Pass schema to AI client', 'Validate citations against indexed tree'],
            evidence: 'package.json'
        });
    } else {
        recommendations.push({
            category: 'AI Models',
            title: 'Integrate Evidence-Grounded AI Project Twin',
            current: 'No AI SDK detected in dependencies',
            recommended: 'Connect deterministic static evidence index to Ask AI with VERIFIED/INFERRED/UNKNOWN labels',
            why: 'Developers need instant repository Q&A grounded in verified code rather than guesses.',
            benefit: 'Zero-hallucination onboarding & architecture Q&A',
            compatibility: `Fits ${stackStr}`,
            migrationRisk: 'Low',
            migrationPlan: ['Build evidence index', 'Classify claims by proof source', 'Expose grounded Ask endpoint'],
            evidence: 'package.json'
        });
    }

    // 5. UI/Design Category
    const hasUI = frameworks.some(f => ['React', 'Vue', 'Next.js', 'Tailwind CSS'].includes(f)) || dependencies.some(d => /react|vue|tailwind/.test(d));
    if (hasUI) {
        recommendations.push({
            category: 'UI/Design',
            title: 'Adopt Accessible Design Tokens & Error Boundaries',
            current: 'UI framework detected across frontend modules',
            recommended: 'Standardize CSS custom properties, dark/light contrast, and React Error Boundaries',
            why: 'Consistent tokens and fault isolation prevent blank screens and improve accessibility.',
            benefit: 'Resilient UI with consistent contrast across themes',
            compatibility: `Native fit for ${frameworks.find(f => ['React', 'Next.js', 'Vue', 'Tailwind CSS'].includes(f)) || 'UI'}`,
            migrationRisk: 'Low',
            migrationPlan: ['Define root CSS tokens', 'Wrap workspace routes in ErrorBoundary', 'Verify keyboard focus states'],
            evidence: 'package.json'
        });
    } else {
        recommendations.push({
            category: 'UI/Design',
            title: 'Standardize API Error Contracts & OpenAPI Spec',
            current: 'Backend/library repository without frontend UI detected',
            recommended: 'Publish structured JSON error envelopes and machine-readable OpenAPI schema',
            why: 'Consistent error shapes reduce consumer integration bugs.',
            benefit: 'Self-documenting developer experience',
            compatibility: `Fits ${stackStr}`,
            migrationRisk: 'Low',
            migrationPlan: ['Define error envelope', 'Add request correlation IDs', 'Generate OpenAPI spec'],
            evidence: 'package.json'
        });
    }

    // 6. Performance Category
    recommendations.push({
        category: 'Performance',
        title: 'Add Response Caching & Route Code Splitting',
        current: 'Static analysis checked manifest and runtime architecture',
        recommended: 'Cache expensive upstream fetches with TTL deduplication and split heavy frontend routes',
        why: 'Repeated uncached API calls hit rate limits and inflate p95 latency.',
        benefit: 'Lower latency, resilient rate-limit posture, faster LCP',
        compatibility: `Fits ${stackStr}`,
        migrationRisk: 'Low',
        migrationPlan: ['Add bounded TTL cache + single-flight dedupe', 'Lazy-load heavy editor bundles', 'Measure build chunk sizes'],
        evidence: 'package.json'
    });

    return recommendations;
}

function architectureFrom(frameworks, dependencies) {
    const nodes = [];
    if (frameworks.some((item) => ['React', 'Next.js', 'Vue', 'Nuxt', 'Svelte', 'SvelteKit', 'Angular'].includes(item))) {
        nodes.push({ id: 'client', label: frameworks.find((item) => ['Next.js', 'React', 'Nuxt', 'Vue', 'SvelteKit', 'Svelte', 'Angular'].includes(item)), type: 'interface' });
    }
    if (frameworks.some((item) => ['Express', 'Fastify', 'NestJS', 'Django', 'Flask'].includes(item))) {
        nodes.push({ id: 'api', label: frameworks.find((item) => ['Express', 'Fastify', 'NestJS', 'Django', 'Flask'].includes(item)), type: 'service' });
    }
    const database = frameworks.find((item) => ['PostgreSQL', 'MySQL', 'Prisma', 'Mongoose', 'Supabase'].includes(item));
    if (database) nodes.push({ id: 'data', label: database, type: 'data' });
    if (dependencies.some((item) => /openai|anthropic|@google\/genai/.test(item))) {
        nodes.push({ id: 'ai', label: 'AI provider', type: 'external' });
    }
    return {
        nodes,
        edges: nodes.slice(1).map((node, index) => ({
            from: nodes[index].id,
            to: node.id,
            label: index === 0 ? 'requests' : 'reads / writes'
        }))
    };
}

function assembleTwin({ owner, repo, metadata, entries, evidence, evidenceFilePaths, source = 'github', cacheStatus = 'MISS' }) {
    const classified = classifyFiles(entries);
    const packages = readPackageFiles(evidence);
    const dependencies = collectDependencies(packages);
    const frameworks = [...new Set(dependencies.map((name) => FRAMEWORK_SIGNALS[name]).filter(Boolean))];
    const languages = Object.entries(classified.sourceFiles.reduce((acc, file) => {
        const language = LANGUAGE_BY_EXTENSION[path.extname(file.path).toLowerCase()];
        if (language) acc[language] = (acc[language] || 0) + 1;
        return acc;
    }, {})).sort((a, b) => b[1] - a[1]).map(([name, files]) => ({ name, files }));

    const environments = extractEnvironment(evidence);
    const apiRoutes = extractApiRoutes(evidence, classified.apiFiles);
    const features = inferFeatures(classified.files, dependencies);
    const dependencyGraph = buildDependencyGraph(evidence);
    const security = scanSecuritySignals(evidence);
    const duplicates = detectCodeClones(evidence, { minSimilarity: 0.55 });
    const readiness = buildReadiness({
        files: classified.files,
        packages,
        dependencies,
        environments,
        frameworks,
        security,
        dependencyGraph
    });

    return {
        id: `${owner}-${repo}`.toLowerCase(),
        project: {
            name: metadata.name,
            fullName: metadata.full_name,
            description: metadata.description || 'No repository description provided.',
            repositoryUrl: metadata.html_url,
            defaultBranch: metadata.default_branch,
            visibility: metadata.private ? 'private' : 'public',
            stars: metadata.stargazers_count || 0,
            updatedAt: metadata.updated_at || new Date().toISOString()
        },
        summary: {
            files: classified.files.length,
            sourceFiles: classified.sourceFiles.length,
            components: classified.components.length,
            pages: classified.pages.length,
            apiRoutes: apiRoutes.length || classified.apiFiles.length,
            models: classified.models.length,
            dependencies: dependencies.length
        },
        languages,
        frameworks,
        dependencies,
        components: classified.components.slice(0, 40).map((file) => file.path),
        pages: classified.pages.slice(0, 40).map((file) => file.path),
        apiRoutes,
        models: classified.models.slice(0, 30).map((file) => file.path),
        environment: environments,
        features,
        architecture: architectureFrom(frameworks, dependencies),
        dependencyGraph,
        security,
        duplicates,
        readiness,
        recommendations: buildRecommendations({ dependencies, frameworks, readiness, security, dependencyGraph }),
        evidence: evidenceFilePaths,
        analysisMeta: {
            engine: 'project-twin-v2',
            source,
            cache: cacheStatus,
            filesInspected: evidenceFilePaths.length,
            securityFindings: security.totalFindings,
            cyclesDetected: dependencyGraph.stats.cycleCount,
            duplicatesDetected: duplicates.length
        },
        generatedAt: new Date().toISOString()
    };
}

async function analyzeRepository(input, options = {}) {
    const { owner, repo } = parseRepository(input);
    const cacheKey = `${owner}/${repo}`.toLowerCase();
    const bypassCache = Boolean(options.bypassCache || options.token);

    if (!bypassCache) {
        pruneCache();
        const cached = analysisCache.get(cacheKey);
        if (cached) {
            return {
                ...cached.twin,
                analysisMeta: { ...cached.twin.analysisMeta, cache: 'HIT' }
            };
        }
        if (inflightRequests.has(cacheKey)) {
            return inflightRequests.get(cacheKey);
        }
    }

    const work = (async () => {
        const token = options.token || process.env.GITHUB_TOKEN;
        const metadata = await githubRequest(`${GITHUB_API}/repos/${owner}/${repo}`, token);
        const tree = await githubRequest(`${GITHUB_API}/repos/${owner}/${repo}/git/trees/${encodeURIComponent(metadata.default_branch)}?recursive=1`, token);
        if (tree.truncated) throw new Error('This repository is too large for the current analysis limit.');

        const classified = classifyFiles(tree.tree || []);
        const evidenceFiles = selectEvidenceFiles(classified.files);
        const evidence = await fetchEvidence(owner, repo, evidenceFiles, token);

        const twin = assembleTwin({
            owner,
            repo,
            metadata,
            entries: tree.tree || [],
            evidence,
            evidenceFilePaths: evidenceFiles.map((file) => file.path),
            source: 'github',
            cacheStatus: 'MISS'
        });

        if (!bypassCache) {
            analysisCache.set(cacheKey, { twin, storedAt: Date.now() });
            pruneCache();
        }
        return twin;
    })();

    if (!bypassCache) inflightRequests.set(cacheKey, work);
    try {
        return await work;
    } finally {
        if (!bypassCache) inflightRequests.delete(cacheKey);
    }
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', '.cache']);

/**
 * Analyzes a local repository directory on disk using the exact same deterministic
 * Project Twin v2 pipeline. Powers the CLI audit tool and self-audit tests.
 */
async function analyzeLocalDirectory(rootDir, options = {}) {
    const absRoot = path.resolve(rootDir);
    const entries = [];

    async function walk(dir) {
        const dirEntries = await fsp.readdir(dir, { withFileTypes: true });
        for (const dirent of dirEntries) {
            if (SKIP_DIRS.has(dirent.name)) continue;
            const fullPath = path.join(dir, dirent.name);
            const relPath = path.relative(absRoot, fullPath).split(path.sep).join('/');
            if (dirent.isDirectory()) {
                await walk(fullPath);
            } else if (dirent.isFile()) {
                const stat = await fsp.stat(fullPath);
                entries.push({ type: 'blob', path: relPath, size: stat.size });
            }
        }
    }

    await walk(absRoot);
    const classified = classifyFiles(entries);
    const evidenceFiles = selectEvidenceFiles(classified.files, options.maxFiles || 80);
    const evidence = {};

    for (const file of evidenceFiles) {
        if (file.size > MAX_BLOB_BYTES) continue;
        try {
            const content = await fsp.readFile(path.join(absRoot, file.path), 'utf8');
            evidence[file.path] = content.slice(0, MAX_BLOB_BYTES);
        } catch {
            // Skip unreadable binary files.
        }
    }

    const repoName = path.basename(absRoot);
    const owner = options.owner || 'local';
    const rootPkgPath = path.join(absRoot, 'package.json');
    let pkgDesc = 'Local repository analysis by CodeNest Project Twin.';
    if (fs.existsSync(rootPkgPath)) {
        try {
            const parsed = JSON.parse(fs.readFileSync(rootPkgPath, 'utf8'));
            if (parsed.description) pkgDesc = parsed.description;
        } catch { /* ignore */ }
    }

    return assembleTwin({
        owner,
        repo: repoName,
        metadata: {
            name: repoName,
            full_name: `${owner}/${repoName}`,
            description: pkgDesc,
            html_url: options.repositoryUrl || `https://github.com/${owner}/${repoName}`,
            default_branch: options.branch || 'main',
            private: false,
            stargazers_count: 0,
            updated_at: new Date().toISOString()
        },
        entries,
        evidence,
        evidenceFilePaths: Object.keys(evidence),
        source: 'local-fs',
        cacheStatus: 'BYPASS'
    });
}

function getCacheStats() {
    pruneCache();
    return {
        entries: analysisCache.size,
        maxEntries: CACHE_MAX_ENTRIES,
        inflight: inflightRequests.size,
        ttlMs: CACHE_TTL_MS
    };
}

module.exports = {
    analyzeLocalDirectory,
    analyzeRepository,
    buildReadiness,
    buildRecommendations,
    classifyFiles,
    extractEnvironment,
    getCacheStats,
    parseRepository
};
