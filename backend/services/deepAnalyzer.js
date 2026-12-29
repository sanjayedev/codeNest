const path = require('path').posix;

const CODE_EXTENSIONS = new Set([
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.go', '.rs', '.java', '.rb', '.php', '.vue', '.svelte'
]);

const RESOLVE_EXTENSIONS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '/index.js', '/index.ts', '/index.jsx', '/index.tsx'];

// Never leak raw secret values in any finding.
function redactSnippet(line) {
    const trimmed = String(line || '').trim().slice(0, 120);
    return trimmed
        .replace(/(AKIA[0-9A-Z]{4})[0-9A-Z]{12}/g, '$1************')
        .replace(/(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9_]{12,}/g, '$1************')
        .replace(/(github_pat_[A-Za-z0-9_]{4})[A-Za-z0-9_]{16,}/g, '$1************')
        .replace(/(sk_(?:live|test)_[A-Za-z0-9]{4})[A-Za-z0-9]{12,}/g, '$1************')
        .replace(/(['"`])(?:[^'"`\\]|\\.){20,}\1/g, '$1[REDACTED]$1');
}

function getLineNumber(content, index) {
    let line = 1;
    for (let i = 0; i < index && i < content.length; i++) {
        if (content.charCodeAt(i) === 10) line += 1;
    }
    return line;
}

const SECURITY_RULES = [
    {
        id: 'SEC-AWS-KEY',
        title: 'Hardcoded AWS access key detected',
        severity: 'critical',
        cwe: 'CWE-798',
        regex: /\bAKIA[0-9A-Z]{16}\b/g,
        why: 'Embedded cloud credentials allow unauthorized access to infrastructure if the repository is leaked or forked.',
        fix: 'Revoke the key in AWS IAM immediately and load credentials via environment variables or OIDC federation.'
    },
    {
        id: 'SEC-GH-TOKEN',
        title: 'Hardcoded GitHub token detected',
        severity: 'critical',
        cwe: 'CWE-798',
        regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
        why: 'A leaked GitHub token exposes repositories, packages, and CI workflows to account takeover.',
        fix: 'Revoke the token in GitHub Settings and store replacements only in secret managers or CI secrets.'
    },
    {
        id: 'SEC-STRIPE-KEY',
        title: 'Hardcoded Stripe secret key detected',
        severity: 'critical',
        cwe: 'CWE-798',
        regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g,
        why: 'Live payment keys allow issuing charges, refunds, and accessing customer billing records.',
        fix: 'Rotate the secret key in the Stripe dashboard and inject it strictly server-side.'
    },
    {
        id: 'SEC-JWT-FALLBACK',
        title: 'JWT secret falls back to a hardcoded string',
        severity: 'high',
        cwe: 'CWE-321',
        regex: /JWT_SECRET\s*\|\|\s*['"`][^'"`]+['"`]/g,
        why: 'If JWT_SECRET is omitted in deployment, anyone reading the source can forge arbitrary admin tokens.',
        fix: 'Fail fast at startup when process.env.JWT_SECRET is missing instead of using a fallback string.'
    },
    {
        id: 'SEC-WILDCARD-CORS',
        title: 'Wildcard CORS origin permits any website',
        severity: 'medium',
        cwe: 'CWE-942',
        regex: /origin\s*:\s*['"]\*['"]/g,
        why: 'Allowing every origin can expose internal APIs or real-time sockets to cross-site abuse.',
        fix: 'Restrict CORS origins to an explicit allowlist loaded from CLIENT_URL.'
    },
    {
        id: 'SEC-DYNAMIC-EVAL',
        title: 'Dynamic code execution via eval() or new Function()',
        severity: 'high',
        cwe: 'CWE-95',
        regex: /\b(?:eval\s*\(|new\s+Function\s*\()/g,
        why: 'Evaluating dynamic strings turns untrusted input into arbitrary code execution.',
        fix: 'Replace dynamic evaluation with JSON.parse, explicit lookup tables, or safe AST parsers.'
    },
    {
        id: 'SEC-DANGEROUS-HTML',
        title: 'Unsafe HTML injection sink detected',
        severity: 'high',
        cwe: 'CWE-79',
        regex: /(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()/g,
        why: 'Unescaped HTML rendering introduces Cross-Site Scripting (XSS) vulnerabilities.',
        fix: 'Render text via React JSX escaping or sanitize HTML with DOMPurify before insertion.'
    },
    {
        id: 'SEC-CMD-EXEC',
        title: 'Shell command execution detected',
        severity: 'high',
        cwe: 'CWE-78',
        regex: /\b(?:child_process\.exec|execSync)\s*\(\s*[`'"]/g,
        why: 'Interpolated shell commands allow command injection when arguments contain shell metacharacters.',
        fix: 'Use execFile or spawn with an explicit argument array and strict input validation.'
    },
    {
        id: 'SEC-SQL-INTERPOLATION',
        title: 'Possible SQL string interpolation detected',
        severity: 'high',
        cwe: 'CWE-89',
        regex: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n`]*\$\{[^}]+\}/gi,
        why: 'Interpolating user values directly into SQL enables SQL injection attacks.',
        fix: 'Switch to parameterized queries or prepared statements provided by your database driver.'
    },
    {
        id: 'SEC-PROTO-POLLUTION',
        title: 'Unvalidated dynamic property assignment risk',
        severity: 'medium',
        cwe: 'CWE-1321',
        regex: /\[(?:req\.(?:body|query|params)\.\w+)\]\s*=/g,
        why: 'Using untrusted keys in bracket assignment can mutate Object.prototype (__proto__, constructor).',
        fix: 'Use a Map or reject reserved keys (__proto__, constructor, prototype) before indexing.'
    },
    {
        id: 'SEC-JWT-NO-ALG',
        title: 'jwt.verify() called without explicit algorithm allowlist',
        severity: 'medium',
        cwe: 'CWE-347',
        regex: /jwt\.verify\s*\([^,)]+,[^,)]+\)/g,
        why: 'Omitting the algorithms option exposes older token verification paths to algorithm-confusion attacks.',
        fix: "Pass { algorithms: ['HS256'] } (or your asymmetric algorithm) to jwt.verify()."
    },
    {
        id: 'SEC-INSECURE-RANDOM',
        title: 'Non-cryptographic Math.random() used for identifier/token',
        severity: 'low',
        cwe: 'CWE-338',
        regex: /(?:token|secret|id|hash|nonce)\w*\s*[:=][^;\n]*Math\.random\s*\(/gi,
        why: 'Math.random() is predictable and unsuitable for security-sensitive tokens or session IDs.',
        fix: 'Use crypto.randomUUID() or crypto.randomBytes() for identifiers and tokens.'
    }
];

function isTestOrDocFile(filePath) {
    return /(^|\/)(test|tests|__tests__|fixtures|docs?)\//i.test(filePath)
        || /\.(test|spec|md|txt|json|yml|yaml)$/i.test(filePath);
}

/**
 * Static security & anti-pattern scanner over indexed repository files.
 * Never returns raw secret values — matched snippets are always redacted.
 */
function scanSecuritySignals(evidence = {}) {
    const findings = [];
    const seen = new Set();

    for (const [filePath, rawContent] of Object.entries(evidence)) {
        if (!rawContent || typeof rawContent !== 'string') continue;
        if (/(^|\/)(node_modules|dist|build|\.git)\//i.test(filePath)) continue;
        if (/\.(md|txt|lock)$/i.test(filePath)) continue;

        const isTest = isTestOrDocFile(filePath);
        const lines = rawContent.split('\n');

        for (const rule of SECURITY_RULES) {
            // Avoid noisy false positives for non-secret rules inside tests or JSON manifests.
            if (isTest && !rule.id.startsWith('SEC-AWS') && !rule.id.startsWith('SEC-GH') && !rule.id.startsWith('SEC-STRIPE')) {
                continue;
            }
            if (/\.json$/i.test(filePath) && rule.id !== 'SEC-AWS-KEY' && rule.id !== 'SEC-GH-TOKEN' && rule.id !== 'SEC-STRIPE-KEY') {
                continue;
            }

            rule.regex.lastIndex = 0;
            let match;
            let countInFile = 0;
            while ((match = rule.regex.exec(rawContent)) && countInFile < 3) {
                const line = getLineNumber(rawContent, match.index);
                const lineText = lines[line - 1] || '';

                // Ignore pure single-line comments and SAST rule definition lines for non-secret rules.
                if (!rule.id.startsWith('SEC-AWS') && !rule.id.startsWith('SEC-GH') && !rule.id.startsWith('SEC-STRIPE')) {
                    if (/^\s*(\/\/|\/\*|\*|#|title:|why:|fix:|regex:)/.test(lineText)) continue;
                }

                const dedupeKey = `${rule.id}:${filePath}:${line}`;
                if (seen.has(dedupeKey)) continue;
                seen.add(dedupeKey);
                countInFile += 1;

                findings.push({
                    id: `${rule.id}-${findings.length + 1}`,
                    ruleId: rule.id,
                    title: rule.title,
                    severity: rule.severity,
                    cwe: rule.cwe,
                    file: filePath,
                    line,
                    snippet: redactSnippet(lineText),
                    why: rule.why,
                    fix: rule.fix,
                    confidence: rule.severity === 'critical' ? 98 : rule.severity === 'high' ? 88 : 80
                });
            }
        }
    }

    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

    const penalty = counts.critical * 30 + counts.high * 15 + counts.medium * 7 + counts.low * 2;
    const score = Math.max(0, 100 - penalty);

    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] || a.file.localeCompare(b.file));

    return {
        score,
        counts,
        totalFindings: findings.length,
        findings: findings.slice(0, 50),
        secretsRedacted: true,
        rulesetVersion: '1.0.0'
    };
}

function resolveRelativeImport(fromFile, specifier, knownFiles) {
    if (!specifier || !specifier.startsWith('.')) return null;
    const baseDir = path.dirname(fromFile);
    const rawTarget = path.normalize(path.join(baseDir, specifier));

    if (knownFiles.has(rawTarget)) return rawTarget;
    for (const ext of RESOLVE_EXTENSIONS) {
        const candidate = `${rawTarget}${ext}`;
        if (knownFiles.has(candidate)) return candidate;
    }
    return null;
}

function extractImportSpecifiers(filePath, content) {
    const ext = path.extname(filePath).toLowerCase();
    const specs = new Set();

    if (ext === '.py') {
        const pyFrom = /^\s*from\s+(\.+[\w.]*)\s+import\s+/gm;
        let m;
        while ((m = pyFrom.exec(content))) {
            const dots = m[1].match(/^\.+/)[0].length;
            const rest = m[1].slice(dots).replace(/\./g, '/');
            specs.add(`${'../'.repeat(Math.max(0, dots - 1))}${dots === 1 ? './' : ''}${rest}`);
        }
        return [...specs];
    }

    const patterns = [
        /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g,
        /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
        /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g
    ];

    for (const pattern of patterns) {
        let m;
        while ((m = pattern.exec(content))) {
            if (m[1]) specs.add(m[1]);
        }
    }
    return [...specs];
}

function classifyModuleRole(filePath) {
    if (/(^|\/)(pages|views|screens)\//i.test(filePath)) return 'page';
    if (/(^|\/)(components?|ui)\//i.test(filePath)) return 'component';
    if (/(^|\/)(routes?|controllers?|api)\//i.test(filePath)) return 'route';
    if (/(^|\/)(services?|lib|utils?|helpers?|middleware)\//i.test(filePath)) return 'service';
    if (/(^|\/)(models?|schemas?|entities|db)\//i.test(filePath)) return 'model';
    if (/(^|\/)(test|tests|__tests__)\//i.test(filePath) || /\.(test|spec)\./i.test(filePath)) return 'test';
    return 'module';
}

function findCycles(adjacency) {
    const cycles = [];
    const seenKeys = new Set();
    const visiting = new Set();
    const visited = new Set();
    const stack = [];

    function dfs(node) {
        visiting.add(node);
        stack.push(node);

        for (const neighbor of adjacency.get(node) || []) {
            if (visiting.has(neighbor)) {
                const startIdx = stack.indexOf(neighbor);
                if (startIdx !== -1) {
                    const cycle = [...stack.slice(startIdx), neighbor];
                    const canonical = [...cycle.slice(0, -1)].sort().join('|');
                    if (!seenKeys.has(canonical) && cycles.length < 15) {
                        seenKeys.add(canonical);
                        cycles.push(cycle);
                    }
                }
            } else if (!visited.has(neighbor)) {
                dfs(neighbor);
            }
        }

        stack.pop();
        visiting.delete(node);
        visited.add(node);
    }

    for (const node of adjacency.keys()) {
        if (!visited.has(node)) dfs(node);
    }
    return cycles;
}

function computeBlastRadius(startNode, reverseAdjacency) {
    const impacted = new Set();
    const queue = [startNode];
    const visited = new Set([startNode]);

    while (queue.length > 0) {
        const current = queue.shift();
        for (const dependent of reverseAdjacency.get(current) || []) {
            if (!visited.has(dependent)) {
                visited.add(dependent);
                impacted.add(dependent);
                queue.push(dependent);
            }
        }
    }
    return [...impacted].sort();
}

/**
 * Builds a real directed dependency graph from indexed source files,
 * detects circular dependencies via DFS, and computes BFS blast-radius metrics.
 */
function buildDependencyGraph(evidence = {}) {
    const codeEntries = Object.entries(evidence).filter(([filePath, content]) =>
        typeof content === 'string' && CODE_EXTENSIONS.has(path.extname(filePath).toLowerCase())
    );
    const knownFiles = new Set(codeEntries.map(([filePath]) => filePath));

    const adjacency = new Map();
    const reverseAdjacency = new Map();
    const edges = [];
    const externalPackages = new Map();

    for (const filePath of knownFiles) {
        adjacency.set(filePath, []);
        reverseAdjacency.set(filePath, []);
    }

    for (const [filePath, content] of codeEntries) {
        const specifiers = extractImportSpecifiers(filePath, content);
        const edgeSeen = new Set();

        for (const spec of specifiers) {
            if (spec.startsWith('.')) {
                const resolved = resolveRelativeImport(filePath, spec, knownFiles);
                if (resolved && resolved !== filePath && !edgeSeen.has(resolved)) {
                    edgeSeen.add(resolved);
                    adjacency.get(filePath).push(resolved);
                    reverseAdjacency.get(resolved).push(filePath);
                    edges.push({ from: filePath, to: resolved, specifier: spec });
                }
            } else if (!spec.startsWith('node:') && !spec.startsWith('@/')) {
                const pkg = spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : spec.split('/')[0];
                externalPackages.set(pkg, (externalPackages.get(pkg) || 0) + 1);
            }
        }
    }

    const cycles = findCycles(adjacency);

    const nodes = [...knownFiles].map((filePath) => {
        const imports = adjacency.get(filePath) || [];
        const dependents = reverseAdjacency.get(filePath) || [];
        const blastRadius = computeBlastRadius(filePath, reverseAdjacency);
        const totalDegree = imports.length + dependents.length;
        const risk = blastRadius.length >= 4 || dependents.length >= 3
            ? 'high'
            : blastRadius.length >= 2 || dependents.length >= 1
                ? 'medium'
                : 'low';

        return {
            id: filePath,
            label: path.basename(filePath),
            role: classifyModuleRole(filePath),
            fanOut: imports.length,
            fanIn: dependents.length,
            imports,
            dependents,
            blastRadius,
            blastRadiusCount: blastRadius.length,
            instability: totalDegree === 0 ? 0 : Number((imports.length / totalDegree).toFixed(2)),
            risk
        };
    });

    nodes.sort((a, b) => b.blastRadiusCount - a.blastRadiusCount || b.fanIn - a.fanIn || a.id.localeCompare(b.id));

    const hotspots = nodes
        .filter((n) => n.fanIn > 0 || n.blastRadiusCount > 0)
        .slice(0, 8)
        .map((n) => ({
            file: n.id,
            fanIn: n.fanIn,
            fanOut: n.fanOut,
            blastRadiusCount: n.blastRadiusCount,
            risk: n.risk
        }));

    return {
        nodes: nodes.slice(0, 60),
        edges: edges.slice(0, 120),
        cycles,
        hotspots,
        stats: {
            indexedModules: nodes.length,
            internalEdges: edges.length,
            cycleCount: cycles.length,
            maxBlastRadius: nodes[0]?.blastRadiusCount || 0,
            topExternalImports: [...externalPackages.entries()]
                .sort((a, b) => b[1] - a[1])
                .slice(0, 10)
                .map(([name, count]) => ({ name, count }))
        }
    };
}

// ---------- Real Token-Shingled Duplicate Code Detection ----------

const KEYWORDS = new Set([
    'const', 'let', 'var', 'function', 'return', 'if', 'else', 'for', 'while', 'switch', 'case',
    'break', 'continue', 'try', 'catch', 'finally', 'throw', 'new', 'class', 'extends', 'export',
    'import', 'from', 'default', 'async', 'await', 'true', 'false', 'null', 'undefined', 'typeof',
    'instanceof', 'this', 'public', 'private', 'protected', 'interface', 'type', 'boolean', 'string',
    'number', 'void', 'any', 'def', 'elif', 'except', 'None', 'True', 'False'
]);

function tokenizeNormalized(code) {
    const stripped = String(code || '')
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/\/\/[^\n]*/g, ' ')
        .replace(/(^|\s)#[^\n]*/g, ' ')
        .replace(/['"`](?:\\.|[^'"`\\])*['"`]/g, ' STR ')
        .replace(/\b\d+(?:\.\d+)?\b/g, ' NUM ');

    const raw = stripped.match(/[A-Za-z_$][\w$]*|[{}()[\];,.<>!=+\-*/&|?:]+/g) || [];
    return raw.map((tok) => {
        if (KEYWORDS.has(tok) || /^[{}()[\];,.<>!=+\-*/&|?:]+$/.test(tok) || tok === 'STR' || tok === 'NUM') {
            return tok;
        }
        return 'ID';
    });
}

function buildShingles(tokens, k = 6) {
    const set = new Set();
    if (tokens.length < k) return set;
    for (let i = 0; i <= tokens.length - k; i++) {
        set.add(tokens.slice(i, i + k).join(' '));
    }
    return set;
}

/**
 * Real structural clone detector using normalized k-gram token shingling
 * and Jaccard similarity. Works on any in-memory map of { filePath: content }.
 */
function detectCodeClones(files = {}, options = {}) {
    const shingleSize = options.shingleSize || 6;
    const minSimilarity = options.minSimilarity ?? 0.5;
    const minTokens = options.minTokens || 24;

    const prepared = [];
    for (const [filePath, content] of Object.entries(files)) {
        if (typeof content !== 'string') continue;
        if (!CODE_EXTENSIONS.has(path.extname(filePath).toLowerCase())) continue;
        const tokens = tokenizeNormalized(content);
        if (tokens.length < minTokens) continue;
        const shingles = buildShingles(tokens, shingleSize);
        if (shingles.size === 0) continue;
        const lineCount = content.split('\n').length;
        prepared.push({ filePath, shingles, tokens, lineCount });
    }

    const duplicates = [];
    for (let i = 0; i < prepared.length; i++) {
        for (let j = i + 1; j < prepared.length; j++) {
            const a = prepared[i];
            const b = prepared[j];

            let intersection = 0;
            const [smaller, larger] = a.shingles.size <= b.shingles.size ? [a.shingles, b.shingles] : [b.shingles, a.shingles];
            for (const s of smaller) {
                if (larger.has(s)) intersection += 1;
            }
            const union = a.shingles.size + b.shingles.size - intersection;
            if (union === 0) continue;

            const similarity = intersection / union;
            if (similarity >= minSimilarity) {
                const pct = Math.round(similarity * 100);
                duplicates.push({
                    id: `dup_${duplicates.length + 1}`,
                    level: pct >= 85 ? 'NEAR-EXACT STRUCTURAL CLONE' : pct >= 65 ? 'HIGH STRUCTURAL SIMILARITY' : 'MODERATE PATTERN OVERLAP',
                    similarity: pct,
                    fileA: a.filePath,
                    linesA: `lines 1–${a.lineCount}`,
                    fileB: b.filePath,
                    linesB: `lines 1–${b.lineCount}`,
                    sharedShingles: intersection,
                    type: pct >= 85 ? 'Functional duplication' : 'Structural duplication',
                    explanation: `Detected ${pct}% normalized token-sequence overlap (${intersection} shared ${shingleSize}-token shingles) after stripping comments, literals, and identifiers.`,
                    recommendation: `Extract the duplicated logic shared between ${path.basename(a.filePath)} and ${path.basename(b.filePath)} into a reusable helper module.`
                });
            }
        }
    }

    duplicates.sort((a, b) => b.similarity - a.similarity);
    return duplicates.slice(0, 20);
}

// ---------- Quality Gates & Grading ----------

function scoreToGrade(score) {
    if (score >= 95) return 'A+';
    if (score >= 90) return 'A';
    if (score >= 85) return 'A-';
    if (score >= 80) return 'B+';
    if (score >= 75) return 'B';
    if (score >= 70) return 'B-';
    if (score >= 60) return 'C';
    if (score >= 50) return 'D';
    return 'F';
}

function computeQualityGates(checks = [], security = null, dependencyGraph = null) {
    const areaScore = (predicate) => {
        const subset = checks.filter(predicate);
        if (subset.length === 0) return 0;
        const total = subset.reduce((s, c) => s + c.weight, 0);
        const earned = subset.filter((c) => c.pass).reduce((s, c) => s + c.weight, 0);
        return Math.round((earned / total) * 100);
    };

    const buildScore = areaScore((c) => c.area === 'Build' || c.area === 'Configuration');
    const docsScore = areaScore((c) => c.area === 'Documentation');
    const deployScore = areaScore((c) => c.area === 'Deployment readiness');
    const baseQuality = areaScore((c) => c.area === 'Code quality' || c.area === 'Dependency health');
    const cyclePenalty = Math.min(20, (dependencyGraph?.stats?.cycleCount || 0) * 10);
    const qualityScore = Math.max(0, baseQuality - cyclePenalty);

    const baseSec = areaScore((c) => c.area === 'Security');
    const secScore = security
        ? Math.round(baseSec * 0.35 + security.score * 0.65)
        : baseSec;

    return [
        { id: 'build-config', label: 'Build & config', score: buildScore },
        { id: 'security', label: 'Security', score: secScore },
        { id: 'code-quality', label: 'Code quality', score: qualityScore },
        { id: 'documentation', label: 'Documentation', score: docsScore },
        { id: 'deployment', label: 'Deployment', score: deployScore }
    ];
}

// ---------- SARIF 2.1.0 & Markdown Exports ----------

function toSarif(twin) {
    const securityFindings = twin?.security?.findings || [];
    const readinessFindings = twin?.readiness?.findings || [];

    const rules = [];
    const ruleIndex = new Map();
    const ensureRule = (id, shortDescription, helpText, severity) => {
        if (!ruleIndex.has(id)) {
            ruleIndex.set(id, rules.length);
            rules.push({
                id,
                name: id,
                shortDescription: { text: shortDescription },
                fullDescription: { text: helpText || shortDescription },
                defaultConfiguration: {
                    level: severity === 'critical' || severity === 'high' ? 'error' : severity === 'medium' ? 'warning' : 'note'
                }
            });
        }
        return ruleIndex.get(id);
    };

    const results = [];

    for (const f of securityFindings) {
        const idx = ensureRule(f.ruleId, f.title, `${f.why} Fix: ${f.fix} (${f.cwe})`, f.severity);
        results.push({
            ruleId: f.ruleId,
            ruleIndex: idx,
            level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
            message: { text: `${f.title}. ${f.fix} [${f.cwe}]` },
            locations: [{
                physicalLocation: {
                    artifactLocation: { uri: f.file },
                    region: { startLine: Math.max(1, f.line || 1) }
                }
            }]
        });
    }

    for (const f of readinessFindings) {
        const ruleId = `READINESS-${String(f.id || 'check').toUpperCase()}`;
        const idx = ensureRule(ruleId, f.problem, `${f.why} Solution: ${f.solution}`, f.severity);
        results.push({
            ruleId,
            ruleIndex: idx,
            level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'medium' ? 'warning' : 'note',
            message: { text: `${f.problem}. ${f.solution}` },
            locations: [{
                physicalLocation: {
                    artifactLocation: { uri: f.file && f.file !== 'repository root' ? f.file : 'README.md' }
                }
            }]
        });
    }

    return {
        version: '2.1.0',
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        runs: [{
            tool: {
                driver: {
                    name: 'CodeNest Project Twin',
                    informationUri: 'https://github.com/sanjayedev/codeNest',
                    version: '2.0.0',
                    rules
                }
            },
            invocations: [{ executionSuccessful: true, endTimeUtc: twin?.generatedAt || new Date().toISOString() }],
            results
        }]
    };
}

function toMarkdownReport(twin) {
    const p = twin?.project || {};
    const score = twin?.readiness?.score ?? 0;
    const grade = twin?.readiness?.grade || scoreToGrade(score);
    const sec = twin?.security || { score: 100, counts: {}, findings: [] };
    const graph = twin?.dependencyGraph || { cycles: [], hotspots: [], stats: {} };
    const dupes = twin?.duplicates || [];

    const lines = [
        `# Project Twin Audit Report — ${p.fullName || p.name || 'Repository'}`,
        '',
        `> Generated by **CodeNest Project Twin** at ${twin?.generatedAt || new Date().toISOString()}`,
        '',
        `| Metric | Value |`,
        `| --- | --- |`,
        `| **Readiness Score** | **${score}/100 (Grade ${grade})** |`,
        `| **Security Posture** | **${sec.score}/100** (${sec.totalFindings || 0} findings) |`,
        `| **Frameworks** | ${(twin?.frameworks || []).join(', ') || 'None detected'} |`,
        `| **Files / Source Files** | ${twin?.summary?.files || 0} / ${twin?.summary?.sourceFiles || 0} |`,
        `| **Internal Edges / Cycles** | ${graph.stats?.internalEdges || 0} / ${graph.stats?.cycleCount || 0} |`,
        `| **Duplicate Pairs** | ${dupes.length} |`,
        '',
        '## Quality Gates',
        ''
    ];

    for (const gate of twin?.readiness?.qualityGates || []) {
        lines.push(`- **${gate.label}**: ${gate.score}/100`);
    }

    lines.push('', '## Readiness Findings', '');
    if (!(twin?.readiness?.findings || []).length) {
        lines.push('- All weighted production-readiness checks passed.');
    } else {
        for (const f of twin.readiness.findings) {
            lines.push(`- **[${String(f.severity).toUpperCase()}]** ${f.problem} — \`${f.file}\`  \n  Fix: ${f.solution}`);
        }
    }

    lines.push('', '## Security Scan (Secrets Redacted)', '');
    if (!(sec.findings || []).length) {
        lines.push('- No hardcoded secrets or static security anti-patterns detected in indexed evidence files.');
    } else {
        for (const f of sec.findings.slice(0, 15)) {
            lines.push(`- **[${String(f.severity).toUpperCase()}]** \`${f.ruleId}\` (${f.cwe}) — ${f.title} at \`${f.file}:${f.line}\`  \n  Fix: ${f.fix}`);
        }
    }

    lines.push('', '## Dependency Graph & Circular Dependencies', '');
    if (!(graph.cycles || []).length) {
        lines.push('- No circular dependencies detected among indexed modules.');
    } else {
        for (const cycle of graph.cycles) {
            lines.push(`- Cycle: \`${cycle.join(' -> ')}\``);
        }
    }

    if ((graph.hotspots || []).length) {
        lines.push('', '### Highest Blast-Radius Modules', '');
        for (const h of graph.hotspots.slice(0, 5)) {
            lines.push(`- \`${h.file}\` — fan-in: ${h.fanIn}, fan-out: ${h.fanOut}, blast radius: ${h.blastRadiusCount} module(s) (${h.risk})`);
        }
    }

    return lines.join('\n');
}

// ---------- SVG Shield Badge ----------

function badgeColor(score) {
    if (score >= 85) return '#1f883d';
    if (score >= 70) return '#9a6700';
    return '#cf222e';
}

function escapeXml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function renderBadgeSvg({ label = 'project twin', score = 0, grade = scoreToGrade(score) }) {
    const safeScore = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
    const rightText = `${safeScore}/100 · ${grade}`;
    const leftWidth = Math.max(76, label.length * 6.8 + 18);
    const rightWidth = Math.max(78, rightText.length * 6.8 + 18);
    const totalWidth = Math.round(leftWidth + rightWidth);
    const color = badgeColor(safeScore);

    return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${escapeXml(label)}: ${escapeXml(rightText)}">
  <title>${escapeXml(label)}: ${escapeXml(rightText)}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${Math.round(leftWidth)}" height="20" fill="#24292f"/>
    <rect x="${Math.round(leftWidth)}" width="${Math.round(rightWidth)}" height="20" fill="${color}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="${Math.round(leftWidth / 2)}" y="14">${escapeXml(label)}</text>
    <text x="${Math.round(leftWidth + rightWidth / 2)}" y="14" font-weight="700">${escapeXml(rightText)}</text>
  </g>
</svg>`;
}

// ---------- Side-by-Side Twin Comparison ----------

function compareTwins(twinA, twinB) {
    const scoreA = twinA?.readiness?.score ?? 0;
    const scoreB = twinB?.readiness?.score ?? 0;
    const secA = twinA?.security?.score ?? 100;
    const secB = twinB?.security?.score ?? 100;
    const cyclesA = twinA?.dependencyGraph?.stats?.cycleCount ?? 0;
    const cyclesB = twinB?.dependencyGraph?.stats?.cycleCount ?? 0;
    const depsA = twinA?.summary?.dependencies ?? (twinA?.dependencies?.length || 0);
    const depsB = twinB?.summary?.dependencies ?? (twinB?.dependencies?.length || 0);

    const fwA = new Set(twinA?.frameworks || []);
    const fwB = new Set(twinB?.frameworks || []);
    const sharedFrameworks = [...fwA].filter((f) => fwB.has(f));
    const uniqueToA = [...fwA].filter((f) => !fwB.has(f));
    const uniqueToB = [...fwB].filter((f) => !fwA.has(f));

    const winner = scoreA === scoreB ? 'tie' : scoreA > scoreB ? twinA?.project?.name : twinB?.project?.name;

    return {
        comparedAt: new Date().toISOString(),
        winner,
        projects: [
            { name: twinA?.project?.name, fullName: twinA?.project?.fullName, readiness: scoreA, grade: twinA?.readiness?.grade || scoreToGrade(scoreA), security: secA, cycles: cyclesA, dependencies: depsA },
            { name: twinB?.project?.name, fullName: twinB?.project?.fullName, readiness: scoreB, grade: twinB?.readiness?.grade || scoreToGrade(scoreB), security: secB, cycles: cyclesB, dependencies: depsB }
        ],
        deltas: {
            readiness: scoreA - scoreB,
            security: secA - secB,
            cycles: cyclesA - cyclesB,
            dependencies: depsA - depsB
        },
        frameworks: { shared: sharedFrameworks, uniqueToA, uniqueToB }
    };
}

module.exports = {
    buildDependencyGraph,
    compareTwins,
    computeQualityGates,
    detectCodeClones,
    redactSnippet,
    renderBadgeSvg,
    scanSecuritySignals,
    scoreToGrade,
    toMarkdownReport,
    toSarif
};
