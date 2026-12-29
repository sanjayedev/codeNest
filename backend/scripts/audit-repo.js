#!/usr/bin/env node
/**
 * CodeNest Project Twin CLI Auditor
 * Runs deterministic readiness, SAST/secret, circular-dependency, blast-radius,
 * and clone detection on any local directory.
 *
 * Usage:
 *   node scripts/audit-repo.js [path] [--sarif out.sarif.json] [--md out.md] [--fail-under 70]
 */
const fs = require('fs');
const path = require('path');
const { analyzeLocalDirectory } = require('../services/repositoryAnalyzer');
const { toMarkdownReport, toSarif } = require('../services/deepAnalyzer');

async function main() {
    const args = process.argv.slice(2);
    let targetDir = '.';
    let sarifPath = null;
    let mdPath = null;
    let failUnder = null;

    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === '--sarif') sarifPath = args[++i];
        else if (arg === '--md') mdPath = args[++i];
        else if (arg === '--fail-under') failUnder = Number(args[++i]);
        else if (!arg.startsWith('--')) targetDir = arg;
    }

    const twin = await analyzeLocalDirectory(path.resolve(targetDir), {
        owner: 'sanjayedev'
    });

    console.log('\n╔══════════════════════════════════════════════════════════╗');
    console.log('║           CodeNest Project Twin v2 — Repo Audit          ║');
    console.log('╚══════════════════════════════════════════════════════════╝');
    console.log(`  Repository   : ${twin.project.fullName}`);
    console.log(`  Readiness    : ${twin.readiness.score}/100 (Grade ${twin.readiness.grade})`);
    console.log(`  Security     : ${twin.security.score}/100 (${twin.security.totalFindings} finding(s), secrets redacted)`);
    console.log(`  Dependencies : ${twin.dependencyGraph.stats.internalEdges} internal edge(s), ${twin.dependencyGraph.stats.cycleCount} cycle(s)`);
    console.log(`  Clones       : ${twin.duplicates.length} duplicate pair(s)`);
    console.log(`  Files scanned: ${twin.analysisMeta.filesInspected} evidence file(s) of ${twin.summary.files} total`);
    console.log('');

    if (sarifPath) {
        fs.writeFileSync(sarifPath, JSON.stringify(toSarif(twin), null, 2));
        console.log(`  Wrote SARIF 2.1.0 report -> ${sarifPath}`);
    }
    if (mdPath) {
        fs.writeFileSync(mdPath, toMarkdownReport(twin));
        console.log(`  Wrote Markdown report    -> ${mdPath}`);
    }

    if (twin.readiness.findings.length) {
        console.log('\n  Readiness Findings:');
        for (const f of twin.readiness.findings) {
            console.log(`    - [${f.severity.toUpperCase()}] ${f.problem} (${f.file})`);
        }
    }

    if (twin.security.findings.length) {
        console.log('\n  Security Findings (redacted):');
        for (const f of twin.security.findings.slice(0, 10)) {
            console.log(`    - [${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}) ${f.title} @ ${f.file}:${f.line}`);
        }
    }

    if (twin.dependencyGraph.cycles.length) {
        console.log('\n  Circular Dependencies:');
        for (const cycle of twin.dependencyGraph.cycles) {
            console.log(`    - ${cycle.join(' -> ')}`);
        }
    }

    console.log('');

    if (Number.isFinite(failUnder) && twin.readiness.score < failUnder) {
        console.error(`FAIL: Readiness score ${twin.readiness.score} is below threshold ${failUnder}.`);
        process.exit(1);
    }
}

main().catch((err) => {
    console.error('Audit failed:', err.message);
    process.exit(1);
});
