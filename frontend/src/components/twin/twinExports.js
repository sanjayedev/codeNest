export function scoreToGrade(score = 0) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 85) return "A-";
  if (score >= 80) return "B+";
  if (score >= 75) return "B";
  if (score >= 70) return "B-";
  if (score >= 60) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function deriveQualityGates(twin) {
  if (Array.isArray(twin?.readiness?.qualityGates) && twin.readiness.qualityGates.length) {
    return twin.readiness.qualityGates;
  }
  const checks = twin?.readiness?.checks || [];
  if (checks.length) {
    const areaScore = (predicate) => {
      const subset = checks.filter(predicate);
      if (!subset.length) return twin?.readiness?.score ?? 0;
      const total = subset.reduce((s, c) => s + (c.weight || 1), 0);
      const earned = subset.filter((c) => c.pass).reduce((s, c) => s + (c.weight || 1), 0);
      return Math.round((earned / total) * 100);
    };
    return [
      { id: "build-config", label: "Build & config", score: areaScore((c) => c.area === "Build" || c.area === "Configuration") },
      { id: "security", label: "Security", score: areaScore((c) => c.area === "Security") },
      { id: "code-quality", label: "Code quality", score: areaScore((c) => c.area === "Code quality" || c.area === "Dependency health") },
      { id: "documentation", label: "Documentation", score: areaScore((c) => c.area === "Documentation") },
      { id: "deployment", label: "Deployment", score: areaScore((c) => c.area === "Deployment readiness") },
    ];
  }
  // Fallback derived directly from readiness findings (never hardcoded static numbers!)
  const findings = twin?.readiness?.findings || [];
  const penaltyFor = (matcher) =>
    findings
      .filter((f) => matcher.test(`${f.area || ""} ${f.problem || ""}`))
      .reduce((sum, f) => sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 20 : f.severity === "medium" ? 12 : 6), 0);

  const secScore = twin?.security?.score;
  return [
    { id: "build-config", label: "Build & config", score: Math.max(0, 100 - penaltyFor(/build|config|env/i)) },
    { id: "security", label: "Security", score: typeof secScore === "number" ? secScore : Math.max(0, 100 - penaltyFor(/security|header|secret|ignore/i)) },
    { id: "code-quality", label: "Code quality", score: Math.max(0, 100 - penaltyFor(/quality|test|lint|depend/i)) },
    { id: "documentation", label: "Documentation", score: Math.max(0, 100 - penaltyFor(/doc|readme|license/i)) },
    { id: "deployment", label: "Deployment", score: Math.max(0, 100 - penaltyFor(/deploy|ci|workflow/i)) },
  ];
}

export function buildSarifReport(twin) {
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
          level: severity === "critical" || severity === "high" ? "error" : severity === "medium" ? "warning" : "note",
        },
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
      level: f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note",
      message: { text: `${f.title}. ${f.fix} [${f.cwe}]` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: f.file },
          region: { startLine: Math.max(1, f.line || 1) },
        },
      }],
    });
  }

  for (const f of readinessFindings) {
    const ruleId = `READINESS-${String(f.id || "check").toUpperCase()}`;
    const idx = ensureRule(ruleId, f.problem, `${f.why} Solution: ${f.solution}`, f.severity);
    results.push({
      ruleId,
      ruleIndex: idx,
      level: f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note",
      message: { text: `${f.problem}. ${f.solution}` },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: f.file && f.file !== "repository root" ? f.file : "README.md" },
        },
      }],
    });
  }

  return {
    version: "2.1.0",
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    runs: [{
      tool: {
        driver: {
          name: "CodeNest Project Twin",
          informationUri: "https://github.com/sanjayedev/codeNest",
          version: "2.0.0",
          rules,
        },
      },
      invocations: [{ executionSuccessful: true, endTimeUtc: twin?.generatedAt || new Date().toISOString() }],
      results,
    }],
  };
}

export function buildMarkdownAudit(twin) {
  const score = twin?.readiness?.score ?? 0;
  const grade = twin?.readiness?.grade || scoreToGrade(score);
  const sec = twin?.security || { score: 100, totalFindings: 0, findings: [] };
  const graph = twin?.dependencyGraph || { cycles: [], hotspots: [], stats: {} };
  const gates = deriveQualityGates(twin);

  const lines = [
    `# Project Twin Audit — ${twin?.project?.fullName || twin?.project?.name || "Repository"}`,
    "",
    `> Generated by **CodeNest Project Twin v2**`,
    "",
    `| Metric | Value |`,
    `| --- | --- |`,
    `| Readiness Score | **${score}/100 (Grade ${grade})** |`,
    `| Security Posture | **${sec.score}/100** (${sec.totalFindings || 0} finding(s)) |`,
    `| Stack | ${(twin?.frameworks || []).join(", ") || "None"} |`,
    `| Dependency Edges / Cycles | ${graph.stats?.internalEdges || 0} / ${graph.stats?.cycleCount || 0} |`,
    "",
    "## Quality Gates",
    ...gates.map((g) => `- **${g.label}**: ${g.score}/100`),
    "",
    "## Readiness Findings",
    ...(twin?.readiness?.findings?.length
      ? twin.readiness.findings.map((f) => `- **[${String(f.severity).toUpperCase()}]** ${f.problem} (\`${f.file}\`) — ${f.solution}`)
      : ["- All weighted production-readiness checks passed."]),
    "",
    "## Security Findings (Secrets Redacted)",
    ...(sec.findings?.length
      ? sec.findings.map((f) => `- **[${String(f.severity).toUpperCase()}]** \`${f.ruleId}\` (${f.cwe}) ${f.title} at \`${f.file}:${f.line}\``)
      : ["- No hardcoded secrets or static security anti-patterns detected."]),
  ];
  return lines.join("\n");
}

export function triggerFileDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
