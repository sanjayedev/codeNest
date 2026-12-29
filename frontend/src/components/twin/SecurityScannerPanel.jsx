import { useState } from "react";
import { Download, FileJson, FileText, ShieldAlert, ShieldCheck } from "lucide-react";
import { buildMarkdownAudit, buildSarifReport, triggerFileDownload } from "./twinExports";

export function SecurityScannerPanel({ twin, notify }) {
  const security = twin?.security || { score: 100, totalFindings: 0, counts: {}, findings: [], secretsRedacted: true };
  const [severityFilter, setSeverityFilter] = useState("all");

  const findings = (security.findings || []).filter(
    (item) => severityFilter === "all" || item.severity === severityFilter
  );

  const safeSlug = String(twin?.project?.name || "project-twin").replace(/[^A-Za-z0-9._-]/g, "-");

  const exportSarif = () => {
    triggerFileDownload(`${safeSlug}.sarif.json`, JSON.stringify(buildSarifReport(twin), null, 2), "application/sarif+json");
    notify?.("SARIF 2.1.0 report exported for GitHub Code Scanning");
  };

  const exportMarkdown = () => {
    triggerFileDownload(`${safeSlug}-audit.md`, buildMarkdownAudit(twin), "text/markdown");
    notify?.("Markdown audit report downloaded");
  };

  const exportJson = () => {
    triggerFileDownload(`${safeSlug}-twin.json`, JSON.stringify(twin, null, 2), "application/json");
    notify?.("Project Twin JSON exported");
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <section className="panel" style={{ padding: "16px", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <span
            style={{
              width: 42,
              height: 42,
              borderRadius: "10px",
              display: "grid",
              placeItems: "center",
              background: security.score >= 85 ? "var(--green-bg)" : security.score >= 65 ? "var(--amber-bg)" : "var(--red-bg)",
              color: security.score >= 85 ? "var(--green)" : security.score >= 65 ? "var(--amber)" : "var(--red)",
            }}
          >
            {security.totalFindings ? <ShieldAlert size={20} /> : <ShieldCheck size={20} />}
          </span>
          <div>
            <strong style={{ fontSize: "0.98rem" }}>Static Security & Secret Guard — {security.score}/100</strong>
            <p style={{ margin: "2px 0 0", fontSize: "0.78rem", color: "var(--muted)" }}>
              {security.totalFindings} finding(s) across indexed evidence · All secret values strictly redacted.
            </p>
          </div>
        </div>

        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button type="button" className="button button-secondary" onClick={exportSarif}>
            <Download size={14} /> SARIF 2.1.0
          </button>
          <button type="button" className="button button-ghost" onClick={exportMarkdown}>
            <FileText size={14} /> Markdown
          </button>
          <button type="button" className="button button-ghost" onClick={exportJson}>
            <FileJson size={14} /> JSON
          </button>
        </div>
      </section>

      <div className="filter-row">
        {["all", "critical", "high", "medium", "low"].map((sev) => (
          <button
            key={sev}
            type="button"
            className={severityFilter === sev ? "active" : ""}
            onClick={() => setSeverityFilter(sev)}
          >
            {sev === "all" ? `All (${security.totalFindings || 0})` : `${sev} (${security.counts?.[sev] || 0})`}
          </button>
        ))}
      </div>

      {findings.length ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {findings.map((finding) => (
            <article key={finding.id} className="panel" style={{ padding: "14px 16px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "10px", flexWrap: "wrap" }}>
                <div>
                  <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap", marginBottom: "5px" }}>
                    <span className={`badge badge-${finding.severity === "critical" || finding.severity === "high" ? "red" : finding.severity === "medium" ? "amber" : "neutral"}`}>
                      {finding.severity}
                    </span>
                    <code style={{ fontSize: "0.7rem", color: "var(--violet)" }}>{finding.ruleId}</code>
                    <span className="badge badge-neutral">{finding.cwe}</span>
                  </div>
                  <strong style={{ fontSize: "0.9rem" }}>{finding.title}</strong>
                  <code style={{ display: "block", fontSize: "0.72rem", color: "var(--muted)", marginTop: "3px" }}>
                    {finding.file}:{finding.line}
                  </code>
                </div>
                <span style={{ fontSize: "0.72rem", color: "var(--muted)" }}>{finding.confidence}% confidence</span>
              </div>
              {finding.snippet && (
                <pre style={{ margin: "10px 0 8px", padding: "8px 10px", background: "var(--surface-2)", borderRadius: "6px", border: "1px solid var(--border)", fontSize: "0.72rem", overflowX: "auto", color: "var(--text)" }}>
                  {finding.snippet}
                </pre>
              )}
              <p style={{ margin: "0 0 4px", fontSize: "0.78rem", color: "var(--muted)" }}>{finding.why}</p>
              <p style={{ margin: 0, fontSize: "0.78rem", color: "var(--green)" }}><strong>Fix:</strong> {finding.fix}</p>
            </article>
          ))}
        </div>
      ) : (
        <section className="panel empty-state">
          <ShieldCheck size={24} />
          <strong>Clean static security scan</strong>
          <p>No hardcoded secrets or flagged anti-patterns were detected in this filter view.</p>
        </section>
      )}
    </div>
  );
}
