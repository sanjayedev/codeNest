import { useMemo, useState } from "react";
import { ArrowLeftRight, Trophy } from "lucide-react";
import { scoreToGrade } from "./twinExports";

function DeltaBadge({ value, invert = false, suffix = "" }) {
  if (value === 0) return <span className="badge badge-neutral">0{suffix}</span>;
  const good = invert ? value < 0 : value > 0;
  const sign = value > 0 ? "+" : "";
  return <span className={`badge badge-${good ? "green" : "red"}`}>{sign}{value}{suffix}</span>;
}

export function RepoCompareView({ projects = [], currentTwin }) {
  const options = useMemo(() => {
    const map = new Map();
    if (currentTwin?.id) map.set(currentTwin.id, currentTwin);
    for (const p of projects) map.set(p.id, p);
    return [...map.values()];
  }, [projects, currentTwin]);

  const [leftId, setLeftId] = useState(options[0]?.id || "");
  const [rightId, setRightId] = useState(options[1]?.id || options[0]?.id || "");

  const left = options.find((p) => p.id === leftId) || options[0];
  const right = options.find((p) => p.id === rightId) || options[1] || options[0];

  if (!left || !right) return null;

  const fwA = new Set(left.frameworks || []);
  const fwB = new Set(right.frameworks || []);
  const shared = [...fwA].filter((f) => fwB.has(f));
  const onlyA = [...fwA].filter((f) => !fwB.has(f));
  const onlyB = [...fwB].filter((f) => !fwA.has(f));

  const scoreA = left.readiness?.score ?? 0;
  const scoreB = right.readiness?.score ?? 0;
  const secA = left.security?.score ?? scoreA;
  const secB = right.security?.score ?? scoreB;
  const depsA = left.summary?.dependencies ?? left.dependencies?.length ?? 0;
  const depsB = right.summary?.dependencies ?? right.dependencies?.length ?? 0;
  const cyclesA = left.dependencyGraph?.stats?.cycleCount ?? 0;
  const cyclesB = right.dependencyGraph?.stats?.cycleCount ?? 0;

  const winner = scoreA === scoreB ? "Tie" : scoreA > scoreB ? left.project.name : right.project.name;

  const rows = [
    { label: "Readiness score", a: `${scoreA}/100 (${scoreToGrade(scoreA)})`, b: `${scoreB}/100 (${scoreToGrade(scoreB)})`, delta: scoreA - scoreB },
    { label: "Security posture", a: `${secA}/100`, b: `${secB}/100`, delta: secA - secB },
    { label: "Circular cycles", a: String(cyclesA), b: String(cyclesB), delta: cyclesA - cyclesB, invert: true },
    { label: "Dependencies", a: String(depsA), b: String(depsB), delta: depsA - depsB, invert: true },
    { label: "API routes", a: String(left.summary?.apiRoutes ?? 0), b: String(right.summary?.apiRoutes ?? 0), delta: (left.summary?.apiRoutes ?? 0) - (right.summary?.apiRoutes ?? 0) },
    { label: "Components", a: String(left.summary?.components ?? 0), b: String(right.summary?.components ?? 0), delta: (left.summary?.components ?? 0) - (right.summary?.components ?? 0) },
  ];

  return (
    <div className="page-stack">
      <section className="page-title">
        <div>
          <p className="eyebrow">Benchmark intelligence</p>
          <h1>Compare Project Twins</h1>
          <p>Measure readiness, security posture, coupling cycles, and stack overlap side by side.</p>
        </div>
        <span className="badge badge-violet" style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "6px 12px" }}>
          <Trophy size={14} /> Leader: {winner}
        </span>
      </section>

      <section className="panel" style={{ padding: "16px", display: "grid", gridTemplateColumns: "1fr auto 1fr", gap: "12px", alignItems: "center" }}>
        <select
          aria-label="Select first repository"
          value={left.id}
          onChange={(e) => setLeftId(e.target.value)}
          style={{ padding: "9px 12px", borderRadius: "6px", background: "var(--surface-2)", border: "1px solid var(--border)", color: "var(--text)" }}
        >
          {options.map((item) => (
            <option key={item.id} value={item.id}>{item.project.fullName} ({item.readiness?.score ?? 0}/100)</option>
          ))}
        </select>
        <ArrowLeftRight size={18} style={{ color: "var(--muted)" }} />
        <select
          aria-label="Select second repository"
          value={right.id}
          onChange={(e) => setRightId(e.target.value)}
          style={{ padding: "9px 12px", borderRadius: "6px", background: "var(--surface-2)", border: "1px solid var(--border)", color: "var(--text)" }}
        >
          {options.map((item) => (
            <option key={item.id} value={item.id}>{item.project.fullName} ({item.readiness?.score ?? 0}/100)</option>
          ))}
        </select>
      </section>

      <section className="panel table-panel">
        <div className="data-table">
          <div className="table-row table-head">
            <span>Metric</span>
            <span>{left.project.name}</span>
            <span>{right.project.name}</span>
            <span>Delta (A - B)</span>
          </div>
          {rows.map((row) => (
            <div className="table-row" key={row.label}>
              <span><strong>{row.label}</strong></span>
              <span>{row.a}</span>
              <span>{row.b}</span>
              <span><DeltaBadge value={row.delta} invert={row.invert} /></span>
            </div>
          ))}
        </div>
      </section>

      <section className="panel" style={{ padding: "16px", display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "16px" }}>
        <div>
          <p className="eyebrow" style={{ marginBottom: 8 }}>Shared stack ({shared.length})</p>
          <div className="stack-row">
            {shared.length ? shared.map((f) => <span key={f} className="badge badge-green">{f}</span>) : <span style={{ fontSize: "0.78rem", color: "var(--muted)" }}>No overlap</span>}
          </div>
        </div>
        <div>
          <p className="eyebrow" style={{ marginBottom: 8 }}>Only in {left.project.name} ({onlyA.length})</p>
          <div className="stack-row">
            {onlyA.length ? onlyA.map((f) => <span key={f} className="badge badge-violet">{f}</span>) : <span style={{ fontSize: "0.78rem", color: "var(--muted)" }}>None</span>}
          </div>
        </div>
        <div>
          <p className="eyebrow" style={{ marginBottom: 8 }}>Only in {right.project.name} ({onlyB.length})</p>
          <div className="stack-row">
            {onlyB.length ? onlyB.map((f) => <span key={f} className="badge badge-amber">{f}</span>) : <span style={{ fontSize: "0.78rem", color: "var(--muted)" }}>None</span>}
          </div>
        </div>
      </section>
    </div>
  );
}
