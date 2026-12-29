import { useMemo, useState } from "react";
import { AlertTriangle, GitBranch, Network, ShieldCheck } from "lucide-react";

const ROLE_COLORS = {
  page: "#58a6ff",
  component: "#a855f7",
  route: "#3fb950",
  service: "#f6c96f",
  model: "#ff8f92",
  test: "#8b949e",
  module: "#79c0ff",
};

export function DependencyGraphView({ twin }) {
  const graph = twin?.dependencyGraph;
  const nodes = useMemo(() => (graph?.nodes || []).slice(0, 18), [graph]);
  const edges = useMemo(() => {
    const ids = new Set(nodes.map((n) => n.id));
    return (graph?.edges || []).filter((e) => ids.has(e.from) && ids.has(e.to));
  }, [graph, nodes]);
  const cycles = graph?.cycles || [];
  const hotspots = graph?.hotspots || [];

  const [selectedId, setSelectedId] = useState(nodes[0]?.id || null);
  const selected = nodes.find((n) => n.id === selectedId) || nodes[0] || null;

  const positioned = useMemo(() => {
    const cx = 310;
    const cy = 190;
    const rx = 230;
    const ry = 135;
    return nodes.map((node, i) => {
      const angle = (i / Math.max(1, nodes.length)) * Math.PI * 2 - Math.PI / 2;
      return {
        ...node,
        x: Math.round(cx + Math.cos(angle) * rx),
        y: Math.round(cy + Math.sin(angle) * ry),
      };
    });
  }, [nodes]);

  const posMap = useMemo(() => new Map(positioned.map((n) => [n.id, n])), [positioned]);
  const blastSet = useMemo(() => new Set(selected?.blastRadius || []), [selected]);
  const importSet = useMemo(() => new Set(selected?.imports || []), [selected]);

  if (!nodes.length) {
    return (
      <section className="panel empty-state">
        <Network size={24} />
        <strong>No internal module imports indexed</strong>
        <p>Run a live repository analysis or the CodeNest Self-Audit to build a real dependency & blast-radius graph.</p>
      </section>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: "10px" }}>
        <div className="panel" style={{ padding: "12px 14px" }}>
          <span style={{ fontSize: "0.72rem", color: "var(--muted)" }}>Indexed Modules</span>
          <strong style={{ display: "block", fontSize: "1.3rem" }}>{graph?.stats?.indexedModules ?? nodes.length}</strong>
        </div>
        <div className="panel" style={{ padding: "12px 14px" }}>
          <span style={{ fontSize: "0.72rem", color: "var(--muted)" }}>Internal Edges</span>
          <strong style={{ display: "block", fontSize: "1.3rem" }}>{graph?.stats?.internalEdges ?? edges.length}</strong>
        </div>
        <div className="panel" style={{ padding: "12px 14px" }}>
          <span style={{ fontSize: "0.72rem", color: "var(--muted)" }}>Circular Cycles</span>
          <strong style={{ display: "block", fontSize: "1.3rem", color: cycles.length ? "var(--red)" : "var(--green)" }}>
            {cycles.length}
          </strong>
        </div>
        <div className="panel" style={{ padding: "12px 14px" }}>
          <span style={{ fontSize: "0.72rem", color: "var(--muted)" }}>Max Blast Radius</span>
          <strong style={{ display: "block", fontSize: "1.3rem", color: (graph?.stats?.maxBlastRadius || 0) >= 3 ? "var(--amber)" : "var(--text)" }}>
            {graph?.stats?.maxBlastRadius ?? 0}
          </strong>
        </div>
      </div>

      {cycles.length > 0 && (
        <div className="inline-alert">
          <AlertTriangle size={16} />
          <span>
            <strong>{cycles.length} circular dependenc{cycles.length === 1 ? "y" : "ies"} detected:</strong>{" "}
            {cycles[0].join(" → ")}
          </span>
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1.8fr) minmax(250px, 1fr)", gap: "16px", alignItems: "start" }}>
        <section className="panel" style={{ padding: "14px", overflow: "hidden" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px", flexWrap: "wrap", gap: "8px" }}>
            <strong style={{ fontSize: "0.85rem", display: "flex", alignItems: "center", gap: "6px" }}>
              <GitBranch size={15} /> Interactive Blast-Radius Graph
            </strong>
            <span style={{ fontSize: "0.7rem", color: "var(--muted)" }}>Click any node to trace upstream dependents</span>
          </div>

          <svg viewBox="0 0 620 380" style={{ width: "100%", height: "auto", background: "var(--surface-2)", borderRadius: "8px", border: "1px solid var(--border)" }} role="img" aria-label="Module dependency graph">
            <defs>
              <marker id="arrow-muted" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" fill="#686e79" />
              </marker>
              <marker id="arrow-hot" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" fill="#f6c96f" />
              </marker>
              <marker id="arrow-out" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto">
                <path d="M0,0 L6,3 L0,6 Z" fill="#72e3ad" />
              </marker>
            </defs>

            {edges.map((edge) => {
              const from = posMap.get(edge.from);
              const to = posMap.get(edge.to);
              if (!from || !to) return null;
              const isBlast = selected && (edge.to === selected.id || (blastSet.has(edge.from) && (blastSet.has(edge.to) || edge.to === selected.id)));
              const isOut = selected && edge.from === selected.id;
              const stroke = isBlast ? "#f6c96f" : isOut ? "#72e3ad" : "rgba(139,148,158,0.28)";
              const width = isBlast || isOut ? 2 : 1;
              const marker = isBlast ? "url(#arrow-hot)" : isOut ? "url(#arrow-out)" : "url(#arrow-muted)";
              return (
                <line
                  key={`${edge.from}->${edge.to}`}
                  x1={from.x}
                  y1={from.y}
                  x2={to.x}
                  y2={to.y}
                  stroke={stroke}
                  strokeWidth={width}
                  markerEnd={marker}
                />
              );
            })}

            {positioned.map((node) => {
              const isSelected = selected?.id === node.id;
              const isInBlast = blastSet.has(node.id);
              const isImport = importSet.has(node.id);
              const fill = isSelected ? "#b7a5ff" : isInBlast ? "#f6c96f" : isImport ? "#72e3ad" : ROLE_COLORS[node.role] || "#79c0ff";
              const radius = isSelected ? 11 : Math.min(10, 6 + node.fanIn);
              return (
                <g
                  key={node.id}
                  onClick={() => setSelectedId(node.id)}
                  style={{ cursor: "pointer" }}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => e.key === "Enter" && setSelectedId(node.id)}
                >
                  {isSelected && <circle cx={node.x} cy={node.y} r={radius + 6} fill="rgba(183,165,255,0.2)" />}
                  <circle cx={node.x} cy={node.y} r={radius} fill={fill} stroke="#0a0b0d" strokeWidth="1.5" />
                  <text
                    x={node.x}
                    y={node.y + radius + 12}
                    textAnchor="middle"
                    fill={isSelected || isInBlast || isImport ? "#f4f4f5" : "#969ca7"}
                    fontSize="9.5"
                    fontWeight={isSelected ? "700" : "500"}
                  >
                    {node.label.length > 16 ? `${node.label.slice(0, 14)}…` : node.label}
                  </text>
                </g>
              );
            })}
          </svg>

          <div style={{ display: "flex", gap: "14px", fontSize: "0.7rem", color: "var(--muted)", marginTop: "8px", flexWrap: "wrap" }}>
            <span><i style={{ display: "inline-block", width: 8, height: 8, borderRadius: "50%", background: "#b7a5ff", marginRight: 5 }} />Selected module</span>
            <span><i style={{ display: "inline-block", width: 8, height: 8, borderRadius: "50%", background: "#f6c96f", marginRight: 5 }} />Blast radius (dependents)</span>
            <span><i style={{ display: "inline-block", width: 8, height: 8, borderRadius: "50%", background: "#72e3ad", marginRight: 5 }} />Direct imports</span>
          </div>
        </section>

        <aside className="panel" style={{ padding: "16px", display: "flex", flexDirection: "column", gap: "12px" }}>
          {selected ? (
            <>
              <div>
                <p className="eyebrow" style={{ marginBottom: 4 }}>{selected.role} module</p>
                <strong style={{ fontSize: "0.92rem", wordBreak: "break-word" }}>{selected.label}</strong>
                <code style={{ display: "block", fontSize: "0.7rem", color: "var(--muted)", marginTop: 2, wordBreak: "break-all" }}>{selected.id}</code>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", fontSize: "0.76rem" }}>
                <div style={{ background: "var(--surface-2)", padding: "8px", borderRadius: "6px" }}>
                  <span style={{ color: "var(--muted)", display: "block" }}>Fan-in</span>
                  <strong>{selected.fanIn}</strong>
                </div>
                <div style={{ background: "var(--surface-2)", padding: "8px", borderRadius: "6px" }}>
                  <span style={{ color: "var(--muted)", display: "block" }}>Fan-out</span>
                  <strong>{selected.fanOut}</strong>
                </div>
                <div style={{ background: "var(--surface-2)", padding: "8px", borderRadius: "6px" }}>
                  <span style={{ color: "var(--muted)", display: "block" }}>Blast radius</span>
                  <strong style={{ color: selected.blastRadiusCount >= 3 ? "var(--amber)" : "var(--green)" }}>{selected.blastRadiusCount} files</strong>
                </div>
                <div style={{ background: "var(--surface-2)", padding: "8px", borderRadius: "6px" }}>
                  <span style={{ color: "var(--muted)", display: "block" }}>Instability</span>
                  <strong>{selected.instability}</strong>
                </div>
              </div>

              <div>
                <span style={{ fontSize: "0.72rem", fontWeight: 700, color: "var(--muted)" }}>Impacted if edited ({selected.blastRadius.length})</span>
                {selected.blastRadius.length ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: "4px", marginTop: "6px", maxHeight: "140px", overflowY: "auto" }}>
                    {selected.blastRadius.map((file) => (
                      <code key={file} style={{ fontSize: "0.68rem", color: "var(--amber)", background: "var(--amber-bg)", padding: "3px 6px", borderRadius: "4px", wordBreak: "break-all" }}>
                        {file}
                      </code>
                    ))}
                  </div>
                ) : (
                  <p style={{ fontSize: "0.74rem", color: "var(--green)", marginTop: "4px", display: "flex", alignItems: "center", gap: "5px" }}>
                    <ShieldCheck size={14} /> Leaf module — zero upstream dependents.
                  </p>
                )}
              </div>
            </>
          ) : null}

          {hotspots.length > 0 && (
            <div style={{ borderTop: "1px solid var(--border)", paddingTop: "10px" }}>
              <span style={{ fontSize: "0.72rem", fontWeight: 700, color: "var(--muted)" }}>Top Coupling Hotspots</span>
              <div style={{ display: "flex", flexDirection: "column", gap: "5px", marginTop: "6px" }}>
                {hotspots.slice(0, 4).map((h) => (
                  <button
                    key={h.file}
                    type="button"
                    onClick={() => setSelectedId(h.file)}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: "8px",
                      padding: "6px 8px",
                      background: "var(--surface-2)",
                      border: "1px solid var(--border)",
                      borderRadius: "6px",
                      cursor: "pointer",
                      fontSize: "0.7rem",
                      textAlign: "left",
                    }}
                  >
                    <code style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{h.file.split("/").pop()}</code>
                    <span style={{ color: h.risk === "high" ? "var(--red)" : "var(--amber)", fontWeight: 700, flexShrink: 0 }}>
                      {h.blastRadiusCount} hit{h.blastRadiusCount === 1 ? "" : "s"}
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
