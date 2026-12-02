import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity, Brain, FileText, History, LayoutDashboard, Menu, Radar,
  Settings, Shield, TriangleAlert, X,
} from "lucide-react";
import { api } from "./services/api";
import type { Finding, Scan, Target, User } from "./types";
import "./styles.css";

type Page = "Overview" | "New Scan" | "Web Scanner" | "API Scanner" | "Vulnerabilities" | "AI Analysis" | "Scan History" | "Reports" | "Settings";

function Login({ onUser }: { onUser: (user: User) => void }) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const body = await api<{ token: string; user: User }>(`/auth/${mode}`, {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      localStorage.setItem("sentinelai_token", body.token);
      onUser(body.user);
    } catch (exc) {
      setError((exc as Error).message);
    }
  }
  return (
    <main className="auth-shell">
      <section className="auth-brand"><div className="brand-icon"><Shield /></div><h1>SentinelAI</h1><p>Authorized web and API security assessment powered by local AI.</p></section>
      <section className="auth-card"><div className="auth-tabs"><button className={mode === "login" ? "active" : ""} onClick={() => setMode("login")}>Sign in</button><button className={mode === "register" ? "active" : ""} onClick={() => setMode("register")}>Create account</button></div><h2>{mode === "login" ? "Welcome back" : "Create workspace"}</h2><form onSubmit={submit}><label>Username<input value={username} onChange={(e) => setUsername(e.target.value)} required /></label><label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>{error && <div className="alert">{error}</div>}<button className="primary" type="submit">{mode === "login" ? "Enter workspace" : "Create account"}</button></form></section>
    </main>
  );
}

function App({ user, onLogout }: { user: User; onLogout: () => void }) {
  const [page, setPage] = useState<Page>("Overview");
  const [mobile, setMobile] = useState(false);
  useEffect(() => { window.scrollTo({ top: 0, behavior: "auto" }); }, [page]);
  const nav: { label: Page; icon: React.ReactNode }[] = [
    { label: "Overview", icon: <LayoutDashboard /> }, { label: "New Scan", icon: <Radar /> },
    { label: "Web Scanner", icon: <Shield /> }, { label: "API Scanner", icon: <Activity /> },
    { label: "Vulnerabilities", icon: <TriangleAlert /> }, { label: "AI Analysis", icon: <Brain /> },
    { label: "Scan History", icon: <History /> }, { label: "Reports", icon: <FileText /> }, { label: "Settings", icon: <Settings /> },
  ];
  return (
    <div className="app-shell">
      <aside id="sidebar-navigation" className={mobile ? "sidebar open" : "sidebar"}><div className="side-brand"><div className="brand-icon small"><Shield /></div><strong>SentinelAI</strong></div><nav aria-label="Primary navigation">{nav.map((item) => <button key={item.label} className={page === item.label ? "active" : ""} aria-current={page === item.label ? "page" : undefined} onClick={() => { setPage(item.label); setMobile(false); }}>{item.icon}<span>{item.label}</span></button>)}</nav><div className="side-user"><div className="avatar">{user.username.slice(0, 2).toUpperCase()}</div><div><strong>{user.username}</strong><small>Authorized analyst</small></div><button onClick={onLogout} title="Sign out" aria-label="Sign out"><X /></button></div></aside>
      <main className="content"><header className="topbar"><button className="menu" aria-label={mobile ? "Close navigation" : "Open navigation"} aria-expanded={mobile} aria-controls="sidebar-navigation" onClick={() => setMobile(!mobile)}><Menu /></button><div><small>Security workspace</small><strong>{page}</strong></div><span className="health"><i />Systems operational</span></header>
        {page === "Overview" && <Overview />}
        {(page === "New Scan" || page === "Web Scanner" || page === "API Scanner") && <NewScan forcedType={page === "API Scanner" ? "api" : "web"} />}
        {page === "Vulnerabilities" && <Vulnerabilities />}
        {page === "AI Analysis" && <AIAnalysis />}
        {(page === "Scan History" || page === "Reports") && <HistoryAndReports reports={page === "Reports"} />}
        {page === "Settings" && <SettingsPage />}
      </main>
    </div>
  );
}

function Overview() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  useEffect(() => {
    Promise.all([api<{ scans: Scan[] }>("/scans"), api<{ targets: Target[] }>("/targets")]).then(([s, t]) => {
      setScans(s.scans); setTargets(t.targets);
      return Promise.all(s.scans.map((scan) => api<{ findings: Finding[] }>(`/scans/${scan.scan_id}/findings`).catch(() => ({ findings: [] }))));
    }).then((groups) => setFindings(groups.flatMap((group) => group.findings))).catch(() => undefined);
  }, []);
  const counts = Object.fromEntries(["critical", "high", "medium", "low", "informational"].map((severity) => [severity, findings.filter((item) => item.severity === severity).length]));
  const severityData = (["critical", "high", "medium", "low", "informational"] as const).map((severity) => ({
    severity: severity[0].toUpperCase() + severity.slice(1),
    findings: counts[severity],
  }));
  const severityColors = ["#ff706a", "#ffad62", "#e6ca6a", "#6abbd8", "#9aaebe"];
  const maxSeverityCount = Math.max(1, ...severityData.map((item) => item.findings));
  const pieSlices = severityData.map((item, index) => ({
    ...item,
    color: severityColors[index],
    percentage: findings.length ? item.findings / findings.length * 100 : 0,
  }));
  let pieOffset = 0;
  const pieGradient = findings.length
    ? `conic-gradient(${pieSlices.map((slice) => {
      const start = pieOffset;
      pieOffset += slice.percentage;
      return `${slice.color} ${start}% ${pieOffset}%`;
    }).join(", ")})`
    : "#172b3d";
  return <div className="page"><div className="page-head"><div><small>Security posture</small><h1>Risk overview</h1></div><span className="scope-note">Authorized scope only</span></div><section className="stat-grid">{[
    ["Total scans", scans.length], ["Total findings", findings.length], ["Critical", counts.critical], ["High", counts.high], ["Medium", counts.medium], ["Low", counts.low],
  ].map(([label, value]) => <article className="stat-card" key={String(label)}><small>{label}</small><strong>{value}</strong></article>)}</section><section className="dashboard-grid"><article className="panel overview-chart"><div className="panel-head"><small>Findings breakdown</small><h2>Vulnerabilities by severity</h2></div><div className="overview-charts"><div className="severity-plot" role="img" aria-label={severityData.map((item) => `${item.severity}: ${item.findings}`).join(", ")}>{severityData.map((item, index) => <div className="severity-column" key={item.severity}><strong>{item.findings}</strong><div className="severity-bar-track"><div className="severity-bar" style={{ height: `${item.findings / maxSeverityCount * 100}%`, backgroundColor: severityColors[index] }} /></div><span>{item.severity}</span></div>)}</div><section className="pie-chart-panel"><div className="panel-head"><small>Distribution</small><h3>Severity split</h3></div><div className="pie-chart-content"><div className="severity-pie" role="img" aria-label={`Findings by severity: ${pieSlices.map((slice) => `${slice.severity} ${slice.findings}`).join(", ")}`} style={{ background: pieGradient }} /><div className="pie-legend">{pieSlices.map((slice) => <div className="pie-legend-row" key={slice.severity}><i style={{ backgroundColor: slice.color }} /><span>{slice.severity}</span><strong>{slice.findings}</strong><small>{slice.percentage.toFixed(0)}%</small></div>)}</div></div></section></div>{findings.length === 0 && <p className="chart-empty">Run a scan to see findings by severity.</p>}</article><article className="panel"><div className="panel-head"><small>Scanner activity</small><h2>Recent scans</h2></div>{scans.slice(0, 6).map((scan) => <div className="row" key={scan.scan_id}><span>{scan.target_url}</span><b className={`status ${scan.status}`}>{scan.status}</b></div>)}{scans.length === 0 && <div className="empty">No scans recorded</div>}</article><article className="panel"><div className="panel-head"><small>Findings</small><h2>Recent vulnerabilities</h2></div>{findings.slice(0, 6).map((finding) => <div className="row" key={finding.finding_id}><Severity value={finding.severity} /><span>{finding.title}</span></div>)}{findings.length === 0 && <div className="empty">No findings recorded</div>}</article></section></div>;
}

function NewScan({ forcedType }: { forcedType: "web" | "api" }) {
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState("");
  const [scanType, setScanType] = useState<"web" | "api">(forcedType);
  const [reference, setReference] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [localLab, setLocalLab] = useState(false);
  const [maxPages, setMaxPages] = useState(30);
  const [targetUrl, setTargetUrl] = useState("");
  const [message, setMessage] = useState("");
  useEffect(() => { api<{ targets: Target[] }>("/targets").then((body) => setTargets(body.targets)).catch((exc) => setMessage(exc.message)); }, []);
  async function createTarget(event: React.FormEvent) {
    event.preventDefault();
    if (!authorized) { setMessage("Explicit authorization acknowledgement is required."); return; }
    try {
      const body = await api<{ target: Target }>("/targets", { method: "POST", body: JSON.stringify({ target_url: targetUrl, authorization_status: true, authorization_reference: reference, local_lab: localLab }) });
      setTargets((items) => [body.target, ...items]); setTargetId(body.target.target_id); setMessage("Authorized target added.");
    } catch (exc) { setMessage((exc as Error).message); }
  }
  async function start(event: React.FormEvent) {
    event.preventDefault();
    if (!targetId) { setMessage("Select or add an authorized target."); return; }
    try { await api("/scans", { method: "POST", body: JSON.stringify({ target_id: targetId, scan_type: scanType, max_pages: maxPages }) }); setMessage("Scan started."); }
    catch (exc) { setMessage((exc as Error).message); }
  }
  async function removeTarget(target: Target) {
    if (!window.confirm(`Remove ${target.target_url} and permanently delete its scans, findings, and reports?`)) return;
    try {
      await api(`/targets/${target.target_id}`, { method: "DELETE" });
      setTargets((items) => items.filter((item) => item.target_id !== target.target_id));
      if (targetId === target.target_id) setTargetId("");
      setMessage("Target and associated scan data removed.");
    } catch (exc) { setMessage((exc as Error).message); }
  }
  return <div className="page"><div className="page-head"><div><small>Controlled assessment</small><h1>New scan</h1></div></div><div className="form-grid"><form className="panel form-panel" onSubmit={createTarget}><h2>Add authorized target</h2><label>Target URL<input type="url" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} placeholder="https://example.com" required /></label><label>Authorization reference<input value={reference} onChange={(e) => setReference(e.target.value)} placeholder="Ticket or written approval" required /></label><label className="check"><input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />I confirm this target is authorized for testing.</label><label className="check"><input type="checkbox" checked={localLab} onChange={(e) => setLocalLab(e.target.checked)} />Local lab (localhost/loopback only)</label><button className="primary" type="submit">Add target</button></form><form className="panel form-panel" onSubmit={start}><h2>Configure scan</h2><label>Target<select value={targetId} onChange={(e) => setTargetId(e.target.value)}><option value="">Select target</option>{targets.map((target) => <option value={target.target_id} key={target.target_id}>{target.target_url}</option>)}</select></label><label>Scan type<select value={scanType} onChange={(e) => setScanType(e.target.value as "web" | "api")}><option value="web">Web scanner</option><option value="api">API scanner</option></select></label><label>Maximum pages<input type="number" min={1} max={100} value={maxPages} onChange={(e) => setMaxPages(Number(e.target.value))} /></label><button className="primary" type="submit">Start scan</button></form></div><section className="panel target-manager"><h2>Saved targets</h2>{targets.length ? targets.map((target) => <div className="target-row" key={target.target_id}><span><strong>{target.target_url}</strong><small>{target.local_lab ? "Local lab" : "Authorized target"}</small></span><button className="danger-button" onClick={() => removeTarget(target)}>Remove target &amp; data</button></div>) : <div className="empty">No saved targets</div>}</section>{message && <div className="notice">{message}</div>}</div>;
}

function Severity({ value }: { value: Finding["severity"] }) {
  return <span className={`severity ${value}`}>{value}</span>;
}

const OWASP_COVERAGE = [
  { id: "A01:2025", name: "Broken Access Control", status: "Not assessed" },
  { id: "A02:2025", name: "Security Misconfiguration", status: "Limited passive checks" },
  { id: "A03:2025", name: "Software Supply Chain Failures", status: "Not assessed" },
  { id: "A04:2025", name: "Cryptographic Failures", status: "Limited passive checks" },
  { id: "A05:2025", name: "Injection", status: "Limited passive checks" },
  { id: "A06:2025", name: "Insecure Design", status: "Not assessed" },
  { id: "A07:2025", name: "Authentication Failures", status: "Limited passive indicators" },
  { id: "A08:2025", name: "Software or Data Integrity Failures", status: "Not assessed" },
  { id: "A09:2025", name: "Security Logging and Alerting Failures", status: "Not assessed" },
  { id: "A10:2025", name: "Mishandling of Exceptional Conditions", status: "Not assessed" },
] as const;

function owaspCategory(category: string): string {
  const mapping: Record<string, string> = {
    "Security Misconfiguration": "A02:2025",
    "Cryptographic Failures": "A04:2025",
    Injection: "A05:2025",
    "Identification and Authentication Failures": "A07:2025",
  };
  return mapping[category] ?? "Not mapped";
}

function Vulnerabilities() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [error, setError] = useState("");
  const limitedCoverageCount = OWASP_COVERAGE.filter((item) => item.status !== "Not assessed").length;
  const unassessedCoverageCount = OWASP_COVERAGE.length - limitedCoverageCount;
  useEffect(() => {
    api<{ scans: Scan[] }>("/scans").then(async (body) => {
      const groups = await Promise.all(body.scans.map((scan) =>
        api<{ findings: Finding[] }>(`/scans/${scan.scan_id}/findings`).catch(() => ({ findings: [] })),
      ));
      setFindings(groups.flatMap((group) => group.findings));
    }).catch((exc) => setError(exc.message));
  }, []);
  async function updateStatus(status: string) {
    if (!selected) return;
    try {
      const body = await api<{ finding: Finding }>(`/findings/${selected.finding_id}`, { method: "PATCH", body: JSON.stringify({ verification_status: status }) });
      setSelected(body.finding);
      setFindings((items) => items.map((item) => item.finding_id === body.finding.finding_id ? body.finding : item));
    } catch (exc) { setError((exc as Error).message); }
  }
  return <div className="page"><div className="page-head"><div><small>Evidence-based findings</small><h1>Vulnerabilities</h1></div></div>{error && <div className="alert">{error}</div>}<details className="panel owasp-coverage"><summary><strong>OWASP Top 10:2025 coverage</strong><span>{limitedCoverageCount} limited · {unassessedCoverageCount} not assessed</span></summary><div className="owasp-coverage-body"><p>SentinelAI uses non-invasive checks. “Not assessed” and “limited” mean this scan cannot confirm the category is secure; a clean result is not proof of absence.</p><div className="owasp-grid">{OWASP_COVERAGE.map((item) => <div className="owasp-item" key={item.id}><strong>{item.id} · {item.name}</strong><span className={item.status === "Not assessed" ? "owasp-unassessed" : "owasp-limited"}>{item.status}</span></div>)}</div></div></details><div className="findings-layout"><section className="table-panel"><table><thead><tr><th>Severity</th><th>Finding</th><th>Category</th><th>OWASP</th><th>Status</th></tr></thead><tbody>{findings.map((finding) => <tr key={finding.finding_id} onClick={() => setSelected(finding)}><td><Severity value={finding.severity} /></td><td><strong>{finding.title}</strong><small>{finding.affected_url}</small></td><td>{finding.category}</td><td>{owaspCategory(finding.category)}</td><td>{finding.verification_status}</td></tr>)}</tbody></table>{!findings.length && <div className="empty">No findings recorded</div>}</section>{selected && <aside className="detail-panel"><button className="close" onClick={() => setSelected(null)}><X /></button><Severity value={selected.severity} /><h2>{selected.title}</h2><p>{selected.description}</p><dl><dt>Affected URL</dt><dd>{selected.affected_url}</dd><dt>OWASP Top 10</dt><dd>{owaspCategory(selected.category)}</dd><dt>Confidence</dt><dd>{selected.confidence}</dd><dt>Evidence</dt><dd>{selected.evidence}</dd><dt>Remediation</dt><dd>{selected.remediation}</dd></dl><label>Verification status<select value={selected.verification_status} onChange={(e) => updateStatus(e.target.value)}><option value="unverified">Unverified</option><option value="verified">Verified</option><option value="false_positive">False positive</option><option value="accepted_risk">Accepted risk</option></select></label></aside>}</div></div>;
}

function AIAnalysis() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [analysis, setAnalysis] = useState<{ explanation: string; impact: string; recommendation: string; model_name: string } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    api<{ scans: Scan[] }>("/scans").then(async (body) => {
      const groups = await Promise.all(body.scans.map((scan) => api<{ findings: Finding[] }>(`/scans/${scan.scan_id}/findings`).catch(() => ({ findings: [] }))));
      setFindings(groups.flatMap((group) => group.findings));
    }).catch((exc) => setError(exc.message));
  }, []);
  async function analyze() {
    if (!selectedId) return;
    setError("");
    try {
      const body = await api<{ analysis: typeof analysis }>(`/findings/${selectedId}/analyze`, { method: "POST" });
      setAnalysis(body.analysis);
    } catch (exc) { setError((exc as Error).message); }
  }
  return <div className="page"><div className="page-head"><div><small>Local Ollama advisory</small><h1>AI Analysis</h1></div></div>{error && <div className="alert">{error}</div>}<section className="panel form-panel"><label>Finding<select value={selectedId} onChange={(e) => setSelectedId(e.target.value)}><option value="">Select finding</option>{findings.map((finding) => <option value={finding.finding_id} key={finding.finding_id}>{finding.title}</option>)}</select></label><button className="primary" onClick={analyze}>Analyze with local AI</button></section>{analysis && <section className="ai-grid"><article className="panel"><h2>Explanation</h2><p>{analysis.explanation}</p></article><article className="panel"><h2>Possible impact</h2><p>{analysis.impact}</p></article><article className="panel"><h2>Remediation</h2><p>{analysis.recommendation}</p></article></section>}</div>;
}

function HistoryAndReports({ reports }: { reports: boolean }) {
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanId, setScanId] = useState("");
  const [format, setFormat] = useState<"pdf" | "html" | "json">("pdf");
  const [message, setMessage] = useState("");
  async function loadScans() {
    try { const body = await api<{ scans: Scan[] }>("/scans"); setScans(body.scans); }
    catch (exc) { setMessage((exc as Error).message); }
  }
  useEffect(() => {
    void loadScans();
    const timer = window.setInterval(() => { void loadScans(); }, 5000);
    return () => window.clearInterval(timer);
  }, []);
  async function generate() {
    if (!scanId) { setMessage("Select a scan."); return; }
    try {
      const body = await api<{ report_id: string }>(`/scans/${scanId}/report`, { method: "POST", body: JSON.stringify({ format }) });
      setMessage(`Report generated: ${body.report_id}.${format}`);
    } catch (exc) { setMessage((exc as Error).message); }
  }
  async function cancel(scan: Scan) {
    try { await api(`/scans/${scan.scan_id}/cancel`, { method: "POST" }); await loadScans(); }
    catch (exc) { setMessage((exc as Error).message); }
  }
  async function removeScan(scan: Scan) {
    if (!window.confirm(`Permanently delete this scan, its findings, and its generated reports?`)) return;
    try {
      await api(`/scans/${scan.scan_id}`, { method: "DELETE" });
      setScans((items) => items.filter((item) => item.scan_id !== scan.scan_id));
      setMessage("Scan and associated data deleted.");
    } catch (exc) { setMessage((exc as Error).message); }
  }
  return <div className="page"><div className="page-head"><div><small>{reports ? "Deliverables" : "Execution history"}</small><h1>{reports ? "Reports" : "Scan History"}</h1></div></div>{reports && <section className="panel report-builder"><label>Scan<select value={scanId} onChange={(e) => setScanId(e.target.value)}><option value="">Select scan</option>{scans.map((scan) => <option value={scan.scan_id} key={scan.scan_id}>{scan.target_url} - {scan.status}</option>)}</select></label><label>Format<select value={format} onChange={(e) => setFormat(e.target.value as "pdf" | "html" | "json")}><option value="pdf">PDF</option><option value="html">HTML</option><option value="json">JSON</option></select></label><button className="primary" onClick={generate}>Generate report</button></section>}<section className="table-panel"><table><thead><tr><th>Target</th><th>Type</th><th>Status</th><th>Progress</th><th>Action</th></tr></thead><tbody>{scans.map((scan) => <tr key={scan.scan_id}><td>{scan.target_url}</td><td>{scan.scan_type}</td><td><b className={`status ${scan.status}`}>{scan.status}</b>{scan.error && <small className="scan-error">{scan.error}</small>}</td><td>{scan.progress}%</td><td>{["queued", "running"].includes(scan.status) ? <button className="secondary" onClick={() => cancel(scan)}>Cancel</button> : <button className="danger-button" onClick={() => removeScan(scan)}>Delete</button>}</td></tr>)}</tbody></table>{!scans.length && <div className="empty">No scans have been created</div>}</section>{message && <div className="notice">{message}</div>}</div>;
}

function SettingsPage() {
  const [url, setUrl] = useState("http://127.0.0.1:11434");
  const [model, setModel] = useState("qwen2.5:3b");
  const [models, setModels] = useState<string[]>([]);
  const [status, setStatus] = useState("Loading saved configuration...");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api<{ settings: { ollama_url: string; ollama_model: string } }>("/settings")
      .then(({ settings }) => {
        setUrl(settings.ollama_url);
        setModel(settings.ollama_model);
        setStatus("Saved configuration loaded.");
      })
      .catch((exc) => setStatus((exc as Error).message));
  }, []);
  async function save() {
    setBusy(true);
    setStatus("");
    try {
      const body = await api<{ settings: { ollama_url: string; ollama_model: string } }>("/settings", {
        method: "PUT",
        body: JSON.stringify({ ollama_url: url, ollama_model: model }),
      });
      setUrl(body.settings.ollama_url);
      setModel(body.settings.ollama_model);
      setStatus("Configuration saved for your account.");
    } catch (exc) {
      setStatus((exc as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function checkConnection() {
    setBusy(true);
    setStatus("");
    try {
      await api("/settings", {
        method: "PUT",
        body: JSON.stringify({ ollama_url: url, ollama_model: model }),
      });
      const result = await api<{ models: string[]; configured_model: string }>("/ai/models");
      setModels(result.models);
      setStatus(result.models.includes(model)
        ? `Connected. Model ${model} is available.`
        : result.models.length
          ? `Connected. Configured model ${model} is not installed; choose an available model below.`
          : "Connected, but Ollama reported no installed models.");
    } catch (exc) {
      setStatus((exc as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return <div className="page"><div className="page-head"><div><small>Workspace configuration</small><h1>Settings</h1></div></div><section className="panel form-panel"><h2>Local AI connection</h2><label>Ollama base URL<input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://127.0.0.1:11434" /></label><label>Model name<input list="ollama-model-list" value={model} onChange={(e) => setModel(e.target.value)} placeholder="qwen2.5:3b" /><datalist id="ollama-model-list">{models.map((name) => <option value={name} key={name} />)}</datalist></label><div className="settings-actions"><button className="secondary" onClick={checkConnection} disabled={busy}>{busy ? "Checking..." : "Check connection / list models"}</button><button className="primary" onClick={save} disabled={busy}>{busy ? "Saving..." : "Save configuration"}</button></div><div className="notice">{status}</div>{models.length > 0 && <p className="model-list">Installed models: {models.join(", ")}</p>}</section></div>;
}

function Root() {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    if (!localStorage.getItem("sentinelai_token")) { setLoading(false); return; }
    api<{ user: User }>("/auth/me").then((body) => setUser(body.user)).catch(() => localStorage.removeItem("sentinelai_token")).finally(() => setLoading(false));
  }, []);
  if (loading) return <div className="loading">Loading SentinelAI...</div>;
  if (!user) return <Login onUser={setUser} />;
  return <App user={user} onLogout={() => { localStorage.removeItem("sentinelai_token"); setUser(null); }} />;
}

createRoot(document.getElementById("root")!).render(<Root />);
