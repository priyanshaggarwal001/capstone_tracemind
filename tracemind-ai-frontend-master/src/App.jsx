import { useEffect, useState } from 'react'
import {
  Activity, AlertTriangle, Bot, ChevronRight, CircleCheck, Gauge, LayoutDashboard,
  Network, Search, Send, Server, ShieldAlert, TerminalSquare, X,
} from 'lucide-react'

const fallbackDashboard = {
  services: 12, healthyServices: 10, requestsPerMinute: 2846, p99LatencyMs: 2184,
  errorRate: 2.8, openIncidents: 2, criticalIncidents: 1, threatsDetected: 3,
  topology: [
    { id: 'gateway', name: 'API Gateway', status: 'healthy', requests: 2846, latency: 84 },
    { id: 'payment', name: 'Payment API', status: 'degraded', requests: 826, latency: 2184 },
    { id: 'identity', name: 'Identity API', status: 'healthy', requests: 512, latency: 142 },
    { id: 'postgres', name: 'PostgreSQL', status: 'saturated', requests: 1134, latency: 1888 },
    { id: 'redis', name: 'Redis', status: 'healthy', requests: 746, latency: 8 },
  ],
  timeline: [
    { time: '10:15', requests: 2120, errors: 22, p99: 310 }, { time: '10:20', requests: 2264, errors: 28, p99: 344 },
    { time: '10:25', requests: 2418, errors: 31, p99: 402 }, { time: '10:30', requests: 2388, errors: 46, p99: 528 },
    { time: '10:35', requests: 2612, errors: 78, p99: 840 }, { time: '10:40', requests: 2846, errors: 118, p99: 2184 },
  ],
}

const fallbackIncidents = [
  { id: 'TM-2847', title: 'Payment service latency spike', severity: 'CRITICAL', status: 'INVESTIGATING', service: 'payment-api', source: 'eBPF + trace analysis', startedAt: '2026-12-07T10:42:18Z', duration: '18m 24s', summary: 'P99 latency rose across checkout traces after an upstream database pool reached saturation.', impact: '14.2% of checkout requests exceeded 2 seconds.', rootCause: 'The payment-api database pool exhausted at 45 concurrent connections while PostgreSQL I/O latency increased.', recommendation: 'Isolate the checkout pool, increase connection limits gradually, and add a saturation alert.', services: ['gateway', 'payment-api', 'postgres'], traceCount: 184 },
  { id: 'TM-2846', title: 'Unusual outbound port activity', severity: 'HIGH', status: 'OPEN', service: 'worker-analytics', source: 'Security rules', startedAt: '2026-12-07T10:31:04Z', duration: '29m 38s', summary: 'A worker contacted several nonstandard ports in a short time window.', impact: 'Potential lateral movement or unauthorized outbound connection.', rootCause: 'Repeated connections to ports 22, 3306, 6379, and 5432 from 10.0.2.18.', recommendation: 'Block the source, preserve the process tree, and verify whether the workload is compromised.', services: ['worker-analytics', 'network-edge'], traceCount: 5 },
  { id: 'TM-2845', title: 'Elevated authentication failures', severity: 'MEDIUM', status: 'RESOLVED', service: 'identity-api', source: 'Telemetry analysis', startedAt: '2026-12-07T09:58:51Z', duration: '11m 07s', summary: '401 responses briefly exceeded the configured failure threshold.', impact: 'A small cohort of users experienced repeated sign-in failures.', rootCause: 'A stale token signing key was deployed on one identity-api replica.', recommendation: 'Complete rolling key synchronization and verify replica cache refresh.', services: ['gateway', 'identity-api', 'redis'], traceCount: 62 },
]

const fallbackThreats = [
  { id: 'THR-6A19C2F1', type: 'port_scan', severity: 'HIGH', sourceIp: '10.0.2.18', service: 'worker-analytics', timestamp: '2026-12-07T10:31:04Z' },
  { id: 'THR-91B5E0A8', type: 'traffic_spike', severity: 'MEDIUM', sourceIp: '10.0.4.21', service: 'gateway', timestamp: '2026-12-07T10:24:12Z' },
]

const navItems = [
  ['overview', LayoutDashboard, 'Overview'], ['topology', Network, 'Topology'], ['incidents', AlertTriangle, 'Incidents'],
  ['traces', Activity, 'Correlated traces'], ['security', ShieldAlert, 'Threat detection'],
]

async function api(path, options) {
  const response = await fetch(path, options)
  if (!response.ok) throw new Error(`API ${response.status}`)
  return response.json()
}

function formatTime(value) {
  if (!value) return '-'
  return new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

export default function App() {
  const [active, setActive] = useState('overview')
  const [dashboard, setDashboard] = useState({
    services: 0, healthyServices: 0, requestsPerMinute: 0, p99LatencyMs: 0,
    errorRate: 0, openIncidents: 0, criticalIncidents: 0, threatsDetected: 0,
    topology: [], timeline: [],
  })
  const [incidents, setIncidents] = useState([])
  const [threats, setThreats] = useState([])
  const [spans, setSpans] = useState([])
  const [selected, setSelected] = useState(null)
  const [chatOpen, setChatOpen] = useState(false)
  const [chatInput, setChatInput] = useState('')
  const [messages, setMessages] = useState([{ role: 'assistant', text: 'I can explain the current incident, its likely root cause, impact, and recommended next action.' }])
  const [healthy, setHealthy] = useState(true)
  const [sources, setSources] = useState({})

  useEffect(() => {
    const refresh = () => {
      Promise.allSettled([
        api('/api/dashboard').then(setDashboard),
        api('/api/incidents').then(setIncidents),
        api('/api/security/threats').then(setThreats),
        api('/api/telemetry/spans').then(setSpans),
        api('/api/health').then(() => setHealthy(true)).catch(() => setHealthy(false)),
        api('/api/system/sources').then(setSources).catch(() => setSources({})),
      ])
    }
    refresh()
    const interval = window.setInterval(refresh, 5000)
    return () => window.clearInterval(interval)
  }, [])

  async function sendChat(event) {
    event.prevent?.()
    if (!chatInput.trim()) return
    const text = chatInput.trim()
    setMessages((items) => [...items, { role: 'user', text }])
    setChatInput('')
    try {
      const reply = await api('/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ message: text, incidentId: selected?.id }) })
      setMessages((items) => [...items, { role: 'assistant', text: reply.message }])
    } catch {
      setMessages((items) => [...items, { role: 'assistant', text: 'The gateway is offline. The visible incident data is still available for review.' }])
    }
  }

  async function updateStatus(status) {
    if (!selected) return
    try {
      const updated = await api(`/api/incidents/${selected.id}/status`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status }) })
      setSelected(updated)
      setIncidents((items) => items.map((item) => item.id === updated.id ? updated : item))
    } catch {
      setSelected((item) => ({ ...item, status }))
      setIncidents((items) => items.map((item) => item.id === selected.id ? { ...item, status } : item))
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><Activity size={18} /></div><div><strong>TraceMind</strong><span>AI Observability</span></div></div>
        <nav>{navItems.map(([id, Icon, label]) => <button key={id} className={active === id ? 'nav-item active' : 'nav-item'} onClick={() => setActive(id)}><Icon size={17} /><span>{label}</span></button>)}</nav>
        <div className="cluster"><span className={healthy ? 'live-dot' : 'live-dot offline'} /><span>{healthy ? `${Object.values(sources).filter((source) => source.status === 'connected').length} sources live` : 'Gateway offline'}</span></div>
      </aside>

      <main>
        <header className="topbar"><div><p className="eyebrow">Production environment</p><h1>{navItems.find((item) => item[0] === active)?.[2]}</h1></div><button className="icon-button" aria-label="Search"><Search size={18} /></button></header>

        {active === 'overview' && <Overview dashboard={dashboard} incidents={incidents} onIncident={setSelected} />}
        {active === 'topology' && <Topology dashboard={dashboard} />}
        {active === 'incidents' && <IncidentQueue incidents={incidents} onIncident={setSelected} />}
        {active === 'traces' && <TraceView spans={spans} />}
        {active === 'security' && <Security threats={threats} />}
      </main>

      {selected && <IncidentPanel incident={selected} onClose={() => setSelected(null)} onStatus={updateStatus} />}

      <button className="chat-fab" onClick={() => setChatOpen(true)} aria-label="Open TraceMind assistant"><Bot size={21} /><span>Ask TraceMind</span></button>
      {chatOpen && <aside className="chat-panel">
        <div className="chat-header"><div><span className="assistant-mark"><Bot size={16} /></span><div><strong>TraceMind Assistant</strong><small>Grounded in incident context</small></div></div><button className="icon-button" onClick={() => setChatOpen(false)} aria-label="Close chat"><X size={18} /></button></div>
        <div className="chat-messages">{messages.map((message, index) => <div key={index} className={`message ${message.role}`}>{message.text}</div>)}</div>
        <form className="chat-compose" onSubmit={sendChat}><input value={chatInput} onChange={(event) => setChatInput(event.target.value)} placeholder="What is the likely cause?" /><button aria-label="Send message"><Send size={17} /></button></form>
      </aside>}
    </div>
  )
}

function Metric({ icon: Icon, label, value, detail, tone }) {
  return <article className="metric"><div className="metric-head"><span>{label}</span><Icon size={16} /></div><strong className={tone ? `tone-${tone}` : ''}>{value}</strong><small>{detail}</small></article>
}

function Overview({ dashboard, incidents, onIncident }) {
  return <div className="content-grid">
    <section className="metrics-grid">
      <Metric icon={Server} label="Active services" value={`${dashboard.healthyServices}/${dashboard.services}`} detail="10 healthy" tone="green" />
      <Metric icon={Gauge} label="Requests / minute" value={dashboard.requestsPerMinute?.toLocaleString()} detail="+8.4% from last hour" tone="cyan" />
      <Metric icon={Activity} label="P99 latency" value={`${dashboard.p99LatencyMs} ms`} detail="Checkout path degraded" tone="red" />
      <Metric icon={AlertTriangle} label="Open incidents" value={dashboard.openIncidents} detail={`${dashboard.criticalIncidents} critical`} tone="amber" />
    </section>
    <section className="panel topology-preview"><div className="panel-head"><div><p>Live architecture</p><h2>Service topology</h2></div><span className="status-pill"><span /> Live</span></div>
      <div className="topology-map">{dashboard.topology?.map((node, index) => <div key={node.id} className={`topology-node ${node.status}`}><span className="node-index">0{index + 1}</span><div><strong>{node.name}</strong><small>{node.requests?.toLocaleString()} req/min · {node.latency} ms</small></div><ChevronRight size={16} /></div>)}</div>
    </section>
    <section className="panel incident-preview"><div className="panel-head"><div><p>Incident queue</p><h2>Requires attention</h2></div><span className="count-badge">{incidents.length}</span></div>
      <div className="incident-list">{incidents.map((incident) => <button key={incident.id} onClick={() => onIncident(incident)}><span className={`severity ${incident.severity.toLowerCase()}`}>{incident.severity}</span><div><strong>{incident.title}</strong><small>{incident.id} · {incident.service} · {formatTime(incident.startedAt)}</small></div><ChevronRight size={16} /></button>)}</div>
    </section>
  </div>
}

function Topology({ dashboard }) {
  return <div className="page-stack"><section className="panel"><div className="panel-head"><div><p>Runtime map</p><h2>Distributed system</h2></div></div><div className="topology-canvas">{dashboard.topology?.map((node) => <article key={node.id} className={`service-card ${node.status}`}><div className="service-icon"><Server size={20} /></div><div><strong>{node.name}</strong><span>{node.status}</span></div><small>{node.latency} ms</small></article>)}</div></section></div>
}

function IncidentQueue({ incidents, onIncident }) {
  const [filter, setFilter] = useState('ALL')
  const visible = filter === 'ALL' ? incidents : incidents.filter((incident) => incident.status === filter)
  return <div className="page-stack"><div className="filter-row">{['ALL', 'OPEN', 'INVESTIGATING', 'RESOLVED'].map((value) => <button key={value} className={filter === value ? 'selected' : ''} onClick={() => setFilter(value)}>{value}</button>)}</div><section className="panel"><div className="incident-table">{visible.map((incident) => <button key={incident.id} onClick={() => onIncident(incident)}><span className={`severity ${incident.severity.toLowerCase()}`}>{incident.severity}</span><div className="table-main"><strong>{incident.title}</strong><small>{incident.id} · {incident.summary}</small></div><span className="state-label">{incident.status}</span><ChevronRight size={16} /></button>)}</div></section></div>
}

function TraceView({ spans }) {
  const rows = spans
  return <div className="page-stack"><section className="panel"><div className="panel-head"><div><p>Latest correlated spans</p><h2>Correlated execution</h2></div><span className="status-pill error"><span /> {rows.length} spans received</span></div><div className="trace-list">{rows.length ? rows.map((span, index) => <div className="trace-row" key={`${span.service}-${index}`}><span className={`trace-status ${span.status}`} /><div><strong>{span.service}</strong><small>{span.operation}</small></div><div className="trace-bar"><span style={{ width: `${Math.max(12, span.durationMs / 22)}%` }} /></div><b>{span.durationMs} ms</b></div>) : <p className="empty-state">No spans received yet.</p>}</div></section></div>
}

function Security({ threats }) {
  return <div className="page-stack"><section className="metrics-grid"><Metric icon={ShieldAlert} label="Threats detected" value={threats.length} detail="Last 60 minutes" tone="red" /><Metric icon={TerminalSquare} label="Port scans" value={threats.filter((item) => item.type === 'port_scan').length} detail="One source blocked" tone="amber" /><Metric icon={CircleCheck} label="Rules healthy" value="8/8" detail="No rule gaps" tone="green" /></section><section className="panel"><div className="panel-head"><div><p>Detection feed</p><h2>Recent threats</h2></div></div><div className="incident-list">{threats.map((threat) => <button key={threat.id}><span className={`severity ${threat.severity.toLowerCase()}`}>{threat.severity}</span><div><strong>{threat.type.replaceAll('_', ' ')}</strong><small>{threat.id} · {threat.service} · {threat.sourceIp}</small></div><ChevronRight size={16} /></button>)}</div></section></div>
}

function IncidentPanel({ incident, onClose, onStatus }) {
  return <div className="drawer-backdrop" onMouseDown={(event) => event.target === event.currentTarget && onClose()}><aside className="incident-drawer"><div className="drawer-head"><div><span className={`severity ${incident.severity.toLowerCase()}`}>{incident.severity}</span><p>{incident.id}</p><h2>{incident.title}</h2></div><button className="icon-button" onClick={onClose} aria-label="Close incident"><X size={18} /></button></div><div className="drawer-content"><div className="drawer-meta"><span><small>Service</small><strong>{incident.service}</strong></span><span><small>Status</small><strong>{incident.status}</strong></span><span><small>Duration</small><strong>{incident.duration}</strong></span></div><section><p>Summary</p><h3>{incident.summary}</h3></section><section><p>Root cause</p><h3>{incident.rootCause}</h3></section><section><p>Impact</p><h3>{incident.impact}</h3></section><section className="recommendation"><p>Recommended action</p><h3>{incident.recommendation}</h3></section></div><div className="drawer-actions"><button onClick={() => onStatus('INVESTIGATING')}>Investigating</button><button className="primary" onClick={() => onStatus('RESOLVED')}>Resolve incident</button></div></aside></div>
}
