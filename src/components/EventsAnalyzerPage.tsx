import { useState, useMemo, Fragment } from 'react';
import { Search, Download, Upload, Play, ChevronDown, ChevronRight, Loader2 } from 'lucide-react';
import { authFetch } from '../lib/firebase';
import type { SecurityEvent } from '../types/sentinel';
import { SeverityText, formatBytes, formatTimeShort } from './SeverityText';

interface EventsAnalyzerPageProps {
  events: SecurityEvent[];
  loading: boolean;
  onDataChanged: () => void;
}

const PRESETS = [
  {
    name: 'SSH Brute Force',
    sourceType: 'auth' as const,
    sourceIp: '194.26.135.88',
    destinationIp: '10.0.1.14',
    destinationPort: 22,
    protocol: 'SSH',
    bytesTransferred: 5840,
    packetCount: 78,
    durationMs: 2600,
    username: 'root',
    hostname: 'bastion-sg-01',
    eventAction: 'ssh_auth_failed',
    failedAttempts: 29,
    rawLog: 'sshd[31982]: Failed password for root from 194.26.135.88 port 48120 ssh2 repeated brute force lockout',
  },
  {
    name: 'SQL Injection',
    sourceType: 'network' as const,
    sourceIp: '185.191.171.22',
    destinationIp: '10.0.4.22',
    destinationPort: 443,
    protocol: 'HTTPS',
    bytesTransferred: 24500,
    packetCount: 36,
    durationMs: 540,
    username: 'api-anon',
    hostname: 'api-gw-prod-01',
    eventAction: 'http_waf_alert',
    failedAttempts: 7,
    rawLog: "GET /api/users?q=' UNION SELECT id, email, password_hash FROM users WHERE 1=1-- HTTP/1.1",
  },
  {
    name: 'Data Exfiltration',
    sourceType: 'network' as const,
    sourceIp: '10.0.8.42',
    destinationIp: '198.51.100.140',
    destinationPort: 443,
    protocol: 'HTTPS',
    bytesTransferred: 96400000,
    packetCount: 48000,
    durationMs: 16200,
    username: 'svc_etl',
    hostname: 'etl-worker-04',
    eventAction: 'outbound_bulk_transfer',
    failedAttempts: 0,
    rawLog: 'netflow: outbound spike 96.4MB pg_dump archive upload to external host 198.51.100.140 exfil anomaly',
  },
  {
    name: 'Malware C2 Beacon',
    sourceType: 'system' as const,
    sourceIp: '10.0.3.119',
    destinationIp: '45.155.205.29',
    destinationPort: 4444,
    protocol: 'TCP',
    bytesTransferred: 112000,
    packetCount: 185,
    durationMs: 8400,
    username: 'k.patel',
    hostname: 'fin-laptop-119',
    eventAction: 'c2_beacon_detected',
    failedAttempts: 0,
    rawLog: 'edr: powershell -enc spawning outbound reverse shell beacon to 45.155.205.29:4444 cobalt c2',
  },
  {
    name: 'Normal HTTPS',
    sourceType: 'network' as const,
    sourceIp: '10.0.5.19',
    destinationIp: '10.0.4.25',
    destinationPort: 443,
    protocol: 'HTTPS',
    bytesTransferred: 14800,
    packetCount: 18,
    durationMs: 210,
    username: 'm.chen',
    hostname: 'web-prod-01',
    eventAction: 'https_request_ok',
    failedAttempts: 0,
    rawLog: 'nginx: GET /dashboard/metrics HTTP/1.1 200 14800 bytes latency=210ms',
  },
];

export function EventsAnalyzerPage({ events, loading, onDataChanged }: EventsAnalyzerPageProps) {
  const [mode, setMode] = useState<'explorer' | 'analyze'>('explorer');
  const [search, setSearch] = useState('');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [anomalyOnly, setAnomalyOnly] = useState(false);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  // Single event analyzer form
  const [form, setForm] = useState(PRESETS[0]);
  const [submitting, setSubmitting] = useState(false);
  const [resultEvent, setResultEvent] = useState<SecurityEvent | null>(null);
  const [batchJson, setBatchJson] = useState('');
  const [batchMsg, setBatchMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((e) => {
      if (sourceFilter !== 'all' && e.sourceType !== sourceFilter) return false;
      if (severityFilter !== 'all' && e.severity !== severityFilter) return false;
      if (anomalyOnly && !e.isAnomaly) return false;
      if (q) {
        const hay = `${e.eventUuid} ${e.sourceIp} ${e.destinationIp} ${e.hostname} ${e.username ?? ''} ${e.threatLabel} ${e.rawLog}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, search, sourceFilter, severityFilter, anomalyOnly]);

  const exportCsv = () => {
    const header = ['event_uuid', 'timestamp', 'source_type', 'source_ip', 'destination_ip', 'port', 'protocol', 'hostname', 'threat_label', 'threat_prob', 'anomaly_score', 'risk_score', 'severity'];
    const rows = filtered.map((e) => [
      e.eventUuid,
      e.timestamp,
      e.sourceType,
      e.sourceIp,
      e.destinationIp,
      e.destinationPort,
      e.protocol,
      e.hostname,
      e.threatLabel,
      e.threatProbability,
      e.anomalyScore,
      e.riskScore,
      e.severity,
    ]);
    const csv = [header, ...rows].map((r) => r.map((v) => `"${String(v).replaceAll('"', '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelai-events-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleAnalyzeSingle = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setBatchMsg(null);
    try {
      const res = await authFetch('/api/events/analyze', {
        method: 'POST',
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to analyze event');
      setResultEvent(data.event);
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleAnalyzeBatch = async () => {
    setError(null);
    setBatchMsg(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(batchJson);
    } catch {
      setError('Invalid JSON format. Provide an array of security event objects.');
      return;
    }
    const payload = Array.isArray(parsed) ? { events: parsed } : parsed;
    setSubmitting(true);
    try {
      const res = await authFetch('/api/events/batch', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Batch ingestion failed');
      setBatchMsg(`Scored ${data.events.length} events · ${data.anomaliesCount} anomalies flagged · ${data.incidentsUpdated} incident(s) updated.`);
      setBatchJson('');
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Batch ingestion failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Mode Switch */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80">
          <button
            type="button"
            onClick={() => setMode('explorer')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              mode === 'explorer'
                ? 'bg-white dark:bg-[#0F1623] text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            Event Log Explorer ({events.length})
          </button>
          <button
            type="button"
            onClick={() => setMode('analyze')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              mode === 'analyze'
                ? 'bg-white dark:bg-[#0F1623] text-slate-900 dark:text-white shadow-sm'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            Analyze Event / Batch
          </button>
        </div>

        {mode === 'explorer' && (
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1623] hover:bg-slate-50 dark:hover:bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        )}
      </div>

      {mode === 'explorer' ? (
        <>
          {/* Filter Bar */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, hostname, raw log…"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1623] pl-9 pr-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
              />
            </div>

            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1623] px-3 py-2 text-xs font-medium text-slate-800 dark:text-slate-200"
            >
              <option value="all">All Sources</option>
              <option value="network">Network</option>
              <option value="system">System</option>
              <option value="auth">Auth</option>
            </select>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1623] px-3 py-2 text-xs font-medium text-slate-800 dark:text-slate-200"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 px-2 py-1.5 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={anomalyOnly}
                onChange={(e) => setAnomalyOnly(e.target.checked)}
                className="rounded border-slate-400 text-blue-600 focus:ring-blue-500"
              />
              Anomalies only
            </label>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                    <th className="py-3 pl-4 pr-2 w-8" />
                    <th className="py-3 px-2 font-medium">Timestamp</th>
                    <th className="py-3 px-2 font-medium">Source</th>
                    <th className="py-3 px-2 font-medium">Network Flow</th>
                    <th className="py-3 px-2 font-medium">Threat Label</th>
                    <th className="py-3 px-2 font-medium">Severity</th>
                    <th className="py-3 px-2 font-medium text-right">Volume</th>
                    <th className="py-3 px-2 font-medium text-right">Anomaly</th>
                    <th className="py-3 pl-2 pr-5 font-medium text-right">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {loading && (
                    <tr>
                      <td colSpan={9} className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                        Loading security events…
                      </td>
                    </tr>
                  )}
                  {!loading &&
                    filtered.map((ev) => {
                      const isExpanded = expandedId === ev.id;
                      const probEntries = Object.entries(ev.classProbabilities ?? {})
                        .sort((a, b) => b[1] - a[1])
                        .slice(0, 4);
                      return (
                        <Fragment key={ev.id}>
                          <tr
                            onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                            className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                          >
                            <td className="py-2.5 pl-4 pr-2 text-slate-400">
                              {isExpanded ? (
                                <ChevronDown className="w-3.5 h-3.5" />
                              ) : (
                                <ChevronRight className="w-3.5 h-3.5" />
                              )}
                            </td>
                            <td className="py-2.5 px-2 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                              {formatTimeShort(ev.timestamp)}
                            </td>
                            <td className="py-2.5 px-2 capitalize text-slate-700 dark:text-slate-300">
                              {ev.sourceType}
                            </td>
                            <td className="py-2.5 px-2 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                              {ev.sourceIp} → {ev.destinationIp}:{ev.destinationPort}
                              <span className="text-slate-400"> / {ev.protocol}</span>
                            </td>
                            <td className="py-2.5 px-2 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                              {ev.threatLabel}
                              {ev.isAnomaly && (
                                <span className="ml-1.5 text-[11px] font-normal text-red-600 dark:text-red-400">
                                  · Outlier
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-2">
                              <SeverityText severity={ev.severity} />
                            </td>
                            <td className="py-2.5 px-2 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300 whitespace-nowrap">
                              {formatBytes(ev.bytesTransferred)}
                            </td>
                            <td className="py-2.5 px-2 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300">
                              {ev.anomalyScore.toFixed(3)}
                            </td>
                            <td className="py-2.5 pl-2 pr-5 font-mono tabular-nums text-right font-semibold text-slate-900 dark:text-white">
                              {ev.riskScore.toFixed(1)}
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-slate-50/70 dark:bg-[#0B1120]">
                              <td colSpan={9} className="px-6 py-4 space-y-3">
                                <div className="font-mono text-xs text-slate-800 dark:text-slate-200 break-all">
                                  {ev.rawLog}
                                </div>
                                <div className="grid sm:grid-cols-2 gap-6 pt-2 border-t border-slate-200 dark:border-slate-800">
                                  <div className="grid grid-cols-2 gap-y-1.5 text-xs text-slate-600 dark:text-slate-400">
                                    <span>Event ID: <strong className="font-mono text-slate-900 dark:text-white">{ev.eventUuid}</strong></span>
                                    <span>Host: <strong className="font-mono text-slate-900 dark:text-white">{ev.hostname}</strong></span>
                                    <span>User: <strong className="font-mono text-slate-900 dark:text-white">{ev.username || 'N/A'}</strong></span>
                                    <span>Packets: <strong className="font-mono tabular-nums text-slate-900 dark:text-white">{ev.packetCount.toLocaleString()}</strong></span>
                                    <span>Failed Auth: <strong className="font-mono tabular-nums text-slate-900 dark:text-white">{ev.failedAttempts}</strong></span>
                                    <span>Duration: <strong className="font-mono tabular-nums text-slate-900 dark:text-white">{ev.durationMs} ms</strong></span>
                                  </div>
                                  <div className="space-y-1.5">
                                    <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                                      Classifier Probability Distribution
                                    </div>
                                    {probEntries.map(([label, prob]) => (
                                      <div key={label} className="flex items-center gap-2 text-xs">
                                        <span className="w-28 text-slate-700 dark:text-slate-300 truncate">{label}</span>
                                        <div className="flex-1 h-1.5 bg-slate-200 dark:bg-slate-800 rounded-full overflow-hidden">
                                          <div
                                            className={`h-full rounded-full ${label === 'Normal' ? 'bg-slate-400' : 'bg-blue-600'}`}
                                            style={{ width: `${Math.max(2, prob * 100)}%` }}
                                          />
                                        </div>
                                        <span className="w-12 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                                          {(prob * 100).toFixed(1)}%
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  {!loading && filtered.length === 0 && (
                    <tr>
                      <td colSpan={9} className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                        No events match your current filters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : (
        <div className="grid lg:grid-cols-12 gap-6">
          {/* Single Event Form */}
          <form
            onSubmit={handleAnalyzeSingle}
            className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6 space-y-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Score Single Telemetry Event
              </h2>
              <div className="flex flex-wrap gap-1.5">
                {PRESETS.map((p) => (
                  <button
                    key={p.name}
                    type="button"
                    onClick={() => {
                      setForm(p);
                      setResultEvent(null);
                    }}
                    className="px-2.5 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    {p.name}
                  </button>
                ))}
              </div>
            </div>

            {error && (
              <div className="rounded-lg border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300">
                {error}
              </div>
            )}

            <div className="grid sm:grid-cols-3 gap-4">
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Source Type</span>
                <select
                  value={form.sourceType}
                  onChange={(e) => setForm({ ...form, sourceType: e.target.value as 'network' | 'system' | 'auth' })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                >
                  <option value="network">Network</option>
                  <option value="system">System</option>
                  <option value="auth">Auth</option>
                </select>
              </label>
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Source IP</span>
                <input
                  type="text"
                  required
                  value={form.sourceIp}
                  onChange={(e) => setForm({ ...form, sourceIp: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Destination IP</span>
                <input
                  type="text"
                  required
                  value={form.destinationIp}
                  onChange={(e) => setForm({ ...form, destinationIp: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
            </div>

            <div className="grid sm:grid-cols-4 gap-4">
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Port</span>
                <input
                  type="number"
                  required
                  min={1}
                  max={65535}
                  value={form.destinationPort}
                  onChange={(e) => setForm({ ...form, destinationPort: Number(e.target.value) })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono tabular-nums text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Protocol</span>
                <input
                  type="text"
                  required
                  value={form.protocol}
                  onChange={(e) => setForm({ ...form, protocol: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Bytes</span>
                <input
                  type="number"
                  min={0}
                  value={form.bytesTransferred}
                  onChange={(e) => setForm({ ...form, bytesTransferred: Number(e.target.value) })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono tabular-nums text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Failed Auth</span>
                <input
                  type="number"
                  min={0}
                  value={form.failedAttempts}
                  onChange={(e) => setForm({ ...form, failedAttempts: Number(e.target.value) })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono tabular-nums text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
            </div>

            <div className="grid sm:grid-cols-3 gap-4">
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Hostname</span>
                <input
                  type="text"
                  required
                  value={form.hostname}
                  onChange={(e) => setForm({ ...form, hostname: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Username</span>
                <input
                  type="text"
                  value={form.username ?? ''}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
              <label className="block text-xs">
                <span className="text-slate-500 dark:text-slate-400">Action</span>
                <input
                  type="text"
                  required
                  value={form.eventAction}
                  onChange={(e) => setForm({ ...form, eventAction: e.target.value })}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100"
                />
              </label>
            </div>

            <label className="block text-xs">
              <span className="text-slate-500 dark:text-slate-400">Raw Log Line</span>
              <textarea
                required
                rows={3}
                value={form.rawLog}
                onChange={(e) => setForm({ ...form, rawLog: e.target.value })}
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100"
              />
            </label>

            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-60 px-5 py-2.5 text-sm font-medium text-white transition-colors cursor-pointer"
            >
              {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
              Score &amp; Save to PostgreSQL
            </button>
          </form>

          {/* Scoring Result + Batch JSON */}
          <div className="lg:col-span-5 space-y-6">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white mb-4">
                Detection Result
              </h3>
              {!resultEvent ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  Submit an event to inspect the supervised threat classification, Isolation Forest anomaly score, and
                  correlated incident assignment.
                </p>
              ) : (
                <div className="space-y-4">
                  <div className="flex items-baseline justify-between border-b border-slate-200 dark:border-slate-800 pb-3">
                    <div>
                      <div className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                        {resultEvent.threatLabel}
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {resultEvent.eventUuid} · {resultEvent.isAnomaly ? 'Outlier Flagged' : 'Within Baseline'}
                      </div>
                    </div>
                    <SeverityText severity={resultEvent.severity} />
                  </div>
                  <div className="grid grid-cols-3 gap-3 text-center">
                    <div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">Risk Score</div>
                      <div className="font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                        {resultEvent.riskScore.toFixed(1)}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">Confidence</div>
                      <div className="font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                        {(resultEvent.threatProbability * 100).toFixed(0)}%
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">Anomaly</div>
                      <div className="font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                        {resultEvent.anomalyScore.toFixed(3)}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6 space-y-3">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Batch JSON Ingestion
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Paste a JSON array of telemetry records to run batch Isolation Forest scoring and auto-correlate
                incidents.
              </p>
              {batchMsg && (
                <div className="rounded-lg border border-emerald-300 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
                  {batchMsg}
                </div>
              )}
              <textarea
                rows={5}
                value={batchJson}
                onChange={(e) => setBatchJson(e.target.value)}
                placeholder={`[{"sourceType":"auth","sourceIp":"185.220.101.9","destinationIp":"10.0.1.14","destinationPort":22,"protocol":"SSH","bytesTransferred":4200,"packetCount":45,"durationMs":1500,"hostname":"bastion-01","eventAction":"ssh_auth_failed","failedAttempts":18,"rawLog":"Failed password brute force"}]`}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100"
              />
              <button
                type="button"
                disabled={submitting || !batchJson.trim()}
                onClick={handleAnalyzeBatch}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 px-4 py-2 text-xs font-medium text-slate-900 dark:text-white transition-colors cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                Ingest &amp; Score Batch
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
