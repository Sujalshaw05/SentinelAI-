import { useState } from 'react';
import {
  X,
  Check,
  Copy,
  Send,
  Loader2,
  BookOpen,
  Terminal,
  ShieldCheck,
} from 'lucide-react';
import { authFetch } from '../lib/firebase';
import type { Incident, SecurityEvent } from '../types/sentinel';
import { SeverityText, StatusText, formatBytes, formatTimeShort } from './SeverityText';

interface IncidentDrawerProps {
  incident: Incident;
  events: SecurityEvent[];
  loadingDetail: boolean;
  onClose: () => void;
  onUpdated: (updated: Incident) => void;
}

const STATUS_OPTIONS: Array<{ value: Incident['status']; label: string }> = [
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'contained', label: 'Contained' },
  { value: 'resolved', label: 'Resolved' },
];

export function IncidentDrawer({
  incident,
  events,
  loadingDetail,
  onClose,
  onUpdated,
}: IncidentDrawerProps) {
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const [question, setQuestion] = useState('');
  const [asking, setAsking] = useState(false);
  const [qaHistory, setQaHistory] = useState<Array<{ q: string; a: string }>>([]);

  const handleStatusChange = async (nextStatus: Incident['status']) => {
    if (nextStatus === incident.status) return;
    setUpdatingStatus(true);
    setError(null);
    try {
      const res = await authFetch(`/api/incidents/${incident.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to update status');
      onUpdated(data.incident);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status update failed');
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleGenerateAI = async () => {
    setAnalyzing(true);
    setError(null);
    try {
      const res = await authFetch(`/api/incidents/${incident.id}/analyze`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'AI analysis failed');
      onUpdated(data.incident);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not generate threat explanation');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = question.trim();
    if (!q || asking) return;
    setAsking(true);
    setError(null);
    try {
      const res = await authFetch(`/api/incidents/${incident.id}/ask`, {
        method: 'POST',
        body: JSON.stringify({ question: q }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to query copilot');
      setQaHistory((prev) => [...prev, { q, a: data.answer }]);
      setQuestion('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Query failed');
    } finally {
      setAsking(false);
    }
  };

  const copyCommand = async (cmd: string) => {
    await navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    window.setTimeout(() => setCopiedCmd(null), 1800);
  };

  const ai = incident.aiExplanation;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-[1px]" onClick={onClose}>
      <div
        className="w-full max-w-3xl h-full overflow-y-auto bg-white dark:bg-[#0F1623] border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="sticky top-0 z-20 bg-white/95 dark:bg-[#0F1623]/95 backdrop-blur border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="font-mono">{incident.incidentCode}</span>
              <span aria-hidden="true">·</span>
              <SeverityText severity={incident.severity} />
              <span aria-hidden="true">·</span>
              <StatusText status={incident.status} />
            </div>
            <h2 className="mt-1 font-display text-lg font-semibold text-slate-900 dark:text-white leading-snug">
              {incident.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close incident details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body */}
        <div className="p-6 space-y-8 flex-1">
          {error && (
            <div className="rounded-lg border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          {/* Core Metrics & Workflow Status */}
          <section className="space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Risk Score</div>
                <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                  {incident.riskScore.toFixed(1)}
                  <span className="text-sm font-normal text-slate-400"> /100</span>
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">ML Confidence</div>
                <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                  {(incident.mlConfidence * 100).toFixed(0)}%
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Anomaly Avg</div>
                <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                  {incident.anomalyScoreAvg.toFixed(3)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Linked Events</div>
                <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                  {incident.eventCount}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
                {STATUS_OPTIONS.map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    disabled={updatingStatus}
                    onClick={() => handleStatusChange(opt.value)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      incident.status === opt.value
                        ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={handleGenerateAI}
                disabled={analyzing}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {analyzing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <BookOpen className="w-3.5 h-3.5" />}
                {analyzing ? 'Analyzing telemetry…' : ai ? 'Regenerate Explanation' : 'Explain Threat & Remediate'}
              </button>
            </div>

            <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">{incident.description}</p>

            <div className="grid sm:grid-cols-3 gap-4 text-xs">
              <div>
                <div className="text-slate-500 dark:text-slate-400 mb-1">Source IPs</div>
                <div className="font-mono text-slate-800 dark:text-slate-200 break-words">
                  {incident.sourceIps.join(', ') || 'None'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400 mb-1">Affected Hosts</div>
                <div className="font-mono text-slate-800 dark:text-slate-200 break-words">
                  {incident.affectedHosts.join(', ') || 'None'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-slate-400 mb-1">Affected Users</div>
                <div className="font-mono text-slate-800 dark:text-slate-200 break-words">
                  {incident.affectedUsers.join(', ') || 'Unauthenticated'}
                </div>
              </div>
            </div>
          </section>

          {/* AI Explanation & Remediation Playbook */}
          <section className="border-t border-slate-200 dark:border-slate-800 pt-6 space-y-5">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Threat Explanation &amp; Remediation Playbook
              </h3>
              {ai && (
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  False positive risk: {ai.false_positive_likelihood.split(/[.,—-]/)[0]}
                </span>
              )}
            </div>

            {!ai ? (
              <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 p-6 text-center">
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Generate a structured summary, MITRE ATT&amp;CK mapping, forensic checks, and copy-ready remediation
                  commands from the correlated PostgreSQL events.
                </p>
                <button
                  type="button"
                  onClick={handleGenerateAI}
                  disabled={analyzing}
                  className="mt-4 inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 px-4 py-2 text-xs font-medium text-slate-900 dark:text-white transition-colors cursor-pointer"
                >
                  {analyzing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                  {analyzing ? 'Generating playbook…' : 'Run AI Threat Analysis'}
                </button>
              </div>
            ) : (
              <div className="space-y-6">
                <div>
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                    Executive Summary
                  </div>
                  <p className="text-sm leading-relaxed text-slate-800 dark:text-slate-200">{ai.executive_summary}</p>
                </div>

                <div className="grid sm:grid-cols-2 gap-6">
                  <div>
                    <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                      Technical Assessment
                    </div>
                    <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                      {ai.technical_explanation}
                    </p>
                  </div>
                  <div>
                    <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                      Risk Score Justification
                    </div>
                    <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                      {ai.risk_justification}
                    </p>
                    <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{ai.false_positive_likelihood}</p>
                  </div>
                </div>

                {ai.mitre_attck_tactics?.length > 0 && (
                  <div>
                    <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                      MITRE ATT&amp;CK Mapping
                    </div>
                    <div className="divide-y divide-slate-200 dark:divide-slate-800 border-t border-b border-slate-200 dark:border-slate-800">
                      {ai.mitre_attck_tactics.map((t) => (
                        <div key={t.id} className="py-2.5 text-sm">
                          <div className="flex items-baseline gap-2">
                            <span className="font-mono text-xs font-medium text-blue-600 dark:text-blue-400">
                              {t.id}
                            </span>
                            <span className="font-medium text-slate-900 dark:text-white">{t.name}</span>
                          </div>
                          <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">{t.description}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div>
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                    Investigation Steps
                  </div>
                  <ol className="space-y-2 text-sm text-slate-700 dark:text-slate-300 list-decimal list-inside">
                    {ai.investigation_steps.map((step, i) => (
                      <li key={i} className="leading-relaxed">
                        {step}
                      </li>
                    ))}
                  </ol>
                </div>

                <div>
                  <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                    Remediation Playbook
                  </div>
                  <div className="space-y-3">
                    {ai.remediation_steps.map((r, i) => (
                      <div key={i} className="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5">
                        <div className="text-xs text-slate-500 dark:text-slate-400 mb-0.5">{r.phase}</div>
                        <div className="text-sm text-slate-900 dark:text-slate-100">{r.action}</div>
                        {r.command && (
                          <div className="mt-2.5 flex items-center justify-between gap-2 rounded-md bg-slate-900 dark:bg-black/60 px-3 py-2">
                            <div className="flex items-center gap-2 min-w-0">
                              <Terminal className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              <code className="font-mono text-xs text-slate-100 truncate">{r.command}</code>
                            </div>
                            <button
                              type="button"
                              onClick={() => copyCommand(r.command!)}
                              className="text-slate-400 hover:text-white transition-colors shrink-0 cursor-pointer"
                              title="Copy command"
                            >
                              {copiedCmd === r.command ? (
                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Interactive Investigation Q&A */}
          <section className="border-t border-slate-200 dark:border-slate-800 pt-6 space-y-3">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Ask About This Incident
            </h3>
            {qaHistory.length > 0 && (
              <div className="space-y-3 max-h-60 overflow-y-auto pr-1">
                {qaHistory.map((item, idx) => (
                  <div key={idx} className="space-y-1.5 text-sm">
                    <div className="font-medium text-slate-900 dark:text-white">{item.q}</div>
                    <div className="text-slate-700 dark:text-slate-300 leading-relaxed whitespace-pre-wrap">
                      {item.a}
                    </div>
                  </div>
                ))}
              </div>
            )}
            <form onSubmit={handleAsk} className="flex items-center gap-2">
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask for firewall rules, SQL audit queries, or lateral risk…"
                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#090D16] px-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
              />
              <button
                type="submit"
                disabled={asking || !question.trim()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 px-4 py-2 text-xs font-medium text-white dark:text-slate-900 transition-colors shrink-0 cursor-pointer"
              >
                {asking ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
                Ask
              </button>
            </form>
          </section>

          {/* Linked Security Events */}
          <section className="border-t border-slate-200 dark:border-slate-800 pt-6">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white mb-3">
              Correlated Telemetry Events ({events.length})
            </h3>
            {loadingDetail ? (
              <div className="py-6 text-sm text-slate-500 dark:text-slate-400">Loading correlated logs…</div>
            ) : events.length === 0 ? (
              <div className="py-4 text-sm text-slate-500 dark:text-slate-400">
                No individual telemetry rows linked to this incident.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                      <th className="py-2 pr-3 font-medium">Time</th>
                      <th className="py-2 pr-3 font-medium">Source</th>
                      <th className="py-2 pr-3 font-medium">Flow</th>
                      <th className="py-2 pr-3 font-medium text-right">Volume</th>
                      <th className="py-2 pr-3 font-medium text-right">Anomaly</th>
                      <th className="py-2 font-medium text-right">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                    {events.map((ev) => (
                      <tr key={ev.id} className="align-top">
                        <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {formatTimeShort(ev.timestamp)}
                        </td>
                        <td className="py-2.5 pr-3 text-slate-700 dark:text-slate-300 capitalize">{ev.sourceType}</td>
                        <td className="py-2.5 pr-3">
                          <div className="font-mono text-slate-900 dark:text-slate-100">
                            {ev.sourceIp} → {ev.destinationIp}:{ev.destinationPort}
                          </div>
                          <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 break-all">
                            {ev.rawLog}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300 whitespace-nowrap">
                          {formatBytes(ev.bytesTransferred)}
                        </td>
                        <td className="py-2.5 pr-3 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300">
                          {ev.anomalyScore.toFixed(3)}
                        </td>
                        <td className="py-2.5 font-mono tabular-nums text-right font-medium text-slate-900 dark:text-white">
                          {ev.riskScore.toFixed(1)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
