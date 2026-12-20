import { useState, useMemo } from 'react';
import { Search, ChevronRight } from 'lucide-react';
import type { Incident } from '../types/sentinel';
import { SeverityText, StatusText, formatTimeShort } from './SeverityText';

interface IncidentsPageProps {
  incidents: Incident[];
  loading: boolean;
  onSelectIncident: (incident: Incident) => void;
}

export function IncidentsPage({ incidents, loading, onSelectIncident }: IncidentsPageProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
      if (severityFilter !== 'all' && inc.severity !== severityFilter) return false;
      if (q) {
        const hay = `${inc.incidentCode} ${inc.title} ${inc.threatCategory} ${inc.sourceIps.join(' ')} ${inc.affectedHosts.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [incidents, search, statusFilter, severityFilter]);

  return (
    <div className="space-y-6">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3 flex-1 min-w-[260px]">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search code, IP, host, category…"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1623] pl-9 pr-3.5 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0F1623] px-3 py-2 text-xs font-medium text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500/40"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 overflow-x-auto">
          {[
            { id: 'all', label: 'All' },
            { id: 'open', label: 'Open' },
            { id: 'investigating', label: 'Investigating' },
            { id: 'contained', label: 'Contained' },
            { id: 'resolved', label: 'Resolved' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setStatusFilter(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                statusFilter === tab.id
                  ? 'bg-white dark:bg-[#0F1623] text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 pl-6 pr-3 font-medium">Incident</th>
                <th className="py-3 px-3 font-medium">Category</th>
                <th className="py-3 px-3 font-medium">Severity</th>
                <th className="py-3 px-3 font-medium">Status</th>
                <th className="py-3 px-3 font-medium text-right">Confidence</th>
                <th className="py-3 px-3 font-medium text-right">Anomaly</th>
                <th className="py-3 px-3 font-medium text-right">Risk</th>
                <th className="py-3 px-3 font-medium">AI Playbook</th>
                <th className="py-3 pl-3 pr-6 font-medium text-right">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {loading && (
                <tr>
                  <td colSpan={9} className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                    Loading incidents…
                  </td>
                </tr>
              )}
              {!loading &&
                filtered.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => onSelectIncident(inc)}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                  >
                    <td className="py-3.5 pl-6 pr-3 max-w-md">
                      <div className="font-medium text-slate-900 dark:text-white truncate">{inc.title}</div>
                      <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 font-mono truncate">
                        {inc.incidentCode} · {inc.sourceIps[0] ?? 'internal'} · {inc.eventCount} events
                      </div>
                    </td>
                    <td className="py-3.5 px-3 text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {inc.threatCategory}
                    </td>
                    <td className="py-3.5 px-3 text-xs">
                      <SeverityText severity={inc.severity} />
                    </td>
                    <td className="py-3.5 px-3 text-xs">
                      <StatusText status={inc.status} />
                    </td>
                    <td className="py-3.5 px-3 text-right font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300">
                      {(inc.mlConfidence * 100).toFixed(0)}%
                    </td>
                    <td className="py-3.5 px-3 text-right font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300">
                      {inc.anomalyScoreAvg.toFixed(3)}
                    </td>
                    <td className="py-3.5 px-3 text-right font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-white">
                      {inc.riskScore.toFixed(1)}
                    </td>
                    <td className="py-3.5 px-3 text-xs whitespace-nowrap">
                      {inc.aiSummary ? (
                        <span className="text-emerald-600 dark:text-emerald-400 font-medium">Ready</span>
                      ) : (
                        <span className="text-slate-400">Pending</span>
                      )}
                    </td>
                    <td className="py-3.5 pl-3 pr-6 text-right font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1">
                        {formatTimeShort(inc.lastSeenAt)}
                        <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                      </span>
                    </td>
                  </tr>
                ))}
              {!loading && filtered.length === 0 && (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
                    No incidents match the current filter criteria.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
