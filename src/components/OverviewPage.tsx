import { ArrowUpRight } from 'lucide-react';
import type { DashboardSummary, Incident } from '../types/sentinel';
import { PlotlyChart } from './PlotlyChart';
import { SeverityText, StatusText, formatTimeShort } from './SeverityText';

interface OverviewPageProps {
  summary: DashboardSummary;
  isDark: boolean;
  onSelectIncident: (incident: Incident) => void;
  onNavigateIncidents: () => void;
  onNavigateAnalyzer: () => void;
}

export function OverviewPage({
  summary,
  isDark,
  onSelectIncident,
  onNavigateIncidents,
  onNavigateAnalyzer,
}: OverviewPageProps) {
  const axisColor = isDark ? '#94A3B8' : '#475569';
  const gridColor = isDark ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.08)';
  const textColor = isDark ? '#E2E8F0' : '#0F172A';

  const { kpis, timeline, riskScores, categoryBreakdown, scatterPoints, protocolHeatmap, topIncidents } = summary;
  const anomalyPct = kpis.totalEvents > 0 ? ((kpis.anomaliesDetected / kpis.totalEvents) * 100).toFixed(1) : '0.0';

  // 1. Threat & Anomaly Timeline
  const timelineData = [
    {
      type: 'bar',
      name: 'Normal Events',
      x: timeline.map((t) => t.time),
      y: timeline.map((t) => t.normal),
      marker: { color: isDark ? '#334155' : '#CBD5E1' },
      hovertemplate: '<b>%{x}</b><br>Normal: %{y}<extra></extra>',
    },
    {
      type: 'bar',
      name: 'Classified Threats',
      x: timeline.map((t) => t.time),
      y: timeline.map((t) => t.threats),
      marker: { color: '#2563EB' },
      hovertemplate: '<b>%{x}</b><br>Threats: %{y}<extra></extra>',
    },
    {
      type: 'scatter',
      mode: 'lines+markers',
      name: 'Avg Risk Score',
      yaxis: 'y2',
      x: timeline.map((t) => t.time),
      y: timeline.map((t) => t.avgRisk),
      line: { color: '#DC2626', width: 2 },
      marker: { size: 5, color: '#DC2626' },
      hovertemplate: '<b>%{x}</b><br>Avg Risk: %{y:.1f}/100<extra></extra>',
    },
  ];

  const timelineLayout = {
    barmode: 'stack',
    margin: { t: 18, r: 44, b: 44, l: 42 },
    legend: { orientation: 'h', y: 1.14, x: 0, font: { color: axisColor, size: 11 } },
    xaxis: { tickfont: { color: axisColor, size: 10 }, gridcolor: 'transparent', linecolor: gridColor },
    yaxis: { title: { text: 'Events', font: { color: axisColor, size: 11 } }, tickfont: { color: axisColor }, gridcolor: gridColor },
    yaxis2: {
      title: { text: 'Risk', font: { color: '#DC2626', size: 11 } },
      overlaying: 'y',
      side: 'right',
      range: [0, 100],
      tickfont: { color: '#DC2626', size: 10 },
      gridcolor: 'transparent',
    },
    hovermode: 'x unified',
  };

  // 2. Risk Score Distribution Histogram
  const riskHistData = [
    {
      type: 'histogram',
      x: riskScores,
      xbins: { start: 0, end: 100, size: 10 },
      marker: {
        color: '#2563EB',
        line: { color: isDark ? '#0F1623' : '#FFFFFF', width: 1 },
      },
      hovertemplate: 'Risk %{x}<br>Events: %{y}<extra></extra>',
    },
  ];

  const riskHistLayout = {
    margin: { t: 16, r: 16, b: 40, l: 42 },
    xaxis: { title: { text: 'Composite Risk Score (0–100)', font: { color: axisColor, size: 11 } }, tickfont: { color: axisColor }, gridcolor: 'transparent' },
    yaxis: { title: { text: 'Count', font: { color: axisColor, size: 11 } }, tickfont: { color: axisColor }, gridcolor: gridColor },
    shapes: [
      { type: 'line', x0: 60, x1: 60, y0: 0, y1: 1, yref: 'paper', line: { color: '#EA580C', width: 1.5, dash: 'dash' } },
      { type: 'line', x0: 80, x1: 80, y0: 0, y1: 1, yref: 'paper', line: { color: '#DC2626', width: 1.5, dash: 'dash' } },
    ],
  };

  // 3. Threat Category Breakdown
  const nonEmptyCategories = [...categoryBreakdown].reverse();
  const catData = [
    {
      type: 'bar',
      orientation: 'h',
      x: nonEmptyCategories.map((c) => c.count),
      y: nonEmptyCategories.map((c) => c.category),
      marker: {
        color: nonEmptyCategories.map((c) =>
          c.category === 'Normal' ? (isDark ? '#334155' : '#94A3B8') : c.category === 'Malware C2' || c.category === 'Data Exfiltration' ? '#DC2626' : '#2563EB'
        ),
      },
      hovertemplate: '<b>%{y}</b>: %{x} events<extra></extra>',
    },
  ];

  const catLayout = {
    margin: { t: 12, r: 20, b: 36, l: 118 },
    xaxis: { tickfont: { color: axisColor }, gridcolor: gridColor },
    yaxis: { tickfont: { color: textColor, size: 11 }, gridcolor: 'transparent' },
  };

  // 4. Isolation Forest Anomaly Scatter
  const scatterData = [
    {
      type: 'scatter',
      mode: 'markers',
      x: scatterPoints.map((p) => p.anomalyScore),
      y: scatterPoints.map((p) => p.riskScore),
      text: scatterPoints.map(
        (p) => `${p.uuid}<br>${p.threatLabel}<br>${p.sourceIp} → ${p.hostname}<br>Packets: ${p.packetCount}<br>Failed auth: ${p.failedAttempts}`
      ),
      hovertemplate: '%{text}<br>Anomaly: %{x:.3f}<br>Risk: %{y:.1f}<extra></extra>',
      marker: {
        size: scatterPoints.map((p) => (p.isAnomaly ? 10 : 6)),
        color: scatterPoints.map((p) => (p.isAnomaly ? '#DC2626' : '#2563EB')),
        opacity: 0.8,
        line: { width: 1, color: isDark ? '#090D16' : '#FFFFFF' },
      },
    },
  ];

  const scatterLayout = {
    margin: { t: 16, r: 16, b: 42, l: 46 },
    xaxis: { title: { text: 'Isolation Forest Anomaly Score', font: { color: axisColor, size: 11 } }, range: [0, 1], tickfont: { color: axisColor }, gridcolor: gridColor },
    yaxis: { title: { text: 'Risk Score', font: { color: axisColor, size: 11 } }, range: [0, 105], tickfont: { color: axisColor }, gridcolor: gridColor },
  };

  // 5. Protocol × Severity Heatmap
  const heatmapData = [
    {
      type: 'heatmap',
      x: protocolHeatmap.severities.map((s) => s.charAt(0).toUpperCase() + s.slice(1)),
      y: protocolHeatmap.protocols,
      z: protocolHeatmap.z,
      colorscale: isDark
        ? [
            [0, '#111827'],
            [0.35, '#1D4ED8'],
            [0.7, '#D97706'],
            [1, '#DC2626'],
          ]
        : [
            [0, '#F1F5F9'],
            [0.35, '#93C5FD'],
            [0.7, '#F59E0B'],
            [1, '#DC2626'],
          ],
      showscale: false,
      hovertemplate: '%{y} · %{x}: %{z} events<extra></extra>',
    },
  ];

  const heatmapLayout = {
    margin: { t: 14, r: 16, b: 36, l: 64 },
    xaxis: { tickfont: { color: axisColor, size: 11 } },
    yaxis: { tickfont: { color: textColor, size: 11 } },
  };

  return (
    <div className="space-y-8">
      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#0F1623] divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Events Analyzed</div>
          <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {kpis.totalEvents.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Network, system &amp; auth telemetry
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Anomalies Flagged</div>
          <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {kpis.anomaliesDetected.toLocaleString()}
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {anomalyPct}% of total events
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Open Incidents</div>
          <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {kpis.openIncidents}
          </div>
          <div className="mt-1.5 text-xs text-red-600 dark:text-red-400 tabular-nums">
            {kpis.criticalIncidents} critical requiring triage
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Average Risk Score</div>
          <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {kpis.avgRiskScore.toFixed(1)}
            <span className="text-base font-normal text-slate-400"> /100</span>
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Hybrid XGBoost + Isolation Forest
          </div>
        </div>
      </div>

      {/* Primary Focal Chart */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-2">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Threat Activity &amp; Risk Trend
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              4-hour telemetry windows comparing baseline events, classified threats, and mean composite risk score
            </p>
          </div>
          <button
            type="button"
            onClick={onNavigateAnalyzer}
            className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
          >
            Analyze new log
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>
        <PlotlyChart data={timelineData} layout={timelineLayout} height={290} />
      </section>

      {/* Secondary Analytics Grid */}
      <div className="grid lg:grid-cols-2 gap-6">
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Risk Score Distribution
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-2">
            Dashed lines mark High (60) and Critical (80) escalation thresholds
          </p>
          <PlotlyChart data={riskHistData} layout={riskHistLayout} height={250} />
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Threat Category Breakdown
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-2">
            Supervised multi-class event classification distribution
          </p>
          <PlotlyChart data={catData} layout={catLayout} height={250} />
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Anomaly vs. Composite Risk
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-2">
            Red points indicate Isolation Forest outliers or high-confidence threats
          </p>
          <PlotlyChart data={scatterData} layout={scatterLayout} height={250} />
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Protocol Severity Heatmap
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-2">
            Event concentration across observed network protocols and risk tiers
          </p>
          <PlotlyChart data={heatmapData} layout={heatmapLayout} height={250} />
        </section>
      </div>

      {/* Priority Incidents Table */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Priority Incidents
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Select any incident to inspect correlated events and generate remediation guidance
            </p>
          </div>
          <button
            type="button"
            onClick={onNavigateIncidents}
            className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0 cursor-pointer"
          >
            View all incidents
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 pl-6 pr-3 font-medium">Incident</th>
                <th className="py-3 px-3 font-medium">Category</th>
                <th className="py-3 px-3 font-medium">Severity</th>
                <th className="py-3 px-3 font-medium">Status</th>
                <th className="py-3 px-3 font-medium text-right">Risk</th>
                <th className="py-3 pl-3 pr-6 font-medium text-right">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {topIncidents.map((inc) => (
                <tr
                  key={inc.id}
                  onClick={() => onSelectIncident(inc)}
                  className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors cursor-pointer"
                >
                  <td className="py-3 pl-6 pr-3">
                    <div className="font-medium text-slate-900 dark:text-white">{inc.title}</div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-0.5">
                      {inc.incidentCode} · {inc.eventCount} events
                    </div>
                  </td>
                  <td className="py-3 px-3 text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                    {inc.threatCategory}
                  </td>
                  <td className="py-3 px-3 text-xs">
                    <SeverityText severity={inc.severity} />
                  </td>
                  <td className="py-3 px-3 text-xs">
                    <StatusText status={inc.status} />
                  </td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums font-medium text-slate-900 dark:text-white">
                    {inc.riskScore.toFixed(1)}
                  </td>
                  <td className="py-3 pl-3 pr-6 text-right font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {formatTimeShort(inc.lastSeenAt)}
                  </td>
                </tr>
              ))}
              {topIncidents.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                    No incidents recorded yet. Use Analyze &amp; Logs to score telemetry events.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
