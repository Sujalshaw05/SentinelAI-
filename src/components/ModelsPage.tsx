import { useState } from 'react';
import { RefreshCw, Loader2 } from 'lucide-react';
import { authFetch } from '../lib/firebase';
import type { AuditLog, ModelRun } from '../types/sentinel';
import { PlotlyChart } from './PlotlyChart';
import { formatTimeShort } from './SeverityText';

interface ModelsPageProps {
  models: ModelRun[];
  auditLogs: AuditLog[];
  isDark: boolean;
  onRetrained: () => void;
}

export function ModelsPage({ models, auditLogs, isDark, onRetrained }: ModelsPageProps) {
  const [contamination, setContamination] = useState(0.18);
  const [retraining, setRetraining] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const axisColor = isDark ? '#94A3B8' : '#475569';
  const gridColor = isDark ? 'rgba(148,163,184,0.12)' : 'rgba(15,23,42,0.08)';
  const textColor = isDark ? '#E2E8F0' : '#0F172A';

  const latestSupervised = models.find((m) => m.modelType === 'supervised') ?? models[0];
  const latestUnsupervised = models.find((m) => m.modelType === 'unsupervised') ?? models[0];
  const matrixRun = models.find((m) => m.confusionMatrix);

  const handleRetrain = async () => {
    setRetraining(true);
    setError(null);
    try {
      const res = await authFetch('/api/models/retrain', {
        method: 'POST',
        body: JSON.stringify({ contaminationRate: contamination }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Model evaluation failed');
      onRetrained();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to retrain pipeline');
    } finally {
      setRetraining(false);
    }
  };

  const featList = [...(latestSupervised?.featureImportances ?? [])].reverse();
  const featureChartData = [
    {
      type: 'bar',
      orientation: 'h',
      x: featList.map((f) => Number((f.importance * 100).toFixed(1))),
      y: featList.map((f) => f.feature),
      marker: { color: '#2563EB' },
      hovertemplate: '<b>%{y}</b>: %{x}%<extra></extra>',
    },
  ];

  const featureChartLayout = {
    margin: { t: 12, r: 20, b: 36, l: 165 },
    xaxis: { title: { text: 'Relative Weight (%)', font: { color: axisColor, size: 11 } }, tickfont: { color: axisColor }, gridcolor: gridColor },
    yaxis: { tickfont: { color: textColor, size: 11, family: '"IBM Plex Mono", monospace' } },
  };

  const cm = matrixRun?.confusionMatrix;
  const cmData = cm
    ? [
        {
          type: 'heatmap',
          z: cm.matrix,
          x: cm.labels,
          y: cm.labels,
          colorscale: isDark
            ? [
                [0, '#0F1623'],
                [0.25, '#1E3A8A'],
                [1, '#2563EB'],
              ]
            : [
                [0, '#F1F5F9'],
                [0.25, '#93C5FD'],
                [1, '#1D4ED8'],
              ],
          showscale: false,
          hovertemplate: 'Actual %{y} / Pred %{x}: %{z}<extra></extra>',
        },
      ]
    : [];

  const cmLayout = {
    margin: { t: 12, r: 16, b: 42, l: 58 },
    xaxis: { title: { text: 'Predicted', font: { color: axisColor, size: 11 } }, tickfont: { color: axisColor, size: 10 } },
    yaxis: { title: { text: 'Actual', font: { color: axisColor, size: 11 } }, tickfont: { color: axisColor, size: 10 }, autorange: 'reversed' },
  };

  return (
    <div className="space-y-8">
      {/* Control Strip */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6 flex flex-wrap items-center justify-between gap-6">
        <div className="space-y-1 max-w-xl">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Hybrid Pipeline Re-evaluation
          </h2>
          <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            Adjust the Isolation Forest contamination parameter and re-evaluate metrics across all persisted PostgreSQL
            security events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-5">
          <label className="flex items-center gap-3 text-xs text-slate-700 dark:text-slate-300">
            <span className="whitespace-nowrap">Contamination:</span>
            <input
              type="range"
              min={0.05}
              max={0.45}
              step={0.01}
              value={contamination}
              onChange={(e) => setContamination(Number(e.target.value))}
              className="w-32 accent-blue-600"
            />
            <span className="font-mono tabular-nums w-10 text-right">{contamination.toFixed(2)}</span>
          </label>

          <button
            type="button"
            disabled={retraining}
            onClick={handleRetrain}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {retraining ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
            {retraining ? 'Evaluating…' : 'Re-evaluate Pipeline'}
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Model Summary Pair */}
      <div className="grid md:grid-cols-2 gap-6">
        {[
          { label: 'Supervised Classifier', run: latestSupervised },
          { label: 'Unsupervised Detector', run: latestUnsupervised },
        ].map(
          ({ label, run }) =>
            run && (
              <div
                key={label}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6 space-y-4"
              >
                <div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">{label}</div>
                  <div className="font-display text-lg font-semibold text-slate-900 dark:text-white mt-0.5">
                    {run.algorithm}
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 mt-0.5">{run.modelName}</div>
                </div>
                <div className="grid grid-cols-4 gap-3 border-t border-slate-200 dark:border-slate-800 pt-4">
                  <div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Accuracy</div>
                    <div className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                      {(run.accuracy * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Precision</div>
                    <div className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                      {(run.precisionScore * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Recall</div>
                    <div className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                      {(run.recallScore * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">AUC-ROC</div>
                    <div className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                      {run.aucRoc.toFixed(3)}
                    </div>
                  </div>
                </div>
              </div>
            )
        )}
      </div>

      {/* Charts */}
      <div className="grid lg:grid-cols-2 gap-6">
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Feature Importances
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-2">
            Relative gain contribution across network, log, and authentication features
          </p>
          <PlotlyChart data={featureChartData} layout={featureChartLayout} height={270} />
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] p-6">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Confusion Matrix
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 mb-2">
            Validation classification matrix for supervised threat categories
          </p>
          {cm ? (
            <PlotlyChart data={cmData} layout={cmLayout} height={270} />
          ) : (
            <div className="h-[270px] flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
              No confusion matrix stored for this model snapshot.
            </div>
          )}
        </section>
      </div>

      {/* Run History & Audit Logs */}
      <div className="grid lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Evaluation History
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pl-6 pr-3 font-medium">Run</th>
                  <th className="py-2.5 px-3 font-medium text-right">Samples</th>
                  <th className="py-2.5 px-3 font-medium text-right">F1</th>
                  <th className="py-2.5 px-3 font-medium text-right">Anomalies</th>
                  <th className="py-2.5 pl-3 pr-6 font-medium text-right">Trained</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {models.map((m) => (
                  <tr key={m.id}>
                    <td className="py-3 pl-6 pr-3">
                      <div className="font-mono font-medium text-slate-900 dark:text-white">{m.modelName}</div>
                      <div className="text-slate-500 dark:text-slate-400">{m.algorithm}</div>
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {m.samplesAnalyzed}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-900 dark:text-white">
                      {m.f1Score.toFixed(3)}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {m.anomaliesDetected}
                    </td>
                    <td className="py-3 pl-3 pr-6 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatTimeShort(m.trainedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1623] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Analyst Audit Log
            </h3>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/70 max-h-80 overflow-y-auto">
            {auditLogs.map((log) => (
              <div key={log.id} className="px-6 py-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-medium text-slate-900 dark:text-white">{log.action}</span>
                  <span className="font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {formatTimeShort(log.createdAt)}
                  </span>
                </div>
                <div className="mt-0.5 text-slate-600 dark:text-slate-400">{log.details || log.targetType}</div>
                <div className="mt-0.5 text-[11px] text-slate-400">{log.userEmail}</div>
              </div>
            ))}
            {auditLogs.length === 0 && (
              <div className="px-6 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                No audit entries recorded yet.
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
