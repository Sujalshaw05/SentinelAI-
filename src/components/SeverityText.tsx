import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

export function SeverityText({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  if (s === 'critical') {
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-red-600 dark:text-red-400 whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        Critical
      </span>
    );
  }
  if (s === 'high') {
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-orange-600 dark:text-orange-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        High
      </span>
    );
  }
  if (s === 'medium') {
    return (
      <span className="inline-flex items-center gap-1.5 font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
        <Info className="w-3.5 h-3.5 shrink-0" />
        Medium
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
      Low
    </span>
  );
}

export function StatusText({ status }: { status: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    open: { label: 'Open', cls: 'text-red-600 dark:text-red-400' },
    investigating: { label: 'Investigating', cls: 'text-amber-600 dark:text-amber-400' },
    contained: { label: 'Contained', cls: 'text-blue-600 dark:text-blue-400' },
    resolved: { label: 'Resolved', cls: 'text-emerald-600 dark:text-emerald-400' },
  };
  const info = map[status] ?? { label: status, cls: 'text-slate-600 dark:text-slate-300' };
  return <span className={`font-medium whitespace-nowrap ${info.cls}`}>{info.label}</span>;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatTimeShort(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}
