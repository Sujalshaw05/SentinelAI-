import { Shield, ArrowRight, Lock, Activity, Layers } from 'lucide-react';

interface SignInScreenProps {
  onSignIn: () => void;
  loading: boolean;
  error: string | null;
}

export function SignInScreen({ onSignIn, loading, error }: SignInScreenProps) {
  return (
    <div className="min-h-screen w-full grid lg:grid-cols-12 bg-slate-50 dark:bg-[#090D16] text-slate-900 dark:text-slate-100">
      {/* Left: Crisp Architectural Hero Panel */}
      <div className="relative lg:col-span-7 hidden lg:flex flex-col justify-between p-12 overflow-hidden bg-[#0B1120]">
        <img
          src="/src/assets/images/sentinel_soc_backdrop_1797749254112.jpg"
          alt="SentinelAI security operations architecture"
          referrerPolicy="no-referrer"
          className="absolute inset-0 w-full h-full object-cover opacity-70"
        />
        <div className="absolute inset-0 bg-gradient-to-t from-[#090D16]/95 via-[#090D16]/55 to-[#090D16]/75" />

        <div className="relative z-10 flex items-center gap-2.5 text-white">
          <Shield className="w-6 h-6 text-blue-400" />
          <span className="font-display text-xl font-semibold tracking-tight">SentinelAI</span>
        </div>

        <div className="relative z-10 max-w-xl">
          <h1 className="font-display text-4xl font-semibold leading-tight tracking-tight text-white [text-wrap:balance]">
            Hybrid threat detection for modern security operations.
          </h1>
          <p className="mt-4 text-base leading-relaxed text-slate-300">
            Correlate network flows, system telemetry, and authentication events through supervised classification,
            Isolation Forest anomaly scoring, and structured AI remediation playbooks persisted in PostgreSQL.
          </p>

          <div className="mt-10 grid grid-cols-3 gap-6 border-t border-white/15 pt-6">
            <div>
              <Activity className="w-4 h-4 text-blue-400 mb-2" />
              <div className="text-sm font-medium text-white">Hybrid Scoring</div>
              <div className="mt-1 text-xs text-slate-400">XGBoost &amp; Isolation Forest</div>
            </div>
            <div>
              <Layers className="w-4 h-4 text-blue-400 mb-2" />
              <div className="text-sm font-medium text-white">PostgreSQL Analytics</div>
              <div className="mt-1 text-xs text-slate-400">Events, alerts &amp; incidents</div>
            </div>
            <div>
              <Lock className="w-4 h-4 text-blue-400 mb-2" />
              <div className="text-sm font-medium text-white">Guided Response</div>
              <div className="mt-1 text-xs text-slate-400">MITRE mapping &amp; playbooks</div>
            </div>
          </div>
        </div>
      </div>

      {/* Right: Clean Focused Sign-In Column */}
      <div className="lg:col-span-5 flex flex-col justify-center px-8 py-12 sm:px-14 lg:px-16">
        <div className="w-full max-w-sm mx-auto">
          <div className="flex lg:hidden items-center gap-2 text-slate-900 dark:text-white mb-10">
            <Shield className="w-6 h-6 text-blue-600 dark:text-blue-400" />
            <span className="font-display text-xl font-semibold tracking-tight">SentinelAI</span>
          </div>

          <h2 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Analyst sign in
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
            Sign in with your Google account to access the PostgreSQL threat database, run anomaly detection scans, and
            manage incident response workflows.
          </p>

          {error && (
            <div className="mt-6 rounded-lg border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          <button
            type="button"
            onClick={onSignIn}
            disabled={loading}
            className="mt-8 w-full inline-flex items-center justify-center gap-3 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-60 px-5 py-3 text-sm font-medium text-white transition-colors cursor-pointer whitespace-nowrap"
          >
            <span>{loading ? 'Signing in…' : 'Continue with Google'}</span>
            {!loading && <ArrowRight className="w-4 h-4 shrink-0" />}
          </button>

          <div className="mt-8 border-t border-slate-200 dark:border-slate-800 pt-6 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            Powered by PostgreSQL analytics, Plotly visualizations, hybrid threat classification, and Isolation Forest
            anomaly detection.
          </div>
        </div>
      </div>
    </div>
  );
}
