import { useState, useEffect, useCallback } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  Shield,
  LayoutDashboard,
  ShieldAlert,
  Activity,
  Cpu,
  Sun,
  Moon,
  LogOut,
  Plus,
  Loader2,
  Menu,
  X,
} from 'lucide-react';
import { auth, authFetch, logOut, signInWithGoogle } from './lib/firebase';
import type {
  AuditLog,
  DashboardSummary,
  Incident,
  ModelRun,
  SecurityEvent,
} from './types/sentinel';
import { SignInScreen } from './components/SignInScreen';
import { OverviewPage } from './components/OverviewPage';
import { IncidentsPage } from './components/IncidentsPage';
import { EventsAnalyzerPage } from './components/EventsAnalyzerPage';
import { ModelsPage } from './components/ModelsPage';
import { IncidentDrawer } from './components/IncidentDrawer';

type ViewId = 'overview' | 'incidents' | 'events' | 'models';

const NAV_ITEMS: Array<{ id: ViewId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
  { id: 'events', label: 'Logs & Analyzer', icon: Activity },
  { id: 'models', label: 'ML Pipeline', icon: Cpu },
];

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [signingIn, setSigningIn] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [isDark, setIsDark] = useState(true);
  const [activeView, setActiveView] = useState<ViewId>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [models, setModels] = useState<ModelRun[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loadingData, setLoadingData] = useState(false);
  const [injectingWave, setInjectingWave] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);

  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [selectedIncidentEvents, setSelectedIncidentEvents] = useState<SecurityEvent[]>([]);
  const [loadingIncidentDetail, setLoadingIncidentDetail] = useState(false);

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [isDark]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (fbUser) => {
      setUser(fbUser);
      setAuthReady(true);
    });
    return () => unsub();
  }, []);

  const fetchAllData = useCallback(async () => {
    if (!auth.currentUser) return;
    setLoadingData(true);
    setDataError(null);
    try {
      const sumRes = await authFetch('/api/dashboard/summary');
      const sumData = await sumRes.json();
      if (!sumRes.ok) throw new Error(sumData.error || 'Failed to load dashboard summary');
      setSummary(sumData);

      const [incRes, evtRes, modRes, audRes] = await Promise.all([
        authFetch('/api/incidents'),
        authFetch('/api/events'),
        authFetch('/api/models'),
        authFetch('/api/audit'),
      ]);
      const [incData, evtData, modData, audData] = await Promise.all([
        incRes.json(),
        evtRes.json(),
        modRes.json(),
        audRes.json(),
      ]);
      if (incRes.ok) setIncidents(incData.incidents ?? []);
      if (evtRes.ok) setEvents(evtData.events ?? []);
      if (modRes.ok) setModels(modData.models ?? []);
      if (audRes.ok) setAuditLogs(audData.logs ?? []);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Unable to connect to SentinelAI backend');
    } finally {
      setLoadingData(false);
    }
  }, []);

  useEffect(() => {
    if (user) {
      void fetchAllData();
    }
  }, [user, fetchAllData]);

  const handleSignIn = async () => {
    setSigningIn(true);
    setAuthError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Google sign-in was cancelled or failed.');
    } finally {
      setSigningIn(false);
    }
  };

  const handleSignOut = async () => {
    await logOut();
    setSummary(null);
    setIncidents([]);
    setEvents([]);
    setModels([]);
    setAuditLogs([]);
    setSelectedIncident(null);
  };

  const openIncident = async (incident: Incident) => {
    setSelectedIncident(incident);
    setSelectedIncidentEvents([]);
    setLoadingIncidentDetail(true);
    try {
      const res = await authFetch(`/api/incidents/${incident.id}`);
      const data = await res.json();
      if (res.ok && data.incident) {
        setSelectedIncident(data.incident);
        setSelectedIncidentEvents(data.events ?? []);
      }
    } catch {
      // Keep base incident open even if correlated events request fails
    } finally {
      setLoadingIncidentDetail(false);
    }
  };

  const handleIncidentUpdated = (updated: Incident) => {
    setSelectedIncident(updated);
    setIncidents((prev) => prev.map((i) => (i.id === updated.id ? updated : i)));
    setSummary((prev) =>
      prev
        ? {
            ...prev,
            topIncidents: prev.topIncidents.map((i) => (i.id === updated.id ? updated : i)),
          }
        : prev
    );
    void fetchAllData();
  };

  const handleInjectWave = async () => {
    setInjectingWave(true);
    setDataError(null);
    try {
      const res = await authFetch('/api/seed', {
        method: 'POST',
        body: JSON.stringify({ force: true }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to ingest sample telemetry');
      await fetchAllData();
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Failed to run scan');
    } finally {
      setInjectingWave(false);
    }
  };

  if (!authReady) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#090D16] text-slate-600 dark:text-slate-400">
        <Loader2 className="w-5 h-5 animate-spin mr-2" />
        Loading SentinelAI…
      </div>
    );
  }

  if (!user) {
    return <SignInScreen onSignIn={handleSignIn} loading={signingIn} error={authError} />;
  }

  const currentNav = NAV_ITEMS.find((n) => n.id === activeView)!;

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#090D16] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex w-60 shrink-0 flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1120] sticky top-0 h-screen">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800">
          <Shield className="w-5 h-5 text-blue-600 dark:text-blue-400 shrink-0" />
          <span className="font-display text-base font-semibold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">
            SentinelAI
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveView(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <div className="min-w-0">
            <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
              {user.displayName || user.email?.split('@')[0]}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">{user.email}</div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setIsDark((d) => !d)}
              aria-label="Toggle theme"
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 transition-colors cursor-pointer"
            >
              {isDark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              {isDark ? 'Light' : 'Dark'}
            </button>
            <button
              type="button"
              onClick={handleSignOut}
              aria-label="Sign out"
              className="inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 p-1.5 text-slate-600 dark:text-slate-400 transition-colors cursor-pointer"
              title="Sign out"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex bg-black/50" onClick={() => setMobileNavOpen(false)}>
          <div
            className="w-64 h-full bg-white dark:bg-[#0B1120] border-r border-slate-200 dark:border-slate-800 flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                <span className="font-display font-semibold text-slate-900 dark:text-white">SentinelAI</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveView(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium ${
                      active
                        ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
            <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex items-center gap-2">
              <button
                type="button"
                onClick={() => setIsDark((d) => !d)}
                className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 py-2 text-xs font-medium"
              >
                {isDark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
                {isDark ? 'Light' : 'Dark'}
              </button>
              <button
                type="button"
                onClick={handleSignOut}
                className="inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-700 p-2 text-xs"
              >
                <LogOut className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 sticky top-0 z-30 bg-white/90 dark:bg-[#090D16]/90 backdrop-blur border-b border-slate-200 dark:border-slate-800 px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 -ml-2 text-slate-600 dark:text-slate-300"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="font-display text-lg font-semibold text-slate-900 dark:text-white truncate">
              {currentNav.label}
            </h1>
          </div>

          <button
            type="button"
            disabled={injectingWave}
            onClick={handleInjectWave}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {injectingWave ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />}
            {injectingWave ? 'Scanning…' : 'Ingest Sample Wave'}
          </button>
        </header>

        <main className="flex-1 p-4 sm:p-8 max-w-[1440px] w-full mx-auto">
          {dataError && (
            <div className="mb-6 rounded-lg border border-red-300 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm text-red-700 dark:text-red-300">
              {dataError}
            </div>
          )}

          {activeView === 'overview' && (
            summary ? (
              <OverviewPage
                summary={summary}
                isDark={isDark}
                onSelectIncident={openIncident}
                onNavigateIncidents={() => setActiveView('incidents')}
                onNavigateAnalyzer={() => setActiveView('events')}
              />
            ) : (
              <div className="py-20 flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
                <Loader2 className="w-5 h-5 animate-spin mr-2" />
                {loadingData ? 'Analyzing PostgreSQL telemetry…' : 'Preparing dashboard…'}
              </div>
            )
          )}

          {activeView === 'incidents' && (
            <IncidentsPage incidents={incidents} loading={loadingData} onSelectIncident={openIncident} />
          )}

          {activeView === 'events' && (
            <EventsAnalyzerPage events={events} loading={loadingData} onDataChanged={() => void fetchAllData()} />
          )}

          {activeView === 'models' && (
            <ModelsPage
              models={models}
              auditLogs={auditLogs}
              isDark={isDark}
              onRetrained={() => void fetchAllData()}
            />
          )}
        </main>
      </div>

      {selectedIncident && (
        <IncidentDrawer
          incident={selectedIncident}
          events={selectedIncidentEvents}
          loadingDetail={loadingIncidentDetail}
          onClose={() => setSelectedIncident(null)}
          onUpdated={handleIncidentUpdated}
        />
      )}
    </div>
  );
}
