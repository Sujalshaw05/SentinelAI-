import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { z } from 'zod';
import { createServer as createViteServer } from 'vite';
import { requireAuth, type AuthRequest } from './src/middleware/auth.ts';
import {
  getDashboardSummary,
  getIncidentDetail,
  getOrCreateUser,
  ingestAndScoreEvents,
  listAuditLogs,
  listEvents,
  listIncidents,
  listModelRuns,
  retrainModelsSnapshot,
  saveIncidentAnalysis,
  seedDatabaseIfEmpty,
  updateIncidentStatus,
} from './src/db/queries.ts';
import { analyzeIncidentWithAI, askIncidentAssistant } from './src/lib/gemini.ts';

const app = express();
app.use(express.json({ limit: '2mb' }));

// When FASTAPI_BACKEND_URL is configured (e.g., local/Docker Python + FastAPI runtime),
// proxy all /api/* calls straight through to the FastAPI backend.
const rawFastApiUrl = process.env.FASTAPI_BACKEND_URL?.trim();
let fastApiOrigin: string | null = null;
if (rawFastApiUrl) {
  try {
    const parsed = new URL(rawFastApiUrl);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      fastApiOrigin = parsed.origin;
    }
  } catch {
    console.warn('Ignoring invalid FASTAPI_BACKEND_URL value.');
  }
}

if (fastApiOrigin) {
  app.use('/api', async (req, res) => {
    try {
      const targetUrl = new URL(req.originalUrl, fastApiOrigin);
      const headers: Record<string, string> = {};
      if (typeof req.headers.authorization === 'string') {
        headers.authorization = req.headers.authorization;
      }
      if (typeof req.headers['content-type'] === 'string') {
        headers['content-type'] = req.headers['content-type'];
      }
      const hasBody = !['GET', 'HEAD'].includes(req.method.toUpperCase());
      const upstream = await fetch(targetUrl, {
        method: req.method,
        headers,
        body: hasBody ? JSON.stringify(req.body ?? {}) : undefined,
      });
      const contentType = upstream.headers.get('content-type') || 'application/json';
      const bodyText = await upstream.text();
      res.status(upstream.status).type(contentType).send(bodyText);
    } catch (error) {
      console.error('FastAPI proxy error:', error);
      res.status(502).json({ error: 'Unable to reach Python FastAPI backend.' });
    }
  });
}

const eventInputSchema = z.object({
  timestamp: z.string().optional(),
  sourceType: z.enum(['network', 'system', 'auth']),
  sourceIp: z.string().min(3).max(64),
  destinationIp: z.string().min(3).max(64),
  destinationPort: z.coerce.number().int().min(1).max(65535),
  protocol: z.string().min(1).max(20),
  bytesTransferred: z.coerce.number().int().min(0).max(10_000_000_000).default(0),
  packetCount: z.coerce.number().int().min(1).max(10_000_000).default(1),
  durationMs: z.coerce.number().int().min(1).max(86_400_000).default(120),
  username: z.string().max(120).nullable().optional(),
  hostname: z.string().min(1).max(120),
  eventAction: z.string().min(1).max(120),
  failedAttempts: z.coerce.number().int().min(0).max(100000).default(0),
  rawLog: z.string().min(1).max(2000),
});

const batchEventsSchema = z.object({
  events: z.array(eventInputSchema).min(1).max(200),
});

const incidentStatusSchema = z.object({
  status: z.enum(['open', 'investigating', 'contained', 'resolved']),
});

const askSchema = z.object({
  question: z.string().min(2).max(1000),
});

const retrainSchema = z.object({
  contaminationRate: z.coerce.number().min(0.05).max(0.45).default(0.18),
});

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'SentinelAI' });
});

app.get('/api/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    res.json({ user });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load profile' });
  }
});

app.post('/api/seed', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    const force = req.body?.force === true;
    const result = await seedDatabaseIfEmpty(user.id, user.email, force);
    res.json(result);
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to seed database' });
  }
});

app.get('/api/dashboard/summary', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    // Ensure a brand-new database has realistic initial SOC data on first dashboard visit
    await seedDatabaseIfEmpty(user.id, user.email, false);
    const summary = await getDashboardSummary();
    res.json(summary);
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load dashboard summary' });
  }
});

app.get('/api/events', requireAuth, async (req: AuthRequest, res) => {
  try {
    const sourceType = typeof req.query.sourceType === 'string' ? req.query.sourceType : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    const anomalyOnly = req.query.anomalyOnly === 'true';
    const search = typeof req.query.search === 'string' ? req.query.search.trim() : undefined;
    const events = await listEvents({ sourceType, severity, anomalyOnly, search });
    res.json({ events });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load events' });
  }
});

app.post('/api/events/analyze', requireAuth, async (req: AuthRequest, res) => {
  const parsed = eventInputSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid event payload', details: parsed.error.flatten() });
    return;
  }
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    const result = await ingestAndScoreEvents([parsed.data], user.id, user.email);
    res.status(201).json({
      event: result.events[0],
      anomaliesCount: result.anomaliesCount,
      incidentsUpdated: result.incidentsUpdated,
    });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to analyze event' });
  }
});

app.post('/api/events/batch', requireAuth, async (req: AuthRequest, res) => {
  const parsed = batchEventsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid batch payload', details: parsed.error.flatten() });
    return;
  }
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    const result = await ingestAndScoreEvents(parsed.data.events, user.id, user.email);
    res.status(201).json(result);
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to ingest batch' });
  }
});

app.get('/api/incidents', requireAuth, async (req: AuthRequest, res) => {
  try {
    const status = typeof req.query.status === 'string' ? req.query.status : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    const search = typeof req.query.search === 'string' ? req.query.search.trim() : undefined;
    const rows = await listIncidents({ status, severity, search });
    res.json({ incidents: rows });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load incidents' });
  }
});

app.get('/api/incidents/:id', requireAuth, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid incident ID' });
    return;
  }
  try {
    const detail = await getIncidentDetail(id);
    if (!detail) {
      res.status(404).json({ error: 'Incident not found' });
      return;
    }
    res.json(detail);
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load incident' });
  }
});

app.patch('/api/incidents/:id', requireAuth, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid incident ID' });
    return;
  }
  const parsed = incidentStatusSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid status value' });
    return;
  }
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    const updated = await updateIncidentStatus(id, parsed.data.status, user.id, user.email);
    if (!updated) {
      res.status(404).json({ error: 'Incident not found' });
      return;
    }
    res.json({ incident: updated });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to update incident' });
  }
});

app.post('/api/incidents/:id/analyze', requireAuth, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid incident ID' });
    return;
  }
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    const detail = await getIncidentDetail(id);
    if (!detail) {
      res.status(404).json({ error: 'Incident not found' });
      return;
    }

    const analysis = await analyzeIncidentWithAI({
      incidentCode: detail.incident.incidentCode,
      title: detail.incident.title,
      description: detail.incident.description,
      threatCategory: detail.incident.threatCategory,
      severity: detail.incident.severity,
      riskScore: detail.incident.riskScore,
      mlConfidence: detail.incident.mlConfidence,
      anomalyScoreAvg: detail.incident.anomalyScoreAvg,
      detectionSource: detail.incident.detectionSource,
      sourceIps: detail.incident.sourceIps,
      affectedHosts: detail.incident.affectedHosts,
      affectedUsers: detail.incident.affectedUsers,
      sampleEvents: detail.events.slice(0, 12).map((e) => ({
        timestamp: new Date(e.timestamp).toISOString(),
        sourceType: e.sourceType,
        sourceIp: e.sourceIp,
        destinationIp: e.destinationIp,
        destinationPort: e.destinationPort,
        protocol: e.protocol,
        eventAction: e.eventAction,
        failedAttempts: e.failedAttempts,
        bytesTransferred: e.bytesTransferred,
        threatLabel: e.threatLabel,
        anomalyScore: e.anomalyScore,
        rawLog: e.rawLog,
      })),
    });

    const updated = await saveIncidentAnalysis(id, analysis, user.id, user.email);
    res.json({ incident: updated, analysis });
  } catch (error) {
    console.error('AI incident analysis failed:', error);
    const message = error instanceof Error ? error.message : 'AI analysis failed';
    res.status(500).json({ error: message });
  }
});

app.post('/api/incidents/:id/ask', requireAuth, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid incident ID' });
    return;
  }
  const parsed = askSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Question must be between 2 and 1000 characters' });
    return;
  }
  try {
    const detail = await getIncidentDetail(id);
    if (!detail) {
      res.status(404).json({ error: 'Incident not found' });
      return;
    }
    const context = [
      `Incident ${detail.incident.incidentCode}: ${detail.incident.title}`,
      `Category: ${detail.incident.threatCategory} | Severity: ${detail.incident.severity} | Risk: ${detail.incident.riskScore}`,
      `Source IPs: ${detail.incident.sourceIps.join(', ')}`,
      `Affected Hosts: ${detail.incident.affectedHosts.join(', ')}`,
      `AI Summary: ${detail.incident.aiSummary ?? 'Not yet generated'}`,
      `Events:`,
      ...detail.events.slice(0, 8).map(
        (e) => `- [${new Date(e.timestamp).toISOString()}] ${e.sourceIp}->${e.destinationIp}:${e.destinationPort}/${e.protocol} action=${e.eventAction} label=${e.threatLabel} risk=${e.riskScore} raw="${e.rawLog}"`
      ),
    ].join('\n');

    const answer = await askIncidentAssistant({
      question: parsed.data.question,
      incidentContext: context,
    });
    res.json({ answer });
  } catch (error) {
    console.error('AI copilot Q&A failed:', error);
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to answer question' });
  }
});

app.get('/api/models', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const runs = await listModelRuns();
    res.json({ models: runs });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load model runs' });
  }
});

app.post('/api/models/retrain', requireAuth, async (req: AuthRequest, res) => {
  const parsed = retrainSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid contamination rate' });
    return;
  }
  try {
    const user = await getOrCreateUser(req.user!.uid, req.user!.email ?? 'analyst@sentinel.local', req.user!.name);
    const run = await retrainModelsSnapshot(user.id, user.email, parsed.data.contaminationRate);
    res.status(201).json({ model: run });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to retrain model' });
  }
});

app.get('/api/audit', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const logs = await listAuditLogs();
    res.json({ logs });
  } catch (error) {
    res.status(500).json({ error: error instanceof Error ? error.message : 'Failed to load audit logs' });
  }
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT ?? 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`SentinelAI server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
