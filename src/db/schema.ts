import { relations } from 'drizzle-orm';
import {
  boolean,
  doublePrecision,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name'),
  role: text('role').notNull().default('analyst'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  lastLoginAt: timestamp('last_login_at').defaultNow().notNull(),
});

export const incidents = pgTable('incidents', {
  id: serial('id').primaryKey(),
  incidentCode: text('incident_code').notNull().unique(),
  title: text('title').notNull(),
  description: text('description').notNull(),
  threatCategory: text('threat_category').notNull(),
  severity: text('severity').notNull(), // critical | high | medium | low
  riskScore: doublePrecision('risk_score').notNull(),
  status: text('status').notNull().default('open'), // open | investigating | contained | resolved
  sourceIps: jsonb('source_ips').$type<string[]>().notNull().default([]),
  affectedHosts: jsonb('affected_hosts').$type<string[]>().notNull().default([]),
  affectedUsers: jsonb('affected_users').$type<string[]>().notNull().default([]),
  eventCount: integer('event_count').notNull().default(1),
  mlConfidence: doublePrecision('ml_confidence').notNull(),
  anomalyScoreAvg: doublePrecision('anomaly_score_avg').notNull(),
  detectionSource: text('detection_source').notNull().default('hybrid'), // xgboost | isolation_forest | hybrid
  aiSummary: text('ai_summary'),
  aiExplanation: jsonb('ai_explanation').$type<{
    executive_summary: string;
    technical_explanation: string;
    risk_justification: string;
    false_positive_likelihood: string;
    mitre_attck_tactics: Array<{ id: string; name: string; description: string }>;
    investigation_steps: string[];
    remediation_steps: Array<{ phase: string; action: string; command?: string }>;
  } | null>(),
  assignedToUserId: integer('assigned_to_user_id').references(() => users.id, { onDelete: 'set null' }),
  ownerUserId: integer('owner_user_id').references(() => users.id, { onDelete: 'set null' }),
  firstSeenAt: timestamp('first_seen_at').defaultNow().notNull(),
  lastSeenAt: timestamp('last_seen_at').defaultNow().notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const securityEvents = pgTable('security_events', {
  id: serial('id').primaryKey(),
  eventUuid: text('event_uuid').notNull().unique(),
  timestamp: timestamp('timestamp').defaultNow().notNull(),
  sourceType: text('source_type').notNull(), // network | system | auth
  sourceIp: text('source_ip').notNull(),
  destinationIp: text('destination_ip').notNull(),
  destinationPort: integer('destination_port').notNull(),
  protocol: text('protocol').notNull(),
  bytesTransferred: integer('bytes_transferred').notNull().default(0),
  packetCount: integer('packet_count').notNull().default(1),
  durationMs: integer('duration_ms').notNull().default(120),
  username: text('username'),
  hostname: text('hostname').notNull(),
  eventAction: text('event_action').notNull(),
  failedAttempts: integer('failed_attempts').notNull().default(0),
  rawLog: text('raw_log').notNull(),
  threatLabel: text('threat_label').notNull(),
  threatProbability: doublePrecision('threat_probability').notNull(),
  classProbabilities: jsonb('class_probabilities').$type<Record<string, number>>().notNull().default({}),
  anomalyScore: doublePrecision('anomaly_score').notNull(),
  riskScore: doublePrecision('risk_score').notNull(),
  isAnomaly: boolean('is_anomaly').notNull().default(false),
  severity: text('severity').notNull(),
  incidentId: integer('incident_id').references(() => incidents.id, { onDelete: 'set null' }),
  createdByUserId: integer('created_by_user_id').references(() => users.id, { onDelete: 'set null' }),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const modelRuns = pgTable('model_runs', {
  id: serial('id').primaryKey(),
  modelName: text('model_name').notNull(),
  modelType: text('model_type').notNull(), // supervised | unsupervised
  algorithm: text('algorithm').notNull(),
  accuracy: doublePrecision('accuracy').notNull(),
  precisionScore: doublePrecision('precision_score').notNull(),
  recallScore: doublePrecision('recall_score').notNull(),
  f1Score: doublePrecision('f1_score').notNull(),
  aucRoc: doublePrecision('auc_roc').notNull(),
  contaminationRate: doublePrecision('contamination_rate'),
  samplesAnalyzed: integer('samples_analyzed').notNull(),
  anomaliesDetected: integer('anomalies_detected').notNull(),
  featureImportances: jsonb('feature_importances')
    .$type<Array<{ feature: string; importance: number }>>()
    .notNull()
    .default([]),
  confusionMatrix: jsonb('confusion_matrix')
    .$type<{ labels: string[]; matrix: number[][] } | null>(),
  notes: text('notes'),
  triggeredByUserId: integer('triggered_by_user_id').references(() => users.id, { onDelete: 'set null' }),
  trainedAt: timestamp('trained_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id, { onDelete: 'set null' }),
  userEmail: text('user_email').notNull(),
  action: text('action').notNull(),
  targetType: text('target_type').notNull(),
  targetId: text('target_id'),
  details: text('details'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const usersRelations = relations(users, ({ many }) => ({
  assignedIncidents: many(incidents),
  createdEvents: many(securityEvents),
  modelRuns: many(modelRuns),
  auditLogs: many(auditLogs),
}));

export const incidentsRelations = relations(incidents, ({ one, many }) => ({
  assignee: one(users, {
    fields: [incidents.assignedToUserId],
    references: [users.id],
  }),
  events: many(securityEvents),
}));

export const securityEventsRelations = relations(securityEvents, ({ one }) => ({
  incident: one(incidents, {
    fields: [securityEvents.incidentId],
    references: [incidents.id],
  }),
  createdBy: one(users, {
    fields: [securityEvents.createdByUserId],
    references: [users.id],
  }),
}));
