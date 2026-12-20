export interface UserProfile {
  id: number;
  uid: string;
  email: string;
  displayName: string | null;
  role: string;
}

export interface SecurityEvent {
  id: number;
  eventUuid: string;
  timestamp: string;
  sourceType: 'network' | 'system' | 'auth';
  sourceIp: string;
  destinationIp: string;
  destinationPort: number;
  protocol: string;
  bytesTransferred: number;
  packetCount: number;
  durationMs: number;
  username: string | null;
  hostname: string;
  eventAction: string;
  failedAttempts: number;
  rawLog: string;
  threatLabel: string;
  threatProbability: number;
  classProbabilities: Record<string, number>;
  anomalyScore: number;
  riskScore: number;
  isAnomaly: boolean;
  severity: 'critical' | 'high' | 'medium' | 'low';
  incidentId: number | null;
}

export interface AIExplanation {
  executive_summary: string;
  technical_explanation: string;
  risk_justification: string;
  false_positive_likelihood: string;
  mitre_attck_tactics: Array<{ id: string; name: string; description: string }>;
  investigation_steps: string[];
  remediation_steps: Array<{ phase: string; action: string; command?: string }>;
}

export interface Incident {
  id: number;
  incidentCode: string;
  title: string;
  description: string;
  threatCategory: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  riskScore: number;
  status: 'open' | 'investigating' | 'contained' | 'resolved';
  sourceIps: string[];
  affectedHosts: string[];
  affectedUsers: string[];
  eventCount: number;
  mlConfidence: number;
  anomalyScoreAvg: number;
  detectionSource: string;
  aiSummary: string | null;
  aiExplanation: AIExplanation | null;
  firstSeenAt: string;
  lastSeenAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface ModelRun {
  id: number;
  modelName: string;
  modelType: 'supervised' | 'unsupervised';
  algorithm: string;
  accuracy: number;
  precisionScore: number;
  recallScore: number;
  f1Score: number;
  aucRoc: number;
  contaminationRate: number | null;
  samplesAnalyzed: number;
  anomaliesDetected: number;
  featureImportances: Array<{ feature: string; importance: number }>;
  confusionMatrix: { labels: string[]; matrix: number[][] } | null;
  notes: string | null;
  trainedAt: string;
}

export interface AuditLog {
  id: number;
  userEmail: string;
  action: string;
  targetType: string;
  targetId: string | null;
  details: string | null;
  createdAt: string;
}

export interface DashboardSummary {
  kpis: {
    totalEvents: number;
    anomaliesDetected: number;
    openIncidents: number;
    criticalIncidents: number;
    avgRiskScore: number;
  };
  timeline: Array<{
    time: string;
    normal: number;
    threats: number;
    anomalies: number;
    avgRisk: number;
  }>;
  riskScores: number[];
  categoryBreakdown: Array<{ category: string; count: number }>;
  sourceTypeCounts: Record<string, number>;
  scatterPoints: Array<{
    uuid: string;
    sourceIp: string;
    hostname: string;
    threatLabel: string;
    anomalyScore: number;
    riskScore: number;
    packetCount: number;
    bytesTransferred: number;
    failedAttempts: number;
    isAnomaly: boolean;
  }>;
  protocolHeatmap: {
    protocols: string[];
    severities: string[];
    z: number[][];
  };
  topIncidents: Incident[];
  recentEvents: SecurityEvent[];
  latestModels: ModelRun[];
}
