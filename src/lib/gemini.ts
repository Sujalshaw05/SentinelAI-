import { GoogleGenAI } from '@google/genai';

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
});

export interface IncidentAnalysisResult {
  executive_summary: string;
  technical_explanation: string;
  risk_justification: string;
  false_positive_likelihood: string;
  mitre_attck_tactics: Array<{ id: string; name: string; description: string }>;
  investigation_steps: string[];
  remediation_steps: Array<{ phase: string; action: string; command?: string }>;
}

export async function analyzeIncidentWithAI(payload: {
  incidentCode: string;
  title: string;
  description: string;
  threatCategory: string;
  severity: string;
  riskScore: number;
  mlConfidence: number;
  anomalyScoreAvg: number;
  detectionSource: string;
  sourceIps: string[];
  affectedHosts: string[];
  affectedUsers: string[];
  sampleEvents: Array<{
    timestamp: string;
    sourceType: string;
    sourceIp: string;
    destinationIp: string;
    destinationPort: number;
    protocol: string;
    eventAction: string;
    failedAttempts: number;
    bytesTransferred: number;
    threatLabel: string;
    anomalyScore: number;
    rawLog: string;
  }>;
}): Promise<IncidentAnalysisResult> {
  const systemInstruction = `You are SentinelAI's senior cybersecurity incident responder and SOC analyst.
Analyze the provided incident and correlated telemetry produced by our hybrid XGBoost classifier and Isolation Forest anomaly detector.
Provide precise, grounded, actionable security analysis tailored strictly to the observed logs, IPs, ports, hosts, and scores.
Never fabricate unrelated IP addresses or hosts. Use concise, direct technical prose.`;

  const prompt = `Analyze this detected cybersecurity incident and return a structured JSON report:

Incident: ${payload.incidentCode} — ${payload.title}
Category: ${payload.threatCategory} | Severity: ${payload.severity} | Composite Risk Score: ${payload.riskScore.toFixed(1)}/100
Detection Engine: ${payload.detectionSource} (Supervised Confidence: ${(payload.mlConfidence * 100).toFixed(1)}%, Isolation Forest Anomaly Avg: ${payload.anomalyScoreAvg.toFixed(3)})
Source IPs: ${payload.sourceIps.join(', ') || 'N/A'}
Affected Hosts: ${payload.affectedHosts.join(', ') || 'N/A'}
Affected Users: ${payload.affectedUsers.join(', ') || 'N/A'}
Description: ${payload.description}

Correlated Telemetry Events (${payload.sampleEvents.length} shown):
${payload.sampleEvents
  .map(
    (e, i) =>
      `${i + 1}. [${e.timestamp}] ${e.sourceType.toUpperCase()} ${e.sourceIp} -> ${e.destinationIp}:${e.destinationPort}/${e.protocol} | action=${e.eventAction} | fails=${e.failedAttempts} | bytes=${e.bytesTransferred} | label=${e.threatLabel} | anomaly=${e.anomalyScore.toFixed(3)} | raw="${e.rawLog}"`
  )
  .join('\n')}`;

  const interaction = await ai.interactions.create({
    model: 'gemini-helium',
    system_instruction: systemInstruction,
    input: prompt,
    store: false,
    response_format: {
      type: 'text',
      mime_type: 'application/json',
      schema: {
        type: 'object',
        properties: {
          executive_summary: {
            type: 'string',
            description: '2-3 sentence summary suitable for security leadership.',
          },
          technical_explanation: {
            type: 'string',
            description: 'Detailed explanation of the attack pattern and why ML/Isolation Forest flagged it.',
          },
          risk_justification: {
            type: 'string',
            description: 'Why this incident received its composite risk score.',
          },
          false_positive_likelihood: {
            type: 'string',
            description: 'Low, Medium, or High with a one-sentence rationale.',
          },
          mitre_attck_tactics: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string', description: 'MITRE ATT&CK technique ID like T1110' },
                name: { type: 'string', description: 'Technique name' },
                description: { type: 'string', description: 'How observed events map to this technique' },
              },
              required: ['id', 'name', 'description'],
            },
          },
          investigation_steps: {
            type: 'array',
            items: { type: 'string' },
            description: 'Ordered forensic checks analysts should run immediately.',
          },
          remediation_steps: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                phase: { type: 'string', description: 'Immediate Containment, Eradication, or Hardening' },
                action: { type: 'string', description: 'Specific remediation action' },
                command: { type: 'string', description: 'Optional CLI, firewall, or SQL snippet' },
              },
              required: ['phase', 'action'],
            },
          },
        },
        required: [
          'executive_summary',
          'technical_explanation',
          'risk_justification',
          'false_positive_likelihood',
          'mitre_attck_tactics',
          'investigation_steps',
          'remediation_steps',
        ],
      },
    },
  });

  const rawText = interaction.output_text?.trim();
  if (!rawText) {
    throw new Error('AI analysis returned an empty response.');
  }
  return JSON.parse(rawText) as IncidentAnalysisResult;
}

export async function askIncidentAssistant(payload: {
  question: string;
  incidentContext: string;
}): Promise<string> {
  const interaction = await ai.interactions.create({
    model: 'gemini-helium',
    system_instruction:
      'You are SentinelAI incident investigation copilot. Answer the analyst question concisely using the provided incident telemetry and threat findings. Give concrete CLI queries or defensive actions where helpful. Format cleanly in plain prose with short lists when useful.',
    input: `Incident Context:\n${payload.incidentContext}\n\nAnalyst Question: ${payload.question}`,
    generation_config: { thinking_level: 'low' },
    store: false,
  });

  const text = interaction.output_text?.trim();
  if (!text) {
    throw new Error('AI copilot returned an empty response.');
  }
  return text;
}
